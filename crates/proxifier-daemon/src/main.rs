mod ebpf;
mod proc_cache;
mod server;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use proxifier_core::config::ProfileConfig;
use proxifier_core::rules::CompiledRuleSet;
use tracing::info;
use tracing_subscriber::EnvFilter;

use crate::ebpf::{spawn_ringbuf_consumer, EbpfRuntime};
use crate::proc_cache::ProcCache;
use crate::server::{bind_tcp_listeners, spawn_tcp_accept_loops, ProxyServerState};

#[derive(Debug, Parser)]
#[command(
    name = "proxifierd",
    version,
    about = "Kernel-level eBPF transparent proxy daemon for Linux (Proxifier for Linux)"
)]
struct Cli {
    /// Path to TOML profile configuration file
    #[arg(short, long, default_value = "config.example.toml")]
    config: PathBuf,

    /// Override cgroup v2 mount path for attaching eBPF programs
    #[arg(long)]
    cgroup: Option<PathBuf>,

    /// Path to compiled `proxifier-ebpf` ELF object
    #[arg(
        long,
        default_value = "target/bpfel-unknown-none/release/proxifier-ebpf"
    )]
    ebpf_path: PathBuf,

    /// Run without loading/attaching eBPF programs (useful for unprivileged config/listener checks)
    #[arg(long)]
    dry_run: bool,

    /// Log filter directive (e.g. info, debug, proxifier_daemon=debug)
    #[arg(long, default_value = "info")]
    log_level: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    let env_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&cli.log_level));
    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .init();

    let profile = ProfileConfig::from_file(&cli.config)
        .with_context(|| format!("failed to load profile from {}", cli.config.display()))?;
    let rules = CompiledRuleSet::compile(&profile).context("failed to compile rules")?;
    let offload_plan = rules.build_kernel_offload_plan();

    info!(
        profile = %profile.name,
        proxies = profile.proxies.len(),
        rules = profile.rules.len(),
        offload_v4 = offload_plan.v4_cidrs.len(),
        offload_v6 = offload_plan.v6_cidrs.len(),
        default_fast = ?offload_plan.default_fast_action,
        "profile loaded and compiled"
    );

    let proc_cache = Arc::new(ProcCache::new(Duration::from_secs(5), 4096));

    // Bind local transparent TCP listeners BEFORE attaching eBPF hooks so no
    // redirected connection can arrive before the listener sockets are ready.
    let listeners = bind_tcp_listeners(&profile).await?;

    let ebpf_runtime = if cli.dry_run {
        info!("running in --dry-run mode (eBPF attachment skipped)");
        None
    } else {
        let cgroup_path = cli
            .cgroup
            .unwrap_or_else(|| PathBuf::from(&profile.daemon.cgroup_path));

        // Bump memlock rlimit on older kernels (harmless no-op on 5.11+).
        bump_memlock_rlimit();

        let (runtime, ring_buf) =
            EbpfRuntime::load_and_attach(&cli.ebpf_path, &cgroup_path, &profile, &offload_plan)?;
        spawn_ringbuf_consumer(ring_buf, Arc::clone(&proc_cache));
        Some(runtime)
    };

    let state = Arc::new(ProxyServerState {
        profile,
        rules,
        proc_cache,
        ebpf: ebpf_runtime.clone(),
    });
    spawn_tcp_accept_loops(listeners, state);

    info!("proxifierd is running; press Ctrl+C to stop (Fail-Open auto-detach enabled)");
    shutdown_signal().await;

    info!("shutting down proxifierd...");
    if let Some(rt) = ebpf_runtime {
        rt.disable_interception();
    }
    info!("eBPF links detached cleanly; exiting");
    Ok(())
}

fn bump_memlock_rlimit() {
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    unsafe {
        let _ = libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim);
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
