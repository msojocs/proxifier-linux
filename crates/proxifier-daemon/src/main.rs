mod dns_server;
mod ebpf;
mod ipc_server;
mod proc_cache;
mod server;
mod state;
mod udp_server;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use proxifier_core::config::ProfileConfig;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use crate::dns_server::{bind_dns_listeners, spawn_dns_servers};
use crate::ebpf::{resolve_container_bridge_ip, spawn_ringbuf_consumer, EbpfRuntime};
use crate::ipc_server::{bind_ipc_listener, spawn_ipc_server};
use crate::proc_cache::ProcCache;
use crate::server::{bind_tcp_listeners, spawn_tcp_accept_loops};
use crate::state::{ActiveRuntime, DaemonContext};
use crate::udp_server::{bind_udp_listeners, spawn_udp_servers};

#[derive(Debug, Parser)]
#[command(
    name = "proxifierd",
    version,
    about = "Kernel-level eBPF transparent proxy daemon for Linux (Proxifier for Linux)"
)]
struct Cli {
    /// Path to TOML profile configuration file
    #[arg(short, long, default_value = "/etc/proxifier/config.toml")]
    config: PathBuf,

    /// Override cgroup v2 mount path for attaching eBPF programs
    #[arg(long)]
    cgroup: Option<PathBuf>,

    /// Override Unix Domain Socket path for IPC
    #[arg(long)]
    ipc_socket: Option<PathBuf>,

    /// Path to compiled `proxifier-ebpf` ELF object
    #[arg(
        long,
        default_value = "target/bpfel-unknown-none/release/proxifier-ebpf"
    )]
    ebpf_path: PathBuf,

    /// Run without loading/attaching eBPF programs (useful for unprivileged config/IPC/DNS tests)
    #[arg(long)]
    dry_run: bool,

    /// Log filter directive (e.g. info, debug, proxifier_daemon=debug)
    #[arg(long, default_value = "info")]
    log_level: String,
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    #[test]
    fn defaults_to_system_config_and_allows_explicit_override() {
        let cli = Cli::parse_from(["proxifierd"]);
        assert_eq!(cli.config, PathBuf::from("/etc/proxifier/config.toml"));

        let cli = Cli::parse_from(["proxifierd", "--config", "/tmp/dev.toml"]);
        assert_eq!(cli.config, PathBuf::from("/tmp/dev.toml"));
    }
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
    let active_runtime = ActiveRuntime::build(cli.config.clone(), profile)?;
    let offload_plan = active_runtime.rules.build_kernel_offload_plan();

    info!(
        profile = %active_runtime.profile.name,
        proxies = active_runtime.profile.proxies.len(),
        chains = active_runtime.profile.chains.len(),
        rules = active_runtime.profile.rules.len(),
        dns_mode = ?active_runtime.profile.dns.mode,
        offload_v4 = offload_plan.v4_cidrs.len(),
        offload_v6 = offload_plan.v6_cidrs.len(),
        default_fast = ?offload_plan.default_fast_action,
        "profile loaded and compiled"
    );

    // 1. Bind all local listeners (TCP, UDP, DNS, IPC) BEFORE attaching eBPF hooks so
    //    no redirected connection or datagram can arrive before listeners are ready.
    let container_bridge_ip = resolve_container_bridge_ip(&active_runtime.profile);
    if let Some(ip) = container_bridge_ip {
        info!(bridge_ip = %ip, "container bridge IPv4 detected for Docker/Podman interception");
    }
    let tcp_listeners = bind_tcp_listeners(&active_runtime.profile, container_bridge_ip).await?;
    let udp_listeners = bind_udp_listeners(&active_runtime.profile, container_bridge_ip).await?;
    let dns_listeners = bind_dns_listeners(&active_runtime.profile, container_bridge_ip).await?;
    let effective_bridge_ip = if tcp_listeners.v4_bridge.is_some() {
        container_bridge_ip
    } else {
        None
    };

    let ipc_socket_path = cli
        .ipc_socket
        .unwrap_or_else(|| PathBuf::from(&active_runtime.profile.daemon.ipc_socket_path));
    let ipc_listener = match bind_ipc_listener(&ipc_socket_path) {
        Ok(b) => Some(b),
        Err(err) if cli.dry_run => {
            warn!(
                socket = %ipc_socket_path.display(),
                "IPC socket bind skipped in --dry-run (pass --ipc-socket /tmp/proxifier.sock to enable): {err}"
            );
            None
        }
        Err(err) => return Err(err),
    };
    let ipc_cleanup_path = ipc_listener.as_ref().map(|b| b.path.clone());

    let proc_cache = Arc::new(ProcCache::new(Duration::from_secs(5), 4096));

    // 2. Load and attach eBPF programs (unless --dry-run).
    let (ebpf_runtime, ring_buf_opt) = if cli.dry_run {
        info!("running in --dry-run mode (eBPF attachment skipped)");
        (None, None)
    } else {
        let cgroup_path = cli
            .cgroup
            .unwrap_or_else(|| PathBuf::from(&active_runtime.profile.daemon.cgroup_path));

        bump_memlock_rlimit();

        let (runtime, ring_buf) = EbpfRuntime::load_and_attach(
            &cli.ebpf_path,
            &cgroup_path,
            &active_runtime.profile,
            &offload_plan,
            effective_bridge_ip,
        )?;
        (Some(runtime), Some(ring_buf))
    };

    // 3. Construct shared lock-free DaemonContext and spawn all servers.
    let ctx = DaemonContext::new(active_runtime, proc_cache, ebpf_runtime.clone());
    ctx.push_log("INFO", "proxifierd initialized");
    Arc::clone(&ctx).spawn_traffic_sampler();
    if let Some(ring_buf) = ring_buf_opt {
        spawn_ringbuf_consumer(ring_buf, Arc::clone(&ctx));
    }
    spawn_tcp_accept_loops(tcp_listeners, Arc::clone(&ctx));
    spawn_udp_servers(udp_listeners, Arc::clone(&ctx));
    spawn_dns_servers(dns_listeners, Arc::clone(&ctx));
    if let Some(bound_ipc) = ipc_listener {
        spawn_ipc_server(bound_ipc, Arc::clone(&ctx));
    }

    info!("proxifierd is running; press Ctrl+C to stop (Fail-Open auto-detach enabled)");
    shutdown_signal().await;

    info!("shutting down proxifierd...");
    if let Some(rt) = ebpf_runtime {
        rt.disable_interception();
    }
    if let Some(path) = ipc_cleanup_path {
        let _ = std::fs::remove_file(path);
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
