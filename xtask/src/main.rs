use std::path::PathBuf;
use std::process::Command;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(name = "xtask", about = "Build and run helper for proxifier-linux")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Build the pure-Rust eBPF kernel programs (requires nightly + rust-src + bpf-linker)
    BuildEbpf {
        /// Build in release mode (recommended for BPF verifier efficiency)
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        release: bool,
        /// Target architecture endianness
        #[arg(long, default_value = "bpfel-unknown-none")]
        target: String,
    },
    /// Build both eBPF bytecode and userspace workspace binaries
    Build {
        /// Build userspace binaries in release mode
        #[arg(long)]
        release: bool,
    },
    /// Build everything and run proxifierd (requires CAP_BPF + CAP_NET_ADMIN or sudo)
    Run {
        /// Build userspace binaries in release mode
        #[arg(long)]
        release: bool,
        /// Runner prefix, e.g. "sudo -E"
        #[arg(long)]
        runner: Option<String>,
        /// Extra arguments passed to proxifierd
        #[arg(last = true)]
        args: Vec<String>,
    },
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask must live inside workspace root")
        .to_path_buf()
}

fn build_ebpf(release: bool, target: &str) -> Result<PathBuf> {
    let root = workspace_root();
    let ebpf_dir = root.join("crates/proxifier-ebpf");
    let target_dir = root.join("target");

    let mut cmd = Command::new("cargo");
    cmd.current_dir(&ebpf_dir)
        .env_remove("RUSTUP_TOOLCHAIN")
        .arg("+nightly")
        .arg("build")
        .arg("--target")
        .arg(target)
        .arg("-Z")
        .arg("build-std=core")
        .arg("--target-dir")
        .arg(&target_dir);

    if release {
        cmd.arg("--release");
    }

    println!(
        "[xtask] Building eBPF bytecode ({}, profile={})...",
        target,
        if release { "release" } else { "debug" }
    );
    let status = cmd
        .status()
        .context("failed to spawn `cargo +nightly build` for proxifier-ebpf")?;
    if !status.success() {
        bail!("failed to build proxifier-ebpf (exit code: {status})");
    }

    let profile = if release { "release" } else { "debug" };
    let artifact = target_dir.join(target).join(profile).join("proxifier-ebpf");
    println!("[xtask] eBPF object built at {}", artifact.display());
    Ok(artifact)
}

fn build_userspace(release: bool) -> Result<()> {
    let root = workspace_root();
    let mut cmd = Command::new("cargo");
    cmd.current_dir(&root).arg("build").arg("--workspace");
    if release {
        cmd.arg("--release");
    }

    println!(
        "[xtask] Building userspace workspace (profile={})...",
        if release { "release" } else { "debug" }
    );
    let status = cmd
        .status()
        .context("failed to run `cargo build --workspace`")?;
    if !status.success() {
        bail!("failed to build userspace workspace (exit code: {status})");
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::BuildEbpf { release, target } => {
            build_ebpf(release, &target)?;
        }
        Commands::Build { release } => {
            build_ebpf(true, "bpfel-unknown-none")?;
            build_userspace(release)?;
        }
        Commands::Run {
            release,
            runner,
            args,
        } => {
            let ebpf_path = build_ebpf(true, "bpfel-unknown-none")?;
            build_userspace(release)?;

            let root = workspace_root();
            let profile = if release { "release" } else { "debug" };
            let bin = root.join("target").join(profile).join("proxifierd");

            let mut cmd = if let Some(runner_str) = runner {
                let mut parts = runner_str.split_whitespace();
                let prog = parts.next().context("empty --runner value")?;
                let mut c = Command::new(prog);
                c.args(parts);
                c.arg(&bin);
                c
            } else {
                Command::new(&bin)
            };

            cmd.arg("--ebpf-path").arg(&ebpf_path).args(&args);

            let status = cmd.status().context("failed to execute proxifierd")?;
            if !status.success() {
                bail!("proxifierd exited with {status}");
            }
        }
    }
    Ok(())
}
