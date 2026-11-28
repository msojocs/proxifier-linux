use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use proxifier_core::checker::ProxyCheckOptions;
use proxifier_core::config::RuleProtocol;
use proxifier_core::credentials::CredentialStore;
use proxifier_core::ppx::import_ppx_file;
use proxifier_ipc::{DaemonEvent, IpcClient, IpcRequest, IpcResponse};

#[derive(Debug, Parser)]
#[command(
    name = "proxifier-cli",
    version,
    about = "Command-line control client for proxifierd"
)]
struct Cli {
    /// Path to proxifierd Unix Domain Socket
    #[arg(short, long, default_value = "/run/proxifier/daemon.sock")]
    socket: PathBuf,

    /// Emit raw JSON output
    #[arg(long)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ProtoArg {
    Tcp,
    Udp,
}

impl From<ProtoArg> for RuleProtocol {
    fn from(value: ProtoArg) -> Self {
        match value {
            ProtoArg::Tcp => RuleProtocol::Tcp,
            ProtoArg::Udp => RuleProtocol::Udp,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ToggleArg {
    On,
    Off,
}

#[derive(Debug, Subcommand)]
enum CredAction {
    /// Store a proxy credential reference in the 0600-protected keystore
    Set {
        /// Credential reference ID (referenced by `auth.credential_ref`)
        cred_ref: String,
        #[arg(long)]
        username: String,
        #[arg(long)]
        password: String,
    },
    /// Delete a stored credential reference
    Delete { cred_ref: String },
    /// List stored credential reference IDs
    List,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Show daemon status, active profile, and eBPF/DNS state
    Status,
    /// Enable kernel traffic interception
    Enable,
    /// Pause kernel traffic interception (pass-through)
    Disable,
    /// Toggle strict DNS/IP Leak Prevention (Kill-Switch / Fail-Close mode)
    KillSwitch {
        #[arg(value_enum)]
        state: ToggleArg,
    },
    /// Hot-reload the currently active TOML profile without restarting proxifierd
    Reload,
    /// Hot-switch to another TOML profile file
    Switch {
        /// Path to target TOML profile file
        path: String,
    },
    /// Import a Proxifier 3/4 .ppx (XML) profile to TOML and/or apply it to proxifierd
    ImportPpx {
        /// Path to source .ppx XML file
        input: PathBuf,
        /// Optional output TOML path (prints to stdout if omitted and --apply is not set)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Immediately apply the imported profile to running proxifierd
        #[arg(long)]
        apply: bool,
    },
    /// Manage encrypted/0600-protected proxy credential references
    Cred {
        /// Optional override path for the credential store file
        #[arg(long)]
        store: Option<PathBuf>,
        #[command(subcommand)]
        action: CredAction,
    },
    /// List configured proxy servers and current health status
    Proxies,
    /// List configured proxy chains
    Chains,
    /// List proxification rules in evaluation order
    Rules,
    /// Run built-in Proxy Checker against one or all proxies
    Check {
        /// Specific proxy ID to test (omit to test all concurrently)
        proxy_id: Option<String>,
        /// Target hostname or IP to probe through the proxy
        #[arg(long, default_value = "example.com")]
        target_host: String,
        /// Target port to probe through the proxy
        #[arg(long, default_value_t = 80)]
        target_port: u16,
        /// Skip HTTP HEAD probe after tunnel establishment
        #[arg(long)]
        no_http_probe: bool,
        /// Per-stage timeout in seconds
        #[arg(long, default_value_t = 8)]
        timeout: u64,
    },
    /// Dry-run the rule engine for a synthetic connection
    Simulate {
        #[arg(long)]
        app: String,
        #[arg(long)]
        exe_path: Option<String>,
        #[arg(long, default_value = "93.184.216.34")]
        ip: String,
        #[arg(long)]
        host: Option<String>,
        #[arg(long, default_value_t = 443)]
        port: u16,
        #[arg(long, value_enum, default_value_t = ProtoArg::Tcp)]
        proto: ProtoArg,
        /// Optional Linux UID to simulate
        #[arg(long)]
        uid: Option<u32>,
        /// Optional cgroup v2 path to simulate
        #[arg(long)]
        cgroup: Option<String>,
        /// Optional container ID to simulate
        #[arg(long)]
        container_id: Option<String>,
    },
    /// List tracked active and recent connections
    Connections,
    /// Force-close an active proxied/direct-relayed connection by ID
    Kill { conn_id: u64 },
    /// Inspect current DNS Fake-IP mapping entries
    DnsCache,
    /// Stream real-time connection and telemetry events from proxifierd
    Watch,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    // Local commands that do not require a running daemon.
    if let Commands::Cred { store, action } = cli.command {
        let cs = match store {
            Some(p) => CredentialStore::new(p, false),
            None => CredentialStore::default_system_or_user(),
        };
        match action {
            CredAction::Set {
                cred_ref,
                username,
                password,
            } => {
                cs.set(&cred_ref, username, password)?;
                println!(
                    "Stored credential '{cred_ref}' in {} (mode 0600)",
                    cs.file_path().display()
                );
            }
            CredAction::Delete { cred_ref } => {
                if cs.delete(&cred_ref)? {
                    println!("Deleted credential '{cred_ref}'");
                } else {
                    println!("Credential '{cred_ref}' not found");
                }
            }
            CredAction::List => {
                let refs = cs.list_refs()?;
                if refs.is_empty() {
                    println!("No credentials stored in {}", cs.file_path().display());
                } else {
                    for r in refs {
                        println!("{r}");
                    }
                }
            }
        }
        return Ok(());
    }

    if let Commands::ImportPpx {
        input,
        output,
        apply,
    } = cli.command
    {
        let report = import_ppx_file(&input)
            .with_context(|| format!("failed to import .ppx file {}", input.display()))?;
        for w in &report.warnings {
            eprintln!("warning: {w}");
        }
        let toml_out = toml::to_string_pretty(&report.profile)?;
        if let Some(ref out_path) = output {
            std::fs::write(out_path, &toml_out)
                .with_context(|| format!("failed to write TOML to {}", out_path.display()))?;
            println!("Converted {} -> {}", input.display(), out_path.display());
        } else if !apply {
            println!("{toml_out}");
        }
        if apply {
            let mut client = IpcClient::connect(&cli.socket).await.with_context(|| {
                format!(
                    "failed to connect to proxifierd IPC socket at {}",
                    cli.socket.display()
                )
            })?;
            let resp = client
                .request(&IpcRequest::SaveProfile {
                    profile: Box::new(report.profile),
                    persist: false,
                })
                .await?;
            match resp {
                IpcResponse::Ack { message } => println!("{message}"),
                IpcResponse::Error { message } => bail!("daemon error: {message}"),
                other => println!("{other:?}"),
            }
        }
        return Ok(());
    }

    let mut client = IpcClient::connect(&cli.socket).await.with_context(|| {
        format!(
            "failed to connect to proxifierd IPC socket at {}",
            cli.socket.display()
        )
    })?;

    if matches!(cli.command, Commands::Watch) {
        let mut stream = client.subscribe().await?;
        println!("Subscribed to proxifierd event stream (Ctrl+C to stop)...");
        loop {
            match stream.next_event().await {
                Ok(ev) => {
                    if cli.json {
                        println!("{}", serde_json::to_string(&ev)?);
                    } else {
                        print_event(&ev);
                    }
                }
                Err(err) => {
                    bail!("event stream ended: {err}");
                }
            }
        }
    }

    let req = match cli.command {
        Commands::Status => IpcRequest::GetStatus,
        Commands::Enable => IpcRequest::SetEnabled { enabled: true },
        Commands::Disable => IpcRequest::SetEnabled { enabled: false },
        Commands::KillSwitch { state } => IpcRequest::SetLeakPrevention {
            enabled: matches!(state, ToggleArg::On),
        },
        Commands::Reload => IpcRequest::ReloadProfile,
        Commands::Switch { path } => IpcRequest::SwitchProfile { path },
        Commands::ImportPpx { .. } | Commands::Cred { .. } => unreachable!(),
        Commands::Proxies => IpcRequest::ListProxies,
        Commands::Chains => IpcRequest::ListChains,
        Commands::Rules => IpcRequest::ListRules,
        Commands::Check {
            proxy_id,
            target_host,
            target_port,
            no_http_probe,
            timeout,
        } => IpcRequest::CheckProxy {
            proxy_id,
            options: ProxyCheckOptions {
                target_host,
                target_port,
                http_probe: !no_http_probe,
                timeout_secs: timeout,
            },
        },
        Commands::Simulate {
            app,
            exe_path,
            ip,
            host,
            port,
            proto,
            uid,
            cgroup,
            container_id,
        } => IpcRequest::SimulateRule {
            app,
            exe_path,
            dst_ip: ip,
            dst_host: host,
            dst_port: port,
            protocol: proto.into(),
            uid,
            cgroup_path: cgroup,
            container_id,
        },
        Commands::Connections => IpcRequest::ListConnections,
        Commands::Kill { conn_id } => IpcRequest::KillConnection { conn_id },
        Commands::DnsCache => IpcRequest::ListFakeIpEntries,
        Commands::Watch => unreachable!(),
    };

    let resp = client.request(&req).await?;
    if cli.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        return Ok(());
    }

    match resp {
        IpcResponse::Error { message } => bail!("daemon error: {message}"),
        IpcResponse::Ack { message } => println!("{message}"),
        IpcResponse::Status(s) => {
            println!("proxifierd v{}", s.version);
            println!("  Profile:       {} ({})", s.profile_name, s.config_path);
            println!("  Interception:  {}", if s.enabled { "ENABLED" } else { "PAUSED" });
            println!(
                "  Kill-Switch:   {}",
                if s.leak_prevention {
                    "ON (Fail-Close / Leak Prevention)"
                } else {
                    "OFF (Fail-Open)"
                }
            );
            if let Some(ref iface) = s.outbound_interface {
                println!("  Outbound NIC:  {iface}");
            }
            println!("  eBPF Attached: {}", s.ebpf_attached);
            println!(
                "  DNS Engine:    enabled={}, mode={:?}, proxy_dns_active={}",
                s.dns_enabled, s.dns_mode, s.effective_proxy_dns
            );
            println!(
                "  Connections:   {} active / {} total",
                s.active_connections, s.total_connections
            );
            println!(
                "  Inventory:     {} proxies, {} chains, {} rules",
                s.proxy_count, s.chain_count, s.rule_count
            );
        }
        IpcResponse::Proxies { proxies, health } => {
            println!("{:<18} {:<13} {:<24} {:<10}", "ID", "PROTOCOL", "ENDPOINT", "HEALTH");
            for p in proxies {
                let h = health
                    .iter()
                    .find(|x| x.proxy_id == p.id)
                    .map(|x| if x.healthy { "healthy" } else { "FAILED" })
                    .unwrap_or("unknown");
                println!(
                    "{:<18} {:<13?} {:<24} {:<10}",
                    p.id,
                    p.protocol,
                    format!("{}:{}", p.address, p.port),
                    h
                );
            }
        }
        IpcResponse::Chains { chains } => {
            println!("{:<18} {:<15} MEMBERS", "ID", "TYPE");
            for c in chains {
                let members: Vec<String> = c
                    .members
                    .iter()
                    .map(|m| {
                        if m.enabled {
                            m.proxy_id.clone()
                        } else {
                            format!("{}[off]", m.proxy_id)
                        }
                    })
                    .collect();
                println!("{:<18} {:<15?} {}", c.id, c.chain_type, members.join(" -> "));
            }
        }
        IpcResponse::Rules {
            rules,
            default_action,
        } => {
            println!("{:<4} {:<24} {:<8} ACTION", "#", "NAME", "ENABLED");
            for (idx, r) in rules.iter().enumerate() {
                println!(
                    "{:<4} {:<24} {:<8} {:?}",
                    idx + 1,
                    r.name,
                    r.enabled,
                    r.action
                );
            }
            println!("{:<4} {:<24} {:<8} {:?}", "*", "Default", true, default_action);
        }
        IpcResponse::CheckResults { results } => {
            for r in results {
                let status = if r.success { "PASS" } else { "FAIL" };
                println!(
                    "[{}] {} ({:?} @ {}) total={}ms tcp={:?}ms hs={:?}ms remote_dns={}",
                    status,
                    r.proxy_id,
                    r.protocol,
                    r.endpoint,
                    r.total_rtt_ms,
                    r.tcp_rtt_ms,
                    r.handshake_rtt_ms,
                    r.remote_dns_supported
                );
                if let Some(err) = r.error {
                    println!("  error: {err}");
                }
                for line in r.diagnostics {
                    println!("  - {line}");
                }
            }
        }
        IpcResponse::SimulateResult { rule_name, action } => {
            println!("Matched rule: {rule_name}");
            println!("Action:       {action:?}");
        }
        IpcResponse::Connections { connections } => {
            println!(
                "{:<6} {:<14} {:<5} {:<28} {:<18} {:<16} {:<8} TX/RX",
                "ID", "APP", "PROTO", "TARGET", "RULE", "VIA", "STATUS"
            );
            for c in connections {
                let target = if let Some(h) = &c.dst_host {
                    format!("{h}:{}", c.dst_port)
                } else {
                    format!("{}:{}", c.dst_ip, c.dst_port)
                };
                println!(
                    "{:<6} {:<14} {:<5?} {:<28} {:<18} {:<16} {:<8?} {}/{}",
                    c.conn_id,
                    c.app_name,
                    c.protocol,
                    target,
                    c.rule_name,
                    c.via,
                    c.status,
                    c.tx_bytes,
                    c.rx_bytes
                );
            }
        }
        IpcResponse::FakeIpEntries { entries } => {
            println!("{:<26} DOMAIN", "FAKE IP");
            for e in entries {
                println!("{:<26} {}", e.ip, e.domain);
            }
        }
        IpcResponse::Profile(p) => {
            println!("{}", serde_json::to_string_pretty(&p)?);
        }
        IpcResponse::TrafficHistory { samples } => {
            println!("{}", serde_json::to_string_pretty(&samples)?);
        }
        IpcResponse::Logs { entries } => {
            for e in entries {
                println!("[{} @{}] {}", e.level, e.timestamp_ms, e.message);
            }
        }
        IpcResponse::Subscribed => {}
    }

    Ok(())
}

fn print_event(ev: &DaemonEvent) {
    match ev {
        DaemonEvent::ConnectionOpened(c) => {
            let target = c
                .dst_host
                .as_deref()
                .map(|h| format!("{h}:{}", c.dst_port))
                .unwrap_or_else(|| format!("{}:{}", c.dst_ip, c.dst_port));
            println!(
                "[OPEN]  #{} {} (pid={}) {:?} -> {} | rule={} via={}",
                c.conn_id, c.app_name, c.pid, c.protocol, target, c.rule_name, c.via
            );
        }
        DaemonEvent::ConnectionUpdated {
            conn_id,
            tx_bytes,
            rx_bytes,
        } => {
            println!("[STAT]  #{conn_id} tx={tx_bytes}B rx={rx_bytes}B");
        }
        DaemonEvent::ConnectionClosed {
            conn_id,
            tx_bytes,
            rx_bytes,
            status,
        } => {
            println!("[CLOSE] #{conn_id} status={status:?} tx={tx_bytes}B rx={rx_bytes}B");
        }
        DaemonEvent::TrafficSample(s) => {
            println!(
                "[RATE]  tx={}B/s rx={}B/s direct={}B/s proxy={}B/s active={}",
                s.tx_bps, s.rx_bps, s.direct_bps, s.proxy_bps, s.active_connections
            );
        }
        DaemonEvent::ProfileReloaded { profile_name } => {
            println!("[RELOAD] active profile switched/reloaded: {profile_name}");
        }
        DaemonEvent::Log {
            level,
            message,
            timestamp_ms,
        } => {
            println!("[LOG:{level} @{timestamp_ms}] {message}");
        }
    }
}
