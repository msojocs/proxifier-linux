use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use clap::Parser;
use proxifier_core::config::{ProfileConfig, ProxyProtocol, ProxyServerConfig, RuleAction, RuleConfig};
use proxifier_ipc::{IpcClient, IpcRequest, IpcResponse};

/// Run a single command and its entire child process tree through a chosen proxy,
/// proxy chain, or Direct route using cgroup v2 scoping with `proxifierd` (plus
/// standard proxy environment variables as fallback).
#[derive(Debug, Parser)]
#[command(
    name = "proxifier-run",
    version,
    about = "Run a single process tree through a specific Proxifier proxy or chain"
)]
struct Cli {
    /// Named proxy ID configured in proxifierd
    #[arg(short, long, conflicts_with_all = ["chain", "direct", "proxy_url"])]
    proxy: Option<String>,

    /// Named proxy chain ID configured in proxifierd
    #[arg(short, long, conflicts_with_all = ["proxy", "direct", "proxy_url"])]
    chain: Option<String>,

    /// Force the process tree to connect directly (bypassing default proxy rules)
    #[arg(long, conflicts_with_all = ["proxy", "chain", "proxy_url"])]
    direct: bool,

    /// Standalone proxy URL (e.g. socks5://127.0.0.1:1080 or http://user:pass@127.0.0.1:8080)
    #[arg(long, conflicts_with_all = ["proxy", "chain", "direct"])]
    proxy_url: Option<String>,

    /// Path to proxifierd IPC Unix Domain Socket
    #[arg(short, long, default_value = "/run/proxifier/daemon.sock")]
    socket: PathBuf,

    /// Disable systemd-run cgroup v2 scoping (rely on proxy env vars only)
    #[arg(long)]
    no_cgroup: bool,

    /// Command and arguments to execute
    #[arg(required = true, trailing_var_arg = true)]
    command: Vec<String>,
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(code) => ExitCode::from(code as u8),
        Err(err) => {
            eprintln!("proxifier-run: {err:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<i32> {
    let cli = Cli::parse();
    let (program, args) = cli
        .command
        .split_first()
        .context("missing command to execute")?;

    // Standalone URL mode (no daemon required)
    if let Some(ref url) = cli.proxy_url {
        let status = spawn_with_proxy_env(program, args, Some(url), None)?;
        return Ok(status.code().unwrap_or(1));
    }

    let action = if let Some(ref pid) = cli.proxy {
        RuleAction::Proxy {
            proxy_id: pid.clone(),
        }
    } else if let Some(ref cid) = cli.chain {
        RuleAction::Chain {
            chain_id: cid.clone(),
        }
    } else if cli.direct {
        RuleAction::Direct
    } else {
        bail!("specify one of --proxy <id>, --chain <id>, --direct, or --proxy-url <url>");
    };

    let scope_name = make_scope_name();
    let temp_rule_name = format!("proxifier-run:{scope_name}");
    let mut registered_rule = false;
    let mut env_proxy_url: Option<String> = None;

    // Connect to proxifierd to register a temporary in-memory cgroup rule and resolve proxy URL
    match IpcClient::connect(&cli.socket).await {
        Ok(mut client) => {
            if let Ok(IpcResponse::Profile(profile)) = client.request(&IpcRequest::GetProfile).await
            {
                if let RuleAction::Proxy { ref proxy_id } = action
                    && let Some(p) = profile.find_proxy(proxy_id)
                {
                    env_proxy_url = Some(format_proxy_url(p));
                }

                if !cli.no_cgroup {
                    let mut updated = (*profile).clone();
                    insert_scoped_rule(&mut updated, &temp_rule_name, &scope_name, action.clone());
                    match client
                        .request(&IpcRequest::SaveProfile {
                            profile: Box::new(updated),
                            persist: false,
                        })
                        .await
                    {
                        Ok(IpcResponse::Ack { .. }) => {
                            registered_rule = true;
                        }
                        Ok(IpcResponse::Error { message }) => {
                            eprintln!("proxifier-run: warning: could not register eBPF cgroup rule: {message}");
                        }
                        Err(err) => {
                            eprintln!("proxifier-run: warning: IPC error registering rule: {err}");
                        }
                        _ => {}
                    }
                }
            }
        }
        Err(err) => {
            bail!(
                "cannot connect to proxifierd at {} ({err}); use --proxy-url for standalone mode",
                cli.socket.display()
            );
        }
    }

    let use_systemd_scope = registered_rule && !cli.no_cgroup && has_systemd_run_user();
    let status = if use_systemd_scope {
        spawn_with_proxy_env(program, args, env_proxy_url.as_deref(), Some(&scope_name))?
    } else {
        spawn_with_proxy_env(program, args, env_proxy_url.as_deref(), None)?
    };

    // Always clean up temporary in-memory rule on exit
    if registered_rule
        && let Ok(mut client) = IpcClient::connect(&cli.socket).await
        && let Ok(IpcResponse::Profile(mut profile)) =
            client.request(&IpcRequest::GetProfile).await
    {
        remove_scoped_rule(&mut profile, &temp_rule_name);
        let _ = client
            .request(&IpcRequest::SaveProfile {
                profile,
                persist: false,
            })
            .await;
    }

    Ok(status.code().unwrap_or(1))
}

fn make_scope_name() -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    format!("proxifier-run-{}-{ts}", std::process::id())
}

fn has_systemd_run_user() -> bool {
    Command::new("systemd-run")
        .args(["--user", "--version"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn spawn_with_proxy_env(
    program: &str,
    args: &[String],
    proxy_url: Option<&str>,
    scope_name: Option<&str>,
) -> Result<std::process::ExitStatus> {
    let mut cmd = if let Some(scope) = scope_name {
        let mut c = Command::new("systemd-run");
        c.args(["--user", "--scope", "--quiet", &format!("--unit={scope}"), "--"]);
        c.arg(program);
        c.args(args);
        c
    } else {
        let mut c = Command::new(program);
        c.args(args);
        c
    };

    if let Some(url) = proxy_url {
        for var in [
            "ALL_PROXY",
            "all_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
        ] {
            cmd.env(var, url);
        }
    }

    cmd.status()
        .with_context(|| format!("failed to execute '{program}'"))
}

pub fn format_proxy_url(p: &ProxyServerConfig) -> String {
    let scheme = match p.protocol {
        ProxyProtocol::Socks5 => "socks5h",
        ProxyProtocol::Socks4 => "socks4",
        ProxyProtocol::Socks4a => "socks4a",
        ProxyProtocol::HttpConnect => "http",
    };
    if let Some(ref auth) = p.auth
        && !auth.username.is_empty()
    {
        format!(
            "{scheme}://{}:{}@{}:{}",
            auth.username, auth.password, p.address, p.port
        )
    } else {
        format!("{scheme}://{}:{}", p.address, p.port)
    }
}

pub fn insert_scoped_rule(
    profile: &mut ProfileConfig,
    rule_name: &str,
    scope_name: &str,
    action: RuleAction,
) {
    profile.rules.insert(
        0,
        RuleConfig {
            name: rule_name.to_string(),
            enabled: true,
            applications: Vec::new(),
            target_hosts: Vec::new(),
            target_ports: Vec::new(),
            protocols: Vec::new(),
            uids: Vec::new(),
            cgroups: vec![format!("*{scope_name}*")],
            container_ids: Vec::new(),
            interface: None,
            interface_unavailable: Default::default(),
            action,
        },
    );
}

pub fn remove_scoped_rule(profile: &mut ProfileConfig, rule_name: &str) {
    profile.rules.retain(|r| r.name != rule_name);
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxifier_core::config::ProxyAuthConfig;

    #[test]
    fn formats_proxy_urls_and_manages_scoped_rules() {
        let p = ProxyServerConfig {
            id: "s5".into(),
            protocol: ProxyProtocol::Socks5,
            address: "127.0.0.1".into(),
            port: 1080,
            auth: Some(ProxyAuthConfig {
                username: "u".into(),
                password: "p".into(),
                credential_ref: None,
            }),
            label: None,
            interface: None,
        };
        assert_eq!(format_proxy_url(&p), "socks5h://u:p@127.0.0.1:1080");

        let mut profile = ProfileConfig::from_toml_str(
            r#"
[[proxies]]
id = "s5"
protocol = "socks5"
address = "127.0.0.1"
port = 1080
"#,
        )
        .unwrap();

        insert_scoped_rule(
            &mut profile,
            "proxifier-run:scope-1",
            "scope-1",
            RuleAction::Proxy {
                proxy_id: "s5".into(),
            },
        );
        assert_eq!(profile.rules.len(), 1);
        assert_eq!(profile.rules[0].cgroups, vec!["*scope-1*"]);

        remove_scoped_rule(&mut profile, "proxifier-run:scope-1");
        assert!(profile.rules.is_empty());
    }
}
