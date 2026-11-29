use std::path::Path;

use proxifier_core::chain::ProxyHealthSnapshot;
use proxifier_core::checker::{ProxyCheckOptions, ProxyCheckResult};
use proxifier_core::config::{
    DnsMode, ProfileConfig, ProxyChainConfig, ProxyServerConfig, RuleAction, RuleConfig,
    RuleProtocol,
};
use proxifier_core::dns::FakeIpEntry;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;

pub const MAX_FRAME_LEN: usize = 4 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("IPC I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("IPC serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("frame length {0} exceeds maximum {MAX_FRAME_LEN}")]
    FrameTooLarge(usize),
    #[error("IPC connection closed unexpectedly")]
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionStatus {
    Active,
    Closed,
    Blocked,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionSnapshot {
    pub conn_id: u64,
    pub pid: u32,
    pub app_name: String,
    pub exe_path: Option<String>,
    pub protocol: RuleProtocol,
    pub dst_ip: String,
    pub dst_host: Option<String>,
    pub dst_port: u16,
    pub rule_name: String,
    pub via: String,
    pub status: ConnectionStatus,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub started_at_ms: u64,
    pub kernel_fast_path: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub version: String,
    pub profile_name: String,
    pub config_path: String,
    pub enabled: bool,
    #[serde(default)]
    pub leak_prevention: bool,
    pub ebpf_attached: bool,
    pub dns_enabled: bool,
    pub dns_mode: DnsMode,
    pub effective_proxy_dns: bool,
    pub active_connections: usize,
    pub total_connections: u64,
    pub proxy_count: usize,
    pub chain_count: usize,
    pub rule_count: usize,
    #[serde(default)]
    pub pid: u32,
    #[serde(default)]
    pub started_at_ms: u64,
    #[serde(default)]
    pub exe_path: Option<String>,
    #[serde(default)]
    pub ebpf_path: Option<String>,
    #[serde(default)]
    pub exe_mtime_ms: Option<u64>,
    #[serde(default)]
    pub ebpf_mtime_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficSample {
    pub timestamp_ms: u64,
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub direct_bps: u64,
    pub proxy_bps: u64,
    pub active_connections: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp_ms: u64,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    GetStatus,
    GetProfile,
    SaveProfile {
        profile: Box<ProfileConfig>,
        persist: bool,
    },
    SetEnabled {
        enabled: bool,
    },
    SetLeakPrevention {
        enabled: bool,
    },
    ReloadProfile,
    SwitchProfile {
        path: String,
    },
    ListProxies,
    ListChains,
    ListRules,
    CheckProxy {
        proxy_id: Option<String>,
        options: ProxyCheckOptions,
    },
    SimulateRule {
        app: String,
        exe_path: Option<String>,
        dst_ip: String,
        dst_host: Option<String>,
        dst_port: u16,
        protocol: RuleProtocol,
        #[serde(default)]
        uid: Option<u32>,
        #[serde(default)]
        cgroup_path: Option<String>,
        #[serde(default)]
        container_id: Option<String>,
    },
    ListConnections,
    KillConnection {
        conn_id: u64,
    },
    ListFakeIpEntries,
    GetTrafficHistory,
    ListLogs,
    SubscribeEvents,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcResponse {
    Status(DaemonStatus),
    Profile(Box<ProfileConfig>),
    Ack {
        message: String,
    },
    Proxies {
        proxies: Vec<ProxyServerConfig>,
        health: Vec<ProxyHealthSnapshot>,
    },
    Chains {
        chains: Vec<ProxyChainConfig>,
    },
    Rules {
        rules: Vec<RuleConfig>,
        default_action: RuleAction,
    },
    CheckResults {
        results: Vec<ProxyCheckResult>,
    },
    SimulateResult {
        rule_name: String,
        action: RuleAction,
    },
    Connections {
        connections: Vec<ConnectionSnapshot>,
    },
    FakeIpEntries {
        entries: Vec<FakeIpEntry>,
    },
    TrafficHistory {
        samples: Vec<TrafficSample>,
    },
    Logs {
        entries: Vec<LogEntry>,
    },
    Subscribed,
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum DaemonEvent {
    ConnectionOpened(ConnectionSnapshot),
    ConnectionUpdated {
        conn_id: u64,
        tx_bytes: u64,
        rx_bytes: u64,
    },
    ConnectionClosed {
        conn_id: u64,
        tx_bytes: u64,
        rx_bytes: u64,
        status: ConnectionStatus,
    },
    TrafficSample(TrafficSample),
    ProfileReloaded {
        profile_name: String,
    },
    Log {
        level: String,
        message: String,
        timestamp_ms: u64,
    },
}

/// Writes a length-prefixed JSON frame (`u32` big-endian length + UTF-8 JSON bytes).
pub async fn write_frame<W, T>(writer: &mut W, msg: &T) -> Result<(), IpcError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(msg)?;
    if payload.len() > MAX_FRAME_LEN {
        return Err(IpcError::FrameTooLarge(payload.len()));
    }
    let len_bytes = (payload.len() as u32).to_be_bytes();
    writer.write_all(&len_bytes).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads a length-prefixed JSON frame.
pub async fn read_frame<R, T>(reader: &mut R) -> Result<T, IpcError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err(IpcError::Closed),
        Err(e) => return Err(IpcError::Io(e)),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_LEN {
        return Err(IpcError::FrameTooLarge(len));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(serde_json::from_slice(&payload)?)
}

/// Async Unix Domain Socket client for `proxifier-cli` and `proxifier-ui`.
pub struct IpcClient {
    stream: UnixStream,
}

impl IpcClient {
    pub async fn connect(path: impl AsRef<Path>) -> Result<Self, IpcError> {
        let stream = UnixStream::connect(path).await?;
        Ok(Self { stream })
    }

    pub async fn request(&mut self, req: &IpcRequest) -> Result<IpcResponse, IpcError> {
        write_frame(&mut self.stream, req).await?;
        read_frame(&mut self.stream).await
    }

    /// Sends `SubscribeEvents`, confirms `IpcResponse::Subscribed`, and returns
    /// an event receiver stream handle.
    pub async fn subscribe(mut self) -> Result<EventStream, IpcError> {
        let resp = self.request(&IpcRequest::SubscribeEvents).await?;
        match resp {
            IpcResponse::Subscribed => Ok(EventStream {
                stream: self.stream,
            }),
            IpcResponse::Error { message } => Err(IpcError::Io(std::io::Error::other(message))),
            other => Err(IpcError::Io(std::io::Error::other(format!(
                "unexpected subscribe response: {other:?}"
            )))),
        }
    }
}

pub struct EventStream {
    stream: UnixStream,
}

impl EventStream {
    pub async fn next_event(&mut self) -> Result<DaemonEvent, IpcError> {
        read_frame(&mut self.stream).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn roundtrips_framed_ipc_messages() {
        let (mut client, mut server) = UnixStream::pair().unwrap();

        let req = IpcRequest::SimulateRule {
            app: "curl".into(),
            exe_path: Some("/usr/bin/curl".into()),
            dst_ip: "93.184.216.34".into(),
            dst_host: Some("example.com".into()),
            dst_port: 443,
            protocol: RuleProtocol::Tcp,
            uid: Some(1000),
            cgroup_path: None,
            container_id: None,
        };
        write_frame(&mut client, &req).await.unwrap();
        let decoded: IpcRequest = read_frame(&mut server).await.unwrap();
        match decoded {
            IpcRequest::SimulateRule { app, dst_port, .. } => {
                assert_eq!(app, "curl");
                assert_eq!(dst_port, 443);
            }
            _ => panic!("unexpected variant"),
        }

        let resp = IpcResponse::SimulateResult {
            rule_name: "Example".into(),
            action: RuleAction::Direct,
        };
        write_frame(&mut server, &resp).await.unwrap();
        let decoded_resp: IpcResponse = read_frame(&mut client).await.unwrap();
        assert!(matches!(decoded_resp, IpcResponse::SimulateResult { .. }));
    }
}
