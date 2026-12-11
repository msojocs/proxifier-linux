//! Application version update checker (Stable / Preview channels) and
//! background multi-threaded HTTP Range package downloader.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use http::header::{ACCEPT, ACCEPT_RANGES, CONTENT_LENGTH, CONTENT_RANGE, HOST, LOCATION, RANGE, USER_AGENT};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty};
use hyper::body::{Bytes, Incoming};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use semver::Version;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_rustls::TlsConnector;
use tracing::warn;
use url::Url;

const GITHUB_RELEASES_API: &str =
    "https://api.github.com/repos/msojocs/proxifier-linux/releases?per_page=20";
const UPDATER_PREFS_FILENAME: &str = "updater.json";
const MIN_MULTIPART_BYTES: u64 = 256 * 1024;
const MAX_DOWNLOAD_THREADS: usize = 16;
const PROGRESS_REPORT_INTERVAL: Duration = Duration::from_millis(150);

/// Current application version from `Cargo.toml`.
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateChannel {
    #[default]
    Stable,
    Preview,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdatePreferences {
    pub channel: UpdateChannel,
    pub download_threads: usize,
}

impl Default for UpdatePreferences {
    fn default() -> Self {
        Self {
            channel: UpdateChannel::Stable,
            download_threads: 4,
        }
    }
}

impl UpdatePreferences {
    pub fn clamped(mut self) -> Self {
        self.download_threads = self.download_threads.clamp(1, MAX_DOWNLOAD_THREADS);
        self
    }

    pub fn load() -> Self {
        let Some(path) = prefs_path() else {
            return Self::default();
        };
        Self::load_from(&path)
    }

    pub fn save(self) {
        let Some(path) = prefs_path() else {
            return;
        };
        if let Err(err) = self.save_to(&path) {
            warn!(path = %path.display(), error = %err, "failed to save updater preferences");
        }
    }

    fn load_from(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else {
            return Self::default();
        };
        serde_json::from_str::<Self>(&raw)
            .map(Self::clamped)
            .unwrap_or_default()
    }

    fn save_to(self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let body = serde_json::to_string_pretty(&self.clamped())
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, body)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }
}

fn prefs_path() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Some(
            PathBuf::from(xdg)
                .join("proxifier-ui")
                .join(UPDATER_PREFS_FILENAME),
        );
    }
    std::env::var_os("HOME").map(|home| {
        PathBuf::from(home)
            .join(".config")
            .join("proxifier-ui")
            .join(UPDATER_PREFS_FILENAME)
    })
}

/// Default directory where downloaded update packages are stored.
pub fn default_download_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_DOWNLOAD_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir);
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        let downloads = PathBuf::from(&home).join("Downloads");
        if downloads.is_dir() {
            return downloads;
        }
        return PathBuf::from(home)
            .join(".cache")
            .join("proxifier-ui")
            .join("updates");
    }
    std::env::temp_dir().join("proxifier-updates")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseAsset {
    pub name: String,
    pub download_url: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseInfo {
    pub tag_name: String,
    pub name: String,
    pub prerelease: bool,
    pub published_at: String,
    pub html_url: String,
    pub body: String,
    pub assets: Vec<ReleaseAsset>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateCheckResult {
    pub channel: UpdateChannel,
    pub current_version: String,
    pub latest: Option<ReleaseInfo>,
    pub update_available: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadProgress {
    pub asset_name: String,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub speed_bps: u64,
    pub active_threads: usize,
    pub multipart: bool,
}

impl DownloadProgress {
    pub fn percent(&self) -> f32 {
        match self.total_bytes {
            Some(total) if total > 0 => {
                ((self.downloaded_bytes as f64 / total as f64) * 100.0).clamp(0.0, 100.0) as f32
            }
            _ => 0.0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownloadError {
    Cancelled,
    Failed(String),
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

enum MaybeTlsStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for MaybeTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MaybeTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

fn tls_connector() -> Result<TlsConnector, String> {
    static CONFIG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    let cfg = CONFIG.get_or_init(|| {
        let mut root_store = RootCertStore::empty();
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = root_store.add(cert);
        }
        if root_store.is_empty() {
            return Err("no system root TLS certificates available".to_string());
        }
        let cfg = ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        Ok(Arc::new(cfg))
    });
    cfg.clone().map(TlsConnector::from)
}

async fn http_send_once(
    method: Method,
    url: &Url,
    extra_headers: &[(http::header::HeaderName, String)],
) -> Result<Response<Incoming>, String> {
    let scheme = url.scheme();
    let host = url
        .host_str()
        .ok_or_else(|| format!("URL missing host: {url}"))?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| format!("unsupported URL scheme: {scheme}"))?;
    let addr = format!("{host}:{port}");

    let tcp = tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(&addr))
        .await
        .map_err(|_| format!("connection timed out: {addr}"))?
        .map_err(|err| format!("failed to connect to {addr}: {err}"))?;

    let stream = match scheme {
        "https" => {
            let connector = tls_connector()?;
            let server_name = ServerName::try_from(host.to_string())
                .map_err(|err| format!("invalid TLS server name '{host}': {err}"))?;
            let tls = tokio::time::timeout(
                Duration::from_secs(15),
                connector.connect(server_name, tcp),
            )
            .await
            .map_err(|_| format!("TLS handshake timed out: {host}"))?
            .map_err(|err| format!("TLS handshake failed for {host}: {err}"))?;
            MaybeTlsStream::Tls(Box::new(tls))
        }
        "http" => MaybeTlsStream::Plain(tcp),
        other => return Err(format!("unsupported URL scheme '{other}'")),
    };

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|err| format!("HTTP handshake failed: {err}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let path_and_query = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_string(),
    };
    let host_header = match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };

    let mut req_builder = Request::builder()
        .method(method)
        .uri(path_and_query)
        .header(HOST, host_header)
        .header(USER_AGENT, format!("proxifier-linux/{CURRENT_VERSION}"));
    for (k, v) in extra_headers {
        req_builder = req_builder.header(k.clone(), v.as_str());
    }
    let req = req_builder
        .body(Empty::<Bytes>::new())
        .map_err(|err| format!("failed to build HTTP request: {err}"))?;

    sender
        .send_request(req)
        .await
        .map_err(|err| format!("HTTP request failed: {err}"))
}

async fn http_send_following_redirects(
    method: Method,
    initial_url: &str,
    extra_headers: &[(http::header::HeaderName, String)],
) -> Result<(Url, Response<Incoming>), String> {
    let mut current_url =
        Url::parse(initial_url).map_err(|err| format!("invalid URL '{initial_url}': {err}"))?;

    for _ in 0..10 {
        let resp = http_send_once(method.clone(), &current_url, extra_headers).await?;
        let status = resp.status();
        if matches!(
            status,
            StatusCode::MOVED_PERMANENTLY
                | StatusCode::FOUND
                | StatusCode::SEE_OTHER
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT
        ) && let Some(loc) = resp.headers().get(LOCATION).and_then(|v| v.to_str().ok())
        {
            current_url = current_url
                .join(loc)
                .map_err(|err| format!("invalid redirect location '{loc}': {err}"))?;
            continue;
        }
        return Ok((current_url, resp));
    }

    Err("too many HTTP redirects".to_string())
}

/// Checks GitHub Releases for the latest release matching `channel`.
pub async fn check_for_updates(channel: UpdateChannel) -> Result<UpdateCheckResult, String> {
    check_for_updates_from_url(GITHUB_RELEASES_API, channel, CURRENT_VERSION).await
}

async fn check_for_updates_from_url(
    api_url: &str,
    channel: UpdateChannel,
    current_version: &str,
) -> Result<UpdateCheckResult, String> {
    let headers = vec![(ACCEPT, "application/vnd.github+json".to_string())];
    let (_, resp) = tokio::time::timeout(
        Duration::from_secs(20),
        http_send_following_redirects(Method::GET, api_url, &headers),
    )
    .await
    .map_err(|_| "update check timed out".to_string())??;

    if !resp.status().is_success() {
        return Err(format!("update server returned HTTP {}", resp.status()));
    }

    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|err| format!("failed to read release metadata: {err}"))?
        .to_bytes();

    let releases: Vec<GithubRelease> = serde_json::from_slice(&body)
        .map_err(|err| format!("failed to parse release metadata: {err}"))?;

    Ok(select_release_from_list(releases, channel, current_version))
}

fn select_release_from_list(
    releases: Vec<GithubRelease>,
    channel: UpdateChannel,
    current_version: &str,
) -> UpdateCheckResult {
    let current_ver = parse_semver(current_version).unwrap_or_else(|| Version::new(0, 0, 0));

    let candidates: Vec<ReleaseInfo> = releases
        .into_iter()
        .filter(|r| !r.draft)
        .filter(|r| match channel {
            UpdateChannel::Stable => !r.prerelease,
            UpdateChannel::Preview => true,
        })
        .map(|r| {
            let display_name = r
                .name
                .filter(|n| !n.trim().is_empty())
                .unwrap_or_else(|| r.tag_name.clone());
            ReleaseInfo {
                tag_name: r.tag_name,
                name: display_name,
                prerelease: r.prerelease,
                published_at: r.published_at.unwrap_or_default(),
                html_url: r.html_url,
                body: r.body.unwrap_or_default(),
                assets: r
                    .assets
                    .into_iter()
                    .map(|a| ReleaseAsset {
                        name: a.name,
                        download_url: a.browser_download_url,
                        size: a.size,
                    })
                    .collect(),
            }
        })
        .collect();

    let latest = match channel {
        UpdateChannel::Stable => candidates.into_iter().max_by(|a, b| {
            let va = extract_release_version(a);
            let vb = extract_release_version(b);
            va.cmp(&vb).then_with(|| a.published_at.cmp(&b.published_at))
        }),
        UpdateChannel::Preview => {
            // Prefer the most recently published release across both preview & stable.
            candidates
                .into_iter()
                .max_by(|a, b| a.published_at.cmp(&b.published_at))
        }
    };

    let update_available = match (&latest, channel) {
        (Some(rel), UpdateChannel::Stable) => {
            extract_release_version(rel).is_some_and(|v| v > current_ver)
        }
        (Some(rel), UpdateChannel::Preview) => {
            if rel.prerelease {
                // Rolling preview builds (`0.1.0~preview.<sha>`) share the base Cargo version.
                extract_release_version(rel).is_none_or(|v| v >= current_ver)
            } else {
                extract_release_version(rel).is_some_and(|v| v > current_ver)
            }
        }
        (None, _) => false,
    };

    UpdateCheckResult {
        channel,
        current_version: current_version.to_string(),
        latest,
        update_available,
    }
}

fn parse_semver(raw: &str) -> Option<Version> {
    let trimmed = raw.trim().trim_start_matches('v');
    Version::parse(trimmed).ok().or_else(|| {
        // Handle Debian-style `0.1.0~preview.abc1234` by extracting the leading `major.minor.patch`.
        let base = trimmed.split(['~', '-', '+']).next()?;
        Version::parse(base).ok()
    })
}

fn extract_release_version(rel: &ReleaseInfo) -> Option<Version> {
    if let Some(v) = parse_semver(&rel.tag_name) {
        return Some(v);
    }
    // Look for a version inside parentheses like `Preview (0.1.0~preview.e975241)`.
    if let Some(start) = rel.name.find('(')
        && let Some(end) = rel.name[start + 1..].find(')')
    {
        let inner = &rel.name[start + 1..start + 1 + end];
        if let Some(v) = parse_semver(inner) {
            return Some(v);
        }
    }
    parse_semver(&rel.name)
}

/// Picks the best default package asset index for the current host OS and CPU arch.
pub fn select_default_asset(assets: &[ReleaseAsset]) -> Option<usize> {
    let prefer_deb = Path::new("/etc/debian_version").exists();
    let prefer_rpm = !prefer_deb && Path::new("/etc/redhat-release").exists();
    select_default_asset_for(assets, std::env::consts::ARCH, prefer_deb, prefer_rpm)
}

fn select_default_asset_for(
    assets: &[ReleaseAsset],
    arch: &str,
    prefer_deb: bool,
    prefer_rpm: bool,
) -> Option<usize> {
    if assets.is_empty() {
        return None;
    }
    let arch_tokens: &[&str] = match arch {
        "x86_64" => &["x86_64", "amd64"],
        "aarch64" => &["aarch64", "arm64"],
        other => &[other],
    };

    let score = |asset: &ReleaseAsset| -> i32 {
        let lower = asset.name.to_ascii_lowercase();
        let mut s = 0;
        if arch_tokens.iter().any(|tok| lower.contains(tok)) {
            s += 20;
        }
        if lower.ends_with(".deb") {
            s += if prefer_deb { 15 } else { 5 };
        } else if lower.ends_with(".rpm") {
            s += if prefer_rpm { 15 } else { 5 };
        } else if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
            s += if !prefer_deb && !prefer_rpm { 15 } else { 10 };
        }
        s
    };

    assets
        .iter()
        .enumerate()
        .max_by_key(|(_, a)| score(a))
        .map(|(i, _)| i)
}

struct ProbeResult {
    final_url: String,
    total_bytes: Option<u64>,
    supports_ranges: bool,
}

async fn probe_download_target(url: &str, expected_size: u64) -> Result<ProbeResult, String> {
    let mut final_url = url.to_string();
    let mut total_bytes = (expected_size > 0).then_some(expected_size);
    let mut supports_ranges = false;

    if let Ok((resolved_url, resp)) = http_send_following_redirects(Method::HEAD, url, &[]).await
        && resp.status().is_success()
    {
        final_url = resolved_url.to_string();
        if let Some(len) = resp
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&n| n > 0)
        {
            total_bytes = Some(len);
        }
        if resp
            .headers()
            .get(ACCEPT_RANGES)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("bytes"))
        {
            supports_ranges = true;
        }
    }

    // Some CDNs omit `Accept-Ranges` or `Content-Length` on HEAD; verify with a 1-byte Range GET.
    if !supports_ranges || total_bytes.is_none() {
        let headers = vec![(RANGE, "bytes=0-0".to_string())];
        if let Ok((resolved_url, resp)) =
            http_send_following_redirects(Method::GET, &final_url, &headers).await
            && resp.status() == StatusCode::PARTIAL_CONTENT
        {
            final_url = resolved_url.to_string();
            supports_ranges = true;
            if let Some(total) = resp
                .headers()
                .get(CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_content_range_total)
            {
                total_bytes = Some(total);
            }
        }
    }

    Ok(ProbeResult {
        final_url,
        total_bytes,
        supports_ranges,
    })
}

fn parse_content_range_total(header: &str) -> Option<u64> {
    // Format: `bytes 0-0/12345`
    let (_, total_str) = header.split_once('/')?;
    total_str.trim().parse::<u64>().ok()
}

fn sanitize_filename(name: &str) -> String {
    let base = Path::new(name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("proxifier-update.pkg");
    let cleaned: String = base
        .chars()
        .map(|c| if c == '/' || c == '\0' { '_' } else { c })
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "proxifier-update.pkg".to_string()
    } else {
        cleaned
    }
}

/// Downloads `asset` into `dest_dir` using up to `threads` concurrent HTTP Range
/// workers when supported by the server, falling back to single-stream download otherwise.
pub async fn download_asset_multithreaded<F>(
    asset: &ReleaseAsset,
    dest_dir: &Path,
    threads: usize,
    cancel_rx: watch::Receiver<bool>,
    on_progress: F,
) -> Result<PathBuf, DownloadError>
where
    F: Fn(DownloadProgress) + Send + Sync + 'static,
{
    if *cancel_rx.borrow() {
        return Err(DownloadError::Cancelled);
    }

    fs::create_dir_all(dest_dir)
        .map_err(|err| DownloadError::Failed(format!("failed to create download dir: {err}")))?;

    let filename = sanitize_filename(&asset.name);
    let final_path = dest_dir.join(&filename);
    let part_path = dest_dir.join(format!("{filename}.part"));

    let probe = probe_download_target(&asset.download_url, asset.size)
        .await
        .map_err(DownloadError::Failed)?;

    if *cancel_rx.borrow() {
        return Err(DownloadError::Cancelled);
    }

    let requested_threads = threads.clamp(1, MAX_DOWNLOAD_THREADS);
    let use_multipart = probe.supports_ranges
        && requested_threads > 1
        && probe
            .total_bytes
            .is_some_and(|total| total >= MIN_MULTIPART_BYTES);

    let active_threads = if use_multipart { requested_threads } else { 1 };
    let downloaded = Arc::new(AtomicU64::new(0));
    let on_progress = Arc::new(on_progress);

    // Emit initial progress immediately so the UI shows active download state right away.
    on_progress(DownloadProgress {
        asset_name: filename.clone(),
        downloaded_bytes: 0,
        total_bytes: probe.total_bytes,
        speed_bps: 0,
        active_threads,
        multipart: use_multipart,
    });

    let (stop_progress_tx, mut stop_progress_rx) = watch::channel(false);
    let progress_task = {
        let downloaded = Arc::clone(&downloaded);
        let on_progress = Arc::clone(&on_progress);
        let asset_name = filename.clone();
        let total_bytes = probe.total_bytes;
        tokio::spawn(async move {
            let mut last_bytes = 0u64;
            let mut last_tick = Instant::now();
            let mut interval = tokio::time::interval(PROGRESS_REPORT_INTERVAL);
            interval.tick().await;
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        let cur = downloaded.load(Ordering::Relaxed);
                        let elapsed = last_tick.elapsed().as_secs_f64().max(0.001);
                        let delta = cur.saturating_sub(last_bytes);
                        let speed_bps = (delta as f64 / elapsed) as u64;
                        last_bytes = cur;
                        last_tick = Instant::now();
                        on_progress(DownloadProgress {
                            asset_name: asset_name.clone(),
                            downloaded_bytes: cur,
                            total_bytes,
                            speed_bps,
                            active_threads,
                            multipart: use_multipart,
                        });
                    }
                    _ = stop_progress_rx.changed() => {
                        break;
                    }
                }
            }
        })
    };

    let result = if use_multipart {
        let total = probe.total_bytes.expect("checked above");
        download_multipart(
            probe.final_url,
            &part_path,
            total,
            active_threads,
            Arc::clone(&downloaded),
            cancel_rx.clone(),
        )
        .await
    } else {
        download_single_stream(
            probe.final_url,
            &part_path,
            Arc::clone(&downloaded),
            cancel_rx.clone(),
        )
        .await
    };

    let _ = stop_progress_tx.send(true);
    let _ = progress_task.await;

    match result {
        Ok(()) => {
            fs::rename(&part_path, &final_path).map_err(|err| {
                let _ = fs::remove_file(&part_path);
                DownloadError::Failed(format!("failed to finalize downloaded file: {err}"))
            })?;
            let final_bytes = downloaded.load(Ordering::Relaxed);
            on_progress(DownloadProgress {
                asset_name: filename,
                downloaded_bytes: final_bytes,
                total_bytes: probe.total_bytes.or(Some(final_bytes)),
                speed_bps: 0,
                active_threads,
                multipart: use_multipart,
            });
            Ok(final_path)
        }
        Err(err) => {
            let _ = fs::remove_file(&part_path);
            Err(err)
        }
    }
}

async fn download_multipart(
    url: String,
    part_path: &Path,
    total_bytes: u64,
    threads: usize,
    downloaded: Arc<AtomicU64>,
    cancel_rx: watch::Receiver<bool>,
) -> Result<(), DownloadError> {
    let file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(part_path)
        .map_err(|err| DownloadError::Failed(format!("failed to create part file: {err}")))?;
    file.set_len(total_bytes)
        .map_err(|err| DownloadError::Failed(format!("failed to allocate part file: {err}")))?;
    let file = Arc::new(file);

    let chunk_size = total_bytes.div_ceil(threads as u64);
    let mut handles = Vec::with_capacity(threads);

    for idx in 0..threads {
        let start = idx as u64 * chunk_size;
        if start >= total_bytes {
            break;
        }
        let end = ((idx as u64 + 1) * chunk_size - 1).min(total_bytes - 1);
        let url = url.clone();
        let file = Arc::clone(&file);
        let downloaded = Arc::clone(&downloaded);
        let cancel_rx = cancel_rx.clone();

        handles.push(tokio::spawn(async move {
            download_range_chunk(url, file, start, end, downloaded, cancel_rx).await
        }));
    }

    let mut first_err: Option<DownloadError> = None;
    for handle in handles {
        match handle.await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
            Err(join_err) => {
                if first_err.is_none() {
                    first_err = Some(DownloadError::Failed(format!(
                        "download worker panicked: {join_err}"
                    )));
                }
            }
        }
    }

    if let Some(err) = first_err {
        return Err(err);
    }

    file.sync_all()
        .map_err(|err| DownloadError::Failed(format!("failed to sync downloaded file: {err}")))?;
    Ok(())
}

async fn download_range_chunk(
    url: String,
    file: Arc<File>,
    start: u64,
    end: u64,
    downloaded: Arc<AtomicU64>,
    mut cancel_rx: watch::Receiver<bool>,
) -> Result<(), DownloadError> {
    if *cancel_rx.borrow() {
        return Err(DownloadError::Cancelled);
    }

    let headers = vec![(RANGE, format!("bytes={start}-{end}"))];
    let (_, resp) = http_send_following_redirects(Method::GET, &url, &headers)
        .await
        .map_err(DownloadError::Failed)?;

    if resp.status() != StatusCode::PARTIAL_CONTENT {
        return Err(DownloadError::Failed(format!(
            "expected HTTP 206 for range request, got {}",
            resp.status()
        )));
    }

    let expected_len = end - start + 1;
    let mut offset = start;
    let mut written = 0u64;
    let mut body = resp.into_body();

    loop {
        let next_frame = tokio::select! {
            _ = cancel_rx.changed() => {
                if *cancel_rx.borrow() {
                    return Err(DownloadError::Cancelled);
                }
                continue;
            }
            frame = body.frame() => frame,
        };

        let Some(frame_res) = next_frame else {
            break;
        };
        let frame = frame_res
            .map_err(|err| DownloadError::Failed(format!("stream read error: {err}")))?;
        let Ok(bytes) = frame.into_data() else {
            continue;
        };

        file.write_all_at(&bytes, offset)
            .map_err(|err| DownloadError::Failed(format!("disk write error: {err}")))?;
        let n = bytes.len() as u64;
        offset += n;
        written += n;
        downloaded.fetch_add(n, Ordering::Relaxed);
    }

    if written != expected_len {
        return Err(DownloadError::Failed(format!(
            "incomplete range chunk: expected {expected_len} bytes, got {written}"
        )));
    }

    Ok(())
}

async fn download_single_stream(
    url: String,
    part_path: &Path,
    downloaded: Arc<AtomicU64>,
    mut cancel_rx: watch::Receiver<bool>,
) -> Result<(), DownloadError> {
    if *cancel_rx.borrow() {
        return Err(DownloadError::Cancelled);
    }

    let (_, resp) = http_send_following_redirects(Method::GET, &url, &[])
        .await
        .map_err(DownloadError::Failed)?;

    if !resp.status().is_success() {
        return Err(DownloadError::Failed(format!(
            "download server returned HTTP {}",
            resp.status()
        )));
    }

    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(part_path)
        .map_err(|err| DownloadError::Failed(format!("failed to create part file: {err}")))?;
    let mut body = resp.into_body();

    loop {
        let next_frame = tokio::select! {
            _ = cancel_rx.changed() => {
                if *cancel_rx.borrow() {
                    return Err(DownloadError::Cancelled);
                }
                continue;
            }
            frame = body.frame() => frame,
        };

        let Some(frame_res) = next_frame else {
            break;
        };
        let frame = frame_res
            .map_err(|err| DownloadError::Failed(format!("stream read error: {err}")))?;
        let Ok(bytes) = frame.into_data() else {
            continue;
        };

        io::Write::write_all(&mut file, &bytes)
            .map_err(|err| DownloadError::Failed(format!("disk write error: {err}")))?;
        downloaded.fetch_add(bytes.len() as u64, Ordering::Relaxed);
    }

    file.sync_all()
        .map_err(|err| DownloadError::Failed(format!("failed to sync downloaded file: {err}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn mock_release(
        tag: &str,
        name: &str,
        prerelease: bool,
        published_at: &str,
    ) -> GithubRelease {
        GithubRelease {
            tag_name: tag.to_string(),
            name: Some(name.to_string()),
            draft: false,
            prerelease,
            published_at: Some(published_at.to_string()),
            html_url: format!("https://github.com/msojocs/proxifier-linux/releases/tag/{tag}"),
            body: Some("Release notes".to_string()),
            assets: vec![GithubAsset {
                name: "proxifier-linux_0.2.0_amd64.deb".to_string(),
                browser_download_url: "https://example.invalid/pkg.deb".to_string(),
                size: 1024,
            }],
        }
    }

    #[test]
    fn preferences_round_trip_and_clamp_threads() {
        let dir = std::env::temp_dir().join(format!(
            "proxifier-updater-prefs-test-{}",
            std::process::id()
        ));
        let path = dir.join("updater.json");
        let _ = fs::remove_dir_all(&dir);

        let prefs = UpdatePreferences {
            channel: UpdateChannel::Preview,
            download_threads: 64,
        };
        prefs.save_to(&path).unwrap();
        let loaded = UpdatePreferences::load_from(&path);
        assert_eq!(loaded.channel, UpdateChannel::Preview);
        assert_eq!(loaded.download_threads, MAX_DOWNLOAD_THREADS);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stable_channel_ignores_prereleases_and_compares_semver() {
        let releases = vec![
            mock_release(
                "preview",
                "Preview (0.1.0~preview.e975241)",
                true,
                "2026-12-11T10:00:00Z",
            ),
            mock_release("v0.2.0", "v0.2.0", false, "2026-12-10T10:00:00Z"),
            mock_release("v0.1.0", "v0.1.0", false, "2026-12-01T10:00:00Z"),
        ];

        let res = select_release_from_list(releases, UpdateChannel::Stable, "0.1.0");
        assert!(res.update_available);
        assert_eq!(res.latest.as_ref().unwrap().tag_name, "v0.2.0");

        let up_to_date = select_release_from_list(
            vec![mock_release("v0.1.0", "v0.1.0", false, "2026-12-01T10:00:00Z")],
            UpdateChannel::Stable,
            "0.1.0",
        );
        assert!(!up_to_date.update_available);
    }

    #[test]
    fn preview_channel_picks_latest_preview_release() {
        let releases = vec![
            mock_release(
                "preview",
                "Preview (0.1.0~preview.e975241)",
                true,
                "2026-12-11T10:00:00Z",
            ),
            mock_release("v0.1.0", "v0.1.0", false, "2026-12-01T10:00:00Z"),
        ];

        let res = select_release_from_list(releases, UpdateChannel::Preview, "0.1.0");
        assert!(res.update_available);
        assert!(res.latest.as_ref().unwrap().prerelease);
        assert_eq!(res.latest.as_ref().unwrap().tag_name, "preview");
    }

    #[test]
    fn selects_matching_asset_for_arch_and_format() {
        let assets = vec![
            ReleaseAsset {
                name: "proxifier-linux-0.2.0-x86_64.tar.gz".into(),
                download_url: String::new(),
                size: 100,
            },
            ReleaseAsset {
                name: "proxifier-linux_0.2.0_amd64.deb".into(),
                download_url: String::new(),
                size: 100,
            },
            ReleaseAsset {
                name: "proxifier-linux_0.2.0_arm64.deb".into(),
                download_url: String::new(),
                size: 100,
            },
        ];
        assert_eq!(select_default_asset_for(&assets, "x86_64", true, false), Some(1));
        assert_eq!(select_default_asset_for(&assets, "x86_64", false, false), Some(0));
        assert_eq!(select_default_asset_for(&assets, "aarch64", true, false), Some(2));
    }

    async fn spawn_mock_file_server(payload: Arc<Vec<u8>>, support_ranges: bool) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let payload = Arc::clone(&payload);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let is_head = first_line.starts_with("HEAD ");
                    let range = req.lines().find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        if k.eq_ignore_ascii_case("range") {
                            Some(v.trim().to_string())
                        } else {
                            None
                        }
                    });

                    if support_ranges
                        && let Some(r) = range
                        && let Some(spec) = r.strip_prefix("bytes=")
                        && let Some((s, e)) = spec.split_once('-')
                        && let (Ok(start), Ok(end)) = (s.parse::<usize>(), e.parse::<usize>())
                        && start <= end
                        && end < payload.len()
                    {
                        let slice = &payload[start..=end];
                        let header = format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {}-{}/{}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n",
                            slice.len(),
                            start,
                            end,
                            payload.len()
                        );
                        let _ = sock.write_all(header.as_bytes()).await;
                        if !is_head {
                            let _ = sock.write_all(slice).await;
                        }
                        let _ = sock.shutdown().await;
                        return;
                    }

                    let accept_hdr = if support_ranges {
                        "Accept-Ranges: bytes\r\n"
                    } else {
                        ""
                    };
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n{accept_hdr}Connection: close\r\n\r\n",
                        payload.len()
                    );
                    let _ = sock.write_all(header.as_bytes()).await;
                    if !is_head {
                        let _ = sock.write_all(&payload).await;
                    }
                    let _ = sock.shutdown().await;
                });
            }
        });
        format!("http://{addr}/proxifier-test.bin")
    }

    #[tokio::test]
    async fn multipart_download_matches_payload_byte_for_byte() {
        // 512 KiB (> MIN_MULTIPART_BYTES) so 4-thread Range download is exercised.
        let payload: Vec<u8> = (0..(512 * 1024)).map(|i| (i % 251) as u8).collect();
        let url = spawn_mock_file_server(Arc::new(payload.clone()), true).await;

        let dir = std::env::temp_dir().join(format!(
            "proxifier-updater-dl-mp-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);

        let asset = ReleaseAsset {
            name: "proxifier-test.bin".into(),
            download_url: url,
            size: payload.len() as u64,
        };
        let (_tx, rx) = watch::channel(false);
        let saw_multipart = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_mp_cb = Arc::clone(&saw_multipart);

        let saved = download_asset_multithreaded(&asset, &dir, 4, rx, move |p| {
            if p.multipart && p.active_threads == 4 {
                saw_mp_cb.store(true, Ordering::Relaxed);
            }
        })
        .await
        .expect("multipart download should succeed");

        assert!(saw_multipart.load(Ordering::Relaxed));
        let got = fs::read(&saved).unwrap();
        assert_eq!(got, payload);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn single_stream_fallback_when_ranges_unsupported() {
        let payload: Vec<u8> = (0..(300 * 1024)).map(|i| ((i * 7) % 256) as u8).collect();
        let url = spawn_mock_file_server(Arc::new(payload.clone()), false).await;

        let dir = std::env::temp_dir().join(format!(
            "proxifier-updater-dl-ss-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);

        let asset = ReleaseAsset {
            name: "proxifier-single.bin".into(),
            download_url: url,
            size: payload.len() as u64,
        };
        let (_tx, rx) = watch::channel(false);
        let saved = download_asset_multithreaded(&asset, &dir, 4, rx, |_| {})
            .await
            .expect("single-stream download should succeed");

        let got = fs::read(&saved).unwrap();
        assert_eq!(got, payload);
        let _ = fs::remove_dir_all(&dir);
    }
}
