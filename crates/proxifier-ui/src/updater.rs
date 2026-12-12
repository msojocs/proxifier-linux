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

const REPO_SLUG: &str = "msojocs/proxifier-linux";

/// Rate-limit-free static manifest endpoints (official raw + CDN/mirror fallbacks).
const MANIFEST_URLS: &[&str] = &[
    "https://raw.githubusercontent.com/msojocs/proxifier-linux/update-manifest/update-manifest.json",
    "https://fastly.jsdelivr.net/gh/msojocs/proxifier-linux@update-manifest/update-manifest.json",
    "https://cdn.jsdelivr.net/gh/msojocs/proxifier-linux@update-manifest/update-manifest.json",
    "https://gh-proxy.com/https://raw.githubusercontent.com/msojocs/proxifier-linux/update-manifest/update-manifest.json",
    "https://ghfast.top/https://raw.githubusercontent.com/msojocs/proxifier-linux/update-manifest/update-manifest.json",
];

/// Fallback mirror prefixes for `https://github.com/...` URLs when direct access fails.
const GITHUB_MIRROR_PREFIXES: &[&str] = &[
    "https://gh-proxy.com/",
    "https://ghfast.top/",
    "https://ghproxy.net/",
];

const UPDATER_PREFS_FILENAME: &str = "updater.json";
const MIN_MULTIPART_BYTES: u64 = 256 * 1024;
const DOWNLOAD_THREADS: usize = 4;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdatePreferences {
    pub channel: UpdateChannel,
}

impl UpdatePreferences {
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
        serde_json::from_str(&raw).unwrap_or_default()
    }

    fn save_to(self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let body = serde_json::to_string_pretty(&self)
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseInfo {
    pub tag_name: String,
    pub name: String,
    #[serde(default)]
    pub prerelease: bool,
    #[serde(default)]
    pub published_at: String,
    #[serde(default)]
    pub html_url: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub assets: Vec<ReleaseAsset>,
}

#[derive(Debug, Clone, Deserialize)]
struct UpdateManifest {
    #[serde(default)]
    stable: Option<ReleaseInfo>,
    #[serde(default)]
    preview: Option<ReleaseInfo>,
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

/// Checks for updates without hitting GitHub's 60 req/hr REST API rate limit:
/// 1. Tries the static `update-manifest.json` across official raw + CDN/mirror endpoints.
/// 2. Falls back to GitHub's rate-limit-free web Atom feed + `releases/latest` + `expanded_assets`
///    (also with mirror domain fallbacks).
pub async fn check_for_updates(channel: UpdateChannel) -> Result<UpdateCheckResult, String> {
    check_for_updates_with_sources(MANIFEST_URLS, channel, CURRENT_VERSION).await
}

async fn check_for_updates_with_sources(
    manifest_urls: &[&str],
    channel: UpdateChannel,
    current_version: &str,
) -> Result<UpdateCheckResult, String> {
    let mut errors = Vec::new();

    for url in manifest_urls {
        match fetch_manifest_from_url(url).await {
            Ok(manifest) => {
                return Ok(select_release_from_manifest(
                    manifest,
                    channel,
                    current_version,
                ));
            }
            Err(err) => {
                warn!(url = *url, error = %err, "update manifest fetch failed, trying next source");
                errors.push(format!("{url}: {err}"));
            }
        }
    }

    // Fallback to GitHub web Atom feed + expanded_assets (no REST API rate limit).
    match check_via_github_web_fallback(channel, current_version).await {
        Ok(result) => Ok(result),
        Err(web_err) => {
            errors.push(format!("github-web-fallback: {web_err}"));
            Err(format!(
                "all update sources failed (last error: {web_err})"
            ))
        }
    }
}

async fn fetch_manifest_from_url(url: &str) -> Result<UpdateManifest, String> {
    let headers = vec![(ACCEPT, "application/json".to_string())];
    let (_, resp) = tokio::time::timeout(
        Duration::from_secs(12),
        http_send_following_redirects(Method::GET, url, &headers),
    )
    .await
    .map_err(|_| "request timed out".to_string())??;

    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }

    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|err| format!("failed to read manifest body: {err}"))?
        .to_bytes();

    serde_json::from_slice::<UpdateManifest>(&body)
        .map_err(|err| format!("failed to parse manifest JSON: {err}"))
}

fn select_release_from_manifest(
    manifest: UpdateManifest,
    channel: UpdateChannel,
    current_version: &str,
) -> UpdateCheckResult {
    let mut candidates = Vec::new();
    if let Some(stable) = manifest.stable {
        candidates.push(stable);
    }
    if let Some(mut preview) = manifest.preview {
        let base = format!("https://github.com/{REPO_SLUG}/releases/download/preview/");
        for asset in &mut preview.assets {
            if asset.name.contains("~preview.")
                && asset.download_url.strip_prefix(&base) == Some(asset.name.as_str())
            {
                asset.download_url = asset.download_url.replacen("~preview.", ".preview.", 1);
            }
        }
        candidates.push(preview);
    }
    select_release_from_infos(candidates, channel, current_version)
}

fn github_web_candidates(path: &str) -> Vec<String> {
    let primary = format!("https://github.com/{REPO_SLUG}/{path}");
    download_url_candidates(&primary)
}

async fn check_via_github_web_fallback(
    channel: UpdateChannel,
    current_version: &str,
) -> Result<UpdateCheckResult, String> {
    // Fetch Atom feed from github.com or mirror.
    let mut atom_xml: Option<String> = None;
    let mut last_err = String::new();
    for url in github_web_candidates("releases.atom") {
        match fetch_text_with_timeout(&url, Duration::from_secs(15)).await {
            Ok(xml) if xml.contains("<feed") => {
                atom_xml = Some(xml);
                break;
            }
            Ok(_) => {
                last_err = "unexpected non-Atom response".to_string();
            }
            Err(err) => {
                last_err = err;
            }
        }
    }

    let mut releases = atom_xml
        .as_deref()
        .map(parse_releases_atom)
        .unwrap_or_default();

    // For Stable channel, also verify the official latest tag via `releases/latest` 302 redirect.
    if channel == UpdateChannel::Stable
        && let Some(latest_tag) = resolve_latest_stable_tag().await
    {
        if let Some(existing) = releases.iter_mut().find(|r| r.tag_name == latest_tag) {
            existing.prerelease = false;
        } else {
            releases.push(ReleaseInfo {
                tag_name: latest_tag.clone(),
                name: latest_tag.clone(),
                prerelease: false,
                published_at: String::new(),
                html_url: format!("https://github.com/{REPO_SLUG}/releases/tag/{latest_tag}"),
                body: String::new(),
                assets: Vec::new(),
            });
        }
    }

    if releases.is_empty() && !last_err.is_empty() {
        return Err(last_err);
    }

    let mut result = select_release_from_infos(releases, channel, current_version);
    if let Some(ref mut latest) = result.latest
        && latest.assets.is_empty()
        && let Ok(assets) = fetch_expanded_assets(&latest.tag_name).await
    {
        latest.assets = assets;
    }
    Ok(result)
}

async fn resolve_latest_stable_tag() -> Option<String> {
    for url in github_web_candidates("releases/latest") {
        if let Ok(Ok((resolved_url, resp))) = tokio::time::timeout(
            Duration::from_secs(12),
            http_send_following_redirects(Method::HEAD, &url, &[]),
        )
        .await
            && resp.status().is_success()
            && let Some(tag) = extract_tag_from_release_url(resolved_url.as_str())
        {
            return Some(tag);
        }
    }
    None
}

async fn fetch_expanded_assets(tag: &str) -> Result<Vec<ReleaseAsset>, String> {
    let path = format!("releases/expanded_assets/{tag}");
    let mut last_err = "no expanded_assets mirror succeeded".to_string();
    for url in github_web_candidates(&path) {
        match fetch_text_with_timeout(&url, Duration::from_secs(15)).await {
            Ok(html) => {
                let assets = parse_expanded_assets_html(&html, REPO_SLUG, tag);
                if !assets.is_empty() {
                    return Ok(assets);
                }
            }
            Err(err) => {
                last_err = err;
            }
        }
    }
    Err(last_err)
}

async fn fetch_text_with_timeout(url: &str, timeout: Duration) -> Result<String, String> {
    let (_, resp) = tokio::time::timeout(
        timeout,
        http_send_following_redirects(Method::GET, url, &[]),
    )
    .await
    .map_err(|_| "request timed out".to_string())??;

    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }

    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|err| format!("failed to read body: {err}"))?
        .to_bytes();

    Ok(String::from_utf8_lossy(&body).into_owned())
}

fn extract_tag_from_release_url(url: &str) -> Option<String> {
    let marker = "/releases/tag/";
    let idx = url.find(marker)?;
    let rest = &url[idx + marker.len()..];
    let tag = rest.split(['?', '#', '/']).next()?.trim();
    (!tag.is_empty()).then(|| tag.to_string())
}

fn extract_xml_tag<'a>(block: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = block.find(&open)? + open.len();
    let end = block[start..].find(&close)? + start;
    Some(block[start..end].trim())
}

fn parse_releases_atom(xml: &str) -> Vec<ReleaseInfo> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<entry>") {
        let after_start = &rest[start + "<entry>".len()..];
        let Some(end) = after_start.find("</entry>") else {
            break;
        };
        let entry = &after_start[..end];
        rest = &after_start[end + "</entry>".len()..];

        let href = entry.find("href=\"").and_then(|i| {
            let s = &entry[i + 6..];
            let e = s.find('"')?;
            Some(&s[..e])
        });
        let Some(tag_name) = href.and_then(extract_tag_from_release_url) else {
            continue;
        };
        let title = extract_xml_tag(entry, "title")
            .filter(|s| !s.is_empty())
            .unwrap_or(tag_name.as_str())
            .to_string();
        let updated = extract_xml_tag(entry, "updated")
            .unwrap_or("")
            .to_string();
        let lower_tag = tag_name.to_ascii_lowercase();
        let lower_title = title.to_ascii_lowercase();
        let prerelease = lower_tag == "preview"
            || lower_tag.contains("alpha")
            || lower_tag.contains("beta")
            || lower_tag.contains("rc")
            || lower_title.contains("preview");

        out.push(ReleaseInfo {
            html_url: format!("https://github.com/{REPO_SLUG}/releases/tag/{tag_name}"),
            tag_name,
            name: title,
            prerelease,
            published_at: updated,
            body: String::new(),
            assets: Vec::new(),
        });
    }
    out
}

fn parse_expanded_assets_html(html: &str, repo_slug: &str, tag: &str) -> Vec<ReleaseAsset> {
    let prefix = format!("/{repo_slug}/releases/download/{tag}/");
    let mut assets = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut rest = html;

    while let Some(idx) = rest.find(&prefix) {
        let after = &rest[idx + prefix.len()..];
        let Some(end) = after.find(['"', '\'', '?', '#', '<', ' ']) else {
            break;
        };
        let filename = &after[..end];
        rest = &after[end..];
        if filename.is_empty() || !seen.insert(filename.to_string()) {
            continue;
        }
        assets.push(ReleaseAsset {
            name: filename.to_string(),
            download_url: format!("https://github.com{prefix}{filename}"),
            size: 0,
        });
    }

    assets
}

fn select_release_from_infos(
    releases: Vec<ReleaseInfo>,
    channel: UpdateChannel,
    current_version: &str,
) -> UpdateCheckResult {
    let current_ver = parse_semver(current_version).unwrap_or_else(|| Version::new(0, 0, 0));

    let candidates: Vec<ReleaseInfo> = releases
        .into_iter()
        .filter(|r| match channel {
            UpdateChannel::Stable => !r.prerelease,
            UpdateChannel::Preview => true,
        })
        .collect();

    let latest = match channel {
        UpdateChannel::Stable => candidates.into_iter().max_by(|a, b| {
            let va = extract_release_version(a);
            let vb = extract_release_version(b);
            va.cmp(&vb).then_with(|| a.published_at.cmp(&b.published_at))
        }),
        UpdateChannel::Preview => candidates
            .into_iter()
            .max_by(|a, b| a.published_at.cmp(&b.published_at)),
    };

    let update_available = match (&latest, channel) {
        (Some(rel), UpdateChannel::Stable) => {
            extract_release_version(rel).is_some_and(|v| v > current_ver)
        }
        (Some(rel), UpdateChannel::Preview) => {
            if rel.prerelease {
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

/// Builds primary + mirror fallback URLs for a GitHub URL.
pub fn download_url_candidates(primary_url: &str) -> Vec<String> {
    let mut urls = vec![primary_url.to_string()];
    if primary_url.starts_with("https://github.com/")
        || primary_url.starts_with("https://raw.githubusercontent.com/")
    {
        for prefix in GITHUB_MIRROR_PREFIXES {
            urls.push(format!("{prefix}{primary_url}"));
        }
    }
    urls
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

/// Downloads `asset` into `dest_dir` using concurrent HTTP Range
/// workers when supported by the server, automatically falling back to mirror
/// domains if the primary GitHub URL fails.
pub async fn download_asset_multithreaded<F>(
    asset: &ReleaseAsset,
    dest_dir: &Path,
    cancel_rx: watch::Receiver<bool>,
    on_progress: F,
) -> Result<PathBuf, DownloadError>
where
    F: Fn(DownloadProgress) + Send + Sync + 'static,
{
    let candidates = download_url_candidates(&asset.download_url);
    download_asset_from_candidates(asset, &candidates, dest_dir, cancel_rx, on_progress).await
}

async fn download_asset_from_candidates<F>(
    asset: &ReleaseAsset,
    candidate_urls: &[String],
    dest_dir: &Path,
    cancel_rx: watch::Receiver<bool>,
    on_progress: F,
) -> Result<PathBuf, DownloadError>
where
    F: Fn(DownloadProgress) + Send + Sync + 'static,
{
    let on_progress = Arc::new(on_progress);
    let mut last_err = DownloadError::Failed("no download URLs available".to_string());

    for (idx, url) in candidate_urls.iter().enumerate() {
        if *cancel_rx.borrow() {
            return Err(DownloadError::Cancelled);
        }
        match download_from_single_url(
            &asset.name,
            url,
            asset.size,
            dest_dir,
            cancel_rx.clone(),
            Arc::clone(&on_progress),
        )
        .await
        {
            Ok(path) => return Ok(path),
            Err(DownloadError::Cancelled) => return Err(DownloadError::Cancelled),
            Err(DownloadError::Failed(err)) => {
                if idx + 1 < candidate_urls.len() {
                    warn!(url = %url, error = %err, "download source failed, falling back to mirror");
                }
                last_err = DownloadError::Failed(err);
            }
        }
    }

    Err(last_err)
}

async fn download_from_single_url<F>(
    asset_name: &str,
    download_url: &str,
    expected_size: u64,
    dest_dir: &Path,
    cancel_rx: watch::Receiver<bool>,
    on_progress: Arc<F>,
) -> Result<PathBuf, DownloadError>
where
    F: Fn(DownloadProgress) + Send + Sync + 'static,
{
    if *cancel_rx.borrow() {
        return Err(DownloadError::Cancelled);
    }

    fs::create_dir_all(dest_dir)
        .map_err(|err| DownloadError::Failed(format!("failed to create download dir: {err}")))?;

    let filename = sanitize_filename(asset_name);
    let final_path = dest_dir.join(&filename);
    let part_path = dest_dir.join(format!("{filename}.part"));

    let probe = probe_download_target(download_url, expected_size)
        .await
        .map_err(DownloadError::Failed)?;

    if *cancel_rx.borrow() {
        return Err(DownloadError::Cancelled);
    }

    let use_multipart = probe.supports_ranges
        && probe
            .total_bytes
            .is_some_and(|total| total >= MIN_MULTIPART_BYTES);

    let active_threads = if use_multipart { DOWNLOAD_THREADS } else { 1 };
    let downloaded = Arc::new(AtomicU64::new(0));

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageInstallMethod {
    AptGet,
    Dpkg,
    Dnf,
    Rpm,
    Manual,
}

impl PackageInstallMethod {
    pub fn supports_direct_install(self) -> bool {
        !matches!(self, Self::Manual)
    }

    pub fn command_preview(self, path: &Path) -> Option<String> {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("package");
        match self {
            Self::AptGet => Some(format!("pkexec apt-get install -y --allow-downgrades ./{name}")),
            Self::Dpkg => Some(format!("pkexec dpkg -i ./{name}")),
            Self::Dnf => Some(format!("pkexec dnf install -y ./{name}")),
            Self::Rpm => Some(format!("pkexec rpm -Uvh --oldpackage ./{name}")),
            Self::Manual => None,
        }
    }

    fn pkexec_args(self, path: &Path) -> Option<Vec<String>> {
        let path_str = path.to_string_lossy().into_owned();
        match self {
            Self::AptGet => Some(vec![
                "apt-get".into(),
                "install".into(),
                "-y".into(),
                "--allow-downgrades".into(),
                path_str,
            ]),
            Self::Dpkg => Some(vec!["dpkg".into(), "-i".into(), path_str]),
            Self::Dnf => Some(vec!["dnf".into(), "install".into(), "-y".into(), path_str]),
            Self::Rpm => Some(vec![
                "rpm".into(),
                "-Uvh".into(),
                "--oldpackage".into(),
                path_str,
            ]),
            Self::Manual => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallError {
    Cancelled,
    NotFound,
    Unsupported,
    Failed(String),
}

fn command_exists(name: &str) -> bool {
    let Some(paths) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&paths).any(|dir| {
        let candidate = dir.join(name);
        candidate.is_file()
    })
}

pub fn detect_install_method(path: &Path) -> PackageInstallMethod {
    detect_install_method_with(path, command_exists)
}

fn detect_install_method_with(
    path: &Path,
    has_command: impl Fn(&str) -> bool,
) -> PackageInstallMethod {
    if !has_command("pkexec") {
        return PackageInstallMethod::Manual;
    }
    let lower = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if lower.ends_with(".deb") {
        if has_command("apt-get") {
            PackageInstallMethod::AptGet
        } else if has_command("dpkg") {
            PackageInstallMethod::Dpkg
        } else {
            PackageInstallMethod::Manual
        }
    } else if lower.ends_with(".rpm") {
        if has_command("dnf") {
            PackageInstallMethod::Dnf
        } else if has_command("rpm") {
            PackageInstallMethod::Rpm
        } else {
            PackageInstallMethod::Manual
        }
    } else {
        PackageInstallMethod::Manual
    }
}

/// Installs a downloaded `.deb` or `.rpm` update package via Polkit (`pkexec`).
pub async fn install_package(path: &Path) -> Result<(), InstallError> {
    if !path.is_file() {
        return Err(InstallError::NotFound);
    }
    let method = detect_install_method(path);
    let Some(args) = method.pkexec_args(path) else {
        return Err(InstallError::Unsupported);
    };

    let output = tokio::process::Command::new("pkexec")
        .args(&args)
        .output()
        .await
        .map_err(|err| InstallError::Failed(format!("failed to invoke pkexec: {err}")))?;

    if output.status.success() {
        return Ok(());
    }

    if matches!(output.status.code(), Some(126 | 127)) {
        return Err(InstallError::Cancelled);
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let detail = stderr
        .lines()
        .chain(stdout.lines())
        .rev()
        .find(|line| !line.trim().is_empty())
        .map(|line| line.trim().to_string())
        .unwrap_or_else(|| format!("exit status {}", output.status));
    Err(InstallError::Failed(detail))
}

fn resolve_restart_executable(exe: &Path) -> PathBuf {
    let raw = exe.to_string_lossy();
    if let Some(stripped) = raw.strip_suffix(" (deleted)") {
        let candidate = PathBuf::from(stripped);
        if candidate.is_file() {
            return candidate;
        }
    }
    if exe.is_file() {
        return exe.to_path_buf();
    }
    let system_bin = PathBuf::from("/usr/bin/proxifier-ui");
    if system_bin.is_file() {
        return system_bin;
    }
    exe.to_path_buf()
}

/// Spawns a fresh instance of the current UI executable so a newly installed
/// package takes effect after quitting the running process.
pub fn restart_current_app() -> Result<(), String> {
    let current = std::env::current_exe()
        .map_err(|err| format!("failed to locate current executable: {err}"))?;
    let target = resolve_restart_executable(&current);
    std::process::Command::new(&target)
        .args(std::env::args_os().skip(1))
        .spawn()
        .map_err(|err| format!("failed to launch {}: {err}", target.display()))?;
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
    ) -> ReleaseInfo {
        ReleaseInfo {
            tag_name: tag.to_string(),
            name: name.to_string(),
            prerelease,
            published_at: published_at.to_string(),
            html_url: format!("https://github.com/msojocs/proxifier-linux/releases/tag/{tag}"),
            body: "Release notes".to_string(),
            assets: vec![ReleaseAsset {
                name: "proxifier-linux_0.2.0_amd64.deb".to_string(),
                download_url: "https://example.invalid/pkg.deb".to_string(),
                size: 1024,
            }],
        }
    }

    #[test]
    fn preferences_preserve_channel_and_ignore_legacy_download_threads() {
        let dir = std::env::temp_dir().join(format!(
            "proxifier-updater-prefs-test-{}",
            std::process::id()
        ));
        let path = dir.join("updater.json");
        let _ = fs::remove_dir_all(&dir);

        fs::create_dir_all(&dir).unwrap();
        fs::write(&path, r#"{"channel":"preview","download_threads":16}"#).unwrap();
        let prefs = UpdatePreferences::load_from(&path);
        assert_eq!(prefs.channel, UpdateChannel::Preview);
        prefs.save_to(&path).unwrap();
        let saved: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved, serde_json::json!({"channel": "preview"}));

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

        let res = select_release_from_infos(releases, UpdateChannel::Stable, "0.1.0");
        assert!(res.update_available);
        assert_eq!(res.latest.as_ref().unwrap().tag_name, "v0.2.0");

        let up_to_date = select_release_from_infos(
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

        let res = select_release_from_infos(releases, UpdateChannel::Preview, "0.1.0");
        assert!(res.update_available);
        assert!(res.latest.as_ref().unwrap().prerelease);
        assert_eq!(res.latest.as_ref().unwrap().tag_name, "preview");
    }

    #[test]
    fn legacy_preview_manifest_uses_published_asset_urls_for_all_mirrors() {
        let base = format!("https://github.com/{REPO_SLUG}/releases/download/preview/");
        let mut preview = mock_release(
            "preview",
            "Preview (0.1.0~preview.53d3e77)",
            true,
            "2026-12-12T08:22:32Z",
        );
        let deb = "proxifier-linux_0.1.0~preview.53d3e77_amd64.deb";
        let tar = "proxifier-linux-0.1.0~preview.53d3e77-aarch64.tar.gz";
        preview.assets = vec![
            ReleaseAsset {
                name: deb.to_string(),
                download_url: format!("{base}{deb}"),
                size: 20490188,
            },
            ReleaseAsset {
                name: tar.to_string(),
                download_url: format!("{base}{tar}"),
                size: 1024,
            },
            ReleaseAsset {
                name: deb.to_string(),
                download_url: format!("https://example.invalid/{deb}"),
                size: 20490188,
            },
        ];
        let manifest = UpdateManifest {
            stable: None,
            preview: Some(preview),
        };
        let result = select_release_from_manifest(manifest, UpdateChannel::Preview, "0.1.0");
        let assets = result.latest.unwrap().assets;
        assert_eq!(assets[0].name, deb);
        let published = format!("{base}proxifier-linux_0.1.0.preview.53d3e77_amd64.deb");
        let urls = download_url_candidates(&assets[0].download_url);
        assert_eq!(urls[0], published);
        assert!(urls.iter().all(|url| url.ends_with(&published)));
        assert_eq!(
            assets[1].download_url,
            format!("{base}proxifier-linux-0.1.0.preview.53d3e77-aarch64.tar.gz")
        );
        assert_eq!(assets[2].download_url, format!("https://example.invalid/{deb}"));
    }

    #[test]
    fn parses_atom_feed_and_expanded_assets_html() {
        let atom = r#"<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <link rel="alternate" type="text/html" href="https://github.com/msojocs/proxifier-linux/releases/tag/preview"/>
    <title>Preview (0.1.0~preview.93ba0ec)</title>
    <updated>2026-12-11T12:00:00Z</updated>
  </entry>
  <entry>
    <link rel="alternate" type="text/html" href="https://github.com/msojocs/proxifier-linux/releases/tag/v0.2.0"/>
    <title>v0.2.0</title>
    <updated>2026-12-10T12:00:00Z</updated>
  </entry>
</feed>"#;
        let parsed = parse_releases_atom(atom);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].tag_name, "preview");
        assert!(parsed[0].prerelease);
        assert_eq!(parsed[1].tag_name, "v0.2.0");
        assert!(!parsed[1].prerelease);

        let html = r#"
<ul>
  <li><a href="/msojocs/proxifier-linux/releases/download/v0.2.0/proxifier-linux_0.2.0_amd64.deb">deb</a></li>
  <li><a href="/msojocs/proxifier-linux/releases/download/v0.2.0/proxifier-linux-0.2.0-x86_64.tar.gz">tar</a></li>
</ul>"#;
        let assets = parse_expanded_assets_html(html, REPO_SLUG, "v0.2.0");
        assert_eq!(assets.len(), 2);
        assert_eq!(assets[0].name, "proxifier-linux_0.2.0_amd64.deb");
        assert_eq!(
            assets[0].download_url,
            "https://github.com/msojocs/proxifier-linux/releases/download/v0.2.0/proxifier-linux_0.2.0_amd64.deb"
        );
    }

    #[test]
    fn generates_mirror_fallback_urls_for_github_links() {
        let urls = download_url_candidates(
            "https://github.com/msojocs/proxifier-linux/releases/download/v0.2.0/app.deb",
        );
        assert!(urls.len() > 1);
        assert_eq!(
            urls[0],
            "https://github.com/msojocs/proxifier-linux/releases/download/v0.2.0/app.deb"
        );
        assert!(urls[1].ends_with("/https://github.com/msojocs/proxifier-linux/releases/download/v0.2.0/app.deb"));
    }

    async fn spawn_status_server(status_line: &'static str, body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        format!("http://{addr}/update-manifest.json")
    }

    #[tokio::test]
    async fn manifest_check_falls_back_to_mirror_on_primary_failure() {
        let broken_url = spawn_status_server("503 Service Unavailable", "down").await;
        let manifest_json: &'static str = r#"{
            "schema_version": 1,
            "updated_at": "2026-12-11T12:00:00Z",
            "stable": {
                "tag_name": "v0.3.0",
                "name": "v0.3.0",
                "prerelease": false,
                "published_at": "2026-12-11T12:00:00Z",
                "html_url": "https://github.com/msojocs/proxifier-linux/releases/tag/v0.3.0",
                "assets": [
                    {
                        "name": "proxifier-linux_0.3.0_amd64.deb",
                        "download_url": "https://github.com/msojocs/proxifier-linux/releases/download/v0.3.0/proxifier-linux_0.3.0_amd64.deb",
                        "size": 4096
                    }
                ]
            },
            "preview": null
        }"#;
        let mirror_url = spawn_status_server("200 OK", manifest_json).await;

        let sources = [broken_url.as_str(), mirror_url.as_str()];
        let res = check_for_updates_with_sources(&sources, UpdateChannel::Stable, "0.1.0")
            .await
            .expect("should succeed via mirror manifest");
        assert!(res.update_available);
        assert_eq!(res.latest.as_ref().unwrap().tag_name, "v0.3.0");
    }

    #[tokio::test]
    async fn download_falls_back_to_mirror_when_primary_fails() {
        let broken_url = spawn_status_server("503 Service Unavailable", "down").await;
        let payload: Vec<u8> = (0..(512 * 1024)).map(|i| ((i * 13) % 251) as u8).collect();
        let mirror_url = spawn_mock_file_server(Arc::new(payload.clone()), true).await;

        let dir = std::env::temp_dir().join(format!(
            "proxifier-updater-dl-mirror-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);

        let asset = ReleaseAsset {
            name: "proxifier-mirror.bin".into(),
            download_url: broken_url.clone(),
            size: payload.len() as u64,
        };
        let candidates = vec![broken_url, mirror_url];
        let (_tx, rx) = watch::channel(false);

        let saved = download_asset_from_candidates(&asset, &candidates, &dir, rx, |_| {})
            .await
            .expect("should download from mirror after primary fails");
        assert_eq!(fs::read(&saved).unwrap(), payload);
        let _ = fs::remove_dir_all(&dir);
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

        let saved = download_asset_multithreaded(&asset, &dir, rx, move |p| {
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
        let saved = download_asset_multithreaded(&asset, &dir, rx, |progress| {
            assert!(!progress.multipart);
            assert_eq!(progress.active_threads, 1);
        })
        .await
        .expect("single-stream download should succeed");

        let got = fs::read(&saved).unwrap();
        assert_eq!(got, payload);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detect_install_method_matches_package_type_and_tools() {
        let deb = Path::new("/tmp/proxifier-linux_0.2.0_amd64.deb");
        let rpm = Path::new("/tmp/proxifier-linux-0.2.0-1.x86_64.rpm");
        let tar = Path::new("/tmp/proxifier-linux-0.2.0-x86_64.tar.gz");

        assert_eq!(
            detect_install_method_with(deb, |c| matches!(c, "pkexec" | "apt-get" | "dpkg")),
            PackageInstallMethod::AptGet
        );
        assert_eq!(
            detect_install_method_with(deb, |c| matches!(c, "pkexec" | "dpkg")),
            PackageInstallMethod::Dpkg
        );
        assert_eq!(
            detect_install_method_with(deb, |c| c == "apt-get"),
            PackageInstallMethod::Manual
        );
        assert_eq!(
            detect_install_method_with(rpm, |c| matches!(c, "pkexec" | "dnf" | "rpm")),
            PackageInstallMethod::Dnf
        );
        assert_eq!(
            detect_install_method_with(rpm, |c| matches!(c, "pkexec" | "rpm")),
            PackageInstallMethod::Rpm
        );
        assert_eq!(
            detect_install_method_with(tar, |_| true),
            PackageInstallMethod::Manual
        );
    }

    #[test]
    fn resolve_restart_executable_strips_deleted_suffix_when_replaced() {
        let dir = std::env::temp_dir().join(format!(
            "proxifier-updater-restart-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("proxifier-ui");
        fs::write(&bin, b"new-binary").unwrap();

        let deleted = PathBuf::from(format!("{} (deleted)", bin.display()));
        assert_eq!(resolve_restart_executable(&deleted), bin);

        let _ = fs::remove_dir_all(&dir);
    }
}
