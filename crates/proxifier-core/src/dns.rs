use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use globset::{GlobBuilder, GlobMatcher};
use ipnet::{Ipv4Net, Ipv6Net};
use lru::LruCache;
use proxifier_common::PROXIFIER_SO_MARK;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::time::timeout;
use tracing::{debug, info, warn};

use crate::config::{DnsConfig, DnsMode};
use crate::proxy::bind_udp_with_mark;

pub const DNS_TYPE_A: u16 = 1;
pub const DNS_TYPE_CNAME: u16 = 5;
pub const DNS_TYPE_AAAA: u16 = 28;
pub const DNS_CLASS_IN: u16 = 1;

#[derive(Debug, Error)]
pub enum DnsError {
    #[error("malformed DNS packet: {0}")]
    Malformed(String),
    #[error("invalid DNS config: {0}")]
    InvalidConfig(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("all upstream DNS servers failed")]
    UpstreamFailed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FakeIpEntry {
    pub domain: String,
    pub ip: IpAddr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    /// Byte offset right after the question section in the query packet.
    pub end_offset: usize,
}

/// Parses a DNS query header and first question according to RFC 1035.
pub fn parse_dns_question(packet: &[u8]) -> Result<(u16, u16, DnsQuestion), DnsError> {
    if packet.len() < 12 {
        return Err(DnsError::Malformed("packet shorter than 12 bytes".into()));
    }
    let txid = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return Err(DnsError::Malformed("qdcount is 0".into()));
    }

    let (qname, next) = read_dns_name(packet, 12)?;
    if next + 4 > packet.len() {
        return Err(DnsError::Malformed("truncated question fields".into()));
    }
    let qtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
    let qclass = u16::from_be_bytes([packet[next + 2], packet[next + 3]]);
    Ok((
        txid,
        flags,
        DnsQuestion {
            qname,
            qtype,
            qclass,
            end_offset: next + 4,
        },
    ))
}

/// Decodes a DNS name at `offset`, supporting RFC 1035 compression pointers (`0xC0`).
pub fn read_dns_name(packet: &[u8], mut offset: usize) -> Result<(String, usize), DnsError> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut return_offset = 0usize;
    let mut steps = 0usize;

    loop {
        if offset >= packet.len() {
            return Err(DnsError::Malformed("DNS name out of bounds".into()));
        }
        steps += 1;
        if steps > 128 {
            return Err(DnsError::Malformed("DNS compression pointer loop".into()));
        }

        let len = packet[offset];
        if len == 0 {
            if !jumped {
                return_offset = offset + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= packet.len() {
                return Err(DnsError::Malformed("truncated compression pointer".into()));
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (packet[offset + 1] as usize);
            if !jumped {
                return_offset = offset + 2;
                jumped = true;
            }
            offset = ptr;
            continue;
        }
        let label_len = len as usize;
        offset += 1;
        if offset + label_len > packet.len() {
            return Err(DnsError::Malformed("truncated DNS label".into()));
        }
        let label = std::str::from_utf8(&packet[offset..offset + label_len])
            .map_err(|_| DnsError::Malformed("non-UTF8 DNS label".into()))?;
        labels.push(label.to_ascii_lowercase());
        offset += label_len;
    }

    Ok((labels.join("."), return_offset))
}

/// Builds a DNS response packet answering the original question with an `A` or `AAAA` IP.
pub fn build_fake_ip_response(query: &[u8], q: &DnsQuestion, ip: IpAddr, ttl: u32) -> Vec<u8> {
    let mut resp = Vec::with_capacity(q.end_offset + 32);
    // Copy TXID
    resp.extend_from_slice(&query[0..2]);
    // Flags: QR=1, preserve RD (bit 8), set RA=1, RCODE=0
    let req_flags = u16::from_be_bytes([query[2], query[3]]);
    let resp_flags = 0x8080u16 | (req_flags & 0x0100);
    resp.extend_from_slice(&resp_flags.to_be_bytes());
    // QDCOUNT=1, ANCOUNT=1, NSCOUNT=0, ARCOUNT=0
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    // Echo original question verbatim
    resp.extend_from_slice(&query[12..q.end_offset]);

    // Answer RR using pointer to question name at offset 12 (0xC00C)
    resp.extend_from_slice(&[0xC0, 0x0C]);
    match ip {
        IpAddr::V4(v4) => {
            resp.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
            resp.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
            resp.extend_from_slice(&ttl.to_be_bytes());
            resp.extend_from_slice(&4u16.to_be_bytes());
            resp.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            resp.extend_from_slice(&DNS_TYPE_AAAA.to_be_bytes());
            resp.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
            resp.extend_from_slice(&ttl.to_be_bytes());
            resp.extend_from_slice(&16u16.to_be_bytes());
            resp.extend_from_slice(&v6.octets());
        }
    }
    resp
}

/// Builds a NODATA (NOERROR, 0 answers) response, e.g. for non-A/AAAA queries in Fake-IP mode.
pub fn build_empty_response(query: &[u8], q: &DnsQuestion, rcode: u16) -> Vec<u8> {
    let mut resp = Vec::with_capacity(q.end_offset);
    resp.extend_from_slice(&query[0..2]);
    let req_flags = u16::from_be_bytes([query[2], query[3]]);
    let resp_flags = 0x8080u16 | (req_flags & 0x0100) | (rcode & 0x000F);
    resp.extend_from_slice(&resp_flags.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&query[12..q.end_offset]);
    resp
}

/// Extracts `(domain, ip)` pairs from `A` and `AAAA` answer records in a DNS response.
pub fn extract_answer_ips(response: &[u8]) -> Vec<(String, IpAddr)> {
    let mut out = Vec::new();
    let Ok((_, _, q)) = parse_dns_question(response) else {
        return out;
    };
    let ancount = u16::from_be_bytes([response[6], response[7]]);
    let mut pos = q.end_offset;

    for _ in 0..ancount {
        let Ok((_name, next)) = read_dns_name(response, pos) else {
            break;
        };
        if next + 10 > response.len() {
            break;
        }
        let rtype = u16::from_be_bytes([response[next], response[next + 1]]);
        let rdlen = u16::from_be_bytes([response[next + 8], response[next + 9]]) as usize;
        let rdata_start = next + 10;
        if rdata_start + rdlen > response.len() {
            break;
        }
        let rdata = &response[rdata_start..rdata_start + rdlen];
        match (rtype, rdlen) {
            (DNS_TYPE_A, 4) => {
                let ip = Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]);
                out.push((q.qname.clone(), IpAddr::V4(ip)));
            }
            (DNS_TYPE_AAAA, 16) => {
                let mut bytes = [0u8; 16];
                bytes.copy_from_slice(rdata);
                out.push((q.qname.clone(), IpAddr::V6(Ipv6Addr::from(bytes))));
            }
            _ => {}
        }
        pos = rdata_start + rdlen;
    }
    out
}

/// Bi-directional LRU Fake-IP allocator for both IPv4 (`198.18.0.0/15`) and IPv6.
struct FakeIpState {
    v4_base: u32,
    v4_size: u32,
    v4_cursor: u32,
    v6_base: u128,
    v6_size: u128,
    v6_cursor: u128,
    domain_to_v4: LruCache<String, Ipv4Addr>,
    v4_to_domain: LruCache<Ipv4Addr, String>,
    domain_to_v6: LruCache<String, Ipv6Addr>,
    v6_to_domain: LruCache<Ipv6Addr, String>,
}

impl FakeIpState {
    fn new(v4_net: Ipv4Net, v6_net: Ipv6Net, capacity: usize) -> Self {
        let cap = NonZeroUsize::new(capacity.max(256)).unwrap();
        let v4_host_bits = 32u32.saturating_sub(v4_net.prefix_len() as u32);
        let v4_size = if v4_host_bits >= 31 {
            u32::MAX / 2
        } else {
            (1u32 << v4_host_bits).saturating_sub(2).max(1)
        };
        let v6_host_bits = 128u32.saturating_sub(v6_net.prefix_len() as u32);
        let v6_size = if v6_host_bits >= 32 {
            1u128 << 30
        } else {
            (1u128 << v6_host_bits).saturating_sub(2).max(1)
        };

        Self {
            v4_base: u32::from(v4_net.network()),
            v4_size,
            v4_cursor: 1,
            v6_base: u128::from(v6_net.network()),
            v6_size,
            v6_cursor: 1,
            domain_to_v4: LruCache::new(cap),
            v4_to_domain: LruCache::new(cap),
            domain_to_v6: LruCache::new(cap),
            v6_to_domain: LruCache::new(cap),
        }
    }

    fn alloc_v4(&mut self, domain: &str) -> Ipv4Addr {
        let key = domain.to_ascii_lowercase();
        if let Some(&ip) = self.domain_to_v4.get(&key) {
            self.v4_to_domain.promote(&ip);
            return ip;
        }
        let offset = self.v4_cursor;
        self.v4_cursor = (self.v4_cursor % self.v4_size) + 1;
        let ip = Ipv4Addr::from(self.v4_base.wrapping_add(offset));
        if let Some(old_domain) = self.v4_to_domain.put(ip, key.clone()) {
            self.domain_to_v4.pop(&old_domain);
        }
        self.domain_to_v4.put(key, ip);
        ip
    }

    fn alloc_v6(&mut self, domain: &str) -> Ipv6Addr {
        let key = domain.to_ascii_lowercase();
        if let Some(&ip) = self.domain_to_v6.get(&key) {
            self.v6_to_domain.promote(&ip);
            return ip;
        }
        let offset = self.v6_cursor;
        self.v6_cursor = (self.v6_cursor % self.v6_size) + 1;
        let ip = Ipv6Addr::from(self.v6_base.wrapping_add(offset));
        if let Some(old_domain) = self.v6_to_domain.put(ip, key.clone()) {
            self.domain_to_v6.pop(&old_domain);
        }
        self.domain_to_v6.put(key, ip);
        ip
    }

    fn lookup_domain(&mut self, ip: IpAddr) -> Option<String> {
        match ip {
            IpAddr::V4(v4) => self.v4_to_domain.get(&v4).cloned(),
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    self.v4_to_domain.get(&v4).cloned()
                } else {
                    self.v6_to_domain.get(&v6).cloned()
                }
            }
        }
    }

    fn entries(&self) -> Vec<FakeIpEntry> {
        let mut out = Vec::with_capacity(self.v4_to_domain.len() + self.v6_to_domain.len());
        for (&ip, domain) in self.v4_to_domain.iter() {
            out.push(FakeIpEntry {
                domain: domain.clone(),
                ip: IpAddr::V4(ip),
            });
        }
        for (&ip, domain) in self.v6_to_domain.iter() {
            out.push(FakeIpEntry {
                domain: domain.clone(),
                ip: IpAddr::V6(ip),
            });
        }
        out
    }
}

/// Built-in DNS engine supporting Fake-IP proxy resolution, local resolution
/// with IP->Domain reverse caching, exclusion lists, and automatic mode detection.
pub struct DnsEngine {
    config: DnsConfig,
    leak_prevention: AtomicBool,
    v4_net: Ipv4Net,
    v6_net: Ipv6Net,
    exclusions: Vec<GlobMatcher>,
    upstreams: Vec<SocketAddr>,
    fake_ip: Mutex<FakeIpState>,
    /// Reverse cache populated from real local DNS responses (`ip -> (domain, inserted_at)`).
    local_ip_cache: Mutex<LruCache<IpAddr, (String, Instant)>>,
    /// Tracks whether local upstream DNS is currently reachable (used in `DnsMode::Auto`).
    local_dns_available: AtomicBool,
    /// Consecutive upstream DNS timeouts before flipping `local_dns_available` to `false`.
    consecutive_upstream_failures: AtomicU32,
}

impl DnsEngine {
    pub fn new(config: DnsConfig) -> Result<Self, DnsError> {
        Self::new_with_options(config, false)
    }

    pub fn new_with_options(
        config: DnsConfig,
        leak_prevention: bool,
    ) -> Result<Self, DnsError> {
        let v4_net: Ipv4Net = config
            .fake_ip_v4_cidr
            .parse()
            .map_err(|_| DnsError::InvalidConfig(config.fake_ip_v4_cidr.clone()))?;
        let v6_net: Ipv6Net = config
            .fake_ip_v6_cidr
            .parse()
            .map_err(|_| DnsError::InvalidConfig(config.fake_ip_v6_cidr.clone()))?;

        let mut exclusions = Vec::with_capacity(config.exclusion_list.len());
        for pat in &config.exclusion_list {
            let trimmed = pat.trim().trim_end_matches('.');
            if trimmed.is_empty() {
                continue;
            }
            let matcher = GlobBuilder::new(trimmed)
                .case_insensitive(true)
                .build()
                .map_err(|e| DnsError::InvalidConfig(format!("invalid exclusion '{pat}': {e}")))?
                .compile_matcher();
            exclusions.push(matcher);
        }

        let mut upstreams = Vec::new();
        for s in &config.upstream_servers {
            if let Ok(addr) = s.parse::<SocketAddr>() {
                upstreams.push(addr);
            } else if let Ok(ip) = s.parse::<IpAddr>() {
                upstreams.push(SocketAddr::new(ip, 53));
            }
        }
        if upstreams.is_empty() {
            upstreams.push("1.1.1.1:53".parse().unwrap());
        }

        Ok(Self {
            config,
            leak_prevention: AtomicBool::new(leak_prevention),
            v4_net,
            v6_net,
            exclusions,
            upstreams,
            fake_ip: Mutex::new(FakeIpState::new(v4_net, v6_net, 32768)),
            local_ip_cache: Mutex::new(LruCache::new(NonZeroUsize::new(16384).unwrap())),
            local_dns_available: AtomicBool::new(true),
            consecutive_upstream_failures: AtomicU32::new(0),
        })
    }

    pub fn set_leak_prevention(&self, enabled: bool) {
        self.leak_prevention.store(enabled, Ordering::Relaxed);
    }

    pub fn mode(&self) -> DnsMode {
        self.config.mode
    }

    /// Returns the effective resolution strategy currently active (resolving `Auto`
    /// and enforcing Fake-IP when `leak_prevention` is active).
    pub fn effective_proxy_dns(&self) -> bool {
        if self.leak_prevention.load(Ordering::Relaxed) {
            return true;
        }
        match self.config.mode {
            DnsMode::Proxy => true,
            DnsMode::Local => false,
            DnsMode::Auto => !self.local_dns_available.load(Ordering::Relaxed),
        }
    }

    pub fn is_excluded(&self, domain: &str) -> bool {
        let d = domain.trim().trim_end_matches('.');
        if d.is_empty() {
            return true;
        }
        if self.config.exclude_simple_hostnames && !d.contains('.') {
            return true;
        }
        self.exclusions.iter().any(|m| m.is_match(d))
    }

    /// Checks whether `ip` belongs to the configured Fake-IP pool.
    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.v4_net.contains(&v4),
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    self.v4_net.contains(&v4)
                } else {
                    self.v6_net.contains(&v6)
                }
            }
        }
    }

    /// Reverse-resolves a Fake-IP or recently resolved local DNS IP back to its domain name.
    /// Returns `(domain, is_fake_ip)`.
    pub fn resolve_ip_to_domain(&self, ip: IpAddr) -> Option<(String, bool)> {
        if self.is_fake_ip(ip) {
            let mut state = self.fake_ip.lock().expect("fake_ip lock poisoned");
            return state.lookup_domain(ip).map(|d| (d, true));
        }

        let mut cache = self.local_ip_cache.lock().expect("local_ip_cache poisoned");
        if let Some((domain, ts)) = cache.get(&ip)
            && ts.elapsed() < Duration::from_secs(600)
        {
            return Some((domain.clone(), false));
        }
        None
    }

    pub fn list_fake_ip_entries(&self) -> Vec<FakeIpEntry> {
        let state = self.fake_ip.lock().expect("fake_ip lock poisoned");
        state.entries()
    }

    /// Handles a raw DNS query payload and produces the DNS response bytes.
    pub async fn handle_query(&self, query: &[u8]) -> Result<Vec<u8>, DnsError> {
        self.handle_query_with_options(query, false).await
    }

    /// Handles a raw DNS query payload, optionally bypassing Fake-IP (`force_local = true`)
    /// to break infinite DNS resolution loops.
    pub async fn handle_query_with_options(
        &self,
        query: &[u8],
        force_local: bool,
    ) -> Result<Vec<u8>, DnsError> {
        let (_txid, _flags, q) = parse_dns_question(query)?;
        let use_fake_ip = !force_local && self.effective_proxy_dns() && !self.is_excluded(&q.qname);

        if use_fake_ip {
            let ttl = self.config.fake_ip_ttl_secs;
            return match q.qtype {
                DNS_TYPE_A => {
                    let ip = {
                        let mut state = self.fake_ip.lock().expect("fake_ip lock poisoned");
                        state.alloc_v4(&q.qname)
                    };
                    debug!(domain = %q.qname, fake_ip = %ip, "DNS Fake-IP A reply");
                    Ok(build_fake_ip_response(query, &q, IpAddr::V4(ip), ttl))
                }
                DNS_TYPE_AAAA => {
                    let ip = {
                        let mut state = self.fake_ip.lock().expect("fake_ip lock poisoned");
                        state.alloc_v6(&q.qname)
                    };
                    debug!(domain = %q.qname, fake_ip = %ip, "DNS Fake-IP AAAA reply");
                    Ok(build_fake_ip_response(query, &q, IpAddr::V6(ip), ttl))
                }
                _ => Ok(build_empty_response(query, &q, 0)),
            };
        }

        // Local upstream forwarding
        match self.forward_to_upstream(query).await {
            Ok(resp) => {
                self.consecutive_upstream_failures
                    .store(0, Ordering::Relaxed);
                if self.config.mode == DnsMode::Auto
                    && !self.local_dns_available.swap(true, Ordering::Relaxed)
                {
                    info!("(Auto DNS) Local DNS service is available again");
                }
                let answers = extract_answer_ips(&resp);
                if !answers.is_empty() {
                    let now = Instant::now();
                    let mut cache = self.local_ip_cache.lock().expect("local_ip_cache poisoned");
                    for (domain, ip) in answers {
                        cache.put(ip, (domain, now));
                    }
                }
                Ok(resp)
            }
            Err(err) => {
                if force_local {
                    // Do not fall back to Fake-IP when breaking a DNS loop or resolving Direct-only traffic.
                    return Ok(build_empty_response(query, &q, 2));
                }
                // In Auto mode, fall back to Fake-IP for this query, but require consecutive
                // upstream failures before flipping global `local_dns_available` to false so a
                // single transient packet loss does not force unrelated apps into Fake-IP mode.
                if self.config.mode == DnsMode::Auto && !self.is_excluded(&q.qname) {
                    const AUTO_FAILOVER_THRESHOLD: u32 = 3;
                    let failures = self
                        .consecutive_upstream_failures
                        .fetch_add(1, Ordering::Relaxed)
                        .saturating_add(1);
                    if failures >= AUTO_FAILOVER_THRESHOLD
                        && self.local_dns_available.swap(false, Ordering::Relaxed)
                    {
                        warn!(
                            "(Auto DNS) Local DNS service unavailable ({err}); switching to proxy Fake-IP resolution"
                        );
                    }
                    let ttl = self.config.fake_ip_ttl_secs;
                    match q.qtype {
                        DNS_TYPE_A => {
                            let ip = self.fake_ip.lock().unwrap().alloc_v4(&q.qname);
                            return Ok(build_fake_ip_response(query, &q, IpAddr::V4(ip), ttl));
                        }
                        DNS_TYPE_AAAA => {
                            let ip = self.fake_ip.lock().unwrap().alloc_v6(&q.qname);
                            return Ok(build_fake_ip_response(query, &q, IpAddr::V6(ip), ttl));
                        }
                        _ => return Ok(build_empty_response(query, &q, 0)),
                    }
                }
                Err(err)
            }
        }
    }

    async fn forward_to_upstream(&self, query: &[u8]) -> Result<Vec<u8>, DnsError> {
        let mut buf = vec![0u8; 4096];
        for &upstream in &self.upstreams {
            let bind_addr: SocketAddr = match upstream {
                SocketAddr::V4(_) => ([0, 0, 0, 0], 0).into(),
                SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
            };
            let Ok(sock) = bind_udp_with_mark(bind_addr, Some(PROXIFIER_SO_MARK)) else {
                continue;
            };
            if sock.send_to(query, upstream).await.is_err() {
                continue;
            }
            if let Ok(Ok((n, _))) = timeout(Duration::from_secs(3), sock.recv_from(&mut buf)).await
            {
                buf.truncate(n);
                return Ok(buf);
            }
        }
        Err(DnsError::UpstreamFailed)
    }

    /// Spawns periodic local DNS availability checks when running in `DnsMode::Auto`.
    pub fn spawn_auto_mode_probe(self: Arc<Self>) {
        if self.config.mode != DnsMode::Auto || self.config.auto_check_interval_secs == 0 {
            return;
        }
        let interval = Duration::from_secs(self.config.auto_check_interval_secs);
        tokio::spawn(async move {
            // Standard query for "." NS record (minimal probe)
            let probe: [u8; 17] = [
                0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x02, 0x00, 0x01,
            ];
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let ok = self.forward_to_upstream(&probe).await.is_ok();
                let prev = self.local_dns_available.swap(ok, Ordering::Relaxed);
                if prev != ok {
                    if ok {
                        info!("(Auto DNS) Local DNS service became available");
                    } else {
                        warn!(
                            "(Auto DNS) Local DNS service unavailable; using proxy Fake-IP mode"
                        );
                    }
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UdpSocket;

    fn build_query(txid: u16, domain: &str, qtype: u16) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&txid.to_be_bytes());
        pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        pkt.extend_from_slice(&[0u8; 6]);
        for label in domain.split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        pkt
    }

    #[tokio::test]
    async fn fake_ip_allocates_and_reverse_resolves() {
        let cfg = DnsConfig {
            mode: DnsMode::Proxy,
            ..Default::default()
        };
        let engine = DnsEngine::new(cfg).unwrap();

        let q = build_query(0xBEEF, "api.github.com", DNS_TYPE_A);
        let resp = engine.handle_query(&q).await.unwrap();
        let ips = extract_answer_ips(&resp);
        assert_eq!(ips.len(), 1);
        let (dom, ip) = &ips[0];
        assert_eq!(dom, "api.github.com");
        assert!(engine.is_fake_ip(*ip));

        // Same domain returns identical Fake-IP
        let resp2 = engine.handle_query(&q).await.unwrap();
        assert_eq!(extract_answer_ips(&resp2)[0].1, *ip);

        // Reverse lookup succeeds
        let (rev, is_fake) = engine.resolve_ip_to_domain(*ip).unwrap();
        assert_eq!(rev, "api.github.com");
        assert!(is_fake);
    }

    #[tokio::test]
    async fn exclusion_list_forwards_to_upstream_and_caches_ip() {
        let mock_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_dns.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, peer) = mock_dns.recv_from(&mut buf).await.unwrap();
            let (_, _, q) = parse_dns_question(&buf[..n]).unwrap();
            let resp =
                build_fake_ip_response(&buf[..n], &q, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 60);
            mock_dns.send_to(&resp, peer).await.unwrap();
        });

        let cfg = DnsConfig {
            mode: DnsMode::Proxy,
            upstream_servers: vec![mock_addr.to_string()],
            exclusion_list: vec!["*.local".into()],
            ..Default::default()
        };
        let engine = DnsEngine::new(cfg).unwrap();
        assert!(engine.is_excluded("printer.local"));
        assert!(engine.is_excluded("my-nas"));
        assert!(!engine.is_excluded("github.com"));

        let q = build_query(0x1234, "printer.local", DNS_TYPE_A);
        let resp = engine.handle_query(&q).await.unwrap();
        let ips = extract_answer_ips(&resp);
        assert_eq!(ips[0].1, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)));

        // Local DNS response is also reverse-cached (with is_fake = false)
        let (rev, is_fake) = engine
            .resolve_ip_to_domain(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)))
            .unwrap();
        assert_eq!(rev, "printer.local");
        assert!(!is_fake);

        server.await.unwrap();
    }
}
