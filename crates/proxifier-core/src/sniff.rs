use std::time::Duration;

use tokio::net::TcpStream;
use tokio::time::timeout;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniffedProtocol {
    TlsSni,
    HttpHost,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniffResult {
    pub protocol: SniffedProtocol,
    pub hostname: String,
}

/// Non-destructively peeks up to 2 KiB from an accepted TCP stream to extract
/// either a TLS ClientHello SNI or an HTTP/1.x `Host` header.
pub async fn peek_stream_hostname(
    stream: &TcpStream,
    peek_timeout: Duration,
    sniff_tls: bool,
    sniff_http: bool,
) -> Option<SniffResult> {
    if !sniff_tls && !sniff_http {
        return None;
    }
    let mut buf = [0u8; 2048];
    let n = timeout(peek_timeout, stream.peek(&mut buf))
        .await
        .ok()?
        .ok()?;
    if n == 0 {
        return None;
    }
    sniff_hostname(&buf[..n], sniff_tls, sniff_http)
}

/// Inspects an initial TCP payload buffer for TLS SNI or HTTP Host headers.
pub fn sniff_hostname(buf: &[u8], sniff_tls: bool, sniff_http: bool) -> Option<SniffResult> {
    if sniff_tls
        && let Some(host) = sniff_tls_sni(buf)
    {
        return Some(SniffResult {
            protocol: SniffedProtocol::TlsSni,
            hostname: host,
        });
    }
    if sniff_http
        && let Some(host) = sniff_http_host(buf)
    {
        return Some(SniffResult {
            protocol: SniffedProtocol::HttpHost,
            hostname: host,
        });
    }
    None
}

/// Parses a TLS ClientHello record (TLS 1.0 - 1.3) and extracts the SNI `host_name`.
pub fn sniff_tls_sni(data: &[u8]) -> Option<String> {
    // TLS Record Header: ContentType(1)=0x16, Version(2)=0x03xx, Length(2)
    if data.len() < 5 || data[0] != 0x16 || data[1] != 0x03 {
        return None;
    }
    let record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let record_end = (5 + record_len).min(data.len());
    let payload = &data[5..record_end];

    // Handshake Header: HandshakeType(1)=0x01 (ClientHello), Length(3)
    if payload.len() < 4 || payload[0] != 0x01 {
        return None;
    }
    let mut pos = 4;

    // ClientVersion(2) + Random(32)
    if pos + 34 > payload.len() {
        return None;
    }
    pos += 34;

    // SessionID: len(1) + bytes
    if pos + 1 > payload.len() {
        return None;
    }
    let session_id_len = payload[pos] as usize;
    pos += 1 + session_id_len;

    // CipherSuites: len(2) + bytes
    if pos + 2 > payload.len() {
        return None;
    }
    let cipher_suites_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2 + cipher_suites_len;

    // CompressionMethods: len(1) + bytes
    if pos + 1 > payload.len() {
        return None;
    }
    let comp_len = payload[pos] as usize;
    pos += 1 + comp_len;

    // Extensions: total_len(2) + extensions...
    if pos + 2 > payload.len() {
        return None;
    }
    let ext_total_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total_len).min(payload.len());

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let ext_len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        // Extension 0x0000 = server_name (RFC 6066)
        if ext_type == 0x0000 {
            let ext = &payload[pos..pos + ext_len];
            if ext.len() < 2 {
                return None;
            }
            let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
            let mut epos = 2;
            let list_end = (2 + list_len).min(ext.len());
            while epos + 3 <= list_end {
                let name_type = ext[epos];
                let name_len = u16::from_be_bytes([ext[epos + 1], ext[epos + 2]]) as usize;
                epos += 3;
                if epos + name_len > list_end {
                    break;
                }
                if name_type == 0x00 {
                    let s = std::str::from_utf8(&ext[epos..epos + name_len]).ok()?;
                    let trimmed = s.trim().trim_end_matches('.');
                    if !trimmed.is_empty() {
                        return Some(trimmed.to_ascii_lowercase());
                    }
                }
                epos += name_len;
            }
        }
        pos += ext_len;
    }

    None
}

/// Extracts the `Host` header hostname from a plain HTTP/1.x request.
pub fn sniff_http_host(data: &[u8]) -> Option<String> {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"HEAD ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
    ];
    if !METHODS.iter().any(|m| data.starts_with(m)) {
        return None;
    }

    let text = std::str::from_utf8(data).ok()?;
    for line in text.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("host")
        {
            let host = strip_host_port(value.trim());
            if !host.is_empty() {
                return Some(host.to_ascii_lowercase());
            }
        }
    }
    None
}

fn strip_host_port(raw: &str) -> &str {
    // Handle IPv6 bracket notation `[::1]:8080`
    if let Some(rest) = raw.strip_prefix('[') {
        return rest.split(']').next().unwrap_or("");
    }
    raw.split(':').next().unwrap_or("").trim_end_matches('.')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_tls_client_hello(sni: &str) -> Vec<u8> {
        let sni_bytes = sni.as_bytes();
        // server_name extension payload
        let mut sni_ext = Vec::new();
        let list_len = (1 + 2 + sni_bytes.len()) as u16;
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00); // host_name
        sni_ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni_bytes);

        let mut extensions = Vec::new();
        // Dummy extension before SNI (e.g. supported_versions)
        extensions.extend_from_slice(&0x002bu16.to_be_bytes());
        extensions.extend_from_slice(&2u16.to_be_bytes());
        extensions.extend_from_slice(&[0x03, 0x04]);
        // SNI extension (0x0000)
        extensions.extend_from_slice(&0x0000u16.to_be_bytes());
        extensions.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni_ext);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        body.extend_from_slice(&[0xAA; 32]); // Random
        body.push(0x00); // Session ID len
        body.extend_from_slice(&2u16.to_be_bytes()); // Cipher suites len
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(0x01); // Compression len
        body.push(0x00); // Null compression
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut handshake = Vec::new();
        handshake.push(0x01); // ClientHello
        let hs_len = body.len();
        handshake.push(((hs_len >> 16) & 0xff) as u8);
        handshake.push(((hs_len >> 8) & 0xff) as u8);
        handshake.push((hs_len & 0xff) as u8);
        handshake.extend_from_slice(&body);

        let mut record = Vec::new();
        record.push(0x16); // Handshake record
        record.extend_from_slice(&[0x03, 0x01]);
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn sniffs_tls_sni_from_client_hello() {
        let packet = build_tls_client_hello("api.github.com");
        let res = sniff_hostname(&packet, true, true).expect("should extract SNI");
        assert_eq!(res.protocol, SniffedProtocol::TlsSni);
        assert_eq!(res.hostname, "api.github.com");
    }

    #[test]
    fn sniffs_http_host_header() {
        let req = b"GET /index.html HTTP/1.1\r\nUser-Agent: curl\r\nHost: Docs.Example.COM:8080\r\n\r\n";
        let res = sniff_hostname(req, true, true).expect("should extract HTTP host");
        assert_eq!(res.protocol, SniffedProtocol::HttpHost);
        assert_eq!(res.hostname, "docs.example.com");
    }

    #[test]
    fn ignores_non_tls_non_http_payload() {
        assert_eq!(sniff_hostname(b"SSH-2.0-OpenSSH_9.6\r\n", true, true), None);
    }
}
