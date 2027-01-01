//! Encrypted & modern DNS transport probes (DoT, DoH, DoQ/DoH3, DNSCrypt v2, ODoH).

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nf_core::{CoreError, CoreResult};
use nf_probes::tls_util::build_tls_config;
use rand::Rng;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use crate::codec::{build_query, parse_response, DnsResponse, CLASS_IN, QTYPE_TXT};

const DNSCRYPT_CERT_MAGIC: &[u8; 4] = b"DNSC";
const MAX_DNS_TCP_MSG: usize = 65535;
const USER_AGENT: &str = concat!("ProbeForge/", env!("CARGO_PKG_VERSION"));

/// Builds a valid RFC 9000 QUIC v1 Initial datagram padded to 1200 bytes for DoQ/DoH3 probing.
pub fn build_quic_initial_packet() -> Vec<u8> {
    let mut pkt = vec![0u8; 1200];
    let mut rng = rand::thread_rng();
    pkt[0] = 0xc3; // Long header, fixed bit, Initial packet
    pkt[1..5].copy_from_slice(&[0x00, 0x00, 0x00, 0x01]); // QUIC v1
    pkt[5] = 0x08;
    rng.fill(&mut pkt[6..14]);
    pkt[14] = 0x08;
    rng.fill(&mut pkt[15..23]);
    pkt[23] = 0x00;
    pkt[24] = 0x40;
    pkt[25] = 0x20;
    rng.fill(&mut pkt[26..1200]);
    pkt
}

/// Normalizes a DoH endpoint URL targeting `host` (IP or SNI domain), `port`, and `path`.
pub fn build_doh_url(host: &str, port: u16, path: &str) -> String {
    let clean_path = {
        let p = path.trim();
        if p.is_empty() {
            "/dns-query".to_string()
        } else if p.starts_with('/') {
            p.to_string()
        } else {
            format!("/{p}")
        }
    };
    let authority_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == 443 {
        format!("https://{authority_host}{clean_path}")
    } else {
        format!("https://{authority_host}:{port}{clean_path}")
    }
}

/// Returns `true` when raw TXT answer RDATA begins with the DNSCrypt v2 `DNSC` certificate magic.
pub fn has_dnscrypt_magic(resp: &DnsResponse) -> bool {
    for ans in &resp.answers {
        if ans.rtype != QTYPE_TXT || ans.rdata.len() < 5 {
            continue;
        }
        // Skip first TXT string length byte.
        let txt_len = ans.rdata[0] as usize;
        if txt_len >= 4 && ans.rdata.len() >= 5 && &ans.rdata[1..5] == DNSCRYPT_CERT_MAGIC {
            return true;
        }
    }
    false
}

/// Sends a DNS-over-TLS (RFC 7858) framed query directly to `ip:port` using cached rustls config.
#[allow(clippy::too_many_arguments)]
pub async fn dot_query(
    ip: IpAddr,
    port: u16,
    sni_override: &str,
    allow_insecure: bool,
    domain: &str,
    qtype: u16,
    edns: Option<u16>,
    timeout: Duration,
    cancel: &CancellationToken,
) -> CoreResult<Option<(DnsResponse, f64)>> {
    let addr = SocketAddr::new(ip, port);
    let sni_str = if sni_override.trim().is_empty() {
        ip.to_string()
    } else {
        sni_override.trim().to_string()
    };
    let Ok(server_name) = ServerName::try_from(sni_str) else {
        return Ok(None);
    };
    let tls_cfg = build_tls_config(&["dot"], allow_insecure)?;

    let txid: u16 = rand::thread_rng().gen();
    let payload = build_query(txid, domain, qtype, CLASS_IN, edns);
    let Ok(len_u16) = u16::try_from(payload.len()) else {
        return Ok(None);
    };
    let mut frame = Vec::with_capacity(2 + payload.len());
    frame.extend_from_slice(&len_u16.to_be_bytes());
    frame.extend_from_slice(&payload);

    let started = Instant::now();
    let tcp = match tokio::select! {
        _ = cancel.cancelled() => return Err(CoreError::Cancelled),
        res = tokio::time::timeout(timeout, TcpStream::connect(addr)) => res,
    } {
        Ok(Ok(s)) => s,
        _ => return Ok(None),
    };
    let _ = tcp.set_nodelay(true);

    let mut tls = match tokio::select! {
        _ = cancel.cancelled() => return Err(CoreError::Cancelled),
        res = tokio::time::timeout(timeout, TlsConnector::from(tls_cfg).connect(server_name, tcp)) => res,
    } {
        Ok(Ok(s)) => s,
        _ => return Ok(None),
    };

    let write_res = tokio::select! {
        _ = cancel.cancelled() => return Err(CoreError::Cancelled),
        res = tokio::time::timeout(timeout, tls.write_all(&frame)) => res,
    };
    if !matches!(write_res, Ok(Ok(()))) {
        return Ok(None);
    }

    let mut len_buf = [0u8; 2];
    let read_len = tokio::select! {
        _ = cancel.cancelled() => return Err(CoreError::Cancelled),
        res = tokio::time::timeout(timeout, tls.read_exact(&mut len_buf)) => res,
    };
    if !matches!(read_len, Ok(Ok(_))) {
        return Ok(None);
    }
    let msg_len = u16::from_be_bytes(len_buf) as usize;
    if !(12..=MAX_DNS_TCP_MSG).contains(&msg_len) {
        return Ok(None);
    }
    let mut body = vec![0u8; msg_len];
    let read_body = tokio::select! {
        _ = cancel.cancelled() => return Err(CoreError::Cancelled),
        res = tokio::time::timeout(timeout, tls.read_exact(&mut body)) => res,
    };
    if !matches!(read_body, Ok(Ok(_))) {
        return Ok(None);
    }
    let _ = tls.shutdown().await;

    let resp = parse_response(&body).filter(|r| r.id == txid && r.is_response);
    Ok(resp.map(|r| (r, started.elapsed().as_secs_f64() * 1000.0)))
}

/// Sends a DNS-over-HTTPS (RFC 8484) query directly to `ip:port` via POST (with GET fallback).
#[allow(clippy::too_many_arguments)]
pub async fn doh_query(
    ip: IpAddr,
    port: u16,
    sni_override: &str,
    path: &str,
    allow_insecure: bool,
    domain: &str,
    qtype: u16,
    edns: Option<u16>,
    timeout: Duration,
    cancel: &CancellationToken,
) -> CoreResult<Option<(DnsResponse, f64)>> {
    let addr = SocketAddr::new(ip, port);
    let host = if sni_override.trim().is_empty() {
        ip.to_string()
    } else {
        sni_override.trim().to_string()
    };
    let url = build_doh_url(&host, port, path);

    let mut builder = reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .timeout(timeout)
        .danger_accept_invalid_certs(allow_insecure);
    if !sni_override.trim().is_empty() {
        builder = builder.resolve(host.as_str(), addr);
    }
    let Ok(client) = builder.build() else {
        return Ok(None);
    };

    // RFC 8484 recommends query ID 0 for cacheability over HTTPS.
    let wire = build_query(0, domain, qtype, CLASS_IN, edns);
    let started = Instant::now();
    let post_fut = client
        .post(&url)
        .header("Content-Type", "application/dns-message")
        .header("Accept", "application/dns-message")
        .body(wire.clone())
        .send();

    let resp = tokio::select! {
        _ = cancel.cancelled() => return Err(CoreError::Cancelled),
        res = post_fut => res,
    };

    let bytes = match resp {
        Ok(r) if r.status().is_success() => r.bytes().await.ok(),
        Ok(r) if r.status().as_u16() == 405 => {
            let b64 = URL_SAFE_NO_PAD.encode(&wire);
            let sep = if url.contains('?') { '&' } else { '?' };
            let get_url = format!("{url}{sep}dns={b64}");
            let get_res = tokio::select! {
                _ = cancel.cancelled() => return Err(CoreError::Cancelled),
                res = client
                    .get(&get_url)
                    .header("Accept", "application/dns-message")
                    .send() => res,
            };
            match get_res {
                Ok(gr) if gr.status().is_success() => gr.bytes().await.ok(),
                _ => None,
            }
        }
        _ => None,
    };

    let Some(body) = bytes else {
        return Ok(None);
    };
    let parsed = parse_response(&body).filter(|r| r.is_response);
    Ok(parsed.map(|r| (r, started.elapsed().as_secs_f64() * 1000.0)))
}

/// Probes DoQ (RFC 9250, UDP:853) or DoH3 (UDP:443) reachability via QUIC v1 Initial datagram.
pub async fn quic_dns_probe(
    ip: IpAddr,
    port: u16,
    timeout: Duration,
    cancel: &CancellationToken,
) -> CoreResult<Option<f64>> {
    let bind = if ip.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let Ok(sock) = UdpSocket::bind(bind).await else {
        return Ok(None);
    };
    if sock.connect(SocketAddr::new(ip, port)).await.is_err() {
        return Ok(None);
    }
    let pkt = build_quic_initial_packet();
    let mut buf = [0u8; 2048];
    let started = Instant::now();
    if sock.send(&pkt).await.is_err() {
        return Ok(None);
    }
    let recv = tokio::select! {
        _ = cancel.cancelled() => return Err(CoreError::Cancelled),
        res = tokio::time::timeout(timeout, sock.recv(&mut buf)) => res,
    };
    if let Ok(Ok(n)) = recv {
        if n > 0 && (buf[0] & 0x80) != 0 {
            return Ok(Some(started.elapsed().as_secs_f64() * 1000.0));
        }
    }
    Ok(None)
}

/// Probes DNSCrypt v2 certificate availability (`TXT 2.dnscrypt-cert.<provider>`).
pub async fn dnscrypt_probe(
    ip: IpAddr,
    port: u16,
    provider_name: &str,
    timeout: Duration,
    cancel: &CancellationToken,
) -> CoreResult<Option<f64>> {
    let bind = if ip.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let Ok(sock) = UdpSocket::bind(bind).await else {
        return Ok(None);
    };
    if sock.connect(SocketAddr::new(ip, port)).await.is_err() {
        return Ok(None);
    }
    let name = if provider_name.trim().is_empty() {
        "2.dnscrypt-cert."
    } else {
        provider_name.trim()
    };
    let txid: u16 = rand::thread_rng().gen();
    let pkt = build_query(txid, name, QTYPE_TXT, CLASS_IN, Some(1232));
    let mut buf = [0u8; 2048];
    let started = Instant::now();
    if sock.send(&pkt).await.is_err() {
        return Ok(None);
    }
    let recv = tokio::select! {
        _ = cancel.cancelled() => return Err(CoreError::Cancelled),
        res = tokio::time::timeout(timeout, sock.recv(&mut buf)) => res,
    };
    if let Ok(Ok(n)) = recv {
        if let Some(resp) = parse_response(&buf[..n]) {
            if resp.id == txid && resp.is_response && has_dnscrypt_magic(&resp) {
                return Ok(Some(started.elapsed().as_secs_f64() * 1000.0));
            }
        }
    }
    Ok(None)
}

/// Probes ODoH (Oblivious DoH, RFC 9230) target config endpoint `/.well-known/odohconfigs`.
pub async fn odoh_probe(
    ip: IpAddr,
    port: u16,
    sni_override: &str,
    allow_insecure: bool,
    timeout: Duration,
    cancel: &CancellationToken,
) -> CoreResult<Option<f64>> {
    let addr = SocketAddr::new(ip, port);
    let host = if sni_override.trim().is_empty() {
        ip.to_string()
    } else {
        sni_override.trim().to_string()
    };
    let url = build_doh_url(&host, port, "/.well-known/odohconfigs");
    let mut builder = reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .timeout(timeout)
        .danger_accept_invalid_certs(allow_insecure);
    if !sni_override.trim().is_empty() {
        builder = builder.resolve(host.as_str(), addr);
    }
    let Ok(client) = builder.build() else {
        return Ok(None);
    };
    let started = Instant::now();
    let res = tokio::select! {
        _ = cancel.cancelled() => return Err(CoreError::Cancelled),
        r = client.get(&url).send() => r,
    };
    if let Ok(resp) = res {
        if resp.status().is_success() {
            if let Ok(bytes) = resp.bytes().await {
                if bytes.len() >= 4 {
                    return Ok(Some(started.elapsed().as_secs_f64() * 1000.0));
                }
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::DnsAnswer;

    #[test]
    fn builds_doh_url_for_v4_v6_and_custom_port() {
        assert_eq!(
            build_doh_url("cloudflare-dns.com", 443, "/dns-query"),
            "https://cloudflare-dns.com/dns-query"
        );
        assert_eq!(
            build_doh_url("2606:4700:4700::1111", 443, "dns-query"),
            "https://[2606:4700:4700::1111]/dns-query"
        );
        assert_eq!(
            build_doh_url("1.1.1.1", 8443, "/custom"),
            "https://1.1.1.1:8443/custom"
        );
    }

    #[test]
    fn detects_dnscrypt_cert_magic_in_txt_answer() {
        let mut resp = DnsResponse {
            id: 1,
            is_response: true,
            opcode: 0,
            aa: false,
            tc: false,
            rd: true,
            ra: true,
            rcode: 0,
            question_name: "2.dnscrypt-cert.".to_string(),
            ancount: 1,
            nscount: 0,
            arcount: 0,
            answers: vec![DnsAnswer {
                rtype: QTYPE_TXT,
                ttl: 60,
                rdata: vec![8, b'D', b'N', b'S', b'C', 0, 2, 0, 0],
            }],
            edns_udp_size: None,
        };
        assert!(has_dnscrypt_magic(&resp));
        resp.answers[0].rdata = vec![5, b'h', b'e', b'l', b'l', b'o'];
        assert!(!has_dnscrypt_magic(&resp));
    }

    #[test]
    fn quic_initial_packet_has_rfc9000_header_and_size() {
        let pkt = build_quic_initial_packet();
        assert_eq!(pkt.len(), 1200);
        assert_eq!(pkt[0] & 0x80, 0x80);
        assert_eq!(&pkt[1..5], &[0, 0, 0, 1]);
    }
}
