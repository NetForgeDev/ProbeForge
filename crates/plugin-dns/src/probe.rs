//! Pure-Rust UDP/TCP DNS resolver probing, 6-point SlipNet checks, and engine tagging.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use nf_core::{
    CoreError, CoreResult, EdgeMeta, ProbeMetrics, ProbeStage, ScanResult, TargetCandidate,
};
use rand::Rng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;

use crate::codec::{
    build_query, generate_random_qname, is_censorship_ip, mix_case_domain, parse_response,
    qtype_label, DnsResponse, CLASS_CH, CLASS_IN, QTYPE_A, QTYPE_AAAA, QTYPE_CNAME, QTYPE_MX,
    QTYPE_NS, QTYPE_NULL, QTYPE_TXT, RCODE_NOERROR, RCODE_NXDOMAIN,
};
use crate::models::{
    DnsSettings, DnsTransport, EDNS_SIZE_LADDER, QNAME_LENGTH_LADDER,
    TRANSPARENT_INTERCEPT_CANARIES,
};

const MAX_UDP_PACKET: usize = 4096;
const MATRIX_QTYPES: &[u16] = &[
    QTYPE_TXT,
    QTYPE_CNAME,
    QTYPE_A,
    QTYPE_AAAA,
    QTYPE_MX,
    QTYPE_NS,
    QTYPE_NULL,
];

/// Collected capability metrics for a single DNS resolver.
#[derive(Debug, Clone, Default)]
pub struct ResolverReport {
    pub rtt_ms: f64,
    pub jitter_ms: Option<f64>,
    pub drop_rate: Option<f64>,
    pub ns_ok: bool,
    pub txt_ok: bool,
    pub rnd_ok: bool,
    pub dpi_ok: bool,
    pub edns_max: u16,
    pub nxd_ok: bool,
    pub truncated: bool,
    pub tcp_ok: bool,
    pub case_0x20_ok: bool,
    pub poisoned: bool,
    pub hijacked: bool,
    pub max_qname: usize,
    pub records_ok: Vec<&'static str>,
    pub chaos_id: Option<String>,
}

impl ResolverReport {
    /// Returns the SlipNet-style `0..=6` pass count.
    pub fn checks_passed(&self) -> u8 {
        u8::from(self.ns_ok)
            + u8::from(self.txt_ok)
            + u8::from(self.rnd_ok)
            + u8::from(self.dpi_ok)
            + u8::from(self.edns_max >= 512)
            + u8::from(self.nxd_ok)
    }

    /// Formats compact diagnostic badges (e.g., `NS TXT RND DPI EDNS NXD`).
    pub fn flags_summary(&self) -> String {
        let mut out = Vec::with_capacity(6);
        if self.ns_ok {
            out.push("NS");
        }
        if self.txt_ok {
            out.push("TXT");
        }
        if self.rnd_ok {
            out.push("RND");
        }
        if self.dpi_ok {
            out.push("DPI");
        }
        if self.edns_max >= 512 {
            out.push("EDNS");
        }
        if self.nxd_ok {
            out.push("NXD");
        }
        if out.is_empty() {
            "—".to_string()
        } else {
            out.join(" ")
        }
    }
}

/// Computes normalized `0.0..=100.0` score reflecting real tunnel suitability.
pub fn score_resolver(r: &ResolverReport) -> f64 {
    if r.poisoned {
        return 0.0;
    }
    let check_ratio = f64::from(r.checks_passed()) / 6.0;
    let lat_score = 100.0 / (1.0 + r.rtt_ms.max(0.0) / 180.0);
    let qname_score = (r.max_qname.min(230) as f64 / 230.0) * 100.0;
    let edns_score = match r.edns_max {
        0 => 0.0,
        1..=511 => 25.0,
        512..=899 => 55.0,
        900..=1231 => 80.0,
        _ => 100.0,
    };
    let bonus = (if r.case_0x20_ok { 2.5 } else { 0.0 })
        + (if r.tcp_ok { 2.5 } else { 0.0 })
        + ((r.records_ok.len().min(5) as f64) * 0.5);
    let base =
        0.45 * (check_ratio * 100.0) + 0.25 * lat_score + 0.15 * qname_score + 0.10 * edns_score;
    let stability_penalty = r.drop_rate.unwrap_or(0.0).clamp(0.0, 1.0) * 35.0;
    let jitter_penalty = r.jitter_ms.unwrap_or(0.0).min(100.0) * 0.12;
    let raw = (base + bonus - stability_penalty - jitter_penalty).max(0.0);
    if r.hijacked {
        (raw * 0.35).clamp(0.0, 100.0)
    } else {
        raw.clamp(0.0, 100.0)
    }
}

/// Determines which DNS tunneling engines are compatible with this resolver.
pub fn compatible_engines(r: &ResolverReport) -> Vec<&'static str> {
    if r.poisoned || !r.rnd_ok {
        return Vec::new();
    }
    let has_alt = r
        .records_ok
        .iter()
        .any(|t| matches!(*t, "CNAME" | "A" | "AAAA" | "MX" | "NS"));
    let mut engines = Vec::new();
    if r.nxd_ok && (r.txt_ok || has_alt) {
        engines.push("MasterDns");
    }
    if r.nxd_ok && (r.txt_ok || r.records_ok.contains(&"AAAA")) {
        engines.push("Soar");
    }
    if r.nxd_ok && (r.txt_ok || has_alt) && r.max_qname >= 80 {
        engines.push("VayDNS");
    }
    if r.nxd_ok && r.txt_ok && r.max_qname >= 80 && r.edns_max >= 512 {
        engines.push("DNSTT");
        engines.push("NoizDNS");
    }
    if r.nxd_ok
        && r.txt_ok
        && r.edns_max >= 1232
        && !r.truncated
        && r.rtt_ms <= 350.0
        && r.drop_rate.unwrap_or(0.0) <= 0.05
    {
        engines.push("Slipstream");
    }
    engines
}

fn rand_txid() -> u16 {
    rand::thread_rng().gen()
}

async fn bind_udp_for(target: IpAddr) -> CoreResult<UdpSocket> {
    let bind = if target.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    UdpSocket::bind(bind)
        .await
        .map_err(|e| CoreError::Network(format!("udp bind failed: {e}")))
}

async fn udp_query(
    sock: &UdpSocket,
    domain: &str,
    qtype: u16,
    qclass: u16,
    edns: Option<u16>,
    timeout: Duration,
    cancel: &CancellationToken,
) -> CoreResult<Option<(DnsResponse, f64)>> {
    let txid = rand_txid();
    let pkt = build_query(txid, domain, qtype, qclass, edns);
    let mut buf = [0u8; MAX_UDP_PACKET];
    while sock.try_recv(&mut buf).is_ok() {}

    let started = Instant::now();
    if sock.send(&pkt).await.is_err() {
        return Ok(None);
    }
    let deadline = Instant::now() + timeout;
    loop {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            return Ok(None);
        }
        let recv = tokio::select! {
            _ = cancel.cancelled() => return Err(CoreError::Cancelled),
            res = tokio::time::timeout(remain, sock.recv(&mut buf)) => res,
        };
        match recv {
            Ok(Ok(n)) if n >= 12 => {
                if let Some(resp) = parse_response(&buf[..n]) {
                    if resp.id == txid && resp.is_response {
                        return Ok(Some((resp, started.elapsed().as_secs_f64() * 1000.0)));
                    }
                }
            }
            Ok(Ok(_)) => {}
            _ => return Ok(None),
        }
    }
}

async fn tcp_query(
    addr: SocketAddr,
    domain: &str,
    qtype: u16,
    edns: Option<u16>,
    timeout: Duration,
    cancel: &CancellationToken,
) -> CoreResult<Option<(DnsResponse, f64)>> {
    let txid = rand_txid();
    let payload = build_query(txid, domain, qtype, CLASS_IN, edns);
    let Ok(len_u16) = u16::try_from(payload.len()) else {
        return Ok(None);
    };
    let mut frame = Vec::with_capacity(2 + payload.len());
    frame.extend_from_slice(&len_u16.to_be_bytes());
    frame.extend_from_slice(&payload);

    let started = Instant::now();
    let mut stream = match tokio::select! {
        _ = cancel.cancelled() => return Err(CoreError::Cancelled),
        res = tokio::time::timeout(timeout, TcpStream::connect(addr)) => res,
    } {
        Ok(Ok(s)) => s,
        _ => return Ok(None),
    };
    let _ = stream.set_nodelay(true);

    let write_res = tokio::select! {
        _ = cancel.cancelled() => return Err(CoreError::Cancelled),
        res = tokio::time::timeout(timeout, stream.write_all(&frame)) => res,
    };
    if !matches!(write_res, Ok(Ok(()))) {
        return Ok(None);
    }

    let mut len_buf = [0u8; 2];
    let read_len = tokio::select! {
        _ = cancel.cancelled() => return Err(CoreError::Cancelled),
        res = tokio::time::timeout(timeout, stream.read_exact(&mut len_buf)) => res,
    };
    if !matches!(read_len, Ok(Ok(_))) {
        return Ok(None);
    }
    let msg_len = u16::from_be_bytes(len_buf) as usize;
    if msg_len < 12 {
        return Ok(None);
    }
    let mut body = vec![0u8; msg_len];
    let read_body = tokio::select! {
        _ = cancel.cancelled() => return Err(CoreError::Cancelled),
        res = tokio::time::timeout(timeout, stream.read_exact(&mut body)) => res,
    };
    if !matches!(read_body, Ok(Ok(_))) {
        return Ok(None);
    }

    let resp = parse_response(&body).filter(|r| r.id == txid && r.is_response);
    Ok(resp.map(|r| (r, started.elapsed().as_secs_f64() * 1000.0)))
}

/// Probes RFC 5737 TEST-NET control IPs to detect transparent ISP UDP:53 hijacking.
pub async fn detect_transparent_intercept(
    port: u16,
    test_domain: &str,
    timeout: Duration,
    cancel: &CancellationToken,
) -> CoreResult<bool> {
    for raw in TRANSPARENT_INTERCEPT_CANARIES {
        let Ok(ip) = raw.parse::<IpAddr>() else {
            continue;
        };
        let sock = bind_udp_for(ip).await?;
        if sock.connect(SocketAddr::new(ip, port)).await.is_err() {
            continue;
        }
        let canary_domain = generate_random_qname(test_domain, 36);
        if udp_query(
            &sock,
            &canary_domain,
            QTYPE_A,
            CLASS_IN,
            None,
            timeout,
            cancel,
        )
        .await?
        .is_some()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn is_usable_reply(resp: &DnsResponse) -> bool {
    matches!(resp.rcode, RCODE_NOERROR | RCODE_NXDOMAIN)
}

fn burst_stats(samples: &[f64]) -> (f64, Option<f64>) {
    if samples.is_empty() {
        return (0.0, None);
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let mid = sorted.len() / 2;
    let p50 = sorted[mid];
    if sorted.len() < 2 {
        return (p50, None);
    }
    let mut devs: Vec<f64> = sorted.iter().map(|v| (v - p50).abs()).collect();
    devs.sort_by(|a, b| a.total_cmp(b));
    (p50, Some(devs[devs.len() / 2]))
}

async fn send_query(
    sock: Option<&UdpSocket>,
    addr: SocketAddr,
    domain: &str,
    qtype: u16,
    edns: Option<u16>,
    timeout: Duration,
    cancel: &CancellationToken,
) -> CoreResult<Option<(DnsResponse, f64)>> {
    if let Some(s) = sock {
        udp_query(s, domain, qtype, CLASS_IN, edns, timeout, cancel).await
    } else {
        tcp_query(addr, domain, qtype, edns, timeout, cancel).await
    }
}

/// Runs Stage 1 + Stage 2 DNS resolver checks and returns a scored [`ScanResult`] if reachable.
pub async fn probe_resolver(
    ip: IpAddr,
    settings: &DnsSettings,
    cancel: &CancellationToken,
) -> CoreResult<Option<ScanResult>> {
    let port = settings.port.max(1);
    let addr = SocketAddr::new(ip, port);
    let timeout = Duration::from_millis(settings.timeout_ms.clamp(250, 15000));
    let base_domain = if settings.test_domain.trim().is_empty() {
        "cloudflare.com"
    } else {
        settings.test_domain.trim()
    };
    let effective_domain = if !settings.tunnel_domain.trim().is_empty() {
        settings.tunnel_domain.trim()
    } else {
        base_domain
    };

    let want_udp = matches!(
        settings.transport,
        DnsTransport::Udp | DnsTransport::UdpAndTcp
    );
    let want_tcp = matches!(
        settings.transport,
        DnsTransport::Tcp | DnsTransport::UdpAndTcp
    );

    let mut report = ResolverReport::default();
    let sock = if want_udp {
        let s = bind_udp_for(ip).await?;
        if s.connect(addr).await.is_err() {
            return Ok(None);
        }
        Some(s)
    } else {
        None
    };

    // Stage 1: Basic reachability + recursion + censorship IP detection.
    let base_reply = if let Some(ref s) = sock {
        udp_query(
            s,
            base_domain,
            QTYPE_A,
            CLASS_IN,
            Some(1232),
            timeout,
            cancel,
        )
        .await?
    } else {
        tcp_query(addr, base_domain, QTYPE_A, Some(1232), timeout, cancel).await?
    };
    let Some((first_resp, rtt_ms)) = base_reply else {
        return Ok(None);
    };
    report.rtt_ms = rtt_ms;
    report.truncated = first_resp.tc;
    if let Some(size) = first_resp.edns_udp_size {
        report.edns_max = report.edns_max.max(size);
    }
    if first_resp.answer_ips().into_iter().any(is_censorship_ip) {
        report.poisoned = true;
        return Ok(None);
    }

    // Non-existent random domain check (catches fake NOERROR / NXDOMAIN hijacking).
    let nxd_name = generate_random_qname("nonexistent.invalid", 42);
    let nxd_reply = if let Some(ref s) = sock {
        udp_query(s, &nxd_name, QTYPE_A, CLASS_IN, None, timeout, cancel).await?
    } else {
        tcp_query(addr, &nxd_name, QTYPE_A, None, timeout, cancel).await?
    };
    if let Some((resp, _)) = nxd_reply {
        if resp.rcode == RCODE_NXDOMAIN {
            report.nxd_ok = true;
        } else if resp.rcode == RCODE_NOERROR && !resp.answers.is_empty() {
            report.hijacked = true;
        }
    }
    if settings.require_nxdomain && !report.nxd_ok {
        return Ok(None);
    }

    // Stage 2: SlipNet-style core checks (NS, TXT, RND, DPI).
    let sock_ref = sock.as_ref();
    if let Some((resp, _)) = send_query(
        sock_ref,
        addr,
        base_domain,
        QTYPE_NS,
        Some(1232),
        timeout,
        cancel,
    )
    .await?
    {
        report.ns_ok = resp.rcode == RCODE_NOERROR && (resp.ancount > 0 || resp.nscount > 0);
    }
    if let Some((resp, _)) = send_query(
        sock_ref,
        addr,
        base_domain,
        QTYPE_TXT,
        Some(1232),
        timeout,
        cancel,
    )
    .await?
    {
        report.txt_ok = is_usable_reply(&resp);
    }

    let rnd_domain = generate_random_qname(effective_domain, 40);
    if let Some((resp, _)) = send_query(
        sock_ref,
        addr,
        &rnd_domain,
        QTYPE_TXT,
        Some(1232),
        timeout,
        cancel,
    )
    .await?
    {
        report.rnd_ok = is_usable_reply(&resp);
        if resp.tc {
            report.truncated = true;
        }
    }

    let dpi_len = settings.dpi_qname_len.clamp(40, 230);
    let dpi_domain = generate_random_qname(effective_domain, dpi_len);
    if let Some((resp, _)) = send_query(
        sock_ref,
        addr,
        &dpi_domain,
        QTYPE_TXT,
        Some(1232),
        timeout,
        cancel,
    )
    .await?
    {
        if is_usable_reply(&resp) {
            report.dpi_ok = true;
            report.max_qname = report.max_qname.max(dpi_domain.len());
        }
    }

    if settings.check_qname_ladder {
        for &target_len in QNAME_LENGTH_LADDER {
            let name = generate_random_qname(effective_domain, target_len);
            if let Some((resp, _)) = send_query(
                sock_ref,
                addr,
                &name,
                QTYPE_TXT,
                Some(1232),
                timeout,
                cancel,
            )
            .await?
            {
                if is_usable_reply(&resp) {
                    report.max_qname = report.max_qname.max(name.len());
                } else {
                    break;
                }
            } else {
                break;
            }
        }
    }

    if settings.check_edns_ladder {
        for &size in EDNS_SIZE_LADDER {
            if let Some((resp, _)) = send_query(
                sock_ref,
                addr,
                base_domain,
                QTYPE_TXT,
                Some(size),
                timeout,
                cancel,
            )
            .await?
            {
                if is_usable_reply(&resp) {
                    let advertised = resp.edns_udp_size.unwrap_or(size);
                    report.edns_max = report.edns_max.max(advertised.min(size));
                }
            }
        }
    }

    if settings.check_record_matrix {
        for &qt in MATRIX_QTYPES {
            let probe_name = if matches!(qt, QTYPE_TXT | QTYPE_CNAME | QTYPE_NULL) {
                generate_random_qname(effective_domain, 36)
            } else {
                base_domain.to_string()
            };
            if let Some((resp, _)) =
                send_query(sock_ref, addr, &probe_name, qt, Some(1232), timeout, cancel).await?
            {
                if is_usable_reply(&resp) {
                    report.records_ok.push(qtype_label(qt));
                }
            }
        }
    } else if report.txt_ok {
        report.records_ok.push("TXT");
    }

    if settings.check_case_0x20 {
        let mixed = mix_case_domain(base_domain);
        if let Some((resp, _)) =
            send_query(sock_ref, addr, &mixed, QTYPE_A, None, timeout, cancel).await?
        {
            report.case_0x20_ok = resp.question_name == mixed;
        }
    }

    if want_tcp {
        if let Some((resp, _)) =
            tcp_query(addr, base_domain, QTYPE_A, Some(1232), timeout, cancel).await?
        {
            report.tcp_ok = is_usable_reply(&resp);
        }
    }

    if settings.check_chaos_id {
        if let Some(ref s) = sock {
            if let Some((resp, _)) =
                udp_query(s, "id.server", QTYPE_TXT, CLASS_CH, None, timeout, cancel).await?
            {
                report.chaos_id = resp.txt_strings().into_iter().next();
            }
        }
    }

    // Burst stability probe: catch resolvers that answer once and rate-limit tunnels.
    let burst_target = settings.burst_count.clamp(1, 20);
    if burst_target > 1 && report.rnd_ok {
        let mut rtts = Vec::with_capacity(burst_target);
        for _ in 0..burst_target {
            let name = generate_random_qname(effective_domain, 48);
            if let Some((resp, ms)) = send_query(
                sock_ref,
                addr,
                &name,
                QTYPE_TXT,
                Some(1232),
                timeout,
                cancel,
            )
            .await?
            {
                if is_usable_reply(&resp) {
                    rtts.push(ms);
                }
            }
        }
        let loss = (burst_target.saturating_sub(rtts.len())) as f64 / burst_target as f64;
        report.drop_rate = Some(loss);
        if !rtts.is_empty() {
            let (p50, jitter) = burst_stats(&rtts);
            report.rtt_ms = p50;
            report.jitter_ms = jitter;
        }
    }

    let engines = compatible_engines(&report);
    let score = score_resolver(&report);
    let mut edge = EdgeMeta {
        provider: Some("dns-tunnel".to_string()),
        pop_code: report.chaos_id.clone(),
        ..EdgeMeta::default()
    };
    edge.extra.insert(
        "checks".to_string(),
        format!("{}/6", report.checks_passed()),
    );
    edge.extra
        .insert("flags".to_string(), report.flags_summary());
    if let Some(loss) = report.drop_rate {
        edge.extra
            .insert("loss_pct".to_string(), format!("{:.0}%", loss * 100.0));
    }
    edge.extra
        .insert("edns".to_string(), report.edns_max.to_string());
    edge.extra
        .insert("max_qname".to_string(), report.max_qname.to_string());
    edge.extra.insert(
        "records".to_string(),
        if report.records_ok.is_empty() {
            "—".to_string()
        } else {
            report.records_ok.join(",")
        },
    );
    edge.extra.insert(
        "engines".to_string(),
        if engines.is_empty() {
            "—".to_string()
        } else {
            engines.join(", ")
        },
    );
    edge.extra.insert(
        "hijack".to_string(),
        if report.hijacked {
            "HIJACK"
        } else if report.case_0x20_ok {
            "CLEAN+0x20"
        } else {
            "CLEAN"
        }
        .to_string(),
    );

    let subnet = nf_targets::subnet_bucket_key(ip);
    Ok(Some(ScanResult {
        candidate: TargetCandidate::new(ip, port, subnet),
        passed_stages: vec![ProbeStage::Custom("dns".to_string())],
        metrics: ProbeMetrics {
            http_p50_ms: Some(report.rtt_ms),
            jitter_ms: report.jitter_ms,
            drop_rate: report.drop_rate,
            edge: Some(edge),
            ..ProbeMetrics::default()
        },
        score,
        verified_by_core: false,
        failure_reason: None,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_compatibility_tags_match_resolver_capabilities() {
        let strong = ResolverReport {
            rtt_ms: 85.0,
            ns_ok: true,
            txt_ok: true,
            rnd_ok: true,
            dpi_ok: true,
            edns_max: 1232,
            nxd_ok: true,
            max_qname: 180,
            records_ok: vec!["TXT", "CNAME", "A", "AAAA"],
            case_0x20_ok: true,
            ..ResolverReport::default()
        };
        let eng = compatible_engines(&strong);
        assert!(eng.contains(&"DNSTT"));
        assert!(eng.contains(&"NoizDNS"));
        assert!(eng.contains(&"VayDNS"));
        assert!(eng.contains(&"MasterDns"));
        assert!(eng.contains(&"Slipstream"));
        assert!(eng.contains(&"Soar"));
        assert_eq!(strong.checks_passed(), 6);
        assert!(score_resolver(&strong) > 80.0);

        let cname_only = ResolverReport {
            rtt_ms: 150.0,
            rnd_ok: true,
            nxd_ok: true,
            max_qname: 100,
            edns_max: 512,
            records_ok: vec!["CNAME", "A"],
            ..ResolverReport::default()
        };
        let c_eng = compatible_engines(&cname_only);
        assert!(c_eng.contains(&"VayDNS"));
        assert!(c_eng.contains(&"MasterDns"));
        assert!(!c_eng.contains(&"DNSTT"));
        assert!(!c_eng.contains(&"Slipstream"));
    }

    #[test]
    fn poisoned_resolver_scores_zero_and_has_no_engines() {
        let bad = ResolverReport {
            poisoned: true,
            rnd_ok: true,
            txt_ok: true,
            nxd_ok: true,
            ..ResolverReport::default()
        };
        assert_eq!(score_resolver(&bad), 0.0);
        assert!(compatible_engines(&bad).is_empty());
    }
}
