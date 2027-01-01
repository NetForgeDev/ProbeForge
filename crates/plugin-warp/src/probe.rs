//! Pure-Rust userspace probes for WARP/AmneziaWG UDP, MASQUE H3 (QUIC Initial), and MASQUE H2 (TLS).

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use nf_core::{
    CoreError, CoreResult, EdgeMeta, ProbeMetrics, ProbeStage, ScanResult, TargetCandidate,
};
use nf_probes::tls_util::{build_tls_config, compute_latency_stats};
use rand::Rng;
use rustls::pki_types::ServerName;
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use crate::account::parse_reserved_bytes;
use crate::cps::build_decoy_packets;
use crate::models::AmneziaConfig;
use crate::noise::build_wg_handshake_initiation;

/// Outcome metrics recorded by a single WARP/MASQUE probe invocation.
#[derive(Debug, Clone)]
pub struct ProbeOutcome {
    pub proto: &'static str,
    pub rtt_p50_ms: f64,
    pub jitter_ms: Option<f64>,
    pub drop_rate: Option<f64>,
    pub tls_version: Option<String>,
    pub alpn: Option<String>,
    pub detail: Option<String>,
    pub verified: bool,
}

/// Detailed single-endpoint diagnostic report returned by the live `Test Endpoint` button.
#[derive(Debug, Clone, serde::Serialize)]
pub struct EndpointDiagnostic {
    pub endpoint: String,
    pub authentic_wg: bool,
    pub rtt_ms: Option<f64>,
    pub non_wg_len: Option<usize>,
    pub non_wg_type: Option<u8>,
    pub error: Option<String>,
    pub preset: String,
    #[serde(default)]
    pub summary: String,
}

fn fmt_wg_res(label: &str, res: &CoreResult<WgProbeResult>) -> String {
    match res {
        Ok(WgProbeResult::Hit(o)) => {
            let tag = if o.verified { "OK" } else { "UDP" };
            format!("{label}:{tag}({:.0}ms)", o.rtt_p50_ms)
        }
        Ok(WgProbeResult::NonWgReply { len, msg_type }) => {
            format!("{label}:NonWG(len={len},t={msg_type})")
        }
        Ok(WgProbeResult::SocketError(e)) => format!("{label}:Err({e})"),
        Ok(WgProbeResult::Timeout) => format!("{label}:Timeout"),
        Err(e) => format!("{label}:Fail({e})"),
    }
}

/// Tests one WARP/AmneziaWG endpoint across 3 parallel variants (Current, Zero-Reserved, Plain-WG)
/// so it immediately pinpoints whether a miss is caused by `reserved`, `I1-I5/Jc`, keys, or DPI.
pub async fn diagnose_wg_endpoint(
    ip: IpAddr,
    port: u16,
    amnezia: &AmneziaConfig,
    reserved_str: &str,
    wg_keys: Option<(&str, &str)>,
    timeout: Duration,
    cancel: &CancellationToken,
) -> CoreResult<EndpointDiagnostic> {
    let ep = match ip {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    };
    let preset = amnezia.noise_preset.as_str().to_string();
    let plain_amz = AmneziaConfig {
        jc: 0,
        jmin: 0,
        jmax: 0,
        i1: String::new(),
        i2: String::new(),
        i3: String::new(),
        i4: String::new(),
        i5: String::new(),
        ..amnezia.clone()
    };

    let (cur_res, zero_res, plain_res) = tokio::join!(
        probe_wg_udp_detailed(ip, port, amnezia, reserved_str, wg_keys, 1, timeout, cancel),
        probe_wg_udp_detailed(ip, port, amnezia, "0,0,0", wg_keys, 1, timeout, cancel),
        probe_wg_udp_detailed(ip, port, &plain_amz, "0,0,0", wg_keys, 1, timeout, cancel),
    );

    let key_mode = if wg_keys.is_some() {
        "Noise_IKpsk2"
    } else {
        "NoKey"
    };
    let summary = format!(
        "[{key_mode}] {} | {} | {}",
        fmt_wg_res("Cur", &cur_res),
        fmt_wg_res("Res0", &zero_res),
        fmt_wg_res("Plain", &plain_res),
    );

    let first_hit = [&cur_res, &zero_res, &plain_res]
        .into_iter()
        .find_map(|r| match r {
            Ok(WgProbeResult::Hit(o)) => Some(o),
            _ => None,
        });

    if let Some(o) = first_hit {
        return Ok(EndpointDiagnostic {
            endpoint: ep,
            authentic_wg: o.verified,
            rtt_ms: Some(o.rtt_p50_ms),
            non_wg_len: None,
            non_wg_type: None,
            error: None,
            preset,
            summary,
        });
    }

    match cur_res? {
        WgProbeResult::NonWgReply { len, msg_type } => Ok(EndpointDiagnostic {
            endpoint: ep,
            authentic_wg: false,
            rtt_ms: None,
            non_wg_len: Some(len),
            non_wg_type: Some(msg_type),
            error: None,
            preset,
            summary,
        }),
        WgProbeResult::SocketError(err) => Ok(EndpointDiagnostic {
            endpoint: ep,
            authentic_wg: false,
            rtt_ms: None,
            non_wg_len: None,
            non_wg_type: None,
            error: Some(err),
            preset,
            summary,
        }),
        WgProbeResult::Timeout => Ok(EndpointDiagnostic {
            endpoint: ep,
            authentic_wg: false,
            rtt_ms: None,
            non_wg_len: None,
            non_wg_type: None,
            error: Some(format!("timeout after {} ms", timeout.as_millis())),
            preset,
            summary,
        }),
        WgProbeResult::Hit(o) => Ok(EndpointDiagnostic {
            endpoint: ep,
            authentic_wg: o.verified,
            rtt_ms: Some(o.rtt_p50_ms),
            non_wg_len: None,
            non_wg_type: None,
            error: None,
            preset,
            summary,
        }),
    }
}

/// Outcome of one WARP/MASQUE UDP probe attempt with diagnostic reason when unreachable.
#[derive(Debug, Clone)]
pub enum WgProbeResult {
    Hit(ProbeOutcome),
    Timeout,
    SocketError(String),
    NonWgReply { len: usize, msg_type: u8 },
}

/// Builds a 148-byte WireGuard Handshake Initiation-shaped packet carrying optional `reserved` bytes.
pub fn build_wg_initiation_probe(reserved: [u8; 3]) -> [u8; 148] {
    let mut pkt = [0u8; 148];
    pkt[0] = 0x01; // Message type: Handshake Initiation
    pkt[1] = reserved[0];
    pkt[2] = reserved[1];
    pkt[3] = reserved[2];
    rand::thread_rng().fill(&mut pkt[4..]);
    pkt
}

/// Builds a padded 1200-byte RFC 9000 QUIC v1 Initial datagram eliciting a real edge response.
pub fn build_quic_initial_probe() -> Vec<u8> {
    let mut pkt = vec![0u8; 1200];
    let mut rng = rand::thread_rng();
    pkt[0] = 0xc3; // Long header, fixed bit, Initial packet type
    pkt[1..5].copy_from_slice(&[0x00, 0x00, 0x00, 0x01]); // QUIC v1
    pkt[5] = 0x08; // DCID length = 8
    rng.fill(&mut pkt[6..14]);
    pkt[14] = 0x08; // SCID length = 8
    rng.fill(&mut pkt[15..23]);
    pkt[23] = 0x00; // Token length = 0
    pkt[24] = 0x40; // 2-byte length prefix
    pkt[25] = 0x20;
    // Fill remaining payload bytes with pseudo-random padding (avoids all-zero DPI signatures).
    rng.fill(&mut pkt[26..1200]);
    pkt
}

async fn bind_udp_for(target: IpAddr) -> CoreResult<UdpSocket> {
    let bind_addr = if target.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| CoreError::Network(format!("udp bind failed: {e}")))
}

/// Sends AmneziaWG CPS/junk decoys plus WireGuard initiation probes and measures UDP RTT/jitter/loss.
///
/// When `wg_keys` is supplied (`(client_private_b64, server_public_b64)`), a cryptographically valid
/// `Noise_IKpsk2` Handshake Initiation is transmitted and only genuine WireGuard replies (92-byte
/// Type-2 Handshake Response or 64-byte Type-3 Cookie Reply) are accepted.
#[allow(clippy::too_many_arguments)]
pub async fn probe_wg_udp(
    ip: IpAddr,
    port: u16,
    amnezia: &AmneziaConfig,
    reserved_str: &str,
    wg_keys: Option<(&str, &str)>,
    samples: usize,
    timeout: Duration,
    cancel: &CancellationToken,
) -> CoreResult<Option<ProbeOutcome>> {
    match probe_wg_udp_detailed(
        ip,
        port,
        amnezia,
        reserved_str,
        wg_keys,
        samples,
        timeout,
        cancel,
    )
    .await?
    {
        WgProbeResult::Hit(outcome) => Ok(Some(outcome)),
        _ => Ok(None),
    }
}

/// Detailed variant of [`probe_wg_udp`] that drains decoy replies until deadline and reports why misses occurred.
#[allow(clippy::too_many_arguments)]
pub async fn probe_wg_udp_detailed(
    ip: IpAddr,
    port: u16,
    amnezia: &AmneziaConfig,
    reserved_str: &str,
    wg_keys: Option<(&str, &str)>,
    samples: usize,
    timeout: Duration,
    cancel: &CancellationToken,
) -> CoreResult<WgProbeResult> {
    let sock = bind_udp_for(ip).await?;
    sock.connect(SocketAddr::new(ip, port))
        .await
        .map_err(|e| CoreError::Network(format!("udp connect failed: {e}")))?;

    let reserved = parse_reserved_bytes(reserved_str);
    let target_samples = samples.max(1);
    let mut rtts = Vec::with_capacity(target_samples);
    let mut recv_buf = [0u8; 2048];
    let has_awg = amnezia.jc > 0 || !amnezia.i1.trim().is_empty();
    let mut saw_authentic_reply = false;
    let mut last_non_wg: Option<(usize, u8)> = None;
    let mut last_err: Option<String> = None;

    for idx in 0..target_samples {
        if cancel.is_cancelled() {
            return Err(CoreError::Cancelled);
        }
        // Drain any stale datagram left over from an earlier sample's decoy packet.
        while sock.try_recv(&mut recv_buf).is_ok() {}

        if has_awg {
            let decoys = build_decoy_packets(amnezia, (idx + 1) as u32);
            for decoy in decoys {
                let _ = sock.send(&decoy).await;
            }
            tokio::time::sleep(Duration::from_millis(8)).await;
        }
        let init_pkt = match wg_keys {
            Some((priv_b64, pub_b64)) => {
                let sender_idx: u32 = rand::thread_rng().gen();
                build_wg_handshake_initiation(priv_b64, pub_b64, reserved, sender_idx)?
            }
            None => build_wg_initiation_probe(reserved),
        };
        let started = Instant::now();
        if let Err(err) = sock.send(&init_pkt).await {
            last_err = Some(err.to_string());
            continue;
        }

        // Loop until deadline so replies to I1-I5 decoy packets never mask the real WG Type-2/3 response.
        let deadline = Instant::now() + timeout;
        loop {
            let remain = deadline.saturating_duration_since(Instant::now());
            if remain.is_zero() {
                break;
            }
            let recv_res = tokio::select! {
                _ = cancel.cancelled() => return Err(CoreError::Cancelled),
                res = tokio::time::timeout(remain, sock.recv(&mut recv_buf)) => res,
            };
            match recv_res {
                Ok(Ok(n)) if n > 0 => {
                    if wg_keys.is_some() {
                        let is_type2 = n == 92 && recv_buf[0] == 2;
                        let is_type3 = n == 64 && recv_buf[0] == 3;
                        if is_type2 || is_type3 {
                            saw_authentic_reply = true;
                            rtts.push(started.elapsed().as_secs_f64() * 1000.0);
                            break;
                        }
                        last_non_wg = Some((n, recv_buf[0]));
                    } else {
                        rtts.push(started.elapsed().as_secs_f64() * 1000.0);
                        break;
                    }
                }
                Ok(Ok(_)) => {}
                Ok(Err(err)) => {
                    last_err = Some(err.to_string());
                    // Ignore transient ICMP errors triggered by decoy packets when time remains.
                    if !has_awg {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }

    if !rtts.is_empty() {
        let (p50, _p95, jitter) = compute_latency_stats(&rtts);
        let drop_rate = (target_samples - rtts.len()) as f64 / target_samples as f64;
        return Ok(WgProbeResult::Hit(ProbeOutcome {
            proto: if has_awg { "awg" } else { "wg" },
            rtt_p50_ms: p50,
            jitter_ms: (rtts.len() > 1).then_some(jitter),
            drop_rate: Some(drop_rate),
            tls_version: None,
            alpn: None,
            detail: Some(amnezia.noise_preset.as_str().to_string()),
            verified: saw_authentic_reply,
        }));
    }
    if let Some((len, msg_type)) = last_non_wg {
        return Ok(WgProbeResult::NonWgReply { len, msg_type });
    }
    if let Some(err) = last_err {
        return Ok(WgProbeResult::SocketError(err));
    }
    Ok(WgProbeResult::Timeout)
}

/// Probes MASQUE H3 reachability using RFC 9000 QUIC v1 Initial UDP datagrams.
pub async fn probe_masque_h3(
    ip: IpAddr,
    port: u16,
    samples: usize,
    timeout: Duration,
    cancel: &CancellationToken,
) -> CoreResult<Option<ProbeOutcome>> {
    let sock = bind_udp_for(ip).await?;
    sock.connect(SocketAddr::new(ip, port))
        .await
        .map_err(|e| CoreError::Network(format!("quic udp connect failed: {e}")))?;

    let target_samples = samples.max(1);
    let mut rtts = Vec::with_capacity(target_samples);
    let mut recv_buf = [0u8; 2048];

    for _ in 0..target_samples {
        if cancel.is_cancelled() {
            return Err(CoreError::Cancelled);
        }
        let pkt = build_quic_initial_probe();
        let started = Instant::now();
        if sock.send(&pkt).await.is_err() {
            continue;
        }
        let recv_res = tokio::select! {
            _ = cancel.cancelled() => return Err(CoreError::Cancelled),
            res = tokio::time::timeout(timeout, sock.recv(&mut recv_buf)) => res,
        };
        if let Ok(Ok(n)) = recv_res {
            if n > 0 && (recv_buf[0] & 0x80) != 0 {
                rtts.push(started.elapsed().as_secs_f64() * 1000.0);
            }
        }
    }

    if rtts.is_empty() {
        return Ok(None);
    }
    let (p50, _p95, jitter) = compute_latency_stats(&rtts);
    let drop_rate = (target_samples - rtts.len()) as f64 / target_samples as f64;
    Ok(Some(ProbeOutcome {
        proto: "masque_h3",
        rtt_p50_ms: p50,
        jitter_ms: (rtts.len() > 1).then_some(jitter),
        drop_rate: Some(drop_rate),
        tls_version: Some("QUICv1".to_string()),
        alpn: Some("h3".to_string()),
        detail: None,
        verified: false,
    }))
}

/// Probes MASQUE H2 reachability over TCP + TLS with explicit SNI and `h2` ALPN negotiation.
pub async fn probe_masque_h2(
    ip: IpAddr,
    port: u16,
    sni: &str,
    timeout: Duration,
    cancel: &CancellationToken,
) -> CoreResult<Option<ProbeOutcome>> {
    let tls_cfg = build_tls_config(&["h2", "http/1.1"], false)?;
    let server_name = ServerName::try_from(sni.trim().to_string())
        .map_err(|e| CoreError::InvalidConfig(format!("invalid MASQUE SNI '{sni}': {e}")))?;
    let addr = SocketAddr::new(ip, port);
    let started = Instant::now();

    let tcp = tokio::select! {
        _ = cancel.cancelled() => return Err(CoreError::Cancelled),
        res = tokio::time::timeout(timeout, TcpStream::connect(addr)) => match res {
            Ok(Ok(s)) => s,
            _ => return Ok(None),
        },
    };
    let _ = tcp.set_nodelay(true);

    let tls = tokio::select! {
        _ = cancel.cancelled() => return Err(CoreError::Cancelled),
        res = tokio::time::timeout(timeout, TlsConnector::from(tls_cfg).connect(server_name, tcp)) => {
            match res {
                Ok(Ok(s)) => s,
                _ => return Ok(None),
            }
        }
    };

    let rtt = started.elapsed().as_secs_f64() * 1000.0;
    let conn = tls.get_ref().1;
    let tls_ver = conn.protocol_version().map(|v| format!("{v:?}"));
    let alpn = conn
        .alpn_protocol()
        .map(|p| String::from_utf8_lossy(p).into_owned());
    drop(tls);

    Ok(Some(ProbeOutcome {
        proto: "masque_h2",
        rtt_p50_ms: rtt,
        // Single-shot TLS handshake does not measure multi-sample jitter or loss.
        jitter_ms: None,
        drop_rate: None,
        tls_version: tls_ver,
        alpn,
        detail: Some(sni.trim().to_string()),
        verified: false,
    }))
}

/// Converts a successful [`ProbeOutcome`] into a scored [`ScanResult`].
/// Computes a normalized score in `0.0..=100.0` using real-tunnel TTFB when available.
pub fn score_warp_result(result: &ScanResult) -> f64 {
    let rtt = result
        .metrics
        .core_ttfb_ms
        .or(result.metrics.http_p50_ms)
        .unwrap_or(9999.0);
    let latency_score = 100.0 / (1.0 + rtt / 150.0);
    let jitter_score = result
        .metrics
        .jitter_ms
        .map(|j| 100.0 / (1.0 + j / 40.0))
        .unwrap_or(50.0);
    let stability_score = result
        .metrics
        .drop_rate
        .map(|d| (1.0 - d).clamp(0.0, 1.0) * 100.0)
        .unwrap_or(60.0);
    let proto = result
        .metrics
        .edge
        .as_ref()
        .and_then(|e| e.extra.get("proto"))
        .map(String::as_str)
        .unwrap_or("");
    let proto_bonus = match proto {
        "masque_h3" => 4.0,
        "awg" => 3.0,
        "masque_h2" => 2.0,
        _ => 0.0,
    };
    (0.45 * latency_score + 0.25 * jitter_score + 0.30 * stability_score + proto_bonus)
        .clamp(0.0, 100.0)
}

pub fn outcome_to_result(
    candidate: TargetCandidate,
    outcome: ProbeOutcome,
    sni: &str,
    mtu: u16,
) -> ScanResult {
    let mut edge = EdgeMeta {
        provider: Some("cloudflare-warp".to_string()),
        pop_code: Some(outcome.proto.to_ascii_uppercase()),
        http_version: outcome.alpn,
        tls_version: outcome.tls_version,
        ..EdgeMeta::default()
    };
    edge.extra
        .insert("proto".to_string(), outcome.proto.to_string());
    if let Some(loss) = outcome.drop_rate {
        edge.extra
            .insert("loss_pct".to_string(), format!("{:.0}%", loss * 100.0));
    }
    edge.extra.insert("mtu".to_string(), mtu.to_string());
    if let Some(detail) = outcome.detail {
        edge.extra.insert("profile".to_string(), detail);
    }
    if !sni.trim().is_empty() && outcome.proto.starts_with("masque") {
        edge.extra.insert("sni".to_string(), sni.trim().to_string());
    }

    let mut result = ScanResult {
        candidate,
        passed_stages: vec![ProbeStage::Custom(outcome.proto.to_string())],
        metrics: ProbeMetrics {
            http_p50_ms: Some(outcome.rtt_p50_ms),
            jitter_ms: outcome.jitter_ms,
            drop_rate: outcome.drop_rate,
            edge: Some(edge),
            ..ProbeMetrics::default()
        },
        score: 0.0,
        verified_by_core: outcome.verified,
        failure_reason: None,
    };
    result.score = score_warp_result(&result);
    result
}

/// Tests candidate MASQUE SNIs concurrently against `probe_ip:port` and returns the fastest reachable SNI.
pub async fn find_working_masque_sni(
    probe_ip: IpAddr,
    port: u16,
    candidates: &[String],
    timeout: Duration,
    cancel: &CancellationToken,
) -> Option<String> {
    let mut set = JoinSet::new();
    for raw in candidates {
        let sni = raw.trim().to_string();
        if sni.is_empty() {
            continue;
        }
        let token = cancel.clone();
        set.spawn(async move {
            let res = probe_masque_h2(probe_ip, port, &sni, timeout, &token)
                .await
                .ok()
                .flatten()?;
            Some((sni, res.rtt_p50_ms))
        });
    }

    let mut best: Option<(String, f64)> = None;
    while let Some(joined) = tokio::select! {
        _ = cancel.cancelled() => {
            set.abort_all();
            return None;
        }
        next = set.join_next() => next,
    } {
        if let Ok(Some((sni, rtt))) = joined {
            if best.as_ref().is_none_or(|(_, cur)| rtt < *cur) {
                best = Some((sni, rtt));
            }
        }
    }
    best.map(|(sni, _)| sni)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_wg_and_quic_probe_packets() {
        let wg = build_wg_initiation_probe([12, 34, 56]);
        assert_eq!(wg.len(), 148);
        assert_eq!(&wg[0..4], &[1, 12, 34, 56]);

        let quic = build_quic_initial_probe();
        assert_eq!(quic.len(), 1200);
        assert_eq!(quic[0] & 0x80, 0x80);
        assert_eq!(&quic[1..5], &[0, 0, 0, 1]);
    }
}
