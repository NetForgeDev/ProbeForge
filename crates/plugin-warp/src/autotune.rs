//! Parallel AmneziaWG / WireGuard Auto-Tuner benchmarking `(Preset × Port)` combinations
//! using real `Noise_IKpsk2` handshakes and transparent scoring (`Pass% + RTT + Jitter + Overhead`).

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use nf_core::{CoreError, CoreResult, IpSource};
use nf_probes::tls_util::compute_latency_stats;
use nf_targets::{CidrIpSource, SamplerConfig};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::cps::{apply_noise_preset, estimate_overhead_bytes};
use crate::models::{
    AutoTuneReport, AutoTuneResult, NoisePreset, WarpIpVersion, WarpSettings,
    CLOUDFLARE_WARP_SERVER_PUBKEY, WARP_IPV4_CIDRS, WARP_IPV6_CIDRS,
};
use crate::probe::{probe_wg_udp_detailed, WgProbeResult};

const DEFAULT_AUTOTUNE_PORTS: &[u16] = &[500, 2408, 4500, 1701];
const MAX_CONCURRENT_CHECKS: usize = 16;

fn score_profile(
    pass_rate: f64,
    rtt_ms: Option<f64>,
    jitter_ms: Option<f64>,
    overhead: usize,
) -> f64 {
    if pass_rate <= 0.0 {
        return 0.0;
    }
    let lat_score = rtt_ms.map(|r| 100.0 / (1.0 + r / 120.0)).unwrap_or(0.0);
    let jit_score = jitter_ms.map(|j| 100.0 / (1.0 + j / 35.0)).unwrap_or(50.0);
    let overhead_score = 100.0 / (1.0 + (overhead as f64) / 600.0);
    (0.55 * (pass_rate * 100.0) + 0.25 * lat_score + 0.10 * jit_score + 0.10 * overhead_score)
        .clamp(0.0, 100.0)
}

async fn resolve_sample_ips(
    settings: &WarpSettings,
    explicit_endpoint: Option<SocketAddr>,
    cancel: &CancellationToken,
) -> CoreResult<(Vec<std::net::IpAddr>, Vec<u16>)> {
    if let Some(addr) = explicit_endpoint {
        return Ok((vec![addr.ip()], vec![addr.port()]));
    }
    let include_v4 = matches!(
        settings.ip_version,
        WarpIpVersion::V4Only | WarpIpVersion::DualStack
    );
    let include_v6 = match settings.ip_version {
        WarpIpVersion::V6Only => true,
        WarpIpVersion::V4Only => false,
        WarpIpVersion::DualStack => crate::has_ipv6_route(),
    };
    let mut cidrs = if !settings.custom_cidrs.is_empty() {
        settings.custom_cidrs.clone()
    } else {
        let mut list: Vec<String> = WARP_IPV4_CIDRS.iter().map(|s| (*s).to_string()).collect();
        list.extend(WARP_IPV6_CIDRS.iter().map(|s| (*s).to_string()));
        list
    };
    if cidrs.is_empty() {
        cidrs = WARP_IPV4_CIDRS.iter().map(|s| (*s).to_string()).collect();
    }

    let cfg = SamplerConfig {
        name: "warp-autotune".to_string(),
        cidrs,
        ports: vec![2408],
        include_v4,
        include_v6,
        max_candidates: 4,
        ipv4_per_slash24: 1,
        ipv6_per_prefix: 1,
        one_per_slash24_first: true,
        seed: None,
    };
    let ips: Vec<std::net::IpAddr> = CidrIpSource::new(cfg)
        .generate(cancel.clone())
        .await?
        .into_iter()
        .map(|c| c.ip)
        .collect();

    let ports = if !settings.custom_ports.is_empty() {
        settings.custom_ports.iter().copied().take(6).collect()
    } else {
        DEFAULT_AUTOTUNE_PORTS.to_vec()
    };
    Ok((ips, ports))
}

/// Benchmarks `Plain WireGuard` plus all 11 obfuscation presets across `ports` in parallel.
pub async fn run_warp_autotune(
    settings: &WarpSettings,
    explicit_endpoint: Option<SocketAddr>,
    cancel: CancellationToken,
) -> CoreResult<AutoTuneReport> {
    let started = Instant::now();
    let healed_priv = settings.account.private_key.trim().replace(' ', "+");
    if healed_priv.is_empty() {
        return Err(CoreError::InvalidConfig(
            "Auto-Tuner requires a WARP private key (register or import an account first)."
                .to_string(),
        ));
    }
    let healed_pub = settings.account.server_public_key.trim().replace(' ', "+");
    let eff_pub = if healed_pub.is_empty() {
        CLOUDFLARE_WARP_SERVER_PUBKEY.to_string()
    } else {
        healed_pub
    };

    let (ips, ports) = resolve_sample_ips(settings, explicit_endpoint, &cancel).await?;
    if ips.is_empty() || ports.is_empty() {
        return Err(CoreError::InvalidTarget(
            "no target IPs or ports available for Auto-Tuner".to_string(),
        ));
    }

    let presets: Vec<NoisePreset> = std::iter::once(NoisePreset::Off)
        .chain(NoisePreset::search_order().iter().copied())
        .collect();
    let timeout = Duration::from_millis(settings.timeout_ms.clamp(800, 3000));
    let samples_per_ip = 2usize;

    let mut tasks = Vec::new();
    for port in &ports {
        for &preset in &presets {
            let mut amz = settings.amnezia.clone();
            apply_noise_preset(&mut amz, preset);
            tasks.push((preset, *port, amz));
        }
    }

    let mut results = Vec::with_capacity(tasks.len());
    let mut queue = std::collections::VecDeque::from(tasks);
    let mut set = JoinSet::new();

    loop {
        if cancel.is_cancelled() {
            set.abort_all();
            return Err(CoreError::Cancelled);
        }
        while set.len() < MAX_CONCURRENT_CHECKS {
            let Some((preset, port, amz)) = queue.pop_front() else {
                break;
            };
            let ip_list = ips.clone();
            let priv_k = healed_priv.clone();
            let pub_k = eff_pub.clone();
            let res_str = settings.account.reserved.clone();
            let tok = cancel.clone();
            set.spawn(async move {
                let mut rtts = Vec::new();
                let mut jitters = Vec::new();
                let mut passed = 0usize;
                for ip in &ip_list {
                    if tok.is_cancelled() {
                        return Err(CoreError::Cancelled);
                    }
                    if let Ok(WgProbeResult::Hit(o)) = probe_wg_udp_detailed(
                        *ip,
                        port,
                        &amz,
                        &res_str,
                        Some((priv_k.as_str(), pub_k.as_str())),
                        samples_per_ip,
                        timeout,
                        &tok,
                    )
                    .await
                    {
                        passed = passed.saturating_add(1);
                        rtts.push(o.rtt_p50_ms);
                        if let Some(j) = o.jitter_ms {
                            jitters.push(j);
                        }
                    }
                }
                let total = ip_list.len();
                let overhead = estimate_overhead_bytes(&amz);
                let (rtt_p50, jit_p50) = if rtts.is_empty() {
                    (None, None)
                } else {
                    let (r, _, _) = compute_latency_stats(&rtts);
                    let j = (!jitters.is_empty()).then(|| compute_latency_stats(&jitters).0);
                    (Some(r), j)
                };
                let pass_rate = passed as f64 / total.max(1) as f64;
                let score = score_profile(pass_rate, rtt_p50, jit_p50, overhead);
                Ok(AutoTuneResult {
                    preset,
                    preset_label: preset.label().to_string(),
                    port,
                    passed,
                    total,
                    rtt_p50_ms: rtt_p50,
                    jitter_ms: jit_p50,
                    overhead_bytes: overhead,
                    score,
                    amnezia: amz,
                })
            });
        }
        if set.is_empty() && queue.is_empty() {
            break;
        }
        let maybe = tokio::select! {
            _ = cancel.cancelled() => {
                set.abort_all();
                return Err(CoreError::Cancelled);
            }
            next = set.join_next() => next,
        };
        if let Some(Ok(Ok(row))) = maybe {
            results.push(row);
        } else if let Some(Ok(Err(CoreError::Cancelled))) = maybe {
            set.abort_all();
            return Err(CoreError::Cancelled);
        }
    }

    results.sort_by(|a, b| {
        (b.passed > 0)
            .cmp(&(a.passed > 0))
            .then_with(|| b.score.total_cmp(&a.score))
    });

    let plain_wg_works = results
        .iter()
        .any(|r| r.preset == NoisePreset::Off && r.passed > 0);
    let tested_endpoints: Vec<String> = ips
        .iter()
        .flat_map(|ip| ports.iter().map(move |p| format!("{ip}:{p}")))
        .take(8)
        .collect();

    let note = if results.iter().all(|r| r.passed == 0) {
        "No preset passed Noise_IKpsk2 handshake. Try another Cover Domain, custom port (e.g. 443/854/908), or MASQUE."
            .to_string()
    } else if plain_wg_works {
        "Plain WireGuard works — low-overhead Junk presets or Plain WG give best latency."
            .to_string()
    } else {
        "Plain WireGuard failed while AmneziaWG bypassed the filter — apply the top ranked preset below."
            .to_string()
    };

    Ok(AutoTuneReport {
        tested_endpoints,
        plain_wg_works,
        elapsed_ms: started.elapsed().as_millis() as u64,
        note,
        results,
    })
}
