//! Advanced WARP, AmneziaWG, and MASQUE scanner plugin implementing [`nf_core::ScannerPlugin`].

pub mod account;
pub mod autotune;
pub mod cps;
pub mod exporters;
pub mod importer;
pub mod masque_account;
pub mod models;
pub mod noise;
pub mod probe;

use std::time::{Duration, Instant};

use async_trait::async_trait;
use nf_core::{
    ColumnAlign, ColumnDef, ColumnKind, CoreError, CoreResult, ExportFormatDef, HostServices,
    IpSource, LocalizedText, PluginManifest, ProbeContext, ProxyEngine, ScanEvent, ScanPhase,
    ScanProgress, ScanResult, ScannerPlugin, SelectOption, SettingField, SettingFieldKind,
    TargetCandidate,
};
use nf_engines::{UsqueMasqueEngine, XrayPatternihaEngine};
use nf_targets::{CidrIpSource, SamplerConfig};
use serde_json::{json, Value};
use tokio::task::JoinSet;

use crate::cps::{apply_noise_preset, generate_amnezia_config_with_domain};
use crate::exporters::{
    export_mihomo_masque_yaml, export_singbox_json, export_usque_json, export_wg_conf,
    export_xray_json,
};
use crate::models::{
    AmneziaConfig, WarpIpVersion, WarpProtocol, WarpSettings, MASQUE_IPV4_CIDRS, MASQUE_IPV6_CIDRS,
    WARP_IPV4_CIDRS, WARP_IPV6_CIDRS,
};
use crate::probe::{
    find_working_masque_sni, outcome_to_result, probe_masque_h2, probe_masque_h3, probe_wg_udp,
    probe_wg_udp_detailed, score_warp_result, WgProbeResult,
};

/// Zero-packet routing table check to see if this host has an outbound IPv6 route.
pub(crate) fn has_ipv6_route() -> bool {
    std::net::UdpSocket::bind("[::]:0")
        .and_then(|sock| sock.connect("[2606:4700:4700::1111]:443"))
        .is_ok()
}

pub use account::{
    derive_public_key, generate_keypair, parse_reserved_bytes, register_warp_account,
};
pub use autotune::run_warp_autotune;
pub use importer::{import_warp_config, ImportSummary};
pub use masque_account::{generate_p256_masque_keypair, register_masque_account};
pub use models::{
    AmneziaVersion, AutoTuneReport, AutoTuneResult, NoisePreset, WarpAccount, WarpScanPreset,
};
pub use probe::{diagnose_wg_endpoint, EndpointDiagnostic};

/// Stable plugin identifier used across SQLite storage, UI routing, and IPC events.
pub const WARP_PLUGIN_ID: &str = "warp-masque";

const EVENT_FLUSH_INTERVAL: Duration = Duration::from_millis(120);
const AUTO_SEARCH_SAMPLE_LIMIT: usize = 6;

/// ProbeForge WARP / AmneziaWG / MASQUE scanner plugin.
#[derive(Debug, Default)]
pub struct WarpPlugin;

impl WarpPlugin {
    pub const fn new() -> Self {
        Self
    }
}

fn parse_settings(raw: &Value) -> CoreResult<WarpSettings> {
    serde_json::from_value(raw.clone())
        .map_err(|e| CoreError::InvalidConfig(format!("invalid WARP settings: {e}")))
}

fn validate_warp_settings(settings: &WarpSettings) -> CoreResult<()> {
    if settings.max_candidates == 0 {
        return Err(CoreError::InvalidConfig(
            "max_candidates must be > 0".to_string(),
        ));
    }
    if settings.timeout_ms == 0 {
        return Err(CoreError::InvalidConfig(
            "timeout_ms must be > 0".to_string(),
        ));
    }
    if settings.concurrency == 0 {
        return Err(CoreError::InvalidConfig(
            "concurrency must be > 0".to_string(),
        ));
    }
    if settings.sample_count == 0 {
        return Err(CoreError::InvalidConfig(
            "sample_count must be > 0".to_string(),
        ));
    }
    if settings.amnezia.jmin > settings.amnezia.jmax {
        return Err(CoreError::InvalidConfig(
            "amnezia.jmin must be <= amnezia.jmax".to_string(),
        ));
    }
    Ok(())
}

async fn build_target_list(
    settings: &WarpSettings,
    host: &HostServices,
) -> CoreResult<Vec<(TargetCandidate, TargetKind)>> {
    let include_v4 = matches!(
        settings.ip_version,
        WarpIpVersion::V4Only | WarpIpVersion::DualStack
    );
    let include_v6 = matches!(
        settings.ip_version,
        WarpIpVersion::V6Only | WarpIpVersion::DualStack
    );

    let want_wg = matches!(
        settings.protocol,
        WarpProtocol::WireGuard | WarpProtocol::AmneziaWg | WarpProtocol::Dual
    );
    let want_masque_h3 = matches!(
        settings.protocol,
        WarpProtocol::MasqueH3 | WarpProtocol::Dual
    );
    let want_masque_h2 = matches!(
        settings.protocol,
        WarpProtocol::MasqueH2 | WarpProtocol::Dual
    );

    let mut targets: Vec<(TargetCandidate, TargetKind)> = Vec::new();
    let total_budget = settings.max_candidates;
    let wg_budget = if want_wg && (want_masque_h3 || want_masque_h2) {
        total_budget / 2
    } else if want_wg {
        total_budget
    } else {
        0
    };

    if wg_budget > 0 {
        let mut cidrs = if !settings.custom_cidrs.is_empty() {
            settings.custom_cidrs.clone()
        } else if let Ok(Some(stored)) = host.storage.load_ranges("warp").await {
            stored
        } else {
            let mut list: Vec<String> = WARP_IPV4_CIDRS.iter().map(|s| (*s).to_string()).collect();
            list.extend(WARP_IPV6_CIDRS.iter().map(|s| (*s).to_string()));
            list
        };
        if cidrs.is_empty() {
            cidrs = WARP_IPV4_CIDRS.iter().map(|s| (*s).to_string()).collect();
        }
        let cfg = SamplerConfig {
            name: "warp-wg".to_string(),
            cidrs,
            ports: settings.effective_wg_ports(),
            include_v4,
            include_v6,
            max_candidates: wg_budget,
            ipv4_per_slash24: 16,
            ipv6_per_prefix: 16,
            one_per_slash24_first: false,
            seed: None,
        };
        let list = CidrIpSource::new(cfg).generate(host.cancel.clone()).await?;
        let kind = if settings.protocol == WarpProtocol::WireGuard {
            TargetKind::WireGuard
        } else {
            TargetKind::AmneziaWg
        };
        targets.extend(list.into_iter().map(|c| (c, kind)));
    }

    let masque_budget = total_budget.saturating_sub(targets.len());
    if masque_budget > 0 && (want_masque_h3 || want_masque_h2) {
        let mut cidrs = if !settings.custom_cidrs.is_empty() {
            settings.custom_cidrs.clone()
        } else if let Ok(Some(stored)) = host.storage.load_ranges("masque").await {
            stored
        } else {
            let mut list: Vec<String> =
                MASQUE_IPV4_CIDRS.iter().map(|s| (*s).to_string()).collect();
            list.extend(MASQUE_IPV6_CIDRS.iter().map(|s| (*s).to_string()));
            list
        };
        if cidrs.is_empty() {
            cidrs = MASQUE_IPV4_CIDRS.iter().map(|s| (*s).to_string()).collect();
        }
        let per_kind = if want_masque_h3 && want_masque_h2 {
            (masque_budget / 2).max(1)
        } else {
            masque_budget
        };
        let ports = settings.effective_masque_ports();
        if want_masque_h3 {
            let cfg = SamplerConfig {
                name: "warp-masque-h3".to_string(),
                cidrs: cidrs.clone(),
                ports: ports.clone(),
                include_v4,
                include_v6,
                max_candidates: per_kind,
                ipv4_per_slash24: 24,
                ipv6_per_prefix: 24,
                one_per_slash24_first: false,
                seed: None,
            };
            let list = CidrIpSource::new(cfg).generate(host.cancel.clone()).await?;
            targets.extend(list.into_iter().map(|c| (c, TargetKind::MasqueH3)));
        }
        if want_masque_h2 {
            let h2_ports = if !settings.custom_ports.is_empty() {
                settings.custom_ports.clone()
            } else {
                vec![443, 8443, 4443]
            };
            let cfg = SamplerConfig {
                name: "warp-masque-h2".to_string(),
                cidrs,
                ports: h2_ports,
                include_v4,
                include_v6,
                max_candidates: per_kind,
                ipv4_per_slash24: 24,
                ipv6_per_prefix: 24,
                one_per_slash24_first: false,
                seed: None,
            };
            let list = CidrIpSource::new(cfg).generate(host.cancel.clone()).await?;
            targets.extend(list.into_iter().map(|c| (c, TargetKind::MasqueH2)));
        }
    }

    Ok(targets)
}

enum ProbeTaskOutcome {
    Hit(Box<ScanResult>),
    Miss(WgProbeResult),
    Error(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetKind {
    WireGuard,
    AmneziaWg,
    MasqueH3,
    MasqueH2,
}

async fn auto_search_noise_profile(
    samples: &[(TargetCandidate, TargetKind)],
    base_cfg: &AmneziaConfig,
    reserved: &str,
    wg_keys: Option<(String, String)>,
    timeout: Duration,
    host: &HostServices,
) -> Option<AmneziaConfig> {
    let wg_samples: Vec<TargetCandidate> = samples
        .iter()
        .filter(|(_, k)| matches!(k, TargetKind::WireGuard | TargetKind::AmneziaWg))
        .map(|(c, _)| c.clone())
        .take(AUTO_SEARCH_SAMPLE_LIMIT)
        .collect();
    if wg_samples.is_empty() {
        return None;
    }

    let presets: Vec<NoisePreset> = std::iter::once(base_cfg.noise_preset)
        .chain(
            NoisePreset::search_order()
                .iter()
                .copied()
                .filter(|&p| p != base_cfg.noise_preset),
        )
        .collect();

    host.emit(ScanEvent::Warning {
        message: format!(
            "Calibrating AmneziaWG Noise/I1 across {} presets...",
            presets.len()
        ),
    })
    .await;

    // Probe all presets in parallel with short timeout so calibration completes in ~1-3 seconds.
    let mut set = JoinSet::new();
    for (rank, preset) in presets.into_iter().enumerate() {
        let mut candidate_cfg = base_cfg.clone();
        if preset != NoisePreset::Custom {
            apply_noise_preset(&mut candidate_cfg, preset);
        }
        let targets = wg_samples.clone();
        let res_str = reserved.to_string();
        let keys = wg_keys.clone();
        let token = host.cancel.clone();
        set.spawn(async move {
            for target in targets {
                if token.is_cancelled() {
                    return None;
                }
                let key_refs = keys.as_ref().map(|(a, b)| (a.as_str(), b.as_str()));
                if let Ok(Some(_)) = probe_wg_udp(
                    target.ip,
                    target.port,
                    &candidate_cfg,
                    &res_str,
                    key_refs,
                    1,
                    timeout,
                    &token,
                )
                .await
                {
                    return Some((rank, candidate_cfg));
                }
            }
            None
        });
    }

    let mut winner: Option<(usize, AmneziaConfig)> = None;
    while let Some(joined) = tokio::select! {
        _ = host.cancel.cancelled() => {
            set.abort_all();
            return None;
        }
        next = set.join_next() => next,
    } {
        if let Ok(Some((rank, cfg))) = joined {
            if winner.as_ref().is_none_or(|(best_r, _)| rank < *best_r) {
                winner = Some((rank, cfg));
            }
        }
    }
    winner.map(|(_, cfg)| cfg)
}

async fn run_real_tunnel_verification(
    passed: &mut [ScanResult],
    settings: &WarpSettings,
    active_sni: &str,
    host: &HostServices,
) {
    let limit = settings.core_top_candidates.max(1).min(passed.len());
    if limit == 0 || host.cancel.is_cancelled() {
        return;
    }

    host.emit(ScanEvent::PhaseChanged {
        phase: ScanPhase::VerifyingCore,
    })
    .await;

    let ctx = ProbeContext {
        timeout: Duration::from_millis(settings.timeout_ms.max(5000)),
        download_bytes: 128 * 1024,
        upload_bytes: 32 * 1024,
        download_url: Some("https://speed.cloudflare.com/__down".to_string()),
        upload_url: Some("https://speed.cloudflare.com/__up".to_string()),
        cancel: host.cancel.clone(),
        ..ProbeContext::default()
    };

    let mut wg_indices = Vec::new();
    let mut masque_indices = Vec::new();
    for (idx, item) in passed.iter().take(limit).enumerate() {
        let proto = item
            .metrics
            .edge
            .as_ref()
            .and_then(|e| e.extra.get("proto"))
            .map(String::as_str)
            .unwrap_or("");
        if proto.starts_with("masque") {
            masque_indices.push(idx);
        } else {
            wg_indices.push(idx);
        }
    }

    let mut total_checked = 0usize;
    let mut total_ok = 0usize;
    let mut notes = Vec::new();

    let mut wg_xray_indices = Vec::new();
    for &idx in &wg_indices {
        let proto = passed[idx]
            .metrics
            .edge
            .as_ref()
            .and_then(|e| e.extra.get("proto"))
            .map(String::as_str)
            .unwrap_or("wg");
        if proto == "awg" {
            if passed[idx].verified_by_core {
                total_checked = total_checked.saturating_add(1);
                total_ok = total_ok.saturating_add(1);
            } else {
                notes.push(
                    "AWG uses Noise_IKpsk2 handshake check (stock Xray strips I1-I5)".to_string(),
                );
            }
        } else {
            wg_xray_indices.push(idx);
        }
    }
    let wg_indices = wg_xray_indices;
    notes.dedup();

    if !wg_indices.is_empty() {
        if settings.account.private_key.trim().is_empty() {
            notes.push("WG/Xray skipped: missing private key".to_string());
        } else if let Ok(Some(xray)) = host.cores.get_core("xray-patterniha").await {
            let mut single = settings.clone();
            single.warp_in_warp = false;
            let mut slice: Vec<ScanResult> =
                wg_indices.iter().map(|&i| passed[i].clone()).collect();
            match export_xray_json(&slice, &single).and_then(|raw| {
                serde_json::from_str::<Value>(&raw)
                    .map_err(|e| CoreError::InvalidConfig(e.to_string()))
            }) {
                Ok(template) => {
                    let engine = XrayPatternihaEngine::from_raw_json(
                        xray.binary_path,
                        Some(xray.sha256),
                        template,
                        slice.len().clamp(1, 8),
                        "https://cp.cloudflare.com/generate_204",
                    );
                    if let Err(err) = engine.verify_batch(&mut slice, &ctx).await {
                        notes.push(format!("Xray WG error: {err}"));
                    } else {
                        for (pos, res) in slice.into_iter().enumerate() {
                            total_checked = total_checked.saturating_add(1);
                            if res.verified_by_core {
                                total_ok = total_ok.saturating_add(1);
                            }
                            passed[wg_indices[pos]] = res;
                        }
                    }
                }
                Err(err) => notes.push(format!("Xray WG config error: {err}")),
            }
        } else {
            notes.push("WG/Xray skipped: download Xray-core in Core Manager".to_string());
        }
    }

    if !masque_indices.is_empty() && !host.cancel.is_cancelled() {
        let raw_cfg = settings.usque_config_json.trim();
        if raw_cfg.is_empty() {
            notes.push("MASQUE/usque skipped: paste usque config.json".to_string());
        } else if let Ok(Some(usque)) = host.cores.get_core("usque").await {
            match serde_json::from_str::<Value>(raw_cfg) {
                Ok(cfg) => {
                    let mut slice: Vec<ScanResult> =
                        masque_indices.iter().map(|&i| passed[i].clone()).collect();
                    let engine = UsqueMasqueEngine::new(
                        usque.binary_path,
                        Some(usque.sha256),
                        cfg,
                        active_sni,
                        "https://cp.cloudflare.com/generate_204",
                    );
                    if let Err(err) = engine.verify_batch(&mut slice, &ctx).await {
                        notes.push(format!("usque MASQUE error: {err}"));
                    } else {
                        for (pos, res) in slice.into_iter().enumerate() {
                            total_checked = total_checked.saturating_add(1);
                            if res.verified_by_core {
                                total_ok = total_ok.saturating_add(1);
                            }
                            passed[masque_indices[pos]] = res;
                        }
                    }
                }
                Err(err) => notes.push(format!("Invalid usque config.json: {err}")),
            }
        } else {
            notes.push("MASQUE/usque skipped: download usque in Core Manager".to_string());
        }
    }

    let mut summary = format!("Real-tunnel verification: {total_ok}/{total_checked} passed");
    if !notes.is_empty() {
        summary.push_str(&format!(" ({})", notes.join("; ")));
    }
    host.emit(ScanEvent::Warning { message: summary }).await;
}

#[async_trait]
impl ScannerPlugin for WarpPlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest {
            id: WARP_PLUGIN_ID.to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            name: LocalizedText::new("WARP / MASQUE", "WARP / MASQUE"),
            description: LocalizedText::new(
                "WireGuard, AmneziaWG (Jc/I1-I5), and MASQUE H3/H2 scanner & config generator.",
                "اسکنر و تولیدکننده کانفیگ WireGuard، AmneziaWG و MASQUE H3/H2.",
            ),
            icon: "zap".to_string(),
            requires_proxy_core: false,
            columns: vec![
                ColumnDef {
                    field_path: "ip".to_string(),
                    label: LocalizedText::new("Address", "آدرس"),
                    align: ColumnAlign::Start,
                    kind: ColumnKind::Text,
                    sortable: true,
                },
                ColumnDef {
                    field_path: "port".to_string(),
                    label: LocalizedText::new("Port", "پورت"),
                    align: ColumnAlign::Start,
                    kind: ColumnKind::Number,
                    sortable: true,
                },
                ColumnDef {
                    field_path: "proto".to_string(),
                    label: LocalizedText::new("Proto", "پروتکل"),
                    align: ColumnAlign::Center,
                    kind: ColumnKind::Badge,
                    sortable: true,
                },
                ColumnDef {
                    field_path: "score".to_string(),
                    label: LocalizedText::new("Score", "امتیاز"),
                    align: ColumnAlign::End,
                    kind: ColumnKind::Score,
                    sortable: true,
                },
                ColumnDef {
                    field_path: "rtt".to_string(),
                    label: LocalizedText::new("RTT (ms)", "تأخیر (ms)"),
                    align: ColumnAlign::End,
                    kind: ColumnKind::Number,
                    sortable: true,
                },
                ColumnDef {
                    field_path: "jitter".to_string(),
                    label: LocalizedText::new("Jitter", "Jitter"),
                    align: ColumnAlign::End,
                    kind: ColumnKind::Number,
                    sortable: true,
                },
                ColumnDef {
                    field_path: "loss_pct".to_string(),
                    label: LocalizedText::new("Loss", "ریزش"),
                    align: ColumnAlign::End,
                    kind: ColumnKind::Text,
                    sortable: true,
                },
                ColumnDef {
                    field_path: "profile".to_string(),
                    label: LocalizedText::new("Profile / SNI", "پروفایل / SNI"),
                    align: ColumnAlign::Start,
                    kind: ColumnKind::Text,
                    sortable: true,
                },
                ColumnDef {
                    field_path: "mtu".to_string(),
                    label: LocalizedText::new("MTU", "MTU"),
                    align: ColumnAlign::End,
                    kind: ColumnKind::Number,
                    sortable: true,
                },
                ColumnDef {
                    field_path: "pop".to_string(),
                    label: LocalizedText::new("PoP", "دیتاسنتر"),
                    align: ColumnAlign::Start,
                    kind: ColumnKind::Badge,
                    sortable: true,
                },
                ColumnDef {
                    field_path: "core".to_string(),
                    label: LocalizedText::new("Core", "هسته"),
                    align: ColumnAlign::Center,
                    kind: ColumnKind::Badge,
                    sortable: true,
                },
            ],
            export_formats: vec![
                ExportFormatDef {
                    id: "wg_conf".to_string(),
                    label: LocalizedText::new("WG .conf", "WG .conf"),
                    file_extension: "conf".to_string(),
                },
                ExportFormatDef {
                    id: "awg_conf".to_string(),
                    label: LocalizedText::new("AWG .conf", "AWG .conf"),
                    file_extension: "conf".to_string(),
                },
                ExportFormatDef {
                    id: "xray_json".to_string(),
                    label: LocalizedText::new("Xray JSON", "Xray JSON"),
                    file_extension: "json".to_string(),
                },
                ExportFormatDef {
                    id: "singbox_json".to_string(),
                    label: LocalizedText::new("sing-box JSON", "sing-box JSON"),
                    file_extension: "json".to_string(),
                },
                ExportFormatDef {
                    id: "usque_json".to_string(),
                    label: LocalizedText::new("usque JSON", "usque JSON"),
                    file_extension: "json".to_string(),
                },
                ExportFormatDef {
                    id: "mihomo_yaml".to_string(),
                    label: LocalizedText::new("Mihomo MASQUE", "Mihomo MASQUE"),
                    file_extension: "yaml".to_string(),
                },
            ],
            external_cores: Vec::new(),
        }
    }

    fn settings_schema(&self) -> Vec<SettingField> {
        vec![
            SettingField {
                key: "protocol".to_string(),
                group: LocalizedText::new("General", "عمومی"),
                label: LocalizedText::new("Protocol", "پروتکل"),
                hint: None,
                kind: SettingFieldKind::Select,
                default_value: json!("dual"),
                placeholder: None,
                min: None,
                max: None,
                options: vec![
                    SelectOption {
                        value: "dual".to_string(),
                        label: LocalizedText::new("Dual (AWG + MASQUE)", "ترکیبی (AWG + MASQUE)"),
                    },
                    SelectOption {
                        value: "amnezia_wg".to_string(),
                        label: LocalizedText::new("AmneziaWG", "AmneziaWG"),
                    },
                    SelectOption {
                        value: "wire_guard".to_string(),
                        label: LocalizedText::new("WireGuard", "WireGuard"),
                    },
                    SelectOption {
                        value: "masque_h3".to_string(),
                        label: LocalizedText::new("MASQUE H3 (QUIC)", "MASQUE H3 (QUIC)"),
                    },
                    SelectOption {
                        value: "masque_h2".to_string(),
                        label: LocalizedText::new("MASQUE H2 (TLS)", "MASQUE H2 (TLS)"),
                    },
                ],
            },
            SettingField {
                key: "max_candidates".to_string(),
                group: LocalizedText::new("General", "عمومی"),
                label: LocalizedText::new("Candidates", "تعداد کاندیدا"),
                hint: None,
                kind: SettingFieldKind::Number,
                default_value: json!(240),
                placeholder: None,
                min: Some(1.0),
                max: Some(10000.0),
                options: Vec::new(),
            },
        ]
    }

    fn default_settings(&self) -> Value {
        serde_json::to_value(WarpSettings::default()).unwrap_or_else(|_| json!({}))
    }

    fn validate_settings(&self, settings: &Value) -> CoreResult<()> {
        validate_warp_settings(&parse_settings(settings)?)
    }

    async fn run(&self, raw_settings: &Value, host: HostServices) -> CoreResult<Vec<ScanResult>> {
        let mut settings = parse_settings(raw_settings)?;
        validate_warp_settings(&settings)?;
        let started = Instant::now();
        let timeout = Duration::from_millis(settings.timeout_ms);
        let samples = settings.effective_sample_count();

        // Populate CPS template strings when user selected a named preset without manual overrides.
        if settings.amnezia.noise_preset != NoisePreset::Custom
            && settings.amnezia.i1.trim().is_empty()
        {
            let preset = settings.amnezia.noise_preset;
            apply_noise_preset(&mut settings.amnezia, preset);
        }

        host.emit(ScanEvent::PhaseChanged {
            phase: ScanPhase::GeneratingTargets,
        })
        .await;

        let targets = build_target_list(&settings, &host).await?;
        let total = targets.len();
        if total == 0 {
            host.emit(ScanEvent::Finished {
                total_passed: 0,
                elapsed_ms: started.elapsed().as_millis() as u64,
            })
            .await;
            return Ok(Vec::new());
        }

        host.emit(ScanEvent::PhaseChanged {
            phase: ScanPhase::Calibrating,
        })
        .await;

        let wg_keys: Option<(String, String)> = {
            let priv_k = settings.account.private_key.trim().replace(' ', "+");
            let pub_k = settings.account.server_public_key.trim().replace(' ', "+");
            if !priv_k.is_empty() {
                let effective_pub = if pub_k.is_empty() {
                    crate::models::CLOUDFLARE_WARP_SERVER_PUBKEY.to_string()
                } else {
                    pub_k
                };
                Some((priv_k, effective_pub))
            } else {
                None
            }
        };
        if wg_keys.is_none()
            && matches!(
                settings.protocol,
                WarpProtocol::WireGuard | WarpProtocol::AmneziaWg | WarpProtocol::Dual
            )
        {
            host.emit(ScanEvent::Warning {
                message: "No WARP account registered — running unauthenticated UDP probe. Register in Account tab for real Noise_IKpsk2/AWG handshake verification.".to_string(),
            })
            .await;
        }

        let mut active_amnezia = settings.amnezia.clone();
        if settings.auto_search_noise && settings.protocol != WarpProtocol::WireGuard {
            if let Some(winner) = auto_search_noise_profile(
                &targets,
                &active_amnezia,
                &settings.account.reserved,
                wg_keys.clone(),
                timeout.min(Duration::from_millis(1600)),
                &host,
            )
            .await
            {
                let preset_name = winner.noise_preset.as_str().to_string();
                active_amnezia = winner;
                host.emit(ScanEvent::Warning {
                    message: format!("Auto-selected AmneziaWG Noise/I1 preset: {preset_name}"),
                })
                .await;
            }
        }

        let mut active_sni = settings.masque_sni.clone();
        if settings.auto_search_sni && !settings.masque_sni_candidates.is_empty() {
            if let Some((sample_masque, _)) = targets
                .iter()
                .find(|(_, k)| matches!(k, TargetKind::MasqueH2 | TargetKind::MasqueH3))
            {
                let mut pool = settings.masque_sni_candidates.clone();
                if !active_sni.trim().is_empty() {
                    pool.insert(0, active_sni.clone());
                }
                if let Some(best_sni) = find_working_masque_sni(
                    sample_masque.ip,
                    443,
                    &pool,
                    timeout.min(Duration::from_millis(1800)),
                    &host.cancel,
                )
                .await
                {
                    active_sni = best_sni.clone();
                    host.emit(ScanEvent::Warning {
                        message: format!("Auto-selected MASQUE SNI: {best_sni}"),
                    })
                    .await;
                }
            }
        }

        host.emit(ScanEvent::PhaseChanged {
            phase: ScanPhase::Probing,
        })
        .await;

        let mut queue = std::collections::VecDeque::from(targets);
        let mut join_set: JoinSet<CoreResult<ProbeTaskOutcome>> = JoinSet::new();
        let mut passed: Vec<ScanResult> = Vec::new();
        let mut pending_batch: Vec<ScanResult> = Vec::new();
        let mut processed = 0usize;
        let mut rejected = 0usize;
        let mut diag_timeouts = 0usize;
        let mut diag_non_wg = 0usize;
        let mut diag_sock_errs = 0usize;
        let mut diag_sample: Option<String> = None;
        let mut last_flush = Instant::now();
        let mtu = if settings.account.mtu == 0 {
            1280
        } else {
            settings.account.mtu
        };
        let concurrency = settings.concurrency.max(1);
        let reserved = settings.account.reserved.clone();

        loop {
            if host.cancel.is_cancelled() {
                join_set.abort_all();
                host.emit(ScanEvent::PhaseChanged {
                    phase: ScanPhase::Cancelled,
                })
                .await;
                return Err(CoreError::Cancelled);
            }

            while join_set.len() < concurrency {
                let Some((candidate, kind)) = queue.pop_front() else {
                    break;
                };
                let amz = active_amnezia.clone();
                let res_str = reserved.clone();
                let sni = active_sni.clone();
                let keys = wg_keys.clone();
                let token = host.cancel.clone();
                join_set.spawn(async move {
                    let key_refs = keys.as_ref().map(|(a, b)| (a.as_str(), b.as_str()));
                    let res = match kind {
                        TargetKind::WireGuard => {
                            let neutral = AmneziaConfig {
                                jc: 0,
                                i1: String::new(),
                                i2: String::new(),
                                i3: String::new(),
                                i4: String::new(),
                                i5: String::new(),
                                ..AmneziaConfig::default()
                            };
                            match probe_wg_udp_detailed(
                                candidate.ip,
                                candidate.port,
                                &neutral,
                                &res_str,
                                key_refs,
                                samples,
                                timeout,
                                &token,
                            )
                            .await
                            {
                                Ok(WgProbeResult::Hit(o)) => ProbeTaskOutcome::Hit(Box::new(
                                    outcome_to_result(candidate, o, &sni, mtu),
                                )),
                                Ok(miss) => ProbeTaskOutcome::Miss(miss),
                                Err(CoreError::Cancelled) => return Err(CoreError::Cancelled),
                                Err(err) => ProbeTaskOutcome::Error(err.to_string()),
                            }
                        }
                        TargetKind::AmneziaWg => {
                            match probe_wg_udp_detailed(
                                candidate.ip,
                                candidate.port,
                                &amz,
                                &res_str,
                                key_refs,
                                samples,
                                timeout,
                                &token,
                            )
                            .await
                            {
                                Ok(WgProbeResult::Hit(o)) => ProbeTaskOutcome::Hit(Box::new(
                                    outcome_to_result(candidate, o, &sni, mtu),
                                )),
                                Ok(miss) => ProbeTaskOutcome::Miss(miss),
                                Err(CoreError::Cancelled) => return Err(CoreError::Cancelled),
                                Err(err) => ProbeTaskOutcome::Error(err.to_string()),
                            }
                        }
                        TargetKind::MasqueH3 => {
                            match probe_masque_h3(
                                candidate.ip,
                                candidate.port,
                                samples,
                                timeout,
                                &token,
                            )
                            .await
                            {
                                Ok(Some(o)) => ProbeTaskOutcome::Hit(Box::new(outcome_to_result(
                                    candidate, o, &sni, mtu,
                                ))),
                                Ok(None) => ProbeTaskOutcome::Miss(WgProbeResult::Timeout),
                                Err(CoreError::Cancelled) => return Err(CoreError::Cancelled),
                                Err(err) => ProbeTaskOutcome::Error(err.to_string()),
                            }
                        }
                        TargetKind::MasqueH2 => {
                            match probe_masque_h2(
                                candidate.ip,
                                candidate.port,
                                &sni,
                                timeout,
                                &token,
                            )
                            .await
                            {
                                Ok(Some(o)) => ProbeTaskOutcome::Hit(Box::new(outcome_to_result(
                                    candidate, o, &sni, mtu,
                                ))),
                                Ok(None) => ProbeTaskOutcome::Miss(WgProbeResult::Timeout),
                                Err(CoreError::Cancelled) => return Err(CoreError::Cancelled),
                                Err(err) => ProbeTaskOutcome::Error(err.to_string()),
                            }
                        }
                    };
                    Ok(res)
                });
            }

            if join_set.is_empty() && queue.is_empty() {
                break;
            }

            let maybe_joined = tokio::select! {
                _ = host.cancel.cancelled() => {
                    join_set.abort_all();
                    host.emit(ScanEvent::PhaseChanged { phase: ScanPhase::Cancelled }).await;
                    return Err(CoreError::Cancelled);
                }
                next = join_set.join_next() => next,
            };
            let Some(joined) = maybe_joined else {
                continue;
            };

            processed = processed.saturating_add(1);
            match joined {
                Ok(Ok(ProbeTaskOutcome::Hit(boxed))) => {
                    let res = *boxed;
                    passed.push(res.clone());
                    pending_batch.push(res);
                    if settings.stop_after_n > 0 && passed.len() >= settings.stop_after_n {
                        join_set.abort_all();
                        queue.clear();
                    }
                }
                Ok(Ok(ProbeTaskOutcome::Miss(miss))) => {
                    rejected = rejected.saturating_add(1);
                    match miss {
                        WgProbeResult::Timeout => {
                            diag_timeouts = diag_timeouts.saturating_add(1);
                        }
                        WgProbeResult::NonWgReply { len, msg_type } => {
                            diag_non_wg = diag_non_wg.saturating_add(1);
                            if diag_sample.is_none() {
                                diag_sample =
                                    Some(format!("non-WG reply len={len} type={msg_type}"));
                            }
                        }
                        WgProbeResult::SocketError(err) => {
                            diag_sock_errs = diag_sock_errs.saturating_add(1);
                            if diag_sample.is_none() {
                                diag_sample = Some(format!("udp err: {err}"));
                            }
                        }
                        WgProbeResult::Hit(_) => {}
                    }
                }
                Ok(Ok(ProbeTaskOutcome::Error(err))) => {
                    rejected = rejected.saturating_add(1);
                    diag_sock_errs = diag_sock_errs.saturating_add(1);
                    if diag_sample.is_none() {
                        diag_sample = Some(err);
                    }
                }
                Ok(Err(CoreError::Cancelled)) => {
                    join_set.abort_all();
                    return Err(CoreError::Cancelled);
                }
                _ => {
                    rejected = rejected.saturating_add(1);
                }
            }

            if pending_batch.len() >= 12 || last_flush.elapsed() >= EVENT_FLUSH_INTERVAL {
                if !pending_batch.is_empty() {
                    let batch = std::mem::take(&mut pending_batch);
                    host.emit(ScanEvent::ResultBatch { results: batch }).await;
                }
                host.emit(ScanEvent::Progress(ScanProgress {
                    phase: Some(ScanPhase::Probing),
                    active_stage: None,
                    total_candidates: total,
                    processed,
                    passed: passed.len(),
                    rejected,
                    in_flight: join_set.len(),
                    current_concurrency: concurrency,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    ..ScanProgress::default()
                }))
                .await;
                last_flush = Instant::now();
            }
        }

        if !pending_batch.is_empty() {
            host.emit(ScanEvent::ResultBatch {
                results: std::mem::take(&mut pending_batch),
            })
            .await;
        }
        if passed.is_empty() {
            let note = diag_sample
                .as_deref()
                .map(|s| format!(" | sample: {s}"))
                .unwrap_or_default();
            host.emit(ScanEvent::Warning {
                message: format!(
                    "0 hits — timeouts: {diag_timeouts}, non-WG replies: {diag_non_wg}, socket/key errors: {diag_sock_errs}{note}"
                ),
            })
            .await;
        }

        passed.sort_by(|a, b| b.score.total_cmp(&a.score));
        if settings.verify_with_core && !passed.is_empty() && !host.cancel.is_cancelled() {
            run_real_tunnel_verification(&mut passed, &settings, &active_sni, &host).await;
            for item in &mut passed {
                item.score = score_warp_result(item);
            }
            passed.sort_by(|a, b| {
                b.verified_by_core
                    .cmp(&a.verified_by_core)
                    .then_with(|| b.score.total_cmp(&a.score))
            });
        }
        host.emit(ScanEvent::PhaseChanged {
            phase: ScanPhase::Scoring,
        })
        .await;
        if !passed.is_empty() {
            host.emit(ScanEvent::ResultBatch {
                results: passed.clone(),
            })
            .await;
        }
        host.emit(ScanEvent::Finished {
            total_passed: passed.len(),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
        .await;
        host.emit(ScanEvent::PhaseChanged {
            phase: ScanPhase::Completed,
        })
        .await;

        Ok(passed)
    }

    fn export_custom(
        &self,
        format_id: &str,
        results: &[ScanResult],
        raw_settings: &Value,
    ) -> CoreResult<Option<String>> {
        let settings = parse_settings(raw_settings)?;
        let out = match format_id {
            "wg_conf" => export_wg_conf(results, &settings, false)?,
            "awg_conf" => export_wg_conf(results, &settings, true)?,
            "xray_json" => export_xray_json(results, &settings)?,
            "singbox_json" => export_singbox_json(results, &settings)?,
            "usque_json" => export_usque_json(results, &settings)?,
            "mihomo_yaml" => export_mihomo_masque_yaml(results, &settings)?,
            _ => return Ok(None),
        };
        Ok(Some(out))
    }

    fn sanitize_settings_for_history(&self, settings: &Value) -> Value {
        serde_json::from_value::<WarpSettings>(settings.clone())
            .map(|s| serde_json::to_value(s.sanitized_for_history()).unwrap_or_else(|_| json!({})))
            .unwrap_or_else(|_| json!({}))
    }
}

/// Helper re-exported for UI generators calling the plugin crate directly.
pub fn build_amnezia_preset(
    version: AmneziaVersion,
    preset: NoisePreset,
    cover_domain: &str,
) -> AmneziaConfig {
    generate_amnezia_config_with_domain(version, preset, cover_domain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_and_defaults_are_valid() -> CoreResult<()> {
        let plugin = WarpPlugin::new();
        assert_eq!(plugin.manifest().id, WARP_PLUGIN_ID);
        plugin.validate_settings(&plugin.default_settings())
    }

    #[test]
    fn rejects_invalid_junk_bounds() {
        let plugin = WarpPlugin::new();
        let mut settings = WarpSettings::default();
        settings.amnezia.jmin = 200;
        settings.amnezia.jmax = 50;
        let val = serde_json::to_value(settings).unwrap_or_else(|_| json!({}));
        assert!(plugin.validate_settings(&val).is_err());
    }
}
