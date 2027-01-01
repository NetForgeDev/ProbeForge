//! Built-in Edge/CDN IP scanner plugin (`cloudflare-edge`) implementing [`nf_core::ScannerPlugin`].

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use nf_config::{IpVersionMode, ProxyEndpoint, ScanMode, ScanSettings};
use nf_core::{
    ColumnAlign, ColumnDef, ColumnKind, CoreBinaryInfo, CoreError, CoreResult, ExportFormatDef,
    Exporter, HostServices, LocalizedText, PluginManifest, ProxyEngine, ScanEvent, ScanResult,
    ScannerPlugin, SettingField, SettingFieldKind,
};
use nf_engines::XrayPatternihaEngine;
use nf_export::ShareUriExporter;
use nf_probes::select_best_domain;
use nf_scanner::ScanOrchestrator;
use nf_targets::{CidrIpSource, SamplerConfig};
use serde_json::{json, Value};

/// Stable plugin identifier shared across SQLite history, UI storage, and IPC events.
pub const EDGE_PLUGIN_ID: &str = "cloudflare-edge";

/// Multi-stage Edge/CDN scanner supporting config-less deep probes and pooled Xray verification.
#[derive(Debug, Default)]
pub struct EdgePlugin;

impl EdgePlugin {
    pub const fn new() -> Self {
        Self
    }
}

/// Zero-packet routing table check to see if this host has an outbound IPv6 route.
fn has_ipv6_route() -> bool {
    std::net::UdpSocket::bind("[::]:0")
        .and_then(|sock| sock.connect("[2606:4700:4700::1111]:443"))
        .is_ok()
}

fn parse_settings(raw: &Value) -> CoreResult<ScanSettings> {
    serde_json::from_value(raw.clone())
        .map_err(|e| CoreError::InvalidConfig(format!("invalid edge scanner settings: {e}")))
}

fn build_xray_engine(
    settings: &ScanSettings,
    managed_core: Option<&CoreBinaryInfo>,
) -> CoreResult<Option<Arc<dyn ProxyEngine>>> {
    if settings.mode != ScanMode::RealCore {
        return Ok(None);
    }

    let explicit_bin = settings
        .core
        .binary_path
        .as_deref()
        .filter(|p| !p.trim().is_empty())
        .map(ToOwned::to_owned);
    let bin = explicit_bin
        .or_else(|| managed_core.map(|c| c.binary_path.to_string_lossy().into_owned()))
        .ok_or_else(|| {
            CoreError::Engine(
                "Xray-core is not installed. Click 'Download Xray-core' first.".to_string(),
            )
        })?;
    let expected_sha256 = settings
        .core
        .expected_sha256
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| managed_core.map(|c| c.sha256.clone()));

    if let Some(raw_json) = settings
        .core
        .raw_outbound_json
        .as_deref()
        .filter(|j| !j.trim().is_empty())
    {
        let value: Value = serde_json::from_str(raw_json)
            .map_err(|e| CoreError::InvalidConfig(format!("Invalid raw outbound JSON: {e}")))?;
        return Ok(Some(Arc::new(XrayPatternihaEngine::from_raw_json(
            bin,
            expected_sha256,
            value,
            settings.core.pool_batch_size,
            settings.core.test_url_204.clone(),
        ))));
    }

    let uri = settings
        .core
        .test_uri
        .as_deref()
        .filter(|u| !u.trim().is_empty())
        .ok_or_else(|| {
            CoreError::InvalidConfig(
                "A test URI or Raw Outbound JSON is required for Real-Core mode.".to_string(),
            )
        })?;
    let template = ProxyEndpoint::parse(uri)?;
    Ok(Some(Arc::new(XrayPatternihaEngine::new(
        bin,
        expected_sha256,
        template,
        settings.core.pool_batch_size,
        settings.core.test_url_204.clone(),
    ))))
}

#[async_trait]
impl ScannerPlugin for EdgePlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest {
            id: EDGE_PLUGIN_ID.to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            name: LocalizedText::new("Edge / CDN", "Edge / CDN"),
            description: LocalizedText::new(
                "Multi-stage IPv4/IPv6 edge & CDN scanner with pooled Xray verification.",
                "اسکنر چندمرحله‌ای IPv4/IPv6 برای CDNها با تأیید زنده استخر Xray.",
            ),
            icon: "globe".to_string(),
            requires_proxy_core: true,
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
                    field_path: "pop".to_string(),
                    label: LocalizedText::new("PoP", "دیتاسنتر"),
                    align: ColumnAlign::Start,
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
                    field_path: "dl".to_string(),
                    label: LocalizedText::new("DL (Mb)", "دانلود (Mb)"),
                    align: ColumnAlign::End,
                    kind: ColumnKind::Number,
                    sortable: true,
                },
                ColumnDef {
                    field_path: "ul".to_string(),
                    label: LocalizedText::new("UL (Mb)", "آپلود (Mb)"),
                    align: ColumnAlign::End,
                    kind: ColumnKind::Number,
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
            export_formats: vec![ExportFormatDef {
                id: "share_uri".to_string(),
                label: LocalizedText::new("Share URI", "Share URI"),
                file_extension: "txt".to_string(),
            }],
            external_cores: Vec::new(),
        }
    }

    fn settings_schema(&self) -> Vec<SettingField> {
        vec![
            SettingField {
                key: "max_candidates".to_string(),
                group: LocalizedText::new("General", "عمومی"),
                label: LocalizedText::new("Candidates", "تعداد کاندیدا"),
                hint: None,
                kind: SettingFieldKind::Number,
                default_value: json!(400),
                placeholder: None,
                min: Some(1.0),
                max: Some(20000.0),
                options: Vec::new(),
            },
            SettingField {
                key: "timeout_ms".to_string(),
                group: LocalizedText::new("General", "عمومی"),
                label: LocalizedText::new("Timeout (ms)", "تایم‌اوت (ms)"),
                hint: None,
                kind: SettingFieldKind::Number,
                default_value: json!(4000),
                placeholder: None,
                min: Some(250.0),
                max: Some(30000.0),
                options: Vec::new(),
            },
        ]
    }

    fn default_settings(&self) -> Value {
        serde_json::to_value(ScanSettings::default()).unwrap_or_else(|_| json!({}))
    }

    fn validate_settings(&self, settings: &Value) -> CoreResult<()> {
        parse_settings(settings)?.validate()
    }

    async fn run(&self, raw_settings: &Value, host: HostServices) -> CoreResult<Vec<ScanResult>> {
        let mut active_settings = parse_settings(raw_settings)?;
        active_settings.validate()?;

        let managed_core = if active_settings.mode == ScanMode::RealCore {
            host.cores.get_core("xray-patterniha").await.ok().flatten()
        } else {
            None
        };
        let engine = build_xray_engine(&active_settings, managed_core.as_ref())?;

        let mut sampler = SamplerConfig::cloudflare_default(
            active_settings.ports.clone(),
            active_settings.max_candidates,
        );
        if !active_settings.custom_cidrs.is_empty() {
            sampler.name = "custom-cidrs".to_string();
            sampler.cidrs = active_settings.custom_cidrs.clone();
        } else if let Ok(Some(ranges)) = host.storage.load_ranges("cloudflare").await {
            if !ranges.is_empty() {
                sampler.name = "range-store-cloudflare".to_string();
                sampler.cidrs = ranges;
            }
        }
        sampler.ipv4_per_slash24 = active_settings.ipv4_per_slash24;
        sampler.ipv6_per_prefix = active_settings.ipv6_per_prefix;
        sampler.one_per_slash24_first = active_settings.whitelist_hunt;
        sampler.include_v4 = matches!(
            active_settings.ip_version,
            IpVersionMode::V4Only | IpVersionMode::DualStack
        );
        sampler.include_v6 = matches!(
            active_settings.ip_version,
            IpVersionMode::V6Only | IpVersionMode::DualStack
        );

        if sampler.include_v6 && !has_ipv6_route() {
            host.emit(ScanEvent::Warning {
                message: "OS reported no direct route to 2606:4700:4700::1111; IPv6 candidates will still be probed."
                    .to_string(),
            })
            .await;
        }

        let current_sni = active_settings.tls.sni.clone().unwrap_or_default();
        let should_auto_pick = !active_settings.tls.sni_candidates.is_empty()
            && !active_settings.enable_ws_upgrade
            && (current_sni.is_empty()
                || active_settings
                    .tls
                    .sni_candidates
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(&current_sni)));
        if should_auto_pick {
            let mut pool = active_settings.tls.sni_candidates.clone();
            if !current_sni.is_empty() {
                pool.insert(0, current_sni.clone());
            }
            if let Some(best) = select_best_domain(
                &pool,
                Duration::from_millis(2500),
                active_settings.tls.allow_insecure,
                host.cancel.clone(),
            )
            .await
            {
                let prev_host = active_settings.tls.host_header.clone().unwrap_or_default();
                let host_tracks_sni =
                    prev_host.trim().is_empty() || prev_host.eq_ignore_ascii_case(&current_sni);
                active_settings.tls.sni = Some(best.domain.clone());
                if host_tracks_sni {
                    active_settings.tls.host_header = Some(best.domain.clone());
                }
                host.emit(ScanEvent::Warning {
                    message: format!(
                        "Auto-selected test domain: {} ({:.0} ms)",
                        best.domain, best.rtt_ms
                    ),
                })
                .await;
            } else {
                host.emit(ScanEvent::Warning {
                    message: "No domain in SNI pool responded via DNS — continuing direct IP scan without aborting."
                        .to_string(),
                })
                .await;
            }
        }

        let source = CidrIpSource::new(sampler);
        let orchestrator = ScanOrchestrator::with_defaults(active_settings, engine);
        orchestrator.run(&source, host.cancel, host.event_tx).await
    }

    fn export_custom(
        &self,
        format_id: &str,
        results: &[ScanResult],
        settings: &Value,
    ) -> CoreResult<Option<String>> {
        if format_id != "share_uri" {
            return Ok(None);
        }
        let parsed = parse_settings(settings)?;
        let raw_uri = parsed
            .core
            .test_uri
            .as_deref()
            .filter(|u| !u.trim().is_empty())
            .ok_or_else(|| {
                CoreError::InvalidConfig(
                    "a vless://, vmess://, or trojan:// URI is required".to_string(),
                )
            })?;
        Ok(Some(ShareUriExporter::from_uri(raw_uri)?.export(results)?))
    }

    fn sanitize_settings_for_history(&self, settings: &Value) -> Value {
        let mut copy = settings.clone();
        if let Some(core) = copy.get_mut("core").and_then(Value::as_object_mut) {
            core.remove("test_uri");
            core.remove("raw_outbound_json");
        }
        copy
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_and_defaults_are_valid() -> CoreResult<()> {
        let plugin = EdgePlugin::new();
        assert_eq!(plugin.manifest().id, EDGE_PLUGIN_ID);
        assert!(plugin.manifest().requires_proxy_core);
        plugin.validate_settings(&plugin.default_settings())
    }

    #[test]
    fn validates_real_core_requires_uri_or_raw_json() {
        let plugin = EdgePlugin::new();
        let mut settings = ScanSettings {
            mode: ScanMode::RealCore,
            ..ScanSettings::default()
        };
        settings.core.test_uri = None;
        settings.core.raw_outbound_json = None;
        let val = serde_json::to_value(settings).unwrap_or_else(|_| json!({}));
        assert!(plugin.validate_settings(&val).is_err());
    }

    #[test]
    fn sanitize_settings_strips_proxy_secrets() {
        let plugin = EdgePlugin::new();
        let mut settings = ScanSettings::default();
        settings.core.test_uri = Some("vless://secret@example.com:443".to_string());
        settings.core.raw_outbound_json = Some(r#"{"protocol":"vless"}"#.to_string());
        let raw = serde_json::to_value(settings).unwrap_or_else(|_| json!({}));
        let clean = plugin.sanitize_settings_for_history(&raw);
        assert!(clean["core"].get("test_uri").is_none());
        assert!(clean["core"].get("raw_outbound_json").is_none());
    }
}
