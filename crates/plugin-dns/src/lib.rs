//! Advanced pure-Rust DNS tunnel & resolver scanner implementing [`nf_core::ScannerPlugin`].

pub mod codec;
pub mod e2e;
pub mod exporters;
pub mod importer;
pub mod models;
pub mod probe;
pub mod transports;

use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use nf_core::ExportFormatDef;
use nf_core::ExternalCoreDef;
use nf_core::{
    ColumnAlign, ColumnDef, ColumnKind, CoreError, CoreResult, HostServices, IpSource,
    LocalizedText, PluginManifest, ScanEvent, ScanPhase, ScanProgress, ScanResult, ScannerPlugin,
    SelectOption, SettingField, SettingFieldKind,
};
use nf_targets::{CidrIpSource, SamplerConfig};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use tokio::task::JoinSet;

use crate::models::DEFAULT_PUBLIC_RESOLVERS;
use crate::probe::{detect_transparent_intercept, probe_resolver};

pub use e2e::{run_combo_benchmark, ComboBenchmarkReport};
pub use importer::{import_dns_config, DnsImportSummary};
pub use models::{DnsE2eEngine, DnsLocalProto, DnsSettings, DnsTransport, DNS_PLUGIN_ID};

/// Probes one resolver directly for the live single-IP diagnostic tester.
pub async fn test_single_resolver(
    raw_target: &str,
    settings: &DnsSettings,
    cancel: tokio_util::sync::CancellationToken,
) -> CoreResult<Option<ScanResult>> {
    let trimmed = raw_target.trim();
    let (ip_str, explicit_port) = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((h, tail)) = rest.split_once(']') else {
            return Err(CoreError::InvalidTarget(format!(
                "invalid IPv6 target: '{trimmed}'"
            )));
        };
        let p = tail.strip_prefix(':').and_then(|v| v.parse::<u16>().ok());
        (h, p)
    } else if let Some((h, p)) = trimmed.rsplit_once(':') {
        if let Ok(parsed) = p.parse::<u16>() {
            (h, Some(parsed))
        } else {
            (trimmed, None)
        }
    } else {
        (trimmed, None)
    };
    let ip: IpAddr = ip_str
        .parse()
        .map_err(|_| CoreError::InvalidTarget(format!("invalid IP address: '{ip_str}'")))?;
    let mut cfg = settings.clone();
    if let Some(p) = explicit_port {
        cfg.port = p;
    }
    probe_resolver(ip, &cfg, &cancel).await
}

const EVENT_FLUSH_INTERVAL: Duration = Duration::from_millis(120);

/// Pure-Rust DNS scanner evaluating resolvers for DNSTT, NoizDNS, VayDNS, MasterDnsVPN, Slipstream & Soar.
#[derive(Debug, Default)]
pub struct DnsPlugin;

impl DnsPlugin {
    pub const fn new() -> Self {
        Self
    }
}

fn parse_settings(raw: &Value) -> CoreResult<DnsSettings> {
    serde_json::from_value(raw.clone())
        .map_err(|e| CoreError::InvalidConfig(format!("invalid DNS scanner settings: {e}")))
}

fn validate_dns_settings(s: &DnsSettings) -> CoreResult<()> {
    if s.test_domain.trim().is_empty() {
        return Err(CoreError::InvalidConfig(
            "test_domain cannot be empty".to_string(),
        ));
    }
    if s.port == 0 {
        return Err(CoreError::InvalidConfig("port must be > 0".to_string()));
    }
    if s.max_candidates == 0 {
        return Err(CoreError::InvalidConfig(
            "max_candidates must be > 0".to_string(),
        ));
    }
    if s.timeout_ms < 250 {
        return Err(CoreError::InvalidConfig(
            "timeout_ms must be >= 250".to_string(),
        ));
    }
    if s.concurrency == 0 {
        return Err(CoreError::InvalidConfig(
            "concurrency must be > 0".to_string(),
        ));
    }
    Ok(())
}

async fn collect_targets(settings: &DnsSettings, host: &HostServices) -> CoreResult<Vec<IpAddr>> {
    let custom = settings.parsed_custom_targets();
    let entries = if !custom.is_empty() {
        custom
    } else if let Ok(Some(ir)) = host.storage.load_ranges("ir-resolvers").await {
        ir
    } else if let Ok(Some(pub_list)) = host.storage.load_ranges("dns-public").await {
        pub_list
    } else {
        DEFAULT_PUBLIC_RESOLVERS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    };

    let cfg = SamplerConfig {
        name: "dns-targets".to_string(),
        cidrs: entries,
        ports: vec![settings.port],
        include_v4: true,
        include_v6: true,
        max_candidates: settings.max_candidates,
        ipv4_per_slash24: 254,
        ipv6_per_prefix: 16,
        one_per_slash24_first: settings.whitelist_hunt,
        seed: None,
    };
    let generated = CidrIpSource::new(cfg).generate(host.cancel.clone()).await?;
    Ok(generated.into_iter().map(|c| c.ip).collect())
}

#[async_trait]
impl ScannerPlugin for DnsPlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest {
            id: DNS_PLUGIN_ID.to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            name: LocalizedText::new("DNS Tunnel", "اسکنر DNS"),
            description: LocalizedText::new(
                "Anti-hijack DNS resolver scanner for DNSTT, NoizDNS, VayDNS, MasterDnsVPN, Slipstream & Soar.",
                "اسکنر ضد-Hijack برای انتخاب بهترین Resolver برای DNSTT، NoizDNS، VayDNS، MasterDnsVPN، Slipstream و Soar.",
            ),
            icon: "server".to_string(),
            requires_proxy_core: false,
            columns: vec![
                ColumnDef {
                    field_path: "ip".to_string(),
                    label: LocalizedText::new("Resolver", "آدرس DNS"),
                    align: ColumnAlign::Start,
                    kind: ColumnKind::Text,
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
                    field_path: "protocols".to_string(),
                    label: LocalizedText::new("Protocols", "پروتکل‌ها"),
                    align: ColumnAlign::Start,
                    kind: ColumnKind::Text,
                    sortable: false,
                },
                ColumnDef {
                    field_path: "checks".to_string(),
                    label: LocalizedText::new("Checks", "تست‌ها"),
                    align: ColumnAlign::Center,
                    kind: ColumnKind::Badge,
                    sortable: true,
                },
                ColumnDef {
                    field_path: "flags".to_string(),
                    label: LocalizedText::new("Flags", "وضعیت"),
                    align: ColumnAlign::Start,
                    kind: ColumnKind::Text,
                    sortable: false,
                },
                ColumnDef {
                    field_path: "edns".to_string(),
                    label: LocalizedText::new("EDNS", "EDNS"),
                    align: ColumnAlign::End,
                    kind: ColumnKind::Number,
                    sortable: true,
                },
                ColumnDef {
                    field_path: "max_qname".to_string(),
                    label: LocalizedText::new("QNAME", "طول QNAME"),
                    align: ColumnAlign::End,
                    kind: ColumnKind::Number,
                    sortable: true,
                },
                ColumnDef {
                    field_path: "records".to_string(),
                    label: LocalizedText::new("Records", "رکوردها"),
                    align: ColumnAlign::Start,
                    kind: ColumnKind::Text,
                    sortable: false,
                },
                ColumnDef {
                    field_path: "engines".to_string(),
                    label: LocalizedText::new("Engines", "موتورها"),
                    align: ColumnAlign::Start,
                    kind: ColumnKind::Text,
                    sortable: false,
                },
                ColumnDef {
                    field_path: "hijack".to_string(),
                    label: LocalizedText::new("Integrity", "سلامت"),
                    align: ColumnAlign::Center,
                    kind: ColumnKind::Badge,
                    sortable: true,
                },
            ],
            export_formats: vec![
                ExportFormatDef {
                    id: "masterdns_toml".to_string(),
                    label: LocalizedText::new("MasterDns TOML", "MasterDns TOML"),
                    file_extension: "toml".to_string(),
                },
                ExportFormatDef {
                    id: "slipnet_list".to_string(),
                    label: LocalizedText::new("SlipNet", "SlipNet"),
                    file_extension: "txt".to_string(),
                },
                ExportFormatDef {
                    id: "findns_json".to_string(),
                    label: LocalizedText::new("findns/Soar", "findns/Soar"),
                    file_extension: "json".to_string(),
                },
                ExportFormatDef {
                    id: "singbox_dns".to_string(),
                    label: LocalizedText::new("sing-box DNS", "sing-box DNS"),
                    file_extension: "json".to_string(),
                },
                ExportFormatDef {
                    id: "ready_config".to_string(),
                    label: LocalizedText::new("Ready Config", "کانفیگ آماده"),
                    file_extension: "txt".to_string(),
                },
            ],
            external_cores: vec![
                ExternalCoreDef {
                    engine_id: "vaydns-client".to_string(),
                    name: LocalizedText::new("VayDNS Client", "کلاینت VayDNS"),
                    description: LocalizedText::new(
                        "Optimized DNSTT-compatible DNS tunnel client (CC0-1.0) supporting TXT/A/CNAME/MX.",
                        "کلاینت تانل DNS بهینه‌شده سازگار با DNSTT با پشتیبانی از TXT/A/CNAME/MX.",
                    ),
                    github_repo: "net2share/vaydns".to_string(),
                    asset_names: BTreeMap::from([
                        ("windows/x86_64".to_string(), "vaydns-client-windows-amd64.exe".to_string()),
                        ("linux/x86_64".to_string(), "vaydns-client-linux-amd64".to_string()),
                        ("linux/aarch64".to_string(), "vaydns-client-linux-arm64".to_string()),
                        ("macos/x86_64".to_string(), "vaydns-client-darwin-amd64".to_string()),
                        ("macos/aarch64".to_string(), "vaydns-client-darwin-arm64".to_string()),
                    ]),
                    binary_name: "vaydns-client".to_string(),
                },
                ExternalCoreDef {
                    engine_id: "masterdnsvpn".to_string(),
                    name: LocalizedText::new("MasterDnsVPN Client", "کلاینت MasterDnsVPN"),
                    description: LocalizedText::new(
                        "Low-overhead multi-resolver ARQ DNS VPN client (MIT) built for restricted networks.",
                        "کلاینت VPN روی DNS با سربار بسیار کم، چند-Resolver هم‌زمان و تست MTU خودکار.",
                    ),
                    github_repo: "masterking32/MasterDnsVPN".to_string(),
                    asset_names: BTreeMap::from([
                        ("windows/x86_64".to_string(), "MasterDnsVPN_Client_Windows_AMD64.zip".to_string()),
                        ("windows/aarch64".to_string(), "MasterDnsVPN_Client_Windows_ARM64.zip".to_string()),
                        ("linux/x86_64".to_string(), "MasterDnsVPN_Client_Linux_AMD64.zip".to_string()),
                        ("linux/aarch64".to_string(), "MasterDnsVPN_Client_Linux_ARM64.zip".to_string()),
                        ("macos/x86_64".to_string(), "MasterDnsVPN_Client_MacOS_AMD64.zip".to_string()),
                        ("macos/aarch64".to_string(), "MasterDnsVPN_Client_MacOS_ARM64.zip".to_string()),
                    ]),
                    binary_name: "MasterDnsVPN".to_string(),
                },
            ],
        }
    }

    fn settings_schema(&self) -> Vec<SettingField> {
        let g_gen = LocalizedText::new("General", "عمومی");
        let g_tgt = LocalizedText::new("Targets", "اهداف");
        let g_chk = LocalizedText::new("Tunnel Checks", "بررسی‌های تانل");
        vec![
            SettingField {
                key: "transport".to_string(),
                group: g_gen.clone(),
                label: LocalizedText::new("Transport", "ترنسپورت"),
                hint: None,
                kind: SettingFieldKind::Select,
                default_value: json!("udp"),
                placeholder: None,
                min: None,
                max: None,
                options: vec![
                    SelectOption {
                        value: "udp".to_string(),
                        label: LocalizedText::new("UDP :53", "UDP :53"),
                    },
                    SelectOption {
                        value: "tcp".to_string(),
                        label: LocalizedText::new("TCP :53", "TCP :53"),
                    },
                    SelectOption {
                        value: "udp_and_tcp".to_string(),
                        label: LocalizedText::new("UDP + TCP :53", "UDP + TCP :53"),
                    },
                    SelectOption {
                        value: "dot".to_string(),
                        label: LocalizedText::new("DoT :853 (TLS)", "DoT :853 (TLS)"),
                    },
                    SelectOption {
                        value: "doh".to_string(),
                        label: LocalizedText::new("DoH :443 (HTTPS)", "DoH :443 (HTTPS)"),
                    },
                    SelectOption {
                        value: "doq".to_string(),
                        label: LocalizedText::new("DoQ :853 (QUIC)", "DoQ :853 (QUIC)"),
                    },
                    SelectOption {
                        value: "doh3".to_string(),
                        label: LocalizedText::new("DoH3 :443 (QUIC)", "DoH3 :443 (QUIC)"),
                    },
                    SelectOption {
                        value: "dnscrypt".to_string(),
                        label: LocalizedText::new("DNSCrypt v2", "DNSCrypt v2"),
                    },
                    SelectOption {
                        value: "odoh".to_string(),
                        label: LocalizedText::new("ODoH (RFC 9230)", "ODoH (RFC 9230)"),
                    },
                    SelectOption {
                        value: "all".to_string(),
                        label: LocalizedText::new("All Protocols", "همه پروتکل‌ها"),
                    },
                ],
            },
            SettingField {
                key: "port".to_string(),
                group: g_gen.clone(),
                label: LocalizedText::new("DNS Port", "پورت DNS"),
                hint: None,
                kind: SettingFieldKind::Number,
                default_value: json!(53),
                placeholder: None,
                min: Some(1.0),
                max: Some(65535.0),
                options: Vec::new(),
            },
            SettingField {
                key: "max_candidates".to_string(),
                group: g_gen.clone(),
                label: LocalizedText::new("Max Resolvers", "حداکثر تعداد"),
                hint: None,
                kind: SettingFieldKind::Number,
                default_value: json!(300),
                placeholder: None,
                min: Some(1.0),
                max: Some(20000.0),
                options: Vec::new(),
            },
            SettingField {
                key: "timeout_ms".to_string(),
                group: g_gen.clone(),
                label: LocalizedText::new("Timeout (ms)", "تایم‌اوت (ms)"),
                hint: None,
                kind: SettingFieldKind::Number,
                default_value: json!(1500),
                placeholder: None,
                min: Some(250.0),
                max: Some(15000.0),
                options: Vec::new(),
            },
            SettingField {
                key: "concurrency".to_string(),
                group: g_gen,
                label: LocalizedText::new("Concurrency", "هم‌زمانی"),
                hint: None,
                kind: SettingFieldKind::Number,
                default_value: json!(64),
                placeholder: None,
                min: Some(1.0),
                max: Some(512.0),
                options: Vec::new(),
            },
            SettingField {
                key: "test_domain".to_string(),
                group: g_tgt.clone(),
                label: LocalizedText::new("Test Domain", "دامنه تست"),
                hint: Some(LocalizedText::new(
                    "Used for baseline recursion and NS/TXT checks.",
                    "برای تست پایه Recursion و رکوردهای NS/TXT استفاده می‌شود.",
                )),
                kind: SettingFieldKind::Text,
                default_value: json!("cloudflare.com"),
                placeholder: Some("cloudflare.com".to_string()),
                min: None,
                max: None,
                options: Vec::new(),
            },
            SettingField {
                key: "tunnel_domain".to_string(),
                group: g_tgt.clone(),
                label: LocalizedText::new("Tunnel Domain (Optional)", "دامنه تانل (اختیاری)"),
                hint: Some(LocalizedText::new(
                    "If set, random/DPI QNAME probes target your real tunnel zone.",
                    "در صورت وارد کردن، تست‌های تصادفی و DPI روی دامنه واقعی تانل شما انجام می‌شوند.",
                )),
                kind: SettingFieldKind::Text,
                default_value: json!(""),
                placeholder: Some("t.example.com".to_string()),
                min: None,
                max: None,
                options: Vec::new(),
            },
            SettingField {
                key: "custom_targets".to_string(),
                group: g_tgt,
                label: LocalizedText::new("Custom IPs / CIDRs", "لیست IP / CIDR سفارشی"),
                hint: Some(LocalizedText::new(
                    "One IP or CIDR per line. Empty uses Range Manager (`ir-resolvers`) or defaults.",
                    "هر خط یک IP یا CIDR؛ در صورت خالی بودن از Range Manager یا لیست پیش‌فرض استفاده می‌شود.",
                )),
                kind: SettingFieldKind::Textarea,
                default_value: json!(""),
                placeholder: Some("1.1.1.1\n8.8.8.8\n185.51.200.2".to_string()),
                min: None,
                max: None,
                options: Vec::new(),
            },
            SettingField {
                key: "dpi_qname_len".to_string(),
                group: g_chk.clone(),
                label: LocalizedText::new("DPI QNAME Length", "طول QNAME تست DPI"),
                hint: None,
                kind: SettingFieldKind::Number,
                default_value: json!(100),
                placeholder: None,
                min: Some(40.0),
                max: Some(230.0),
                options: Vec::new(),
            },
            SettingField {
                key: "require_nxdomain".to_string(),
                group: g_chk.clone(),
                label: LocalizedText::new("Require Valid NXDOMAIN", "الزام NXDOMAIN واقعی"),
                hint: None,
                kind: SettingFieldKind::Toggle,
                default_value: json!(true),
                placeholder: None,
                min: None,
                max: None,
                options: Vec::new(),
            },
            SettingField {
                key: "check_intercept_canary".to_string(),
                group: g_chk.clone(),
                label: LocalizedText::new("Detect ISP Intercept", "تشخیص شنود شفاف ISP"),
                hint: None,
                kind: SettingFieldKind::Toggle,
                default_value: json!(true),
                placeholder: None,
                min: None,
                max: None,
                options: Vec::new(),
            },
            SettingField {
                key: "check_record_matrix".to_string(),
                group: g_chk.clone(),
                label: LocalizedText::new("Record-Type Matrix", "ماتریس انواع رکورد"),
                hint: None,
                kind: SettingFieldKind::Toggle,
                default_value: json!(true),
                placeholder: None,
                min: None,
                max: None,
                options: Vec::new(),
            },
            SettingField {
                key: "check_qname_ladder".to_string(),
                group: g_chk.clone(),
                label: LocalizedText::new("QNAME Length Ladder", "نردبان طول QNAME"),
                hint: None,
                kind: SettingFieldKind::Toggle,
                default_value: json!(true),
                placeholder: None,
                min: None,
                max: None,
                options: Vec::new(),
            },
            SettingField {
                key: "check_edns_ladder".to_string(),
                group: g_chk.clone(),
                label: LocalizedText::new("EDNS0 Size Ladder", "نردبان سایز EDNS0"),
                hint: None,
                kind: SettingFieldKind::Toggle,
                default_value: json!(true),
                placeholder: None,
                min: None,
                max: None,
                options: Vec::new(),
            },
            SettingField {
                key: "check_case_0x20".to_string(),
                group: g_chk.clone(),
                label: LocalizedText::new("0x20 Case Check", "بررسی 0x20 (حروف)"),
                hint: None,
                kind: SettingFieldKind::Toggle,
                default_value: json!(true),
                placeholder: None,
                min: None,
                max: None,
                options: Vec::new(),
            },
            SettingField {
                key: "check_chaos_id".to_string(),
                group: g_chk,
                label: LocalizedText::new("CHAOS id.server", "شناسه CHAOS سرور"),
                hint: None,
                kind: SettingFieldKind::Toggle,
                default_value: json!(false),
                placeholder: None,
                min: None,
                max: None,
                options: Vec::new(),
            },
            SettingField {
                key: "burst_count".to_string(),
                group: LocalizedText::new("Tunnel Checks", "بررسی‌های تانل"),
                label: LocalizedText::new("Burst Samples", "تعداد تست Burst"),
                hint: Some(LocalizedText::new(
                    "Sequential random queries to measure jitter, loss, and rate-limiting.",
                    "کوئری‌های متوالی تصادفی برای اندازه‌گیری Jitter، ریزش و Rate-Limit.",
                )),
                kind: SettingFieldKind::Number,
                default_value: json!(3),
                placeholder: None,
                min: Some(1.0),
                max: Some(20.0),
                options: Vec::new(),
            },
            SettingField {
                key: "doh_sni".to_string(),
                group: LocalizedText::new("Encrypted DNS", "DNS رمزنگاری‌شده"),
                label: LocalizedText::new("DoH / ODoH SNI", "SNI برای DoH / ODoH"),
                hint: None,
                kind: SettingFieldKind::Text,
                default_value: json!(""),
                placeholder: Some("cloudflare-dns.com".to_string()),
                min: None,
                max: None,
                options: Vec::new(),
            },
            SettingField {
                key: "doh_path".to_string(),
                group: LocalizedText::new("Encrypted DNS", "DNS رمزنگاری‌شده"),
                label: LocalizedText::new("DoH Path", "مسیر DoH"),
                hint: None,
                kind: SettingFieldKind::Text,
                default_value: json!("/dns-query"),
                placeholder: Some("/dns-query".to_string()),
                min: None,
                max: None,
                options: Vec::new(),
            },
            SettingField {
                key: "dot_sni".to_string(),
                group: LocalizedText::new("Encrypted DNS", "DNS رمزنگاری‌شده"),
                label: LocalizedText::new("DoT SNI (Optional)", "SNI برای DoT (اختیاری)"),
                hint: None,
                kind: SettingFieldKind::Text,
                default_value: json!(""),
                placeholder: Some("dns.google".to_string()),
                min: None,
                max: None,
                options: Vec::new(),
            },
            SettingField {
                key: "dnscrypt_provider".to_string(),
                group: LocalizedText::new("Encrypted DNS", "DNS رمزنگاری‌شده"),
                label: LocalizedText::new("DNSCrypt Cert Name", "نام گواهی DNSCrypt"),
                hint: None,
                kind: SettingFieldKind::Text,
                default_value: json!("2.dnscrypt-cert."),
                placeholder: Some("2.dnscrypt-cert.".to_string()),
                min: None,
                max: None,
                options: Vec::new(),
            },
            SettingField {
                key: "allow_insecure_tls".to_string(),
                group: LocalizedText::new("Encrypted DNS", "DNS رمزنگاری‌شده"),
                label: LocalizedText::new("Allow Insecure TLS", "اجازه گواهی نامعتبر TLS"),
                hint: Some(LocalizedText::new(
                    "Useful when probing raw IPs without matching SNI.",
                    "مفید هنگام تست مستقیم IP بدون SNI منطبق.",
                )),
                kind: SettingFieldKind::Toggle,
                default_value: json!(false),
                placeholder: None,
                min: None,
                max: None,
                options: Vec::new(),
            },
        ]
    }

    fn default_settings(&self) -> Value {
        serde_json::to_value(DnsSettings::default()).unwrap_or_else(|_| json!({}))
    }

    fn validate_settings(&self, settings: &Value) -> CoreResult<()> {
        validate_dns_settings(&parse_settings(settings)?)
    }

    async fn run(&self, raw_settings: &Value, host: HostServices) -> CoreResult<Vec<ScanResult>> {
        let settings = parse_settings(raw_settings)?;
        validate_dns_settings(&settings)?;
        let started = Instant::now();

        if settings.check_intercept_canary
            && matches!(
                settings.transport,
                DnsTransport::Udp | DnsTransport::UdpAndTcp | DnsTransport::All
            )
        {
            host.emit(ScanEvent::PhaseChanged {
                phase: ScanPhase::Calibrating,
            })
            .await;
            let intercepted = detect_transparent_intercept(
                settings.port,
                &settings.test_domain,
                Duration::from_millis(settings.timeout_ms.min(1200)),
                &host.cancel,
            )
            .await?;
            if intercepted {
                host.emit(ScanEvent::Warning {
                    message: "WARNING: Transparent UDP:53 interception detected on your ISP (control IP answered!). Results may be spoofed — try TCP:53."
                        .to_string(),
                })
                .await;
            }
        }

        let continuous = settings.continuous_scan;
        let expand_neighbors = settings.neighbor_expand || settings.whitelist_hunt;
        let stop_after = settings.stop_after_n;
        let concurrency = settings.concurrency.max(1);

        let mut seen_global: HashSet<IpAddr> = HashSet::new();
        let mut expanded_slash24s: HashSet<String> = HashSet::new();
        let mut passed: Vec<ScanResult> = Vec::new();
        let mut round: usize = 0;
        let mut cumulative_scanned: usize = 0;

        loop {
            if host.cancel.is_cancelled() {
                host.emit(ScanEvent::PhaseChanged {
                    phase: ScanPhase::Cancelled,
                })
                .await;
                if continuous && !passed.is_empty() {
                    break;
                }
                return Err(CoreError::Cancelled);
            }
            round = round.saturating_add(1);

            host.emit(ScanEvent::PhaseChanged {
                phase: ScanPhase::GeneratingTargets,
            })
            .await;
            let generated = collect_targets(&settings, &host).await?;
            if seen_global.len() > 100_000 {
                seen_global.clear();
            }
            let targets: Vec<IpAddr> = if continuous {
                generated
                    .into_iter()
                    .filter(|ip| seen_global.insert(*ip))
                    .collect()
            } else {
                generated
            };
            if targets.is_empty() {
                if !continuous {
                    break;
                }
                tokio::select! {
                    _ = host.cancel.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_millis(600)) => continue,
                }
            }

            if continuous && round > 1 {
                host.emit(ScanEvent::Warning {
                    message: format!(
                        "Continuous DNS round #{round} ({} new resolvers, {} kept)",
                        targets.len(),
                        passed.len()
                    ),
                })
                .await;
            }

            host.emit(ScanEvent::PhaseChanged {
                phase: ScanPhase::Probing,
            })
            .await;

            let mut total = targets.len();
            let mut seen_round: HashSet<IpAddr> = targets.iter().copied().collect();
            let mut queue: VecDeque<IpAddr> = targets.into();
            let mut set: JoinSet<CoreResult<Option<ScanResult>>> = JoinSet::new();
            let mut pending_batch: Vec<ScanResult> = Vec::new();
            let mut processed = 0usize;
            let mut rejected = 0usize;
            let mut last_flush = Instant::now();
            let mut stopped_early = false;

            loop {
                if host.cancel.is_cancelled() {
                    set.abort_all();
                    if continuous && !passed.is_empty() {
                        stopped_early = true;
                        break;
                    }
                    host.emit(ScanEvent::PhaseChanged {
                        phase: ScanPhase::Cancelled,
                    })
                    .await;
                    return Err(CoreError::Cancelled);
                }

                while set.len() < concurrency {
                    let Some(ip) = queue.pop_front() else {
                        break;
                    };
                    let cfg = settings.clone();
                    let cancel = host.cancel.clone();
                    set.spawn(async move { probe_resolver(ip, &cfg, &cancel).await });
                }

                if set.is_empty() && queue.is_empty() {
                    break;
                }

                let maybe = tokio::select! {
                    _ = host.cancel.cancelled() => {
                        set.abort_all();
                        if continuous && !passed.is_empty() {
                            stopped_early = true;
                            break;
                        }
                        host.emit(ScanEvent::PhaseChanged { phase: ScanPhase::Cancelled }).await;
                        return Err(CoreError::Cancelled);
                    }
                    next = set.join_next() => next,
                };
                let Some(joined) = maybe else {
                    continue;
                };
                processed = processed.saturating_add(1);
                cumulative_scanned = cumulative_scanned.saturating_add(1);

                match joined {
                    Ok(Ok(Some(res))) => {
                        if expand_neighbors {
                            if let IpAddr::V4(v4) = res.candidate.ip {
                                if expanded_slash24s.insert(res.candidate.subnet_key.clone()) {
                                    let [a, b, c, _] = v4.octets();
                                    let mut added = 0usize;
                                    for host_id in (1u8..=254u8).rev() {
                                        let nb = IpAddr::V4(Ipv4Addr::new(a, b, c, host_id));
                                        if seen_round.insert(nb)
                                            && (!continuous || seen_global.insert(nb))
                                        {
                                            queue.push_front(nb);
                                            added += 1;
                                        }
                                    }
                                    total = total.saturating_add(added);
                                }
                            }
                        }
                        passed.push(res.clone());
                        pending_batch.push(res);
                        if stop_after > 0 && passed.len() >= stop_after {
                            set.abort_all();
                            queue.clear();
                            stopped_early = true;
                        }
                    }
                    Ok(Err(CoreError::Cancelled)) => {
                        set.abort_all();
                        if continuous && !passed.is_empty() {
                            stopped_early = true;
                            break;
                        }
                        return Err(CoreError::Cancelled);
                    }
                    _ => {
                        rejected = rejected.saturating_add(1);
                    }
                }

                if stopped_early {
                    break;
                }

                if pending_batch.len() >= 12 || last_flush.elapsed() >= EVENT_FLUSH_INTERVAL {
                    if !pending_batch.is_empty() {
                        host.emit(ScanEvent::ResultBatch {
                            results: std::mem::take(&mut pending_batch),
                        })
                        .await;
                    }
                    host.emit(ScanEvent::Progress(ScanProgress {
                        phase: Some(ScanPhase::Probing),
                        active_stage: None,
                        total_candidates: total,
                        processed,
                        passed: passed.len(),
                        rejected,
                        in_flight: set.len(),
                        current_concurrency: concurrency,
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        round,
                        cumulative_scanned,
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
            host.emit(ScanEvent::Progress(ScanProgress {
                phase: Some(ScanPhase::Probing),
                active_stage: None,
                total_candidates: total,
                processed,
                passed: passed.len(),
                rejected,
                in_flight: 0,
                current_concurrency: concurrency,
                elapsed_ms: started.elapsed().as_millis() as u64,
                round,
                cumulative_scanned,
                ..ScanProgress::default()
            }))
            .await;

            passed.sort_by(|a, b| b.score.total_cmp(&a.score));
            if passed.len() > 250 {
                passed.truncate(250);
            }

            if stopped_early || !continuous || (stop_after > 0 && passed.len() >= stop_after) {
                break;
            }
            tokio::select! {
                _ = host.cancel.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_millis(450)) => {}
            }
        }

        passed.sort_by(|a, b| b.score.total_cmp(&a.score));
        host.emit(ScanEvent::PhaseChanged {
            phase: ScanPhase::Scoring,
        })
        .await;
        if settings.e2e_enabled && settings.e2e_engine != DnsE2eEngine::Off && !passed.is_empty() {
            e2e::run_e2e_verification(&mut passed, &settings, &host).await;
            passed.sort_by(|a, b| {
                b.verified_by_core
                    .cmp(&a.verified_by_core)
                    .then_with(|| b.score.total_cmp(&a.score))
            });
        }
        host.emit(ScanEvent::ResultsReplaced {
            results: passed.clone(),
        })
        .await;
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
        let out = match format_id {
            "masterdns_toml" => exporters::export_masterdns_toml(results)?,
            "slipnet_list" => exporters::export_slipnet_list(results)?,
            "findns_json" => exporters::export_findns_json(results)?,
            "singbox_dns" => exporters::export_singbox_dns_json(results)?,
            "ready_config" => {
                exporters::export_ready_config(results, &parse_settings(raw_settings)?)?
            }
            _ => return Ok(None),
        };
        Ok(Some(out))
    }

    fn sanitize_settings_for_history(&self, settings: &Value) -> Value {
        let mut copy = settings.clone();
        if let Some(obj) = copy.as_object_mut() {
            obj.remove("e2e_pubkey");
            obj.remove("e2e_custom_args");
            obj.remove("e2e_socks_pass");
            obj.remove("e2e_chain_xray_uri");
            obj.remove("e2e_raw_config");
        }
        copy
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_and_defaults_are_valid() -> CoreResult<()> {
        let plugin = DnsPlugin::new();
        assert_eq!(plugin.manifest().id, DNS_PLUGIN_ID);
        plugin.validate_settings(&plugin.default_settings())
    }

    #[test]
    fn rejects_invalid_dns_settings() {
        let plugin = DnsPlugin::new();
        let bad = json!({
            "test_domain": "",
            "port": 53,
            "max_candidates": 10,
            "timeout_ms": 1000,
            "concurrency": 16,
            "transport": "udp",
            "dpi_qname_len": 100,
            "check_record_matrix": true,
            "check_qname_ladder": true,
            "check_edns_ladder": true,
            "check_intercept_canary": true,
            "check_case_0x20": true,
            "check_chaos_id": false,
            "require_nxdomain": true,
            "burst_count": 3,
        });
        assert!(plugin.validate_settings(&bad).is_err());
    }
}
