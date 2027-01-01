//! Settings schema and built-in target lists for the `dns-tunnel` scanner plugin.

use serde::{Deserialize, Serialize};

/// Stable plugin identifier used across SQLite storage, UI routing, and IPC events.
pub const DNS_PLUGIN_ID: &str = "dns-tunnel";

/// Seed list of well-known public recursive resolvers used when no custom list or range dataset exists.
pub const DEFAULT_PUBLIC_RESOLVERS: &[&str] = &[
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "208.67.222.222",
    "208.67.220.220",
    "94.140.14.14",
    "94.140.15.15",
    "76.76.2.0",
    "76.76.10.0",
    "185.228.168.9",
    "185.228.169.9",
    "4.2.2.4",
    "4.2.2.1",
    "64.6.64.6",
    "64.6.65.6",
    "195.46.39.39",
    "195.46.39.40",
];

/// RFC 5737 TEST-NET control IPs used to detect transparent ISP UDP:53 hijacking.
pub const TRANSPARENT_INTERCEPT_CANARIES: &[&str] = &["198.51.100.254", "203.0.113.254"];

/// Default EDNS0 buffer size ladder probed to estimate path payload capacity.
pub const EDNS_SIZE_LADDER: &[u16] = &[512, 900, 1232, 1400, 4096];

/// Default Base32 QNAME length ladder simulating upstream tunnel queries.
pub const QNAME_LENGTH_LADDER: &[usize] = &[50, 80, 120, 180, 230];

/// Transport mode tested against each candidate resolver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsTransport {
    Udp,
    Tcp,
    UdpAndTcp,
    Dot,
    Doh,
    Doq,
    Doh3,
    Dnscrypt,
    Odoh,
    All,
}

fn default_doh_path() -> String {
    "/dns-query".to_string()
}

fn default_dnscrypt_provider() -> String {
    "2.dnscrypt-cert.".to_string()
}

/// Complete settings deserialized from `DynamicSettingsForm`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsSettings {
    pub test_domain: String,
    #[serde(default)]
    pub tunnel_domain: String,
    pub transport: DnsTransport,
    pub port: u16,
    pub max_candidates: usize,
    pub timeout_ms: u64,
    pub concurrency: usize,
    pub dpi_qname_len: usize,
    pub check_record_matrix: bool,
    pub check_qname_ladder: bool,
    pub check_edns_ladder: bool,
    pub check_intercept_canary: bool,
    pub check_case_0x20: bool,
    pub check_chaos_id: bool,
    pub require_nxdomain: bool,
    pub burst_count: usize,
    #[serde(default)]
    pub custom_targets: String,
    #[serde(default)]
    pub doh_sni: String,
    #[serde(default = "default_doh_path")]
    pub doh_path: String,
    #[serde(default)]
    pub dot_sni: String,
    #[serde(default)]
    pub allow_insecure_tls: bool,
    #[serde(default = "default_dnscrypt_provider")]
    pub dnscrypt_provider: String,
}

impl Default for DnsSettings {
    fn default() -> Self {
        Self {
            test_domain: "cloudflare.com".to_string(),
            tunnel_domain: String::new(),
            transport: DnsTransport::Udp,
            port: 53,
            max_candidates: 300,
            timeout_ms: 1500,
            concurrency: 64,
            dpi_qname_len: 100,
            check_record_matrix: true,
            check_qname_ladder: true,
            check_edns_ladder: true,
            check_intercept_canary: true,
            check_case_0x20: true,
            check_chaos_id: false,
            require_nxdomain: true,
            burst_count: 3,
            custom_targets: String::new(),
            doh_sni: String::new(),
            doh_path: default_doh_path(),
            dot_sni: String::new(),
            allow_insecure_tls: false,
            dnscrypt_provider: default_dnscrypt_provider(),
        }
    }
}

impl DnsSettings {
    /// Parses user-supplied newline/comma-separated IPs or CIDRs (ignoring `#` comments).
    pub fn parsed_custom_targets(&self) -> Vec<String> {
        self.custom_targets
            .split(['\n', '\r', ','])
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
            .map(ToOwned::to_owned)
            .collect()
    }
}
