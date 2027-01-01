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

/// Optional Stage 4 real-tunnel E2E verification client engine.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsE2eEngine {
    #[default]
    Off,
    Vaydns,
    DnsttCompat,
    MasterDns,
    Custom,
}

/// Local tunnel listener protocol tested during Stage 4 E2E verification.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsLocalProto {
    #[default]
    Auto,
    Socks5,
    HttpProxy,
    SshBanner,
}

fn default_e2e_top_n() -> usize {
    8
}

fn default_e2e_concurrency() -> usize {
    3
}

fn default_e2e_timeout_secs() -> u64 {
    12
}

fn default_e2e_test_url() -> String {
    "https://cp.cloudflare.com/generate_204".to_string()
}

fn default_e2e_encrypt() -> String {
    "chacha20".to_string()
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
    #[serde(default)]
    pub e2e_enabled: bool,
    #[serde(default)]
    pub e2e_engine: DnsE2eEngine,
    #[serde(default)]
    pub e2e_pubkey: String,
    #[serde(default = "default_e2e_top_n")]
    pub e2e_top_n: usize,
    #[serde(default = "default_e2e_concurrency")]
    pub e2e_concurrency: usize,
    #[serde(default = "default_e2e_timeout_secs")]
    pub e2e_timeout_secs: u64,
    #[serde(default = "default_e2e_test_url")]
    pub e2e_test_url: String,
    #[serde(default)]
    pub e2e_custom_bin: String,
    #[serde(default)]
    pub e2e_custom_args: String,
    #[serde(default = "default_e2e_encrypt")]
    pub e2e_encrypt_method: String,
    #[serde(default)]
    pub e2e_local_proto: DnsLocalProto,
    #[serde(default)]
    pub e2e_socks_user: String,
    #[serde(default)]
    pub e2e_socks_pass: String,
    #[serde(default)]
    pub e2e_throughput_test: bool,
    #[serde(default)]
    pub e2e_chain_xray_uri: String,
    #[serde(default)]
    pub e2e_raw_config: String,
    #[serde(default)]
    pub whitelist_hunt: bool,
    #[serde(default)]
    pub continuous_scan: bool,
    #[serde(default)]
    pub stop_after_n: usize,
    #[serde(default)]
    pub neighbor_expand: bool,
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
            e2e_enabled: false,
            e2e_engine: DnsE2eEngine::Off,
            e2e_pubkey: String::new(),
            e2e_top_n: default_e2e_top_n(),
            e2e_concurrency: default_e2e_concurrency(),
            e2e_timeout_secs: default_e2e_timeout_secs(),
            e2e_test_url: default_e2e_test_url(),
            e2e_custom_bin: String::new(),
            e2e_custom_args: String::new(),
            e2e_encrypt_method: default_e2e_encrypt(),
            e2e_local_proto: DnsLocalProto::Auto,
            e2e_socks_user: String::new(),
            e2e_socks_pass: String::new(),
            e2e_throughput_test: false,
            e2e_chain_xray_uri: String::new(),
            e2e_raw_config: String::new(),
            whitelist_hunt: false,
            continuous_scan: false,
            stop_after_n: 0,
            neighbor_expand: false,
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
