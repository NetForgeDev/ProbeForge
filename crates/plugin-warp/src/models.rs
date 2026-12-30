use serde::{Deserialize, Serialize};

/// Official Cloudflare WARP WireGuard/AmneziaWG IPv4 endpoints.
pub const WARP_IPV4_CIDRS: &[&str] = &[
    "162.159.192.0/24",
    "162.159.193.0/24",
    "162.159.195.0/24",
    "162.159.204.0/24",
    "188.114.96.0/24",
    "188.114.97.0/24",
    "188.114.98.0/24",
    "188.114.99.0/24",
];

/// Official Cloudflare WARP WireGuard/AmneziaWG IPv6 prefixes.
pub const WARP_IPV6_CIDRS: &[&str] = &[
    "2606:4700:d0::/48",
    "2606:4700:d1::/48",
    "2606:4700:100::/48",
];

/// Official Cloudflare WARP MASQUE (`CONNECT-IP`) IPv4/IPv6 ranges.
pub const MASQUE_IPV4_CIDRS: &[&str] = &["162.159.198.0/24"];
pub const MASQUE_IPV6_CIDRS: &[&str] = &["2606:4700:103::/64"];

/// Standard WARP WireGuard UDP ports (fast sweep).
pub const WARP_CORE_PORTS: &[u16] = &[2408, 500, 1701, 4500];

/// Extended Cloudflare WARP UDP ports for restricted/allowlisted networks.
pub const WARP_ALL_PORTS: &[u16] = &[
    2408, 500, 1701, 4500, 854, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942, 943,
    945, 946, 955, 968, 987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1843, 2371, 2506,
    3138, 3476, 3581, 3854, 4177, 4198, 4233, 5279, 5956, 7103, 7152, 7156, 7281, 7559, 8319, 8742,
    8854, 8886,
];

/// Known Cloudflare MASQUE ports (H3/QUIC over UDP, H2/TLS over TCP).
pub const MASQUE_PORTS: &[u16] = &[443, 500, 1701, 4500, 4443, 8443, 8095];

/// Default SNI pool for MASQUE probing and auto-selection.
pub const DEFAULT_MASQUE_SNI_POOL: &[&str] = &[
    "consumer-masque.cloudflareclient.com",
    "zero-trust-client.cloudflareclient.com",
    "www.cloudflare.com",
    "cp.cloudflare.com",
];

/// Default Cloudflare WARP WireGuard server public key.
pub const CLOUDFLARE_WARP_SERVER_PUBKEY: &str = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";

/// Supported scan protocols for the WARP/MASQUE plugin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WarpProtocol {
    WireGuard,
    AmneziaWg,
    MasqueH3,
    MasqueH2,
    /// Scans both AmneziaWG/WARP UDP and MASQUE endpoints together.
    Dual,
}

/// IP family selection for WARP/MASQUE scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WarpIpVersion {
    V4Only,
    V6Only,
    DualStack,
}

/// Scan depth presets modeled after WarpScout (`Standard`, `Durable`, `Full`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WarpScanPreset {
    Standard,
    Durable,
    Full,
}

/// AmneziaWG protocol dialect used during config generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AmneziaVersion {
    /// Client-side junk + CPS (`I1-I5`) — safe for official Cloudflare WARP endpoints.
    WarpCompatible,
    /// Full self-hosted AmneziaWG 1.0 (`Jc/Jmin/Jmax/S1-S2/H1-H4`).
    SelfHostedV10,
    /// Full self-hosted AmneziaWG 1.5 (`V1.0` + `I1-I5`).
    SelfHostedV15,
    /// Full self-hosted AmneziaWG 2.0/3.1 (`S1-S4`, ranged `H1-H4`, header key, random trailers).
    SelfHostedV20,
}

/// Built-in CPS / junk obfuscation presets for AmneziaWG `I1-I5` auto-search & Auto-Tuner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoisePreset {
    Off,
    JunkLight,
    JunkBalanced,
    JunkHeavy,
    XrayRandom,
    Quic,
    QuicMimic,
    QuicMultiCycle,
    DnsCloudflare,
    DnsGoogle,
    Stun,
    Sip,
    DtlsDiscord,
    GamingSource,
    FullMimicChain,
    Custom,
}

impl NoisePreset {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::JunkLight => "junk_light",
            Self::JunkBalanced => "junk_balanced",
            Self::JunkHeavy => "junk_heavy",
            Self::XrayRandom => "xray_random",
            Self::Quic => "quic",
            Self::QuicMimic => "quic_mimic",
            Self::QuicMultiCycle => "quic_multi_cycle",
            Self::DnsCloudflare => "dns_cloudflare",
            Self::DnsGoogle => "dns_google",
            Self::Stun => "stun",
            Self::Sip => "sip",
            Self::DtlsDiscord => "dtls_discord",
            Self::GamingSource => "gaming_source",
            Self::FullMimicChain => "full_mimic_chain",
            Self::Custom => "custom",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Off => "Plain WireGuard (Off)",
            Self::JunkLight => "Junk Light (Jc=3)",
            Self::JunkBalanced => "Junk Balanced (Jc=4)",
            Self::JunkHeavy => "Junk Heavy (Jc=6)",
            Self::XrayRandom => "Xray Random",
            Self::Quic => "QUIC Initial + SNI",
            Self::QuicMimic => "QUIC Mimic",
            Self::QuicMultiCycle => "QUIC Multi-Cycle (I1-I3)",
            Self::DnsCloudflare => "DNS Query (CF/Domain)",
            Self::DnsGoogle => "DNS Query (Google/Domain)",
            Self::Stun => "STUN + RTP",
            Self::Sip => "SIP + Media",
            Self::DtlsDiscord => "DTLS / Discord Voice",
            Self::GamingSource => "Gaming / Source Engine",
            Self::FullMimicChain => "Full Mimic Chain (I1-I5)",
            Self::Custom => "Custom",
        }
    }

    /// Ordered preset sequence tried during automatic Noise/I1 search & Auto-Tuner.
    pub const fn search_order() -> &'static [Self] {
        &[
            Self::JunkLight,
            Self::JunkBalanced,
            Self::Quic,
            Self::DnsCloudflare,
            Self::Stun,
            Self::DtlsDiscord,
            Self::GamingSource,
            Self::QuicMultiCycle,
            Self::Sip,
            Self::JunkHeavy,
            Self::FullMimicChain,
        ]
    }
}

/// Ranked entry produced by the parallel AmneziaWG Auto-Tuner.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoTuneResult {
    pub preset: NoisePreset,
    pub preset_label: String,
    pub port: u16,
    pub passed: usize,
    pub total: usize,
    pub rtt_p50_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub overhead_bytes: usize,
    pub score: f64,
    pub amnezia: AmneziaConfig,
}

/// Complete report returned by [`crate::autotune::run_warp_autotune`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoTuneReport {
    pub tested_endpoints: Vec<String>,
    pub plain_wg_works: bool,
    pub elapsed_ms: u64,
    pub note: String,
    pub results: Vec<AutoTuneResult>,
}

/// AmneziaWG obfuscation parameters (`Jc/Jmin/Jmax/I1-I5` for WARP + `S/H` for self-hosted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmneziaConfig {
    pub version: AmneziaVersion,
    pub noise_preset: NoisePreset,
    pub jc: u16,
    pub jmin: u16,
    pub jmax: u16,
    #[serde(default)]
    pub i1: String,
    #[serde(default)]
    pub i2: String,
    #[serde(default)]
    pub i3: String,
    #[serde(default)]
    pub i4: String,
    #[serde(default)]
    pub i5: String,
    /// Server-matched parameters (used ONLY for self-hosted AmneziaWG servers, never stock WARP).
    pub s1: u16,
    pub s2: u16,
    pub s3: u16,
    pub s4: u16,
    pub h1: String,
    pub h2: String,
    pub h3: String,
    pub h4: String,
    #[serde(default)]
    pub header_protection_key: Option<String>,
    #[serde(default)]
    pub random_trailers: bool,
    /// Optional allowlisted domain embedded into generated DNS/QUIC/TLS-SNI `I1-I5` CPS packets.
    #[serde(default)]
    pub cover_domain: String,
}

impl Default for AmneziaConfig {
    fn default() -> Self {
        Self {
            version: AmneziaVersion::WarpCompatible,
            noise_preset: NoisePreset::Quic,
            jc: 4,
            jmin: 40,
            jmax: 120,
            i1: String::new(),
            i2: String::new(),
            i3: String::new(),
            i4: String::new(),
            i5: String::new(),
            s1: 0,
            s2: 0,
            s3: 0,
            s4: 0,
            h1: "1".to_string(),
            h2: "2".to_string(),
            h3: "3".to_string(),
            h4: "4".to_string(),
            header_protection_key: None,
            random_trailers: false,
            cover_domain: String::new(),
        }
    }
}

/// Cloudflare WARP client account credentials (private key is stripped before saving scan history).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarpAccount {
    #[serde(default)]
    pub private_key: String,
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub server_public_key: String,
    #[serde(default)]
    pub ipv4_address: String,
    #[serde(default)]
    pub ipv6_address: String,
    /// Comma-separated or 3-byte client ID reserved header (e.g., `"12,34,56"`).
    #[serde(default)]
    pub reserved: String,
    #[serde(default)]
    pub device_id: String,
    #[serde(default)]
    pub license_key: String,
    #[serde(default)]
    pub dns: String,
    pub mtu: u16,
}

impl WarpAccount {
    /// Returns a copy safe to persist in SQLite scan history (zero secret material).
    pub fn sanitized_for_history(&self) -> Self {
        Self {
            private_key: String::new(),
            public_key: self.public_key.clone(),
            server_public_key: self.server_public_key.clone(),
            ipv4_address: self.ipv4_address.clone(),
            ipv6_address: self.ipv6_address.clone(),
            reserved: self.reserved.clone(),
            device_id: String::new(),
            license_key: String::new(),
            dns: self.dns.clone(),
            mtu: self.mtu,
        }
    }
}

const fn default_core_top() -> usize {
    12
}

/// Complete settings schema for the `warp-masque` scanner plugin.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WarpSettings {
    pub protocol: WarpProtocol,
    pub ip_version: WarpIpVersion,
    pub preset: WarpScanPreset,
    pub max_candidates: usize,
    pub timeout_ms: u64,
    pub concurrency: usize,
    pub sample_count: usize,
    pub use_all_ports: bool,
    #[serde(default)]
    pub custom_ports: Vec<u16>,
    #[serde(default)]
    pub custom_cidrs: Vec<String>,
    pub masque_sni: String,
    #[serde(default)]
    pub masque_sni_candidates: Vec<String>,
    pub auto_search_noise: bool,
    pub auto_search_sni: bool,
    pub warp_in_warp: bool,
    #[serde(default)]
    pub custom_ping_target: Option<String>,
    pub allowed_pops: Vec<String>,
    pub blocked_pops: Vec<String>,
    pub stop_after_n: usize,
    #[serde(default)]
    pub verify_with_core: bool,
    #[serde(default = "default_core_top")]
    pub core_top_candidates: usize,
    #[serde(default)]
    pub usque_config_json: String,
    pub amnezia: AmneziaConfig,
    pub account: WarpAccount,
}

impl Default for WarpSettings {
    fn default() -> Self {
        Self {
            protocol: WarpProtocol::Dual,
            ip_version: WarpIpVersion::DualStack,
            preset: WarpScanPreset::Standard,
            max_candidates: 240,
            timeout_ms: 2500,
            concurrency: 48,
            sample_count: 3,
            use_all_ports: false,
            custom_ports: Vec::new(),
            custom_cidrs: Vec::new(),
            masque_sni: "consumer-masque.cloudflareclient.com".to_string(),
            masque_sni_candidates: DEFAULT_MASQUE_SNI_POOL
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            auto_search_noise: true,
            auto_search_sni: true,
            warp_in_warp: false,
            custom_ping_target: None,
            allowed_pops: Vec::new(),
            blocked_pops: Vec::new(),
            stop_after_n: 0,
            verify_with_core: false,
            core_top_candidates: default_core_top(),
            usque_config_json: String::new(),
            amnezia: AmneziaConfig::default(),
            account: WarpAccount {
                server_public_key: CLOUDFLARE_WARP_SERVER_PUBKEY.to_string(),
                dns: "1.1.1.1, 2606:4700:4700::1111".to_string(),
                mtu: 1280,
                ..WarpAccount::default()
            },
        }
    }
}

impl WarpSettings {
    /// Returns a copy with all account secrets scrubbed for history persistence.
    pub fn sanitized_for_history(&self) -> Self {
        let mut copy = self.clone();
        copy.account = self.account.sanitized_for_history();
        copy.usque_config_json.clear();
        copy
    }

    /// Returns effective scan parameters adjusted by [`WarpScanPreset`].
    pub fn effective_sample_count(&self) -> usize {
        match self.preset {
            WarpScanPreset::Standard => self.sample_count.max(1),
            WarpScanPreset::Durable => self.sample_count.max(5),
            WarpScanPreset::Full => self.sample_count.max(4),
        }
    }

    pub fn effective_wg_ports(&self) -> Vec<u16> {
        if !self.custom_ports.is_empty() {
            return self.custom_ports.clone();
        }
        if self.use_all_ports || self.preset == WarpScanPreset::Full {
            WARP_ALL_PORTS.to_vec()
        } else {
            WARP_CORE_PORTS.to_vec()
        }
    }

    pub fn effective_masque_ports(&self) -> Vec<u16> {
        if !self.custom_ports.is_empty() {
            return self.custom_ports.clone();
        }
        MASQUE_PORTS.to_vec()
    }
}
