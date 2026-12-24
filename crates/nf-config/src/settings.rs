use std::collections::BTreeMap;
use std::time::Duration;

use nf_core::{CoreError, CoreResult, ProbeContext, ScoreWeights};
use serde::{Deserialize, Serialize};

/// Primary scan execution mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanMode {
    /// Deep multi-stage probe without any proxy server config.
    Configless,
    /// Multi-stage probe followed by real end-to-end testing via `ProxyEngine`.
    RealCore,
}

/// IP address families included in target generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpVersionMode {
    V4Only,
    V6Only,
    DualStack,
}

/// Built-in scoring presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanPreset {
    Balanced,
    LowLatency,
    HighThroughput,
    UploadStability,
    Custom,
}

impl ScanPreset {
    pub const fn weights(self) -> Option<ScoreWeights> {
        match self {
            Self::Balanced => Some(ScoreWeights::balanced()),
            Self::LowLatency => Some(ScoreWeights::low_latency()),
            Self::HighThroughput => Some(ScoreWeights::high_throughput()),
            Self::UploadStability => Some(ScoreWeights::upload_stability()),
            Self::Custom => None,
        }
    }
}

/// TLS handshake customization options (shared by config-less and real-core modes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsOptions {
    pub sni: Option<String>,
    /// Ordered fallback pool of test domains probed during pre-flight auto-selection.
    #[serde(default)]
    pub sni_candidates: Vec<String>,
    pub host_header: Option<String>,
    pub alpn: Vec<String>,
    pub fingerprint: Option<String>,
    pub cipher_suites: Option<String>,
    pub fragment: Option<String>,
    pub allow_insecure: bool,
    pub allow_unsafe_fingerprint: bool,
}

impl Default for TlsOptions {
    fn default() -> Self {
        Self {
            sni: Some("cp.cloudflare.com".to_string()),
            sni_candidates: vec![
                "cp.cloudflare.com".to_string(),
                "www.cloudflare.com".to_string(),
                "cloudflare.com".to_string(),
                "developers.cloudflare.com".to_string(),
                "one.one.one.one".to_string(),
                "speed.cloudflare.com".to_string(),
            ],
            host_header: Some("cp.cloudflare.com".to_string()),
            alpn: vec!["h2".to_string(), "http/1.1".to_string()],
            fingerprint: Some("chrome".to_string()),
            cipher_suites: None,
            fragment: None,
            allow_insecure: false,
            allow_unsafe_fingerprint: false,
        }
    }
}

/// Settings for external proxy core verification (default target: `patterniha/Xray-core`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreOptions {
    pub engine_id: String,
    pub binary_path: Option<String>,
    pub expected_sha256: Option<String>,
    pub test_uri: Option<String>,
    /// Optional full raw Xray outbound JSON (or full config with `outbounds[0]`).
    /// Preserves every `patterniha/Xray-core` field verbatim (e.g. `decoy`, `finalmask`, `xmux`).
    #[serde(default)]
    pub raw_outbound_json: Option<String>,
    /// Number of candidate outbounds packed per pooled Xray process.
    pub pool_batch_size: usize,
    /// Number of top Stage 3 candidates promoted into Stage 4 real-core verification.
    pub top_candidates: usize,
    /// Optional `patterniha/Xray-core` FinalMask preset (e.g., `merge`, `oob`).
    pub finalmask: Option<String>,
    pub test_url_204: String,
    #[serde(default)]
    pub extra: BTreeMap<String, String>,
}

impl Default for CoreOptions {
    fn default() -> Self {
        Self {
            engine_id: "xray-patterniha".to_string(),
            binary_path: None,
            expected_sha256: None,
            test_uri: None,
            raw_outbound_json: None,
            pool_batch_size: 16,
            top_candidates: 40,
            finalmask: None,
            test_url_204: "https://cp.cloudflare.com/generate_204".to_string(),
            extra: BTreeMap::new(),
        }
    }
}

const fn default_true() -> bool {
    true
}

const fn default_max_kept() -> usize {
    250
}

/// Complete customizable configuration for a ProbeForge scan session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanSettings {
    pub mode: ScanMode,
    pub ip_version: IpVersionMode,
    pub preset: ScanPreset,
    pub weights: ScoreWeights,
    pub ports: Vec<u16>,
    pub custom_cidrs: Vec<String>,
    pub max_candidates: usize,
    pub ipv4_per_slash24: usize,
    pub ipv6_per_prefix: usize,
    /// Consecutive early-stage failures before deprioritizing a subnet bucket.
    pub subnet_prune_threshold: usize,
    pub timeout_ms: u64,
    pub min_concurrency: usize,
    pub initial_concurrency: usize,
    pub max_concurrency: usize,
    pub enable_tls_probe: bool,
    pub enable_edge_trace: bool,
    pub enable_throughput: bool,
    pub enable_ws_upgrade: bool,
    pub enable_quic_probe: bool,
    pub ws_path: Option<String>,
    pub trace_path: String,
    pub sample_count: usize,
    pub download_bytes: usize,
    pub upload_bytes: usize,
    pub download_url: Option<String>,
    pub upload_url: Option<String>,
    pub allowed_pops: Vec<String>,
    pub blocked_pops: Vec<String>,
    pub recheck_top_n: usize,
    pub recheck_delay_secs: u64,
    /// Optimized hunt mode for heavily allowlisted networks (fixed rate, no pruning).
    #[serde(default)]
    pub whitelist_hunt: bool,
    /// When false, dead-streak subnet pruning is skipped so lone open IPs survive.
    #[serde(default = "default_true")]
    pub enable_pruner: bool,
    /// When true, passing TCP in an IPv4 `/24` immediately queues neighboring hosts.
    #[serde(default)]
    pub enable_neighbor_expansion: bool,
    /// When true, candidates that pass TCP L4 stay listed as `l4_only` even if TLS/SNI fails.
    #[serde(default)]
    pub allow_l4_only_fallback: bool,
    /// Stop probing once this many passing candidates are collected (`0` = unlimited).
    #[serde(default)]
    pub stop_after_n: usize,
    /// Keep scanning new rounds continuously until manually stopped or `stop_after_n` hits.
    #[serde(default)]
    pub continuous_scan: bool,
    /// Maximum top results retained in memory and UI (prevents unbounded growth during long scans).
    #[serde(default = "default_max_kept")]
    pub max_kept_results: usize,
    pub tls: TlsOptions,
    pub core: CoreOptions,
}

impl Default for ScanSettings {
    fn default() -> Self {
        Self {
            mode: ScanMode::Configless,
            ip_version: IpVersionMode::DualStack,
            preset: ScanPreset::Balanced,
            weights: ScoreWeights::balanced(),
            ports: vec![443],
            custom_cidrs: Vec::new(),
            max_candidates: 400,
            ipv4_per_slash24: 4,
            ipv6_per_prefix: 16,
            subnet_prune_threshold: 5,
            timeout_ms: 4000,
            min_concurrency: 8,
            initial_concurrency: 48,
            max_concurrency: 128,
            enable_tls_probe: true,
            enable_edge_trace: true,
            enable_throughput: true,
            enable_ws_upgrade: false,
            enable_quic_probe: false,
            ws_path: None,
            trace_path: "/cdn-cgi/trace".to_string(),
            sample_count: 5,
            download_bytes: 256 * 1024,
            upload_bytes: 64 * 1024,
            download_url: Some("https://speed.cloudflare.com/__down".to_string()),
            upload_url: Some("https://speed.cloudflare.com/__up".to_string()),
            allowed_pops: Vec::new(),
            blocked_pops: Vec::new(),
            recheck_top_n: 10,
            recheck_delay_secs: 15,
            whitelist_hunt: false,
            enable_pruner: true,
            enable_neighbor_expansion: false,
            allow_l4_only_fallback: false,
            stop_after_n: 0,
            continuous_scan: false,
            max_kept_results: default_max_kept(),
            tls: TlsOptions::default(),
            core: CoreOptions::default(),
        }
    }
}

impl ScanSettings {
    /// Applies the weights of a non-custom preset to this configuration.
    pub fn apply_preset(&mut self, preset: ScanPreset) {
        self.preset = preset;
        if let Some(weights) = preset.weights() {
            self.weights = weights;
        }
    }

    /// Validates all runtime invariants before a scan session starts.
    pub fn validate(&self) -> CoreResult<()> {
        if self.ports.is_empty() || self.ports.contains(&0) {
            return Err(CoreError::InvalidConfig(
                "ports must contain at least one non-zero port".to_string(),
            ));
        }
        if self.timeout_ms == 0 {
            return Err(CoreError::InvalidConfig(
                "timeout_ms must be greater than zero".to_string(),
            ));
        }
        if self.max_candidates == 0 {
            return Err(CoreError::InvalidConfig(
                "max_candidates must be greater than zero".to_string(),
            ));
        }
        if self.subnet_prune_threshold == 0 {
            return Err(CoreError::InvalidConfig(
                "subnet_prune_threshold must be greater than zero".to_string(),
            ));
        }
        if self.min_concurrency == 0 || self.max_concurrency < self.min_concurrency {
            return Err(CoreError::InvalidConfig(
                "concurrency bounds must satisfy 1 <= min <= max".to_string(),
            ));
        }
        if self.initial_concurrency < self.min_concurrency
            || self.initial_concurrency > self.max_concurrency
        {
            return Err(CoreError::InvalidConfig(
                "initial_concurrency must lie within [min_concurrency, max_concurrency]"
                    .to_string(),
            ));
        }
        if self.sample_count == 0 {
            return Err(CoreError::InvalidConfig(
                "sample_count must be greater than zero".to_string(),
            ));
        }
        let w = &self.weights;
        if w.latency < 0.0
            || w.jitter < 0.0
            || w.download < 0.0
            || w.upload < 0.0
            || w.stability < 0.0
            || w.sum() <= 0.0
        {
            return Err(CoreError::InvalidConfig(
                "score weights must be non-negative and sum to > 0".to_string(),
            ));
        }
        if self.mode == ScanMode::RealCore {
            let has_uri = self
                .core
                .test_uri
                .as_deref()
                .is_some_and(|u| !u.trim().is_empty());
            let has_raw = self
                .core
                .raw_outbound_json
                .as_deref()
                .is_some_and(|j| !j.trim().is_empty());
            if !has_uri && !has_raw {
                return Err(CoreError::InvalidConfig(
                    "real_core mode requires core.test_uri or core.raw_outbound_json".to_string(),
                ));
            }
            if self.core.pool_batch_size == 0 || self.core.top_candidates == 0 {
                return Err(CoreError::InvalidConfig(
                    "core.pool_batch_size and core.top_candidates must be > 0".to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Converts these settings into a [`ProbeContext`] shared across probes.
    pub fn to_probe_context(&self) -> ProbeContext {
        let mut options = BTreeMap::new();
        options.insert("trace_path".to_string(), self.trace_path.clone());
        if let Some(ref fp) = self.tls.fingerprint {
            options.insert("tls_fingerprint".to_string(), fp.clone());
        }
        if let Some(ref cs) = self.tls.cipher_suites {
            options.insert("cipher_suites".to_string(), cs.clone());
        }
        if let Some(ref frag) = self.tls.fragment {
            options.insert("fragment".to_string(), frag.clone());
        }
        if !self.tls.alpn.is_empty() {
            options.insert("alpn".to_string(), self.tls.alpn.join(","));
        }
        options.insert(
            "allow_insecure".to_string(),
            self.tls.allow_insecure.to_string(),
        );
        options.insert(
            "allow_unsafe_fingerprint".to_string(),
            self.tls.allow_unsafe_fingerprint.to_string(),
        );
        if let Some(ref fm) = self.core.finalmask {
            options.insert("finalmask".to_string(), fm.clone());
        }

        ProbeContext {
            timeout: Duration::from_millis(self.timeout_ms),
            sni: self.tls.sni.clone(),
            host_header: self.tls.host_header.clone(),
            ws_path: self.ws_path.clone(),
            sample_count: self.sample_count,
            download_bytes: self.download_bytes,
            upload_bytes: self.upload_bytes,
            download_url: self.download_url.clone(),
            upload_url: self.upload_url.clone(),
            allowed_pops: self
                .allowed_pops
                .iter()
                .map(|p| p.trim().to_ascii_uppercase())
                .filter(|p| !p.is_empty())
                .collect(),
            blocked_pops: self
                .blocked_pops
                .iter()
                .map(|p| p.trim().to_ascii_uppercase())
                .filter(|p| !p.is_empty())
                .collect(),
            options,
            ..ProbeContext::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_settings_are_valid() {
        let settings = ScanSettings::default();
        assert!(settings.validate().is_ok());
    }

    #[test]
    fn real_core_requires_test_uri() {
        let settings = ScanSettings {
            mode: ScanMode::RealCore,
            ..ScanSettings::default()
        };
        assert!(settings.validate().is_err());
    }

    #[test]
    fn preset_updates_weights() {
        let mut settings = ScanSettings::default();
        settings.apply_preset(ScanPreset::UploadStability);
        assert_eq!(settings.weights, ScoreWeights::upload_stability());
    }

    #[test]
    fn pop_filters_are_uppercased_in_context() {
        let settings = ScanSettings {
            allowed_pops: vec![" fra ".to_string(), "ams".to_string()],
            ..ScanSettings::default()
        };
        let ctx = settings.to_probe_context();
        assert_eq!(ctx.allowed_pops, vec!["FRA", "AMS"]);
    }
}
