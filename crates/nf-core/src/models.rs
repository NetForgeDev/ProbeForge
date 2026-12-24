use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

/// IP address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IpFamily {
    V4,
    V6,
}

impl IpFamily {
    pub const fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }
}

/// Logical scanning pipeline stage.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStage {
    L4,
    Tls,
    EdgeHttp,
    Throughput,
    WsUpgrade,
    Quic,
    RealCore,
    Custom(String),
}

/// Single candidate endpoint produced by an [`crate::IpSource`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TargetCandidate {
    pub ip: IpAddr,
    pub port: u16,
    /// Prefix bucket key (e.g., `/24` for IPv4, `/48` for IPv6) used for adaptive pruning.
    pub subnet_key: String,
    #[serde(default)]
    pub tags: Vec<String>,
}

impl TargetCandidate {
    pub fn new(ip: IpAddr, port: u16, subnet_key: impl Into<String>) -> Self {
        Self {
            ip,
            port,
            subnet_key: subnet_key.into(),
            tags: Vec::new(),
        }
    }

    pub const fn family(&self) -> IpFamily {
        IpFamily::from_ip(self.ip)
    }
}

/// Provider-neutral metadata returned by edge verification endpoints (e.g. `/cdn-cgi/trace`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeMeta {
    pub provider: Option<String>,
    /// Data center / PoP code (e.g., Cloudflare `colo` such as `FRA`, `AMS`, `IST`).
    pub pop_code: Option<String>,
    pub http_version: Option<String>,
    pub tls_version: Option<String>,
    pub country: Option<String>,
    #[serde(default)]
    pub extra: BTreeMap<String, String>,
}

/// Collected measurements for a candidate across all executed stages.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProbeMetrics {
    pub tcp_rtt_ms: Option<f64>,
    pub tls_rtt_ms: Option<f64>,
    pub http_p50_ms: Option<f64>,
    pub http_p95_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    /// Packet/request failure ratio in `0.0..=1.0`.
    pub drop_rate: Option<f64>,
    pub download_mbps: Option<f64>,
    pub upload_mbps: Option<f64>,
    pub ws_upgrade_ok: Option<bool>,
    pub core_ttfb_ms: Option<f64>,
    pub core_download_mbps: Option<f64>,
    pub core_upload_mbps: Option<f64>,
    pub edge: Option<EdgeMeta>,
}

/// Final outcome recorded for one candidate after pipeline execution.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanResult {
    pub candidate: TargetCandidate,
    pub passed_stages: Vec<ProbeStage>,
    pub metrics: ProbeMetrics,
    /// Normalized composite score in `0.0..=100.0`.
    pub score: f64,
    pub verified_by_core: bool,
    pub failure_reason: Option<String>,
}

impl ScanResult {
    pub fn new(candidate: TargetCandidate) -> Self {
        Self {
            candidate,
            passed_stages: Vec::new(),
            metrics: ProbeMetrics::default(),
            score: 0.0,
            verified_by_core: false,
            failure_reason: None,
        }
    }

    /// Returns `1.0 - drop_rate`, defaulting to `0.0` if no stability data exists.
    pub fn success_rate(&self) -> f64 {
        self.metrics
            .drop_rate
            .map(|d| (1.0 - d).clamp(0.0, 1.0))
            .unwrap_or(0.0)
    }
}

/// Per-stage execution outcome returned by a [`crate::Probe`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StageOutcome {
    Passed,
    Rejected { reason: String },
}

/// Runtime context shared with every probe invocation.
#[derive(Debug, Clone)]
pub struct ProbeContext {
    pub timeout: Duration,
    pub sni: Option<String>,
    pub host_header: Option<String>,
    pub ws_path: Option<String>,
    pub sample_count: usize,
    pub download_bytes: usize,
    pub upload_bytes: usize,
    pub download_url: Option<String>,
    pub upload_url: Option<String>,
    pub allowed_pops: Vec<String>,
    pub blocked_pops: Vec<String>,
    pub options: BTreeMap<String, String>,
    pub cancel: CancellationToken,
}

impl Default for ProbeContext {
    fn default() -> Self {
        Self {
            timeout: Duration::from_millis(2500),
            sni: None,
            host_header: None,
            ws_path: None,
            sample_count: 5,
            download_bytes: 256 * 1024,
            upload_bytes: 64 * 1024,
            download_url: None,
            upload_url: None,
            allowed_pops: Vec::new(),
            blocked_pops: Vec::new(),
            options: BTreeMap::new(),
            cancel: CancellationToken::new(),
        }
    }
}

/// Relative weights consumed by composite scorers.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ScoreWeights {
    pub latency: f64,
    pub jitter: f64,
    pub download: f64,
    pub upload: f64,
    pub stability: f64,
}

impl ScoreWeights {
    pub const fn balanced() -> Self {
        Self {
            latency: 0.25,
            jitter: 0.15,
            download: 0.25,
            upload: 0.20,
            stability: 0.15,
        }
    }

    pub const fn low_latency() -> Self {
        Self {
            latency: 0.45,
            jitter: 0.25,
            download: 0.10,
            upload: 0.05,
            stability: 0.15,
        }
    }

    pub const fn high_throughput() -> Self {
        Self {
            latency: 0.10,
            jitter: 0.10,
            download: 0.50,
            upload: 0.20,
            stability: 0.10,
        }
    }

    pub const fn upload_stability() -> Self {
        Self {
            latency: 0.15,
            jitter: 0.15,
            download: 0.15,
            upload: 0.35,
            stability: 0.20,
        }
    }

    pub fn sum(&self) -> f64 {
        self.latency + self.jitter + self.download + self.upload + self.stability
    }
}

impl Default for ScoreWeights {
    fn default() -> Self {
        Self::balanced()
    }
}
