use async_trait::async_trait;
use tokio_util::sync::CancellationToken;

use crate::error::CoreResult;
use crate::models::{
    ProbeContext, ProbeMetrics, ProbeStage, ScanResult, StageOutcome, TargetCandidate,
};

/// Produces candidate endpoints for scanning (CIDR lists, provider ranges, files, etc.).
#[async_trait]
pub trait IpSource: Send + Sync {
    fn name(&self) -> &str;

    async fn generate(&self, cancel: CancellationToken) -> CoreResult<Vec<TargetCandidate>>;
}

/// Executes a single modular probe stage against one candidate.
#[async_trait]
pub trait Probe: Send + Sync {
    fn stage(&self) -> ProbeStage;

    fn name(&self) -> &str;

    async fn execute(
        &self,
        candidate: &TargetCandidate,
        metrics: &mut ProbeMetrics,
        ctx: &ProbeContext,
    ) -> CoreResult<StageOutcome>;
}

/// Adapter for external proxy cores (e.g., `patterniha/Xray-core`, future `sing-box`).
///
/// Implementations should pool/batch probes rather than spawning one OS process per IP.
#[async_trait]
pub trait ProxyEngine: Send + Sync {
    fn engine_id(&self) -> &str;

    async fn verify_batch(
        &self,
        candidates: &mut [ScanResult],
        ctx: &ProbeContext,
    ) -> CoreResult<()>;
}

/// Assigns normalized scores (`0.0..=100.0`) to scan results.
pub trait Scorer: Send + Sync {
    fn name(&self) -> &str;

    fn score(&self, result: &ScanResult) -> f64;
}

/// Serializes scan results into a target format (TXT, CSV, JSON, share URIs, Clash, etc.).
pub trait Exporter: Send + Sync {
    fn format_id(&self) -> &str;

    fn file_extension(&self) -> &str;

    fn export(&self, results: &[ScanResult]) -> CoreResult<String>;
}
