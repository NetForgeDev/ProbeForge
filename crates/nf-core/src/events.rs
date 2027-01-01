use serde::{Deserialize, Serialize};

use crate::models::{ProbeStage, ScanResult};

/// High-level lifecycle phase of a scan session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanPhase {
    Idle,
    Calibrating,
    GeneratingTargets,
    Probing,
    VerifyingCore,
    Rechecking,
    Scoring,
    Completed,
    Cancelled,
    Failed,
}

/// Snapshot metrics designed for batched CLI/TUI/Tauri IPC progress updates.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ScanProgress {
    pub phase: Option<ScanPhase>,
    pub active_stage: Option<ProbeStage>,
    pub total_candidates: usize,
    pub processed: usize,
    pub passed: usize,
    pub rejected: usize,
    pub in_flight: usize,
    pub current_concurrency: usize,
    pub elapsed_ms: u64,
    #[serde(default)]
    pub core_queued: usize,
    #[serde(default)]
    pub core_in_flight: usize,
    #[serde(default)]
    pub core_checked: usize,
    #[serde(default)]
    pub core_ok: usize,
    #[serde(default)]
    pub core_failed: usize,
    #[serde(default)]
    pub round: usize,
    #[serde(default)]
    pub cumulative_scanned: usize,
    #[serde(default)]
    pub total_space: u64,
    #[serde(default)]
    pub has_ipv6_space: bool,
}

/// Typed event stream emitted by the scanner orchestrator.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ScanEvent {
    PhaseChanged {
        phase: ScanPhase,
    },
    Progress(ScanProgress),
    ResultBatch {
        results: Vec<ScanResult>,
    },
    /// Replaces the UI's entire result list (used after rechecking/pruning to drop stale rows).
    ResultsReplaced {
        results: Vec<ScanResult>,
    },
    Warning {
        message: String,
    },
    Finished {
        total_passed: usize,
        elapsed_ms: u64,
    },
    Failed {
        error: String,
    },
}
