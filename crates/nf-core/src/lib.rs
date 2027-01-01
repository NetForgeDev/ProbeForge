//! Core contracts for ProbeForge.
//!
//! This crate intentionally avoids UI, CLI, and concrete transport dependencies
//! so probes, proxy engines, scorers, and exporters remain cleanly pluggable.

pub mod error;

pub use error::{CoreError, CoreResult};
pub mod events;
pub mod models;
pub mod plugin;
pub mod traits;

pub use events::{ScanEvent, ScanPhase, ScanProgress};
pub use models::{
    EdgeMeta, IpFamily, ProbeContext, ProbeMetrics, ProbeStage, ScanResult, ScoreWeights,
    StageOutcome, TargetCandidate,
};
pub use plugin::{
    ColumnAlign, ColumnDef, ColumnKind, CoreBinaryInfo, CoreProvider, ExportFormatDef,
    ExternalCoreDef, HostServices, LocalizedText, PluginManifest, PluginStorage, ScannerPlugin,
    SelectOption, SettingField, SettingFieldKind,
};
pub use traits::{Exporter, IpSource, Probe, ProxyEngine, Scorer};
