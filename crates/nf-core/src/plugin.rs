use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::error::CoreResult;
use crate::events::ScanEvent;
use crate::models::ScanResult;

/// Bilingual display string (English primary LTR, Persian secondary RTL).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalizedText {
    pub en: String,
    pub fa: String,
}

impl LocalizedText {
    pub fn new(en: impl Into<String>, fa: impl Into<String>) -> Self {
        Self {
            en: en.into(),
            fa: fa.into(),
        }
    }
}

/// Supported dynamic setting control types rendered by the desktop UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingFieldKind {
    Toggle,
    Number,
    Text,
    Textarea,
    Select,
    Secret,
}

/// Option entry for [`SettingFieldKind::Select`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectOption {
    pub value: String,
    pub label: LocalizedText,
}

/// Schema entry describing one plugin setting so UI forms render automatically.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SettingField {
    pub key: String,
    pub group: LocalizedText,
    pub label: LocalizedText,
    #[serde(default)]
    pub hint: Option<LocalizedText>,
    pub kind: SettingFieldKind,
    pub default_value: Value,
    #[serde(default)]
    pub placeholder: Option<String>,
    #[serde(default)]
    pub min: Option<f64>,
    #[serde(default)]
    pub max: Option<f64>,
    #[serde(default)]
    pub options: Vec<SelectOption>,
}

/// Alignment for dynamic result table columns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColumnAlign {
    Start,
    Center,
    End,
}

/// Rendering style hint for dynamic result table columns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColumnKind {
    Text,
    Number,
    Score,
    Badge,
}

/// Describes one column shown in the generic results table for a plugin.
///
/// Built-in `field_path` keys include `ip`, `port`, `score`, `pop`, `rtt`, `jitter`,
/// `dl`, `ul`, and `core`. Any other key reads from `metrics.edge.extra[field_path]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnDef {
    pub field_path: String,
    pub label: LocalizedText,
    pub align: ColumnAlign,
    pub kind: ColumnKind,
    pub sortable: bool,
}

/// Declares a plugin-specific export format beyond the built-in TXT/CSV/JSON exporters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportFormatDef {
    pub id: String,
    pub label: LocalizedText,
    pub file_extension: String,
}

/// Declares an external core binary that a plugin can download and manage via Core Manager.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalCoreDef {
    /// Stable lowercase slug (e.g., `"sing-box"`, `"hysteria"`, `"dnstt"`).
    pub engine_id: String,
    pub name: LocalizedText,
    pub description: LocalizedText,
    /// GitHub `owner/repo` publishing releases (e.g., `"SagerNet/sing-box"`).
    pub github_repo: String,
    /// Map from `"<os>/<arch>"` (e.g., `"windows/x86_64"`, `"linux/x86_64"`, `"macos/aarch64"`)
    /// to release asset filename; `{ver}` expands to the release tag without leading `v`.
    #[serde(default)]
    pub asset_names: BTreeMap<String, String>,
    /// Executable name inside the archive or asset (`.exe` is appended automatically on Windows).
    pub binary_name: String,
}

/// Static identity and UI metadata exposed by every [`ScannerPlugin`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginManifest {
    /// Stable lowercase slug used as database namespace (e.g., `"cloudflare-edge"`, `"warp"`).
    pub id: String,
    pub version: String,
    pub name: LocalizedText,
    pub description: LocalizedText,
    /// Icon key understood by the host UI (e.g., `"globe"`, `"zap"`, `"shield"`, `"radar"`).
    pub icon: String,
    pub requires_proxy_core: bool,
    pub columns: Vec<ColumnDef>,
    #[serde(default)]
    pub export_formats: Vec<ExportFormatDef>,
    #[serde(default)]
    pub external_cores: Vec<ExternalCoreDef>,
}

/// Verified handle to an external proxy core managed by the host application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreBinaryInfo {
    pub engine_id: String,
    pub tag: String,
    pub binary_path: PathBuf,
    pub sha256: String,
}

/// Host-provided database access automatically isolated to the calling plugin's `id`.
#[async_trait]
pub trait PluginStorage: Send + Sync {
    async fn save_session(
        &self,
        plugin_id: &str,
        settings_json: &str,
        results: &[ScanResult],
        elapsed_ms: u64,
    ) -> CoreResult<i64>;

    async fn load_hot_targets(&self, plugin_id: &str, limit: usize) -> CoreResult<Vec<String>>;

    async fn record_hot_targets(&self, plugin_id: &str, targets: &[String]) -> CoreResult<()>;

    async fn save_kv(&self, plugin_id: &str, key: &str, value_json: &str) -> CoreResult<()>;

    async fn load_kv(&self, plugin_id: &str, key: &str) -> CoreResult<Option<String>>;

    /// Reads a shared offline CIDR/IP dataset by slug (e.g., `"cloudflare"`, `"fastly"`).
    /// Default implementation returns `Ok(None)` so older storage adapters remain compatible.
    async fn load_ranges(&self, _dataset_id: &str) -> CoreResult<Option<Vec<String>>> {
        Ok(None)
    }
}

/// Host-provided lookup for managed external proxy cores (e.g., `patterniha/Xray-core`).
#[async_trait]
pub trait CoreProvider: Send + Sync {
    async fn get_core(&self, engine_id: &str) -> CoreResult<Option<CoreBinaryInfo>>;
}

/// Shared services injected by ProbeForge into a plugin execution.
#[derive(Clone)]
pub struct HostServices {
    pub storage: Arc<dyn PluginStorage>,
    pub cores: Arc<dyn CoreProvider>,
    pub cancel: CancellationToken,
    pub event_tx: Option<mpsc::Sender<ScanEvent>>,
}

impl HostServices {
    /// Emits a scan event if a listener channel is attached.
    pub async fn emit(&self, event: ScanEvent) {
        if let Some(ref tx) = self.event_tx {
            let _ = tx.send(event).await;
        }
    }
}

/// Primary contract implemented by every modular scanner plugin crate.
///
/// Registering a new plugin requires implementing this trait in its own crate and
/// calling `registry.register(Arc::new(MyPlugin::new()))` in one line.
#[async_trait]
pub trait ScannerPlugin: Send + Sync {
    fn manifest(&self) -> PluginManifest;

    fn settings_schema(&self) -> Vec<SettingField>;

    fn default_settings(&self) -> Value;

    fn validate_settings(&self, settings: &Value) -> CoreResult<()>;

    async fn run(&self, settings: &Value, host: HostServices) -> CoreResult<Vec<ScanResult>>;

    /// Optional plugin-specific exporter. Return `Ok(None)` to fall back to built-in exporters.
    fn export_custom(
        &self,
        _format_id: &str,
        _results: &[ScanResult],
        _settings: &Value,
    ) -> CoreResult<Option<String>> {
        Ok(None)
    }

    /// Returns a copy of `settings` safe to persist in SQLite scan history (secrets removed).
    fn sanitize_settings_for_history(&self, settings: &Value) -> Value {
        settings.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_and_field_serialize_cleanly() -> CoreResult<()> {
        let manifest = PluginManifest {
            id: "sample-scanner".to_string(),
            version: "0.1.0".to_string(),
            name: LocalizedText::new("Sample Scanner", "اسکنر نمونه"),
            description: LocalizedText::new("Test plugin", "پلاگین آزمایشی"),
            icon: "radar".to_string(),
            requires_proxy_core: false,
            columns: vec![ColumnDef {
                field_path: "ip".to_string(),
                label: LocalizedText::new("Address", "آدرس"),
                align: ColumnAlign::Start,
                kind: ColumnKind::Text,
                sortable: true,
            }],
            export_formats: Vec::new(),
            external_cores: Vec::new(),
        };
        let encoded = serde_json::to_string(&manifest)
            .map_err(|e| crate::CoreError::Export(e.to_string()))?;
        assert!(encoded.contains("sample-scanner"));
        assert!(encoded.contains("اسکنر نمونه"));
        Ok(())
    }
}
