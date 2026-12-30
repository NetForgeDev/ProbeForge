use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use nf_core::{
    CoreBinaryInfo, CoreError, CoreProvider, CoreResult, HostServices, PluginManifest, ScanResult,
    ScannerPlugin, SettingField,
};
use serde::Serialize;
use serde_json::Value;

/// Complete metadata bundle sent to the frontend so it can auto-render any plugin.
#[derive(Debug, Clone, Serialize)]
pub struct PluginDescriptor {
    pub manifest: PluginManifest,
    pub schema: Vec<SettingField>,
    pub default_settings: Value,
}

/// Central compile-time registry for all [`ScannerPlugin`] crates.
///
/// Adding a new scanner plugin to ProbeForge requires only one `registry.register(...)`
/// line inside [`build_default_registry`].
#[derive(Default)]
pub struct PluginRegistry {
    plugins: Vec<Arc<dyn ScannerPlugin>>,
}

impl PluginRegistry {
    pub fn new() -> Self {
        Self {
            plugins: Vec::new(),
        }
    }

    pub fn register(&mut self, plugin: Arc<dyn ScannerPlugin>) {
        self.plugins.push(plugin);
    }

    pub fn get(&self, id: &str) -> Option<Arc<dyn ScannerPlugin>> {
        self.plugins.iter().find(|p| p.manifest().id == id).cloned()
    }

    pub fn descriptors(&self) -> Vec<PluginDescriptor> {
        self.plugins
            .iter()
            .map(|p| PluginDescriptor {
                manifest: p.manifest(),
                schema: p.settings_schema(),
                default_settings: p.default_settings(),
            })
            .collect()
    }
}

/// Host [`CoreProvider`] resolving verified external binaries from `<app_data_dir>/cores/`.
pub struct HostCoreProvider {
    cores_root: PathBuf,
}

impl HostCoreProvider {
    pub fn new(cores_root: PathBuf) -> Self {
        Self { cores_root }
    }
}

#[async_trait]
impl CoreProvider for HostCoreProvider {
    async fn get_core(&self, engine_id: &str) -> CoreResult<Option<CoreBinaryInfo>> {
        let slug = engine_id.trim().to_ascii_lowercase();
        if slug.is_empty()
            || !slug
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        {
            return Ok(None);
        }
        let meta_path = self.cores_root.join(&slug).join("metadata.json");
        if !meta_path.is_file() {
            return Ok(None);
        }
        let raw = tokio::fs::read_to_string(&meta_path).await?;
        let parsed: Value =
            serde_json::from_str(&raw).map_err(|e| CoreError::Engine(e.to_string()))?;
        let binary_path = parsed
            .get("binary_path")
            .and_then(Value::as_str)
            .map(PathBuf::from)
            .ok_or_else(|| CoreError::Engine("core metadata missing binary_path".to_string()))?;
        if !binary_path.is_file() {
            return Ok(None);
        }
        Ok(Some(CoreBinaryInfo {
            engine_id: engine_id.to_string(),
            tag: parsed
                .get("tag")
                .and_then(Value::as_str)
                .unwrap_or("installed")
                .to_string(),
            binary_path,
            sha256: parsed
                .get("sha256")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
        }))
    }
}

/// Register every built-in and third-party [`ScannerPlugin`] here (one line per plugin).
pub fn build_default_registry() -> PluginRegistry {
    let mut registry = PluginRegistry::new();
    registry.register(Arc::new(plugin_edge::EdgePlugin::new()));
    registry.register(Arc::new(plugin_warp::WarpPlugin::new()));
    // Add new scanner plugin crates here (one line per plugin):
    // registry.register(Arc::new(plugin_warp::WarpPlugin::new()));
    registry
}

/// Helper invoking a registered plugin with full [`HostServices`] wiring.
pub async fn execute_plugin(
    registry: &PluginRegistry,
    plugin_id: &str,
    settings: &Value,
    host: HostServices,
) -> CoreResult<Vec<ScanResult>> {
    let plugin = registry
        .get(plugin_id)
        .ok_or_else(|| CoreError::InvalidConfig(format!("unknown plugin: '{plugin_id}'")))?;
    plugin.validate_settings(settings)?;
    plugin.run(settings, host).await
}
