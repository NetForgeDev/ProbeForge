# ProbeForge Plugin SDK Guide

This self-contained guide lets developers (or an isolated AI coding session) write a new ProbeForge scanner plugin crate **without reading the UI, desktop bridge, or other plugins**.

Give an AI session only two files:
1. `docs/PLUGIN_SDK.md` (this file)
2. `crates/nf-core/src/plugin.rs`

## Core Architecture
Every scanner plugin is a standalone Rust crate under `crates/plugin-<name>/` that implements `nf_core::ScannerPlugin`.

The host application automatically handles:
- Sidebar navigation icon (`PluginManifest::icon` + `name`) in the top plugin section of `AppRail`
- Dynamic bilingual settings form (`settings_schema()` via `DynamicSettingsForm` & `PluginView`)
- Dynamic sortable results table (`PluginManifest::columns`)
- Built-in `TXT`, `CSV`, `JSON` exports **plus** custom plugin formats (`PluginManifest::export_formats` + `export_custom`)
- Shared offline IP Range Manager target routing (`RangesManagerView` + `HostServices::storage.load_ranges(id)`)
- Namespaced SQLite storage (`HostServices::storage`, automatic `HistoryView` plugin tab, `sanitize_settings_for_history` hook, and auto-redaction of `SettingFieldKind::Secret` fields)
- Managed proxy core binaries & SHA-256 verification (`HostServices::cores.get_core("xray-patterniha" | "usque")`)
- Cancellation (`HostServices::cancel`) and `scan_id`/`plugin_id`-isolated event streaming (`HostServices::event_tx`)

> **Scope note:** Giving another AI session **only** `docs/PLUGIN_SDK.md` + `crates/nf-core/src/plugin.rs` is 100% sufficient to build and register any new scanner plugin (such as DNS/DoH, SOCKS/HTTP, or custom CDN scanners) without touching UI or Tauri code. Only plugins that require bespoke interactive wizards (e.g., key generation or multi-step account registration) need optional custom React views.

Registering the finished plugin takes one line in the host registry:
```rust
registry.register(Arc::new(MyPlugin::new()));
```

## Plugin Rules (Strict)
1. **Dependencies:** Depend only on `nf-core`, `async-trait`, `serde`, `serde_json`, `tokio`, `tokio-util` (plus crates needed for your specific protocol). Never depend on `nf-desktop` or `ui/`.
2. **Error Handling:** Return `CoreResult<T>` (`CoreError`). No `.unwrap()`, `.expect()`, or `unsafe`.
3. **Cancellation:** Check `host.cancel.is_cancelled()` in loops and wrap network awaits in `tokio::select!` with `host.cancel.cancelled()`.
4. **Storage & Ranges:** Always pass your own `manifest().id` as `plugin_id` when calling `host.storage`. Call `host.storage.load_ranges("<dataset_id>")` to read shared offline IP datasets from the IP Range Manager. Secrets marked with `SettingFieldKind::Secret` in `settings_schema()` are automatically redacted by the host before saving session settings to SQLite; if your plugin stores nested secrets (e.g., inside sub-objects), override `ScannerPlugin::sanitize_settings_for_history(&self, settings: &Value) -> Value`.
5. **Bilingual Labels:** Provide concise English (`en`, primary LTR) and Persian (`fa`, secondary RTL) strings in `LocalizedText`.
6. **Batch Events:** Emit `ScanEvent::PhaseChanged`, throttled `ScanEvent::Progress`, batched `ScanEvent::ResultBatch`, `ScanEvent::ResultsReplaced` (when finalizing/pruning stale rows), `ScanEvent::Warning`, and `ScanEvent::Finished`.
7. **Custom Metrics:** Built-in result column `field_path` keys are `ip`, `port`, `score`, `pop`, `rtt`, `jitter`, `dl`, `ul`, `core`. For protocol-specific columns (e.g., `mtu`, `loss_pct`, `resolver`), write values into `result.metrics.edge.extra[field_path]`.
8. **Custom Exporters:** Declare extra formats in `PluginManifest::export_formats` (e.g., `wireguard_conf`) and implement `ScannerPlugin::export_custom`.
9. **Tests:** Add unit tests covering `validate_settings`, `manifest`, and any protocol/parser logic without requiring live internet access.
10. **External Cores:** Any plugin can declare its own external GitHub Release core binary inside `PluginManifest::external_cores` (`ExternalCoreDef { engine_id, name, description, github_repo, asset_names, binary_name }`). Core Manager automatically renders Download/Update + SHA-256 verification cards, and `host.cores.get_core(&engine_id)` resolves the installed binary without editing `nf-desktop` or `ui/`.

## Minimal Crate Skeleton

`crates/plugin-example/Cargo.toml`:
```toml
[package]
name = "plugin-example"
version.workspace = true
edition.workspace = true
license.workspace = true

[dependencies]
async-trait.workspace = true
nf-core = { path = "../nf-core" }
serde.workspace = true
serde_json.workspace = true
tokio.workspace = true
tokio-util.workspace = true

[lints]
workspace = true
```

`crates/plugin-example/src/lib.rs`:
```rust
use async_trait::async_trait;
use nf_core::{
    ColumnAlign, ColumnDef, ColumnKind, CoreError, CoreResult, HostServices, LocalizedText,
    PluginManifest, ScanEvent, ScanPhase, ScanResult, ScannerPlugin, SettingField,
    SettingFieldKind,
};
use serde_json::{json, Value};

pub struct ExamplePlugin;

#[async_trait]
impl ScannerPlugin for ExamplePlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest {
            id: "example".to_string(),
            version: "0.1.0".to_string(),
            name: LocalizedText::new("Example", "نمونه"),
            description: LocalizedText::new("Minimal scanner template", "قالب حداقلی اسکنر"),
            icon: "radar".to_string(),
            requires_proxy_core: false,
            columns: vec![
                ColumnDef {
                    field_path: "ip".to_string(),
                    label: LocalizedText::new("Address", "آدرس"),
                    align: ColumnAlign::Start,
                    kind: ColumnKind::Text,
                    sortable: true,
                },
                ColumnDef {
                    field_path: "rtt".to_string(),
                    label: LocalizedText::new("RTT (ms)", "تأخیر (ms)"),
                    align: ColumnAlign::End,
                    kind: ColumnKind::Number,
                    sortable: true,
                },
            ],
            export_formats: Vec::new(),
            external_cores: Vec::new(),
        }
    }

    fn settings_schema(&self) -> Vec<SettingField> {
        vec![SettingField {
            key: "timeout_ms".to_string(),
            group: LocalizedText::new("General", "عمومی"),
            label: LocalizedText::new("Timeout (ms)", "تایم‌اوت (ms)"),
            hint: None,
            kind: SettingFieldKind::Number,
            default_value: json!(2000),
            placeholder: None,
            min: Some(200.0),
            max: Some(30000.0),
            options: Vec::new(),
        }]
    }

    fn default_settings(&self) -> Value {
        json!({ "timeout_ms": 2000 })
    }

    fn validate_settings(&self, settings: &Value) -> CoreResult<()> {
        let timeout = settings
            .get("timeout_ms")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if timeout < 200 {
            return Err(CoreError::InvalidConfig(
                "timeout_ms must be >= 200".to_string(),
            ));
        }
        Ok(())
    }

    async fn run(&self, settings: &Value, host: HostServices) -> CoreResult<Vec<ScanResult>> {
        self.validate_settings(settings)?;
        host.emit(ScanEvent::PhaseChanged {
            phase: ScanPhase::Probing,
        })
        .await;
        // Implement probing using `host.cancel` and `host.storage` / `host.cores`.
        let results = Vec::new();
        host.emit(ScanEvent::Finished {
            total_passed: results.len(),
            elapsed_ms: 0,
        })
        .await;
        Ok(results)
    }
}
```

## Available `icon` Keys
`globe`, `zap`, `shield`, `radar`, `activity`, `cpu`, `network`, `server`, `wifi`, `search`.