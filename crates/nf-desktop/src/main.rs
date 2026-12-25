#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;
mod cdn_lists;
mod plugins;
mod range_store;
mod updater;

use plugins::{
    build_default_registry, execute_plugin, HostCoreProvider, PluginDescriptor, PluginRegistry,
};
use std::sync::Arc;
use updater::AppUpdateInfo;

use nf_config::{IpVersionMode, ProxyEndpoint, ScanMode, ScanSettings};
use nf_core::{Exporter, ProxyEngine, ScanEvent, ScanResult};
use nf_core::{HostServices, PluginStorage};
use nf_engines::{
    download_xray_core as fetch_xray_core, preview_outbound_from_uri, sha256_file,
    validate_xray_config, XrayPatternihaEngine,
};
use nf_export::{CsvExporter, JsonExporter, ShareUriExporter, TxtExporter};
use nf_probes::select_best_domain;
use nf_scanner::ScanOrchestrator;
use nf_storage::{SqliteStorage, StoredSessionSummary};
use nf_targets::{CidrIpSource, SamplerConfig};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};
use tokio::sync::{mpsc, Mutex};
use tokio_util::sync::CancellationToken;

const CORE_DIR_NAME: &str = "cores/xray-patterniha";
const CORE_META_FILE: &str = "metadata.json";
const SCAN_EVENT_NAME: &str = "scan://event";

struct AppState {
    active_cancel: Mutex<Option<CancellationToken>>,
    storage: Arc<SqliteStorage>,
    registry: Arc<PluginRegistry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct InstalledCoreInfo {
    tag: String,
    asset_name: String,
    binary_path: String,
    sha256: String,
    checksum_verified: bool,
}

fn core_dir(app: &AppHandle) -> Result<PathBuf, String> {
    let base = app
        .path()
        .app_data_dir()
        .map_err(|e| format!("failed to resolve app data dir: {e}"))?;
    Ok(base.join(CORE_DIR_NAME))
}

#[tauri::command]
async fn get_installed_core(app: AppHandle) -> Result<Option<InstalledCoreInfo>, String> {
    let dir = core_dir(&app)?;
    let meta_path = dir.join(CORE_META_FILE);
    if !meta_path.is_file() {
        return Ok(None);
    }
    let raw = tokio::fs::read_to_string(&meta_path)
        .await
        .map_err(|e| format!("failed reading core metadata: {e}"))?;
    let mut info: InstalledCoreInfo =
        serde_json::from_str(&raw).map_err(|e| format!("invalid core metadata: {e}"))?;
    let bin = PathBuf::from(&info.binary_path);
    if !bin.is_file() {
        return Ok(None);
    }
    if info.sha256.is_empty() {
        info.sha256 = sha256_file(&bin).await.map_err(|e| e.to_string())?;
    }
    Ok(Some(info))
}

#[tauri::command]
async fn download_xray_core(
    app: AppHandle,
    tag: Option<String>,
    repo: Option<String>,
) -> Result<InstalledCoreInfo, String> {
    let dir = core_dir(&app)?;
    let installed = fetch_xray_core(&dir, tag.as_deref(), repo.as_deref())
        .await
        .map_err(|e| e.to_string())?;
    let info = InstalledCoreInfo {
        tag: installed.tag,
        asset_name: installed.asset_name,
        binary_path: installed.binary_path.to_string_lossy().into_owned(),
        sha256: installed.sha256,
        checksum_verified: installed.checksum_verified,
    };
    let json = serde_json::to_vec_pretty(&info)
        .map_err(|e| format!("failed serializing core metadata: {e}"))?;
    tokio::fs::write(dir.join(CORE_META_FILE), json)
        .await
        .map_err(|e| format!("failed saving core metadata: {e}"))?;
    Ok(info)
}

#[tauri::command]
async fn export_results(
    results: Vec<ScanResult>,
    format: String,
    uri_template: Option<String>,
) -> Result<String, String> {
    let exported = match format.as_str() {
        "txt" => TxtExporter::new(false).export(&results),
        "csv" => CsvExporter::new().export(&results),
        "json" => JsonExporter::new().export(&results),
        "share_uri" => {
            let raw = uri_template
                .as_deref()
                .filter(|u| !u.trim().is_empty())
                .ok_or_else(|| "a vless://, vmess://, or trojan:// URI is required".to_string())?;
            ShareUriExporter::from_uri(raw)
                .map_err(|e| e.to_string())?
                .export(&results)
        }
        other => return Err(format!("unsupported export format: {other}")),
    };
    exported.map_err(|e| e.to_string())
}

#[tauri::command]
async fn preview_outbound_json(uri: String, settings: ScanSettings) -> Result<String, String> {
    let ctx = settings.to_probe_context();
    preview_outbound_from_uri(&uri, &ctx).map_err(|e| e.to_string())
}

#[tauri::command]
async fn validate_core_config(binary_path: String, raw_json: String) -> Result<String, String> {
    validate_xray_config(std::path::Path::new(&binary_path), &raw_json)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn cancel_scan(state: State<'_, AppState>) -> Result<(), String> {
    let mut guard = state.active_cancel.lock().await;
    if let Some(token) = guard.take() {
        token.cancel();
    }
    Ok(())
}

#[tauri::command]
fn list_plugins(state: State<'_, AppState>) -> Vec<PluginDescriptor> {
    state.registry.descriptors()
}

#[tauri::command]
async fn check_app_update() -> Result<AppUpdateInfo, String> {
    updater::check_app_update().await
}

#[tauri::command]
async fn fetch_cdn_ranges(provider: String) -> Result<Vec<String>, String> {
    cdn_lists::fetch_cdn_ranges(&provider).await
}

#[tauri::command]
async fn list_range_datasets(
    state: State<'_, AppState>,
) -> Result<Vec<range_store::RangeDataset>, String> {
    Ok(range_store::list_datasets(&state.storage).await)
}

#[tauri::command]
async fn update_range_dataset(
    state: State<'_, AppState>,
    provider: String,
) -> Result<range_store::RangeDataset, String> {
    range_store::update_any_dataset(&state.storage, &provider).await
}

#[tauri::command]
async fn update_all_range_datasets(
    state: State<'_, AppState>,
) -> Result<range_store::BulkUpdateReport, String> {
    Ok(range_store::update_all_builtin(&state.storage).await)
}

#[tauri::command]
async fn save_range_dataset(
    state: State<'_, AppState>,
    id: String,
    name: String,
    cidrs: Vec<String>,
    source_url: Option<String>,
) -> Result<range_store::RangeDataset, String> {
    range_store::save_dataset(&state.storage, &id, &name, cidrs, source_url).await
}

#[tauri::command]
async fn reset_or_delete_range_dataset(
    state: State<'_, AppState>,
    id: String,
) -> Result<Vec<range_store::RangeDataset>, String> {
    range_store::remove_override(&state.storage, &id).await
}

#[tauri::command]
fn open_external_url(url: String) -> Result<(), String> {
    updater::open_external_url(&url)
}

#[tauri::command]
async fn download_app_update(
    download_url: String,
    asset_name: String,
    expected_sha256: Option<String>,
) -> Result<String, String> {
    updater::download_app_update(&download_url, &asset_name, expected_sha256.as_deref()).await
}

#[tauri::command]
async fn list_history(
    state: State<'_, AppState>,
    plugin_id: String,
    limit: Option<usize>,
) -> Result<Vec<StoredSessionSummary>, String> {
    state
        .storage
        .list_sessions(&plugin_id, limit.unwrap_or(50))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_history_results(
    state: State<'_, AppState>,
    plugin_id: String,
    session_id: i64,
) -> Result<Option<Vec<ScanResult>>, String> {
    state
        .storage
        .get_session_results(&plugin_id, session_id)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn delete_history_session(
    state: State<'_, AppState>,
    plugin_id: String,
    session_id: i64,
) -> Result<bool, String> {
    state
        .storage
        .delete_session(&plugin_id, session_id)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn clear_history(state: State<'_, AppState>, plugin_id: String) -> Result<usize, String> {
    state
        .storage
        .clear_sessions(&plugin_id)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn run_plugin(
    app: AppHandle,
    state: State<'_, AppState>,
    plugin_id: String,
    settings: serde_json::Value,
) -> Result<(), String> {
    let dir = core_dir(&app)?;
    let cancel = CancellationToken::new();
    {
        let mut guard = state.active_cancel.lock().await;
        if let Some(prev) = guard.replace(cancel.clone()) {
            prev.cancel();
        }
    }

    let (tx, mut rx) = mpsc::channel::<ScanEvent>(64);
    let emit_app = app.clone();
    tauri::async_runtime::spawn(async move {
        while let Some(ev) = rx.recv().await {
            let _ = emit_app.emit(SCAN_EVENT_NAME, &ev);
        }
    });

    let registry = state.registry.clone();
    let storage = state.storage.clone();
    let cores = Arc::new(HostCoreProvider::new(dir));
    let host = HostServices {
        storage: storage.clone(),
        cores,
        cancel,
        event_tx: Some(tx),
    };
    let err_app = app.clone();

    tauri::async_runtime::spawn(async move {
        let started = std::time::Instant::now();
        match execute_plugin(&registry, &plugin_id, &settings, host).await {
            Ok(results) => {
                if !results.is_empty() {
                    let settings_json =
                        serde_json::to_string(&settings).unwrap_or_else(|_| "{}".to_string());
                    let _ = storage
                        .save_session(
                            &plugin_id,
                            &settings_json,
                            &results,
                            started.elapsed().as_millis() as u64,
                        )
                        .await;
                    let hot: Vec<String> = results
                        .iter()
                        .take(20)
                        .map(|r| r.candidate.ip.to_string())
                        .collect();
                    let _ = storage.record_hot_targets(&plugin_id, &hot).await;
                }
            }
            Err(err) => {
                let _ = err_app.emit(
                    SCAN_EVENT_NAME,
                    &ScanEvent::Failed {
                        error: err.to_string(),
                    },
                );
            }
        }
    });

    Ok(())
}

/// Zero-packet routing table check to see if this host has an outbound IPv6 route.
fn has_ipv6_route() -> bool {
    std::net::UdpSocket::bind("[::]:0")
        .and_then(|sock| sock.connect("[2606:4700:4700::1111]:443"))
        .is_ok()
}

#[tauri::command]
async fn start_scan(
    app: AppHandle,
    state: State<'_, AppState>,
    settings: ScanSettings,
) -> Result<(), String> {
    settings.validate().map_err(|e| e.to_string())?;

    let engine: Option<Arc<dyn ProxyEngine>> = if settings.mode == ScanMode::RealCore {
        let bin = settings
            .core
            .binary_path
            .as_deref()
            .filter(|p| !p.trim().is_empty())
            .ok_or_else(|| {
                "Xray-core is not installed. Click 'Download Xray-core' first.".to_string()
            })?;
        if let Some(raw_json) = settings
            .core
            .raw_outbound_json
            .as_deref()
            .filter(|j| !j.trim().is_empty())
        {
            let value: serde_json::Value = serde_json::from_str(raw_json)
                .map_err(|e| format!("Invalid raw outbound JSON: {e}"))?;
            Some(Arc::new(XrayPatternihaEngine::from_raw_json(
                bin,
                settings.core.expected_sha256.clone(),
                value,
                settings.core.pool_batch_size,
                settings.core.test_url_204.clone(),
            )))
        } else {
            let uri = settings
                .core
                .test_uri
                .as_deref()
                .filter(|u| !u.trim().is_empty())
                .ok_or_else(|| {
                    "A test URI or Raw Outbound JSON is required for Real-Core mode.".to_string()
                })?;
            let template = ProxyEndpoint::parse(uri).map_err(|e| e.to_string())?;
            Some(Arc::new(XrayPatternihaEngine::new(
                bin,
                settings.core.expected_sha256.clone(),
                template,
                settings.core.pool_batch_size,
                settings.core.test_url_204.clone(),
            )))
        }
    } else {
        None
    };

    let mut sampler =
        SamplerConfig::cloudflare_default(settings.ports.clone(), settings.max_candidates);
    if !settings.custom_cidrs.is_empty() {
        sampler.name = "custom-cidrs".to_string();
        sampler.cidrs = settings.custom_cidrs.clone();
    }
    sampler.ipv4_per_slash24 = settings.ipv4_per_slash24;
    sampler.ipv6_per_prefix = settings.ipv6_per_prefix;
    sampler.one_per_slash24_first = settings.whitelist_hunt;
    sampler.include_v4 = matches!(
        settings.ip_version,
        IpVersionMode::V4Only | IpVersionMode::DualStack
    );
    sampler.include_v6 = matches!(
        settings.ip_version,
        IpVersionMode::V6Only | IpVersionMode::DualStack
    );
    let mut preflight_warning: Option<String> = None;
    if sampler.include_v6 && !has_ipv6_route() {
        preflight_warning = Some(
            "OS reported no direct route to 2606:4700:4700::1111; IPv6 candidates will still be probed."
                .to_string(),
        );
    }

    let cancel = CancellationToken::new();
    {
        let mut guard = state.active_cancel.lock().await;
        if let Some(prev) = guard.replace(cancel.clone()) {
            prev.cancel();
        }
    }

    let (tx, mut rx) = mpsc::channel::<ScanEvent>(64);
    let emit_app = app.clone();
    tauri::async_runtime::spawn(async move {
        while let Some(ev) = rx.recv().await {
            let _ = emit_app.emit(SCAN_EVENT_NAME, &ev);
        }
    });

    let err_app = app.clone();
    let storage = state.storage.clone();
    tauri::async_runtime::spawn(async move {
        let started = std::time::Instant::now();
        if let Some(message) = preflight_warning {
            let _ = tx.send(ScanEvent::Warning { message }).await;
        }
        let mut active_settings = settings;
        let current_sni = active_settings.tls.sni.clone().unwrap_or_default();
        let should_auto_pick = !active_settings.tls.sni_candidates.is_empty()
            && !active_settings.enable_ws_upgrade
            && (current_sni.is_empty()
                || active_settings
                    .tls
                    .sni_candidates
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(&current_sni)));
        if should_auto_pick {
            let mut pool = active_settings.tls.sni_candidates.clone();
            if !current_sni.is_empty() {
                pool.insert(0, current_sni);
            }
            if let Some(best) = select_best_domain(
                &pool,
                std::time::Duration::from_millis(2500),
                active_settings.tls.allow_insecure,
                cancel.clone(),
            )
            .await
            {
                active_settings.tls.sni = Some(best.domain.clone());
                active_settings.tls.host_header = Some(best.domain.clone());
                let _ = tx
                    .send(ScanEvent::Warning {
                        message: format!(
                            "Auto-selected test domain: {} ({:.0} ms)",
                            best.domain, best.rtt_ms
                        ),
                    })
                    .await;
            } else {
                let _ = tx
                    .send(ScanEvent::Warning {
                        message: "No domain in SNI pool responded via DNS — continuing direct IP scan without aborting.".to_string(),
                    })
                    .await;
            }
        }
        let source = CidrIpSource::new(sampler);
        let settings_json =
            serde_json::to_string(&active_settings).unwrap_or_else(|_| "{}".to_string());
        let orchestrator = ScanOrchestrator::with_defaults(active_settings, engine);
        match orchestrator.run(&source, cancel, Some(tx)).await {
            Ok(results) => {
                if !results.is_empty() {
                    let _ = storage
                        .save_session(
                            "cloudflare-edge",
                            &settings_json,
                            &results,
                            started.elapsed().as_millis() as u64,
                        )
                        .await;
                    let hot: Vec<String> = results
                        .iter()
                        .take(20)
                        .map(|r| r.candidate.ip.to_string())
                        .collect();
                    let _ = storage.record_hot_targets("cloudflare-edge", &hot).await;
                }
            }
            Err(err) => {
                let _ = err_app.emit(
                    SCAN_EVENT_NAME,
                    &ScanEvent::Failed {
                        error: err.to_string(),
                    },
                );
            }
        }
    });

    Ok(())
}

fn main() {
    let run_result = tauri::Builder::default()
        .setup(|app| {
            let db_path = app
                .path()
                .app_data_dir()
                .map(|d| d.join("probeforge.db"))
                .unwrap_or_else(|_| PathBuf::from("probeforge.db"));
            let storage = SqliteStorage::open(&db_path)
                .or_else(|_| SqliteStorage::in_memory())
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error>)?;
            app.manage(AppState {
                active_cancel: Mutex::new(None),
                storage: Arc::new(storage),
                registry: Arc::new(build_default_registry()),
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_installed_core,
            download_xray_core,
            export_results,
            start_scan,
            cancel_scan,
            preview_outbound_json,
            validate_core_config,
            list_plugins,
            run_plugin,
            list_history,
            get_history_results,
            delete_history_session,
            clear_history,
            check_app_update,
            open_external_url,
            download_app_update,
            fetch_cdn_ranges,
            list_range_datasets,
            update_range_dataset,
            update_all_range_datasets,
            save_range_dataset,
            reset_or_delete_range_dataset,
        ])
        .run(tauri::generate_context!());

    if let Err(err) = run_result {
        eprintln!("ProbeForge desktop failed to run: {err}");
        std::process::exit(1);
    }
}
