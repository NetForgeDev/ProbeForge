#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::{Path, PathBuf};
mod cdn_lists;
mod plugins;
mod range_store;
mod updater;

use plugins::{
    build_default_registry, execute_plugin, HostCoreProvider, PluginDescriptor, PluginRegistry,
};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use updater::AppUpdateInfo;

use nf_config::ScanSettings;
use nf_core::{Exporter, ScanEvent, ScanResult};
use nf_core::{HostServices, PluginStorage};
use nf_engines::{
    download_generic_github_core as fetch_generic_core, download_usque_core as fetch_usque_core,
    download_xray_core as fetch_xray_core, preview_outbound_from_uri, sha256_file,
    validate_xray_config,
};
use nf_export::{CsvExporter, JsonExporter, ShareUriExporter, TxtExporter};
use nf_storage::{SqliteStorage, StoredSessionSummary};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};
use tokio::sync::{mpsc, Mutex};
use tokio_util::sync::CancellationToken;

const CORES_ROOT_NAME: &str = "cores";
const CORE_META_FILE: &str = "metadata.json";
const SCAN_EVENT_NAME: &str = "scan://event";

type CancelRegistry = Arc<Mutex<std::collections::HashMap<String, (u64, CancellationToken)>>>;

struct AppState {
    active_cancels: CancelRegistry,
    active_scan_id: AtomicU64,
    storage: Arc<SqliteStorage>,
    registry: Arc<PluginRegistry>,
}

async fn clear_cancel_if_current(registry: &CancelRegistry, key: &str, run_id: u64) {
    let mut guard = registry.lock().await;
    if guard.get(key).is_some_and(|(id, _)| *id == run_id) {
        guard.remove(key);
    }
}

fn emit_tagged_event(app: &AppHandle, scan_id: u64, plugin_id: &str, event: &ScanEvent) {
    if let Ok(mut val) = serde_json::to_value(event) {
        if let Some(obj) = val.as_object_mut() {
            obj.insert("scan_id".to_string(), serde_json::Value::from(scan_id));
            obj.insert(
                "plugin_id".to_string(),
                serde_json::Value::String(plugin_id.to_string()),
            );
        }
        let _ = app.emit(SCAN_EVENT_NAME, val);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct InstalledCoreInfo {
    tag: String,
    asset_name: String,
    binary_path: String,
    sha256: String,
    checksum_verified: bool,
}

fn cores_root(app: &AppHandle) -> Result<PathBuf, String> {
    let base = app
        .path()
        .app_data_dir()
        .map_err(|e| format!("failed to resolve app data dir: {e}"))?;
    Ok(base.join(CORES_ROOT_NAME))
}

fn core_dir(app: &AppHandle, engine_id: &str) -> Result<PathBuf, String> {
    Ok(cores_root(app)?.join(engine_id))
}

async fn load_core_metadata(dir: &Path) -> Result<Option<InstalledCoreInfo>, String> {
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

async fn persist_core_metadata(
    dir: &Path,
    installed: nf_engines::InstalledCore,
) -> Result<InstalledCoreInfo, String> {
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
async fn get_installed_core(app: AppHandle) -> Result<Option<InstalledCoreInfo>, String> {
    load_core_metadata(&core_dir(&app, "xray-patterniha")?).await
}

#[tauri::command]
async fn download_xray_core(
    app: AppHandle,
    tag: Option<String>,
    repo: Option<String>,
) -> Result<InstalledCoreInfo, String> {
    let dir = core_dir(&app, "xray-patterniha")?;
    let installed = fetch_xray_core(&dir, tag.as_deref(), repo.as_deref())
        .await
        .map_err(|e| e.to_string())?;
    persist_core_metadata(&dir, installed).await
}

#[tauri::command]
async fn get_installed_usque(app: AppHandle) -> Result<Option<InstalledCoreInfo>, String> {
    load_core_metadata(&core_dir(&app, "usque")?).await
}

#[tauri::command]
async fn download_usque_core(
    app: AppHandle,
    tag: Option<String>,
    repo: Option<String>,
) -> Result<InstalledCoreInfo, String> {
    let dir = core_dir(&app, "usque")?;
    let installed = fetch_usque_core(&dir, tag.as_deref(), repo.as_deref())
        .await
        .map_err(|e| e.to_string())?;
    persist_core_metadata(&dir, installed).await
}

fn sanitize_core_slug(raw: &str) -> Result<String, String> {
    let slug = raw.trim().to_ascii_lowercase();
    if slug.is_empty()
        || !slug
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(format!("invalid core engine id: '{raw}'"));
    }
    Ok(slug)
}

#[tauri::command]
async fn get_installed_custom_core(
    app: AppHandle,
    engine_id: String,
) -> Result<Option<InstalledCoreInfo>, String> {
    let slug = sanitize_core_slug(&engine_id)?;
    load_core_metadata(&core_dir(&app, &slug)?).await
}

#[tauri::command]
async fn download_custom_core(
    app: AppHandle,
    state: State<'_, AppState>,
    engine_id: String,
    tag: Option<String>,
) -> Result<InstalledCoreInfo, String> {
    let slug = sanitize_core_slug(&engine_id)?;
    let def = state
        .registry
        .descriptors()
        .into_iter()
        .flat_map(|d| d.manifest.external_cores)
        .find(|c| c.engine_id.eq_ignore_ascii_case(&slug))
        .ok_or_else(|| format!("unknown plugin external core: '{slug}'"))?;

    let platform = format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH);
    let asset_template = def
        .asset_names
        .get(&platform)
        .ok_or_else(|| format!("core '{slug}' has no asset rule for {platform}"))?;
    let dir = core_dir(&app, &slug)?;
    let installed = fetch_generic_core(
        &dir,
        &def.github_repo,
        asset_template,
        &def.binary_name,
        tag.as_deref(),
    )
    .await
    .map_err(|e| e.to_string())?;
    persist_core_metadata(&dir, installed).await
}

fn expected_core_binary_name(state: &State<'_, AppState>, slug: &str) -> String {
    let base = match slug {
        "xray-patterniha" => "xray".to_string(),
        "usque" => "usque".to_string(),
        _ => state
            .registry
            .descriptors()
            .into_iter()
            .flat_map(|d| d.manifest.external_cores)
            .find(|c| c.engine_id.eq_ignore_ascii_case(slug))
            .map(|c| c.binary_name)
            .unwrap_or_else(|| slug.to_string()),
    };
    if cfg!(windows) && !base.to_ascii_lowercase().ends_with(".exe") {
        format!("{base}.exe")
    } else {
        base
    }
}

#[tauri::command]
async fn set_local_core_binary(
    app: AppHandle,
    state: State<'_, AppState>,
    engine_id: String,
    file_path: String,
) -> Result<InstalledCoreInfo, String> {
    let slug = sanitize_core_slug(&engine_id)?;
    let src = PathBuf::from(file_path.trim().trim_matches('"'));
    if !src.is_file() {
        return Err(format!("file not found: '{}'", src.display()));
    }
    let dir = core_dir(&app, &slug)?;
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(|e| format!("failed creating core dir: {e}"))?;
    let bin_name = expected_core_binary_name(&state, &slug);
    let dest = dir.join(&bin_name);
    if src != dest {
        tokio::fs::copy(&src, &dest)
            .await
            .map_err(|e| format!("failed copying core binary: {e}"))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = tokio::fs::metadata(&dest)
            .await
            .map_err(|e| e.to_string())?
            .permissions();
        perms.set_mode(0o755);
        tokio::fs::set_permissions(&dest, perms)
            .await
            .map_err(|e| e.to_string())?;
    }
    let sha = sha256_file(&dest).await.map_err(|e| e.to_string())?;
    let installed = nf_engines::InstalledCore {
        tag: "local".to_string(),
        asset_name: src
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&bin_name)
            .to_string(),
        binary_path: dest,
        sha256: sha,
        checksum_verified: true,
    };
    persist_core_metadata(&dir, installed).await
}

#[tauri::command]
async fn remove_installed_core(app: AppHandle, engine_id: String) -> Result<(), String> {
    let slug = sanitize_core_slug(&engine_id)?;
    let dir = core_dir(&app, &slug)?;
    if dir.is_dir() {
        tokio::fs::remove_dir_all(&dir)
            .await
            .map_err(|e| format!("failed removing core: {e}"))?;
    }
    Ok(())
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
async fn cancel_scan(state: State<'_, AppState>, plugin_id: Option<String>) -> Result<(), String> {
    let mut guard = state.active_cancels.lock().await;
    if let Some(id) = plugin_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some((_, token)) = guard.remove(id) {
            token.cancel();
        }
    } else {
        for (_, (_, token)) in guard.drain() {
            token.cancel();
        }
    }
    Ok(())
}

#[tauri::command]
fn list_plugins(state: State<'_, AppState>) -> Vec<PluginDescriptor> {
    state.registry.descriptors()
}

#[tauri::command]
async fn check_app_update(include_prereleases: Option<bool>) -> Result<AppUpdateInfo, String> {
    updater::check_app_update(include_prereleases.unwrap_or(false)).await
}

#[tauri::command]
fn get_app_version() -> String {
    option_env!("PROBEFORGE_VERSION")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(env!("CARGO_PKG_VERSION"))
        .trim_start_matches(['v', 'V'])
        .to_string()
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

#[derive(Debug, Serialize)]
struct WarpKeypair {
    private_key: String,
    public_key: String,
}

#[tauri::command]
fn warp_generate_keypair() -> WarpKeypair {
    let (private_key, public_key) = plugin_warp::generate_keypair();
    WarpKeypair {
        private_key,
        public_key,
    }
}

#[tauri::command]
async fn warp_register_account(
    license_key: Option<String>,
) -> Result<plugin_warp::WarpAccount, String> {
    plugin_warp::register_warp_account(license_key.as_deref())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn warp_register_masque(license_key: Option<String>) -> Result<serde_json::Value, String> {
    plugin_warp::register_masque_account(license_key.as_deref())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn warp_generate_awg(
    version: plugin_warp::AmneziaVersion,
    preset: plugin_warp::NoisePreset,
    cover_domain: Option<String>,
) -> plugin_warp::models::AmneziaConfig {
    plugin_warp::build_amnezia_preset(version, preset, cover_domain.as_deref().unwrap_or(""))
}

#[tauri::command]
fn warp_import_config(
    raw: String,
    settings: plugin_warp::models::WarpSettings,
) -> Result<plugin_warp::ImportSummary, String> {
    plugin_warp::import_warp_config(&raw, &settings).map_err(|e| e.to_string())
}

#[tauri::command]
async fn warp_autotune(
    state: State<'_, AppState>,
    endpoint: Option<String>,
    settings: plugin_warp::models::WarpSettings,
) -> Result<plugin_warp::AutoTuneReport, String> {
    let parsed_ep =
        match endpoint.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(raw.parse::<std::net::SocketAddr>().map_err(|_| {
                format!("invalid endpoint '{raw}' (expected ip:port or [ipv6]:port)")
            })?),
            None => None,
        };
    const KEY: &str = "warp-autotune";
    let run_id = state.active_scan_id.fetch_add(1, Ordering::Relaxed) + 1;
    let cancel = CancellationToken::new();
    {
        let mut guard = state.active_cancels.lock().await;
        if let Some((_, prev)) = guard.insert(KEY.to_string(), (run_id, cancel.clone())) {
            prev.cancel();
        }
    }
    let result = plugin_warp::run_warp_autotune(&settings, parsed_ep, cancel).await;
    clear_cancel_if_current(&state.active_cancels, KEY, run_id).await;
    result.map_err(|e| e.to_string())
}

#[tauri::command]
async fn warp_test_endpoint(
    endpoint: String,
    settings: plugin_warp::models::WarpSettings,
) -> Result<plugin_warp::EndpointDiagnostic, String> {
    let addr: std::net::SocketAddr = endpoint
        .trim()
        .parse()
        .map_err(|_| format!("invalid endpoint '{endpoint}' (expected ip:port or [ipv6]:port)"))?;
    let healed_priv = settings.account.private_key.trim().replace(' ', "+");
    let healed_pub = settings.account.server_public_key.trim().replace(' ', "+");
    let wg_keys = if !healed_priv.is_empty() {
        let eff_pub = if healed_pub.is_empty() {
            plugin_warp::models::CLOUDFLARE_WARP_SERVER_PUBKEY
        } else {
            healed_pub.as_str()
        };
        Some((healed_priv.as_str(), eff_pub))
    } else {
        None
    };
    let cancel = CancellationToken::new();
    let timeout = std::time::Duration::from_millis(settings.timeout_ms.clamp(500, 10000));
    plugin_warp::diagnose_wg_endpoint(
        addr.ip(),
        addr.port(),
        &settings.amnezia,
        &settings.account.reserved,
        wg_keys,
        timeout,
        &cancel,
    )
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn warp_default_settings() -> plugin_warp::models::WarpSettings {
    plugin_warp::models::WarpSettings::default()
}

#[tauri::command]
fn dns_default_settings() -> plugin_dns::DnsSettings {
    plugin_dns::DnsSettings::default()
}

#[tauri::command]
async fn dns_test_resolver(
    target: String,
    settings: plugin_dns::DnsSettings,
) -> Result<Option<ScanResult>, String> {
    let cancel = CancellationToken::new();
    plugin_dns::test_single_resolver(&target, &settings, cancel)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn dns_import_config(
    raw: String,
    settings: plugin_dns::DnsSettings,
) -> Result<plugin_dns::DnsImportSummary, String> {
    plugin_dns::import_dns_config(&raw, &settings).map_err(|e| e.to_string())
}

#[tauri::command]
async fn dns_combo_benchmark(
    app: AppHandle,
    state: State<'_, AppState>,
    resolvers: Vec<String>,
    settings: plugin_dns::DnsSettings,
) -> Result<plugin_dns::ComboBenchmarkReport, String> {
    const KEY: &str = "dns-combo";
    let dir = cores_root(&app)?;
    let cores = HostCoreProvider::new(dir);
    let run_id = state.active_scan_id.fetch_add(1, Ordering::Relaxed) + 1;
    let cancel = CancellationToken::new();
    {
        let mut guard = state.active_cancels.lock().await;
        if let Some((_, prev)) = guard.insert(KEY.to_string(), (run_id, cancel.clone())) {
            prev.cancel();
        }
    }
    let res = plugin_dns::run_combo_benchmark(&resolvers, &settings, &cores, cancel).await;
    clear_cancel_if_current(&state.active_cancels, KEY, run_id).await;
    res.map_err(|e| e.to_string())
}

#[tauri::command]
fn get_default_settings() -> ScanSettings {
    ScanSettings::default()
}

#[tauri::command]
async fn export_plugin_results(
    state: State<'_, AppState>,
    plugin_id: String,
    format: String,
    results: Vec<ScanResult>,
    settings: serde_json::Value,
) -> Result<String, String> {
    if let Some(plugin) = state.registry.get(&plugin_id) {
        if let Some(custom) = plugin
            .export_custom(&format, &results, &settings)
            .map_err(|e| e.to_string())?
        {
            return Ok(custom);
        }
    }
    export_results(results, format, None).await
}

#[tauri::command]
async fn run_plugin(
    app: AppHandle,
    state: State<'_, AppState>,
    plugin_id: String,
    settings: serde_json::Value,
) -> Result<u64, String> {
    let dir = cores_root(&app)?;
    let scan_id = state.active_scan_id.fetch_add(1, Ordering::Relaxed) + 1;
    let cancel = CancellationToken::new();
    {
        let mut guard = state.active_cancels.lock().await;
        if let Some((_, prev)) = guard.insert(plugin_id.clone(), (scan_id, cancel.clone())) {
            prev.cancel();
        }
    }
    let cancels_for_task = state.active_cancels.clone();

    let (tx, mut rx) = mpsc::channel::<ScanEvent>(64);
    let emit_app = app.clone();
    let emit_plugin_id = plugin_id.clone();
    tauri::async_runtime::spawn(async move {
        while let Some(ev) = rx.recv().await {
            emit_tagged_event(&emit_app, scan_id, &emit_plugin_id, &ev);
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
    let err_plugin_id = plugin_id.clone();

    tauri::async_runtime::spawn(async move {
        let started = std::time::Instant::now();
        let outcome = execute_plugin(&registry, &plugin_id, &settings, host).await;
        clear_cancel_if_current(&cancels_for_task, &plugin_id, scan_id).await;
        match outcome {
            Ok(results) => {
                if !results.is_empty() {
                    let mut history_settings = registry
                        .get(&plugin_id)
                        .map(|p| p.sanitize_settings_for_history(&settings))
                        .unwrap_or_else(|| settings.clone());
                    // Automatically redact any top-level `SettingFieldKind::Secret` key for all plugins.
                    if let (Some(plugin), Some(obj)) =
                        (registry.get(&plugin_id), history_settings.as_object_mut())
                    {
                        for field in plugin.settings_schema() {
                            if field.kind == nf_core::SettingFieldKind::Secret {
                                obj.remove(&field.key);
                            }
                        }
                    }
                    let settings_json = serde_json::to_string(&history_settings)
                        .unwrap_or_else(|_| "{}".to_string());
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
                emit_tagged_event(
                    &err_app,
                    scan_id,
                    &err_plugin_id,
                    &ScanEvent::Failed {
                        error: err.to_string(),
                    },
                );
            }
        }
    });

    Ok(scan_id)
}

#[tauri::command]
async fn start_scan(
    app: AppHandle,
    state: State<'_, AppState>,
    settings: ScanSettings,
) -> Result<u64, String> {
    let payload = serde_json::to_value(settings)
        .map_err(|e| format!("failed to serialize scan settings: {e}"))?;
    run_plugin(app, state, plugin_edge::EDGE_PLUGIN_ID.to_string(), payload).await
}

fn main() {
    let run_result = tauri::Builder::default()
        .setup(|app| {
            let db_path = app
                .path()
                .app_data_dir()
                .map(|d| d.join("probeforge.db"))
                .unwrap_or_else(|_| PathBuf::from("probeforge.db"));
            let storage = match SqliteStorage::open(&db_path) {
                Ok(db) => db,
                Err(err) => {
                    eprintln!(
                        "warning: failed to open SQLite database at '{}': {err}; falling back to in-memory storage",
                        db_path.display()
                    );
                    SqliteStorage::in_memory()
                        .map_err(|e| Box::new(e) as Box<dyn std::error::Error>)?
                }
            };
            app.manage(AppState {
                active_cancels: Arc::new(Mutex::new(std::collections::HashMap::new())),
                active_scan_id: AtomicU64::new(0),
                storage: Arc::new(storage),
                registry: Arc::new(build_default_registry()),
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_installed_core,
            download_xray_core,
            get_installed_usque,
            download_usque_core,
            get_installed_custom_core,
            download_custom_core,
            set_local_core_binary,
            remove_installed_core,
            export_results,
            start_scan,
            cancel_scan,
            preview_outbound_json,
            validate_core_config,
            list_plugins,
            run_plugin,
            get_default_settings,
            export_plugin_results,
            warp_generate_keypair,
            warp_register_account,
            warp_generate_awg,
            warp_default_settings,
            dns_default_settings,
            dns_test_resolver,
            dns_import_config,
            dns_combo_benchmark,
            warp_register_masque,
            warp_test_endpoint,
            warp_import_config,
            warp_autotune,
            list_history,
            get_history_results,
            delete_history_session,
            clear_history,
            check_app_update,
            get_app_version,
            open_external_url,
            download_app_update,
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
