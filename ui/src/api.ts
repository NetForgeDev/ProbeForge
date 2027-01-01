import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  ExportFormat,
  InstalledCoreInfo,
  ScanEvent,
  ScanResult,
  ScanSettings,
} from "./types";

export async function startScan(settings: ScanSettings): Promise<number> {
  return invoke<number>("start_scan", { settings });
}

export async function getDefaultSettings(): Promise<ScanSettings> {
  return invoke<ScanSettings>("get_default_settings");
}

export async function exportPluginResults(
  pluginId: string,
  format: string,
  results: ScanResult[],
  settings: Record<string, unknown>,
): Promise<string> {
  return invoke<string>("export_plugin_results", {
    pluginId,
    format,
    results,
    settings,
  });
}

export async function cancelScan(pluginId?: string): Promise<void> {
  await invoke("cancel_scan", { pluginId: pluginId ?? null });
}

export async function getInstalledCore(): Promise<InstalledCoreInfo | null> {
  return invoke<InstalledCoreInfo | null>("get_installed_core");
}

export async function downloadXrayCore(
  tag?: string,
  repo?: string,
): Promise<InstalledCoreInfo> {
  return invoke<InstalledCoreInfo>("download_xray_core", {
    tag: tag || null,
    repo: repo || null,
  });
}

export async function getInstalledUsque(): Promise<InstalledCoreInfo | null> {
  return invoke<InstalledCoreInfo | null>("get_installed_usque");
}

export async function downloadUsqueCore(
  tag?: string,
  repo?: string,
): Promise<InstalledCoreInfo> {
  return invoke<InstalledCoreInfo>("download_usque_core", {
    tag: tag || null,
    repo: repo || null,
  });
}

export async function getInstalledCustomCore(
  engineId: string,
): Promise<InstalledCoreInfo | null> {
  return invoke<InstalledCoreInfo | null>("get_installed_custom_core", { engineId });
}

export async function downloadCustomCore(
  engineId: string,
  tag?: string,
): Promise<InstalledCoreInfo> {
  return invoke<InstalledCoreInfo>("download_custom_core", {
    engineId,
    tag: tag || null,
  });
}

export async function setLocalCoreBinary(
  engineId: string,
  filePath: string,
): Promise<InstalledCoreInfo> {
  return invoke<InstalledCoreInfo>("set_local_core_binary", { engineId, filePath });
}

export async function removeInstalledCore(engineId: string): Promise<void> {
  await invoke("remove_installed_core", { engineId });
}

export async function exportResults(
  results: ScanResult[],
  format: ExportFormat,
  uriTemplate: string | null,
): Promise<string> {
  return invoke<string>("export_results", { results, format, uriTemplate });
}

export async function previewOutboundJson(
  uri: string,
  settings: ScanSettings,
): Promise<string> {
  return invoke<string>("preview_outbound_json", { uri, settings });
}

export async function validateCoreConfig(
  binaryPath: string,
  rawJson: string,
): Promise<string> {
  return invoke<string>("validate_core_config", { binaryPath, rawJson });
}

export interface LocalizedText {
  en: string;
  fa: string;
}

export interface SettingField {
  key: string;
  group: LocalizedText;
  label: LocalizedText;
  hint?: LocalizedText | null;
  kind: "toggle" | "number" | "text" | "textarea" | "select" | "secret";
  default_value: unknown;
  placeholder?: string | null;
  min?: number | null;
  max?: number | null;
  options: { value: string; label: LocalizedText }[];
}

export interface ColumnDef {
  field_path: string;
  label: LocalizedText;
  align: "start" | "center" | "end";
  kind: "text" | "number" | "score" | "badge";
  sortable: boolean;
}

export interface PluginDescriptor {
  manifest: {
    id: string;
    version: string;
    name: LocalizedText;
    description: LocalizedText;
    icon: string;
    requires_proxy_core: boolean;
    columns: ColumnDef[];
    export_formats: { id: string; label: LocalizedText; file_extension: string }[];
    external_cores?: {
      engine_id: string;
      name: LocalizedText;
      description: LocalizedText;
      github_repo: string;
      asset_names: Record<string, string>;
      binary_name: string;
    }[];
  };
  schema: SettingField[];
  default_settings: Record<string, unknown>;
}

export interface StoredSessionSummary {
  id: number;
  plugin_id: string;
  created_at: number;
  elapsed_ms: number;
  total_passed: number;
}

export async function listPlugins(): Promise<PluginDescriptor[]> {
  return invoke<PluginDescriptor[]>("list_plugins");
}

export async function runPlugin(
  pluginId: string,
  settings: Record<string, unknown>,
): Promise<number> {
  return invoke<number>("run_plugin", { pluginId, settings });
}

export async function listHistory(
  pluginId: string,
  limit = 50,
): Promise<StoredSessionSummary[]> {
  return invoke<StoredSessionSummary[]>("list_history", { pluginId, limit });
}

export async function getHistoryResults(
  pluginId: string,
  sessionId: number,
): Promise<ScanResult[] | null> {
  return invoke<ScanResult[] | null>("get_history_results", { pluginId, sessionId });
}

export async function deleteHistorySession(
  pluginId: string,
  sessionId: number,
): Promise<boolean> {
  return invoke<boolean>("delete_history_session", { pluginId, sessionId });
}

export async function clearHistory(pluginId: string): Promise<number> {
  return invoke<number>("clear_history", { pluginId });
}

export interface AppUpdateInfo {
  current_version: string;
  latest_version: string;
  has_update: boolean;
  release_url: string;
  notes: string;
  asset_name: string | null;
  download_url: string | null;
  sha256: string | null;
  is_prerelease: boolean;
}

export async function checkAppUpdate(includePrereleases = false): Promise<AppUpdateInfo> {
  return invoke<AppUpdateInfo>("check_app_update", { includePrereleases });
}

export async function getAppVersion(): Promise<string> {
  return invoke<string>("get_app_version");
}

export async function openExternalUrl(url: string): Promise<void> {
  await invoke("open_external_url", { url });
}

export async function downloadAppUpdate(
  downloadUrl: string,
  assetName: string,
  expectedSha256: string | null,
): Promise<string> {
  return invoke<string>("download_app_update", {
    downloadUrl,
    assetName,
    expectedSha256,
  });
}

export type CdnProvider = "cloudflare" | "fastly" | "gcore" | "cloudfront" | "akamai";

export interface RangeDataset {
  id: string;
  name: string;
  builtin: boolean;
  source: "bundled" | "updated" | "custom" | string;
  updated_at: number;
  cidrs: string[];
  source_url: string | null;
}

export interface BulkUpdateReport {
  datasets: RangeDataset[];
  updated_ids: string[];
  failed: Record<string, string>;
}

export async function listRangeDatasets(): Promise<RangeDataset[]> {
  return invoke<RangeDataset[]>("list_range_datasets");
}

export async function updateRangeDataset(provider: string): Promise<RangeDataset> {
  return invoke<RangeDataset>("update_range_dataset", { provider });
}

export async function updateAllRangeDatasets(): Promise<BulkUpdateReport> {
  return invoke<BulkUpdateReport>("update_all_range_datasets");
}

export async function saveRangeDataset(
  id: string,
  name: string,
  cidrs: string[],
  sourceUrl: string | null,
): Promise<RangeDataset> {
  return invoke<RangeDataset>("save_range_dataset", {
    id,
    name,
    cidrs,
    sourceUrl,
  });
}

export async function resetOrDeleteRangeDataset(id: string): Promise<RangeDataset[]> {
  return invoke<RangeDataset[]>("reset_or_delete_range_dataset", { id });
}

export async function onScanEvent(
  handler: (event: ScanEvent) => void,
): Promise<UnlistenFn> {
  return listen<ScanEvent>("scan://event", (msg) => handler(msg.payload));
}