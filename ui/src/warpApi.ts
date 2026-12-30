import { invoke } from "@tauri-apps/api/core";

export type WarpProtocol = "wire_guard" | "amnezia_wg" | "masque_h3" | "masque_h2" | "dual";
export type WarpIpVersion = "v4_only" | "v6_only" | "dual_stack";
export type WarpScanPreset = "standard" | "durable" | "full";
export type AmneziaVersion =
  | "warp_compatible"
  | "self_hosted_v10"
  | "self_hosted_v15"
  | "self_hosted_v20";
export type NoisePreset =
  | "off"
  | "junk_light"
  | "junk_balanced"
  | "junk_heavy"
  | "xray_random"
  | "quic"
  | "quic_mimic"
  | "quic_multi_cycle"
  | "dns_cloudflare"
  | "dns_google"
  | "stun"
  | "sip"
  | "dtls_discord"
  | "gaming_source"
  | "full_mimic_chain"
  | "custom";

export interface AmneziaConfig {
  version: AmneziaVersion;
  noise_preset: NoisePreset;
  jc: number;
  jmin: number;
  jmax: number;
  i1: string;
  i2: string;
  i3: string;
  i4: string;
  i5: string;
  s1: number;
  s2: number;
  s3: number;
  s4: number;
  h1: string;
  h2: string;
  h3: string;
  h4: string;
  header_protection_key: string | null;
  random_trailers: boolean;
  cover_domain: string;
}

export interface WarpAccount {
  private_key: string;
  public_key: string;
  server_public_key: string;
  ipv4_address: string;
  ipv6_address: string;
  reserved: string;
  device_id: string;
  license_key: string;
  dns: string;
  mtu: number;
}

export interface WarpSettings {
  protocol: WarpProtocol;
  ip_version: WarpIpVersion;
  preset: WarpScanPreset;
  max_candidates: number;
  timeout_ms: number;
  concurrency: number;
  sample_count: number;
  use_all_ports: boolean;
  custom_ports: number[];
  custom_cidrs: string[];
  masque_sni: string;
  masque_sni_candidates: string[];
  auto_search_noise: boolean;
  auto_search_sni: boolean;
  warp_in_warp: boolean;
  custom_ping_target: string | null;
  allowed_pops: string[];
  blocked_pops: string[];
  stop_after_n: number;
  verify_with_core: boolean;
  core_top_candidates: number;
  usque_config_json: string;
  amnezia: AmneziaConfig;
  account: WarpAccount;
}

export const WARP_PLUGIN_ID = "warp-masque";

export const DEFAULT_WARP_SETTINGS: WarpSettings = {
  protocol: "dual",
  ip_version: "dual_stack",
  preset: "standard",
  max_candidates: 240,
  timeout_ms: 2500,
  concurrency: 48,
  sample_count: 3,
  use_all_ports: false,
  custom_ports: [],
  custom_cidrs: [],
  masque_sni: "consumer-masque.cloudflareclient.com",
  masque_sni_candidates: [
    "consumer-masque.cloudflareclient.com",
    "zero-trust-client.cloudflareclient.com",
    "www.cloudflare.com",
    "cp.cloudflare.com",
  ],
  auto_search_noise: true,
  auto_search_sni: true,
  warp_in_warp: false,
  custom_ping_target: null,
  allowed_pops: [],
  blocked_pops: [],
  stop_after_n: 0,
  verify_with_core: false,
  core_top_candidates: 12,
  usque_config_json: "",
  amnezia: {
    version: "warp_compatible",
    noise_preset: "quic",
    jc: 4,
    jmin: 40,
    jmax: 120,
    i1: "",
    i2: "",
    i3: "",
    i4: "",
    i5: "",
    s1: 0,
    s2: 0,
    s3: 0,
    s4: 0,
    h1: "1",
    h2: "2",
    h3: "3",
    h4: "4",
    header_protection_key: null,
    random_trailers: false,
    cover_domain: "",
  },
  account: {
    private_key: "",
    public_key: "",
    server_public_key: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
    ipv4_address: "",
    ipv6_address: "",
    reserved: "",
    device_id: "",
    license_key: "",
    dns: "1.1.1.1, 2606:4700:4700::1111",
    mtu: 1280,
  },
};

export interface WarpKeypair {
  private_key: string;
  public_key: string;
}

export async function warpGenerateKeypair(): Promise<WarpKeypair> {
  return invoke<WarpKeypair>("warp_generate_keypair");
}

export async function warpRegisterAccount(licenseKey?: string): Promise<WarpAccount> {
  return invoke<WarpAccount>("warp_register_account", {
    licenseKey: licenseKey?.trim() || null,
  });
}

export async function warpRegisterMasque(
  licenseKey?: string,
): Promise<Record<string, unknown>> {
  return invoke<Record<string, unknown>>("warp_register_masque", {
    licenseKey: licenseKey?.trim() || null,
  });
}

export interface EndpointDiagnostic {
  endpoint: string;
  authentic_wg: boolean;
  rtt_ms: number | null;
  non_wg_len: number | null;
  non_wg_type: number | null;
  error: string | null;
  preset: string;
  summary?: string;
}

export async function warpGenerateAwg(
  version: AmneziaVersion,
  preset: NoisePreset,
  coverDomain?: string,
): Promise<AmneziaConfig> {
  return invoke<AmneziaConfig>("warp_generate_awg", {
    version,
    preset,
    coverDomain: coverDomain?.trim() || null,
  });
}

export async function warpTestEndpoint(
  endpoint: string,
  settings: WarpSettings,
): Promise<EndpointDiagnostic> {
  return invoke<EndpointDiagnostic>("warp_test_endpoint", { endpoint, settings });
}

export interface ImportSummary {
  settings: WarpSettings;
  detected_format: string;
  endpoint: string | null;
}

export async function warpImportConfig(
  raw: string,
  settings: WarpSettings,
): Promise<ImportSummary> {
  return invoke<ImportSummary>("warp_import_config", { raw, settings });
}

export interface AutoTuneResult {
  preset: NoisePreset;
  preset_label: string;
  port: number;
  passed: number;
  total: number;
  rtt_p50_ms: number | null;
  jitter_ms: number | null;
  overhead_bytes: number;
  score: number;
  amnezia: AmneziaConfig;
}

export interface AutoTuneReport {
  tested_endpoints: string[];
  plain_wg_works: boolean;
  elapsed_ms: number;
  note: string;
  results: AutoTuneResult[];
}

export async function warpAutotune(
  endpoint: string | null,
  settings: WarpSettings,
): Promise<AutoTuneReport> {
  return invoke<AutoTuneReport>("warp_autotune", {
    endpoint: endpoint?.trim() || null,
    settings,
  });
}

export async function warpDefaultSettings(): Promise<WarpSettings> {
  return invoke<WarpSettings>("warp_default_settings");
}