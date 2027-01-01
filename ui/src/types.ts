export type ScanMode = "configless" | "real_core";
export type IpVersionMode = "v4_only" | "v6_only" | "dual_stack";
export type ScanPreset =
  | "balanced"
  | "low_latency"
  | "high_throughput"
  | "upload_stability"
  | "custom";
export type ExportFormat = "txt" | "csv" | "json" | "share_uri";
export type Lang = "en" | "fa";
export type Theme = "dark" | "midnight" | "emerald" | "nord" | "light" | "paper";
export type AppSection = "edge" | "warp" | "dns" | "ranges" | "cores" | "history" | "settings";

export const APP_THEMES: { id: Theme; label: string; swatch: string; isLight: boolean }[] = [
  { id: "dark", label: "Linear Dark", swatch: "#5e6ad2", isLight: false },
  { id: "midnight", label: "Midnight Blue", swatch: "#38bdf8", isLight: false },
  { id: "emerald", label: "Obsidian Emerald", swatch: "#10b981", isLight: false },
  { id: "nord", label: "Nord Frost", swatch: "#88c0d0", isLight: false },
  { id: "light", label: "Crisp Light", swatch: "#4f5bd5", isLight: true },
  { id: "paper", label: "Warm Paper", swatch: "#c2410c", isLight: true },
];

export type ScanPhase =
  | "idle"
  | "calibrating"
  | "generating_targets"
  | "probing"
  | "verifying_core"
  | "rechecking"
  | "scoring"
  | "completed"
  | "cancelled"
  | "failed";

export interface ScoreWeights {
  latency: number;
  jitter: number;
  download: number;
  upload: number;
  stability: number;
}

export interface TlsOptions {
  sni: string | null;
  sni_candidates: string[];
  host_header: string | null;
  alpn: string[];
  fingerprint: string | null;
  cipher_suites: string | null;
  fragment: string | null;
  allow_insecure: boolean;
  allow_unsafe_fingerprint: boolean;
}

export interface CoreOptions {
  engine_id: string;
  binary_path: string | null;
  expected_sha256: string | null;
  test_uri: string | null;
  raw_outbound_json: string | null;
  pool_batch_size: number;
  top_candidates: number;
  finalmask: string | null;
  test_url_204: string;
  extra: Record<string, string>;
}

export interface ScanSettings {
  mode: ScanMode;
  ip_version: IpVersionMode;
  preset: ScanPreset;
  weights: ScoreWeights;
  ports: number[];
  custom_cidrs: string[];
  max_candidates: number;
  ipv4_per_slash24: number;
  ipv6_per_prefix: number;
  subnet_prune_threshold: number;
  timeout_ms: number;
  min_concurrency: number;
  initial_concurrency: number;
  max_concurrency: number;
  enable_tls_probe: boolean;
  enable_edge_trace: boolean;
  enable_throughput: boolean;
  enable_ws_upgrade: boolean;
  enable_quic_probe: boolean;
  ws_path: string | null;
  trace_path: string;
  sample_count: number;
  download_bytes: number;
  upload_bytes: number;
  download_url: string | null;
  upload_url: string | null;
  allowed_pops: string[];
  blocked_pops: string[];
  recheck_top_n: number;
  recheck_delay_secs: number;
  whitelist_hunt: boolean;
  enable_pruner: boolean;
  enable_neighbor_expansion: boolean;
  allow_l4_only_fallback: boolean;
  stop_after_n: number;
  continuous_scan: boolean;
  max_kept_results: number;
  tls: TlsOptions;
  core: CoreOptions;
}

export interface TargetCandidate {
  ip: string;
  port: number;
  subnet_key: string;
  tags: string[];
}

export interface EdgeMeta {
  provider: string | null;
  pop_code: string | null;
  http_version: string | null;
  tls_version: string | null;
  country: string | null;
  extra: Record<string, string>;
}

export interface ProbeMetrics {
  tcp_rtt_ms: number | null;
  tls_rtt_ms: number | null;
  http_p50_ms: number | null;
  http_p95_ms: number | null;
  jitter_ms: number | null;
  drop_rate: number | null;
  download_mbps: number | null;
  upload_mbps: number | null;
  ws_upgrade_ok: boolean | null;
  core_ttfb_ms: number | null;
  core_download_mbps: number | null;
  core_upload_mbps: number | null;
  edge: EdgeMeta | null;
}

export interface ScanResult {
  candidate: TargetCandidate;
  passed_stages: string[];
  metrics: ProbeMetrics;
  score: number;
  verified_by_core: boolean;
  failure_reason: string | null;
}

export interface ScanProgress {
  phase: ScanPhase | null;
  active_stage: string | null;
  total_candidates: number;
  processed: number;
  passed: number;
  rejected: number;
  in_flight: number;
  current_concurrency: number;
  elapsed_ms: number;
  core_queued?: number;
  core_in_flight?: number;
  core_checked?: number;
  core_ok?: number;
  core_failed?: number;
  round?: number;
  cumulative_scanned?: number;
  total_space?: number;
  has_ipv6_space?: boolean;
}

export type ScanEvent = (
  | { type: "phase_changed"; phase: ScanPhase }
  | ({ type: "progress" } & ScanProgress)
  | { type: "result_batch"; results: ScanResult[] }
  | { type: "results_replaced"; results: ScanResult[] }
  | { type: "warning"; message: string }
  | { type: "finished"; total_passed: number; elapsed_ms: number }
  | { type: "failed"; error: string }
) & { scan_id?: number; plugin_id?: string };

export interface InstalledCoreInfo {
  tag: string;
  asset_name: string;
  binary_path: string;
  sha256: string;
  checksum_verified: boolean;
}

export const PRESET_WEIGHTS: Record<Exclude<ScanPreset, "custom">, ScoreWeights> = {
  balanced: { latency: 0.25, jitter: 0.15, download: 0.25, upload: 0.2, stability: 0.15 },
  low_latency: { latency: 0.45, jitter: 0.25, download: 0.1, upload: 0.05, stability: 0.15 },
  high_throughput: { latency: 0.1, jitter: 0.1, download: 0.5, upload: 0.2, stability: 0.1 },
  upload_stability: { latency: 0.15, jitter: 0.15, download: 0.15, upload: 0.35, stability: 0.2 },
};

export const CLOUDFLARE_DEFAULT_CIDRS: string[] = [
  "103.21.244.0/22",
  "103.22.200.0/22",
  "103.31.4.0/22",
  "104.16.0.0/13",
  "104.24.0.0/14",
  "108.162.192.0/18",
  "131.0.72.0/22",
  "141.101.64.0/18",
  "162.158.0.0/15",
  "172.64.0.0/13",
  "173.245.48.0/20",
  "188.114.96.0/20",
  "190.93.240.0/20",
  "197.234.240.0/22",
  "198.41.128.0/17",
  "2606:4700:9c60::/48",
  "2606:4700:3030::/48",
  "2606:4700:3031::/48",
  "2606:4700:3032::/48",
  "2606:4700:3033::/48",
  "2606:4700:3034::/48",
  "2606:4700:3035::/48",
  "2606:4700:20::/48",
  "2606:4700:10::/48",
  "2803:f800:50::/48",
  "2a06:98c1:3120::/48",
  "2a06:98c1:3121::/48",
  "2400:cb00:2048::/48",
];

export const CLOUDFLARE_IPV6_ACTIVE_PREFIXES: string[] = [
  "2606:4700:9c60::/48",
  "2606:4700:3030::/48",
  "2606:4700:3031::/48",
  "2606:4700:3032::/48",
  "2606:4700:3033::/48",
  "2606:4700:3034::/48",
  "2606:4700:3035::/48",
  "2606:4700:20::/48",
  "2606:4700:10::/48",
  "2803:f800:50::/48",
  "2a06:98c1:3120::/48",
  "2a06:98c1:3121::/48",
  "2400:cb00:2048::/48",
];

export const DEFAULT_SNI_CANDIDATES: string[] = [
  "cp.cloudflare.com",
  "www.cloudflare.com",
  "cloudflare.com",
  "developers.cloudflare.com",
  "one.one.one.one",
  "speed.cloudflare.com",
];

export const DEFAULT_SETTINGS: ScanSettings = {
  mode: "configless",
  ip_version: "dual_stack",
  preset: "balanced",
  weights: PRESET_WEIGHTS.balanced,
  ports: [443],
  custom_cidrs: [...CLOUDFLARE_DEFAULT_CIDRS],
  max_candidates: 400,
  ipv4_per_slash24: 4,
  ipv6_per_prefix: 16,
  subnet_prune_threshold: 5,
  timeout_ms: 4000,
  min_concurrency: 8,
  initial_concurrency: 48,
  max_concurrency: 128,
  enable_tls_probe: true,
  enable_edge_trace: true,
  enable_throughput: true,
  enable_ws_upgrade: false,
  enable_quic_probe: false,
  ws_path: null,
  trace_path: "/cdn-cgi/trace",
  sample_count: 5,
  download_bytes: 256 * 1024,
  upload_bytes: 64 * 1024,
  download_url: "https://speed.cloudflare.com/__down",
  upload_url: "https://speed.cloudflare.com/__up",
  allowed_pops: [],
  blocked_pops: [],
  recheck_top_n: 10,
  recheck_delay_secs: 15,
  whitelist_hunt: false,
  enable_pruner: true,
  enable_neighbor_expansion: false,
  allow_l4_only_fallback: false,
  stop_after_n: 0,
  continuous_scan: false,
  max_kept_results: 250,
  tls: {
    sni: "cp.cloudflare.com",
    sni_candidates: [...DEFAULT_SNI_CANDIDATES],
    host_header: "cp.cloudflare.com",
    alpn: ["h2", "http/1.1"],
    fingerprint: "chrome",
    cipher_suites: null,
    fragment: null,
    allow_insecure: false,
    allow_unsafe_fingerprint: false,
  },
  core: {
    engine_id: "xray-patterniha",
    binary_path: null,
    expected_sha256: null,
    test_uri: null,
    raw_outbound_json: null,
    pool_batch_size: 16,
    top_candidates: 40,
    finalmask: null,
    test_url_204: "https://cp.cloudflare.com/generate_204",
    extra: {},
  },
};