import { invoke } from "@tauri-apps/api/core";
import type { ScanResult } from "./types";

export const DNS_PLUGIN_ID = "dns-tunnel";

export type DnsTransport =
  | "udp"
  | "tcp"
  | "udp_and_tcp"
  | "dot"
  | "doh"
  | "doq"
  | "doh3"
  | "dnscrypt"
  | "odoh"
  | "all";

export type DnsE2eEngine = "off" | "vaydns" | "dnstt_compat" | "master_dns" | "custom";
export type DnsLocalProto = "auto" | "socks5" | "http_proxy" | "ssh_banner";

export interface DnsSettings {
  test_domain: string;
  tunnel_domain: string;
  transport: DnsTransport;
  port: number;
  max_candidates: number;
  timeout_ms: number;
  concurrency: number;
  dpi_qname_len: number;
  check_record_matrix: boolean;
  check_qname_ladder: boolean;
  check_edns_ladder: boolean;
  check_intercept_canary: boolean;
  check_case_0x20: boolean;
  check_chaos_id: boolean;
  require_nxdomain: boolean;
  burst_count: number;
  custom_targets: string;
  doh_sni: string;
  doh_path: string;
  dot_sni: string;
  allow_insecure_tls: boolean;
  dnscrypt_provider: string;
  e2e_enabled: boolean;
  e2e_engine: DnsE2eEngine;
  e2e_pubkey: string;
  e2e_top_n: number;
  e2e_concurrency: number;
  e2e_timeout_secs: number;
  e2e_test_url: string;
  e2e_custom_bin: string;
  e2e_custom_args: string;
  e2e_encrypt_method: string;
  e2e_local_proto: DnsLocalProto;
  e2e_socks_user: string;
  e2e_socks_pass: string;
  e2e_throughput_test: boolean;
  e2e_chain_xray_uri: string;
  e2e_raw_config: string;
  whitelist_hunt: boolean;
  continuous_scan: boolean;
  stop_after_n: number;
  neighbor_expand: boolean;
}

export const DEFAULT_DNS_SETTINGS: DnsSettings = {
  test_domain: "cloudflare.com",
  tunnel_domain: "",
  transport: "udp",
  port: 53,
  max_candidates: 300,
  timeout_ms: 1500,
  concurrency: 64,
  dpi_qname_len: 100,
  check_record_matrix: true,
  check_qname_ladder: true,
  check_edns_ladder: true,
  check_intercept_canary: true,
  check_case_0x20: true,
  check_chaos_id: false,
  require_nxdomain: true,
  burst_count: 3,
  custom_targets: "",
  doh_sni: "",
  doh_path: "/dns-query",
  dot_sni: "",
  allow_insecure_tls: false,
  dnscrypt_provider: "2.dnscrypt-cert.",
  e2e_enabled: false,
  e2e_engine: "off",
  e2e_pubkey: "",
  e2e_top_n: 8,
  e2e_concurrency: 3,
  e2e_timeout_secs: 12,
  e2e_test_url: "https://cp.cloudflare.com/generate_204",
  e2e_custom_bin: "",
  e2e_custom_args: "",
  e2e_encrypt_method: "chacha20",
  e2e_local_proto: "auto",
  e2e_socks_user: "",
  e2e_socks_pass: "",
  e2e_throughput_test: false,
  e2e_chain_xray_uri: "",
  e2e_raw_config: "",
  whitelist_hunt: false,
  continuous_scan: false,
  stop_after_n: 0,
  neighbor_expand: false,
};

export interface DnsImportSummary {
  settings: DnsSettings;
  detected_format: string;
  resolvers_imported: number;
}

export interface ComboBenchmarkReport {
  resolvers_count: number;
  ttfb_ms: number;
  download_mbps: number | null;
  upload_mbps: number | null;
  elapsed_ms: number;
  summary: string;
}

export async function dnsDefaultSettings(): Promise<DnsSettings> {
  return invoke<DnsSettings>("dns_default_settings");
}

export async function dnsTestResolver(
  target: string,
  settings: DnsSettings,
): Promise<ScanResult | null> {
  return invoke<ScanResult | null>("dns_test_resolver", { target, settings });
}

export async function dnsImportConfig(
  raw: string,
  settings: DnsSettings,
): Promise<DnsImportSummary> {
  return invoke<DnsImportSummary>("dns_import_config", { raw, settings });
}

export async function dnsComboBenchmark(
  resolvers: string[],
  settings: DnsSettings,
): Promise<ComboBenchmarkReport> {
  return invoke<ComboBenchmarkReport>("dns_combo_benchmark", { resolvers, settings });
}