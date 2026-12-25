import type { CdnProvider } from "./api";
import { DEFAULT_SNI_CANDIDATES, type Lang, type ScanSettings } from "./types";

const ACTIVE_CDN_KEY = "pf_active_cdn";

export interface CdnProfile {
  id: CdnProvider;
  label: string;
  shortLabel: string;
  sni: string;
  hostHeader: string;
  sniCandidates: string[];
  ports: number[];
  timeoutMs: number;
  enableTlsProbe: boolean;
  enableEdgeTrace: boolean;
  enableThroughput: boolean;
  clearPopFilters: boolean;
  tracePath?: string;
  note: Record<Lang, string>;
}

/**
 * Data-driven optimal scanner presets per CDN provider.
 * Adding another CDN requires only one entry here plus a fetcher branch in `cdn_lists.rs`.
 */
export const CDN_PROFILES: CdnProfile[] = [
  {
    id: "cloudflare",
    label: "Cloudflare",
    shortLabel: "CF",
    sni: "cp.cloudflare.com",
    hostHeader: "cp.cloudflare.com",
    sniCandidates: [...DEFAULT_SNI_CANDIDATES],
    ports: [443],
    timeoutMs: 4000,
    enableTlsProbe: true,
    enableEdgeTrace: true,
    enableThroughput: false,
    clearPopFilters: false,
    tracePath: "/cdn-cgi/trace",
    note: {
      en: "Edge Trace, PoP filters, and Cloudflare SNI pool enabled.",
      fa: "Edge Trace، فیلتر PoP و لیست SNI کلودفلر فعال شد.",
    },
  },
  {
    id: "fastly",
    label: "Fastly",
    shortLabel: "Fastly",
    sni: "www.fastly.com",
    hostHeader: "www.fastly.com",
    sniCandidates: ["www.fastly.com", "developer.fastly.com", "fastly.com"],
    ports: [443],
    timeoutMs: 4000,
    enableTlsProbe: true,
    enableEdgeTrace: false,
    enableThroughput: false,
    clearPopFilters: true,
    note: {
      en: "Edge Trace disabled (CF-only). Replace SNI/Host for your Fastly domain if needed.",
      fa: "Edge Trace (مخصوص CF) خاموش شد. در صورت نیاز SNI/Host را روی دامنه Fastly خود بگذارید.",
    },
  },
  {
    id: "gcore",
    label: "Gcore",
    shortLabel: "Gcore",
    sni: "gcore.com",
    hostHeader: "gcore.com",
    sniCandidates: ["gcore.com", "www.gcore.com"],
    ports: [443],
    timeoutMs: 4000,
    enableTlsProbe: true,
    enableEdgeTrace: false,
    enableThroughput: false,
    clearPopFilters: true,
    note: {
      en: "Edge Trace disabled (CF-only). TLS/SNI probing tuned for Gcore.",
      fa: "Edge Trace (مخصوص CF) خاموش شد و تنظیمات TLS برای Gcore اعمال گردید.",
    },
  },
  {
    id: "cloudfront",
    label: "AWS CloudFront",
    shortLabel: "CloudFront",
    sni: "d1.awsstatic.com",
    hostHeader: "d1.awsstatic.com",
    sniCandidates: ["d1.awsstatic.com", "aws.amazon.com"],
    ports: [443],
    timeoutMs: 4500,
    enableTlsProbe: true,
    enableEdgeTrace: false,
    enableThroughput: false,
    clearPopFilters: true,
    note: {
      en: "Edge Trace disabled. Configured for CloudFront TLS/SNI edge checks.",
      fa: "Edge Trace خاموش شد و تنظیمات بهینه TLS/SNI برای CloudFront اعمال گردید.",
    },
  },
  {
    id: "akamai",
    label: "Akamai",
    shortLabel: "Akamai",
    sni: "www.akamai.com",
    hostHeader: "www.akamai.com",
    sniCandidates: ["www.akamai.com", "akamai.com"],
    ports: [443],
    timeoutMs: 4500,
    enableTlsProbe: true,
    enableEdgeTrace: false,
    enableThroughput: false,
    clearPopFilters: true,
    note: {
      en: "Edge Trace disabled. Ideal for domain fronting (e.g. Psiphon) — customize SNI/Host as needed.",
      fa: "Edge Trace خاموش شد. مناسب Domain Fronting (مثل سایفون) — SNI/Host را در صورت نیاز شخصی‌سازی کنید.",
    },
  },
];

export function getCdnProfile(id: CdnProvider): CdnProfile {
  return CDN_PROFILES.find((p) => p.id === id) ?? CDN_PROFILES[0];
}

export function applyCdnProfile(
  current: ScanSettings,
  profile: CdnProfile,
  ranges: string[],
): ScanSettings {
  return {
    ...current,
    custom_cidrs: ranges,
    ports: [...profile.ports],
    timeout_ms: profile.timeoutMs,
    enable_tls_probe: profile.enableTlsProbe,
    enable_edge_trace: profile.enableEdgeTrace,
    enable_throughput: profile.enableThroughput,
    trace_path: profile.tracePath ?? current.trace_path,
    allowed_pops: profile.clearPopFilters ? [] : current.allowed_pops,
    blocked_pops: profile.clearPopFilters ? [] : current.blocked_pops,
    tls: {
      ...current.tls,
      sni: profile.sni,
      host_header: profile.hostHeader,
      sni_candidates: [...profile.sniCandidates],
    },
  };
}

export function loadActiveCdn(): CdnProvider {
  try {
    const saved = localStorage.getItem(ACTIVE_CDN_KEY) as CdnProvider | null;
    if (saved && CDN_PROFILES.some((p) => p.id === saved)) return saved;
  } catch {
    // Ignore storage errors.
  }
  return "cloudflare";
}

export function saveActiveCdn(id: CdnProvider): void {
  try {
    localStorage.setItem(ACTIVE_CDN_KEY, id);
  } catch {
    // Ignore storage errors.
  }
}