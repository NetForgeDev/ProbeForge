import {
  AlertTriangle,
  Check,
  ClipboardPaste,
  Copy,
  Download,
  FlaskConical,
  Globe,
  Loader2,
  Lock,
  Play,
  RotateCcw,
  Search,
  Server,
  Shield,
  SlidersHorizontal,
  Square,
  X,
  Zap,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import {
  cancelScan,
  exportPluginResults,
  listRangeDatasets,
  onScanEvent,
  runPlugin,
} from "../api";
import {
  DEFAULT_DNS_SETTINGS,
  DNS_PLUGIN_ID,
  dnsComboBenchmark,
  dnsDefaultSettings,
  dnsImportConfig,
  dnsTestResolver,
  type DnsE2eEngine,
  type DnsLocalProto,
  type DnsSettings,
  type DnsTransport,
} from "../dnsApi";
import { useCopy } from "../hooks/useCopy";
import { phaseLabel, t } from "../i18n";
import { loadPluginSettings, resetPluginSettings, savePluginSettings } from "../pluginStorage";
import type { Lang, ScanEvent, ScanPhase, ScanProgress, ScanResult } from "../types";

interface DnsViewProps {
  lang: Lang;
  reloadToken?: number;
}

type SideTab = "scan" | "protos" | "checks" | "core" | "targets";
type SortKey = "score" | "rtt" | "jitter" | "edns" | "qname";

const ACTIVE_PHASES = new Set<ScanPhase>([
  "calibrating",
  "generating_targets",
  "probing",
  "verifying_core",
  "rechecking",
  "scoring",
]);

const INITIAL_PROGRESS: ScanProgress = {
  phase: "idle",
  active_stage: null,
  total_candidates: 0,
  processed: 0,
  passed: 0,
  rejected: 0,
  in_flight: 0,
  current_concurrency: 0,
  elapsed_ms: 0,
};

const EXPORT_BUTTONS: { id: string; label: string; ext: string }[] = [
  { id: "ready_config", label: "Ready Config", ext: "txt" },
  { id: "masterdns_toml", label: "MasterDns TOML", ext: "toml" },
  { id: "slipnet_list", label: "SlipNet", ext: "txt" },
  { id: "findns_json", label: "findns/Soar", ext: "json" },
  { id: "singbox_dns", label: "sing-box", ext: "json" },
  { id: "txt", label: "TXT", ext: "txt" },
  { id: "csv", label: "CSV", ext: "csv" },
  { id: "json", label: "JSON", ext: "json" },
];

const FLAG_ORDER = ["NS", "TXT", "RND", "DPI", "EDNS", "NXD"] as const;

function loadSavedDnsSettings(): DnsSettings {
  return loadPluginSettings(DNS_PLUGIN_ID, DEFAULT_DNS_SETTINGS);
}

function scoreColor(score: number): string {
  if (score >= 75) return "var(--success)";
  if (score >= 50) return "var(--warning)";
  return "var(--danger)";
}

export function DnsView({ lang, reloadToken = 0 }: DnsViewProps) {
  const isFa = lang === "fa";
  const [tab, setTab] = useState<SideTab>("scan");
  const [settings, setSettings] = useState<DnsSettings>(loadSavedDnsSettings);
  const [phase, setPhase] = useState<ScanPhase>("idle");
  const [progress, setProgress] = useState<ScanProgress>(INITIAL_PROGRESS);
  const [results, setResults] = useState<ScanResult[]>([]);
  const [notices, setNotices] = useState<string[]>([]);
  const [showAllNotices, setShowAllNotices] = useState(false);
  const [sortKey, setSortKey] = useState<SortKey>("score");
  const [filterMode, setFilterMode] = useState<string>("");
  const [expandedRow, setExpandedRow] = useState<string | null>(null);
  const [engineFilter, setEngineFilter] = useState<string>("");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [testTarget, setTestTarget] = useState("1.1.1.1");
  const [testingSingle, setTestingSingle] = useState(false);
  const [singleResult, setSingleResult] = useState<string | null>(null);
  const [showImportBox, setShowImportBox] = useState(false);
  const [importDraft, setImportDraft] = useState("");
  const [runningCombo, setRunningCombo] = useState(false);
  const [exportModal, setExportModal] = useState<{
    title: string;
    formatId: string;
    text: string;
  } | null>(null);
  const activeScanIdRef = useRef<number | null>(null);
  const { copiedKey, copy } = useCopy(1300);

  const running = ACTIVE_PHASES.has(phase);

  useEffect(() => {
    savePluginSettings(DNS_PLUGIN_ID, settings);
  }, [settings]);

  useEffect(() => {
    if (reloadToken > 0) {
      setSettings(loadSavedDnsSettings());
    }
  }, [reloadToken]);

  useEffect(() => {
    if (!exportModal) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setExportModal(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [exportModal]);

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    let mounted = true;
    onScanEvent((ev: ScanEvent) => {
      if (!mounted || ev.plugin_id !== DNS_PLUGIN_ID) return;
      if (
        activeScanIdRef.current !== null &&
        ev.scan_id !== undefined &&
        ev.scan_id !== activeScanIdRef.current
      ) {
        return;
      }
      if (ev.type === "phase_changed") setPhase(ev.phase);
      if (ev.type === "progress") {
        setProgress((prev) =>
          ev.total_candidates > 0 ? ev : { ...prev, elapsed_ms: ev.elapsed_ms },
        );
      }
      if (ev.type === "result_batch") {
        setResults((prev) => {
          const map = new Map<string, ScanResult>();
          for (const r of prev) map.set(`${r.candidate.ip}:${r.candidate.port}`, r);
          for (const r of ev.results) map.set(`${r.candidate.ip}:${r.candidate.port}`, r);
          return [...map.values()];
        });
      }
      if (ev.type === "results_replaced") setResults(ev.results);
      if (ev.type === "warning") setNotices((prev) => [ev.message, ...prev.slice(0, 4)]);
      if (ev.type === "finished") {
        setPhase("completed");
        setProgress((prev) => ({ ...prev, passed: ev.total_passed, elapsed_ms: ev.elapsed_ms }));
      }
      if (ev.type === "failed") {
        setPhase("failed");
        setNotices((prev) => [ev.error, ...prev.slice(0, 4)]);
      }
    }).then((fn) => {
      if (mounted) unlisten = fn;
      else fn();
    });
    return () => {
      mounted = false;
      unlisten?.();
    };
  }, []);

  const update = (patch: Partial<DnsSettings>) => setSettings((s) => ({ ...s, ...patch }));

  const filtered = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const base = results.filter((r) => {
      if (filterMode === "6/6" && r.metrics.edge?.extra?.checks !== "6/6") return false;
      if (filterMode === "core" && !r.verified_by_core) return false;
      if (
        engineFilter &&
        !(r.metrics.edge?.extra?.engines ?? "").toLowerCase().includes(engineFilter)
      ) {
        return false;
      }
      if (q && !r.candidate.ip.toLowerCase().includes(q)) return false;
      return true;
    });
    return [...base].sort((a, b) => {
      if (sortKey === "rtt") {
        return (a.metrics.http_p50_ms ?? 99999) - (b.metrics.http_p50_ms ?? 99999);
      }
      if (sortKey === "jitter") {
        return (a.metrics.jitter_ms ?? 99999) - (b.metrics.jitter_ms ?? 99999);
      }
      if (sortKey === "edns") {
        const ae = Number(a.metrics.edge?.extra?.edns ?? 0) || 0;
        const be = Number(b.metrics.edge?.extra?.edns ?? 0) || 0;
        return be - ae;
      }
      if (sortKey === "qname") {
        const aq = Number(a.metrics.edge?.extra?.max_qname ?? 0) || 0;
        const bq = Number(b.metrics.edge?.extra?.max_qname ?? 0) || 0;
        return bq - aq;
      }
      if (a.verified_by_core !== b.verified_by_core) {
        return a.verified_by_core ? -1 : 1;
      }
      return b.score - a.score;
    });
  }, [engineFilter, filterMode, results, searchQuery, sortKey]);

  const customCount = useMemo(
    () =>
      settings.custom_targets
        .split(/[\n,\r]/)
        .map((s) => s.trim())
        .filter((s) => s && !s.startsWith("#")).length,
    [settings.custom_targets],
  );

  const showThroughputCols = useMemo(
    () =>
      settings.e2e_throughput_test ||
      results.some(
        (r) => r.metrics.core_download_mbps != null || r.metrics.core_upload_mbps != null,
      ),
    [results, settings.e2e_throughput_test],
  );

  const showCoreCol = useMemo(
    () =>
      settings.e2e_enabled ||
      results.some((r) => r.verified_by_core || Boolean(r.failure_reason)),
    [results, settings.e2e_enabled],
  );

  const handleStart = async () => {
    setResults([]);
    setNotices([]);
    setShowAllNotices(false);
    setProgress(INITIAL_PROGRESS);
    setPhase("generating_targets");
    try {
      activeScanIdRef.current = await runPlugin(
        DNS_PLUGIN_ID,
        settings as unknown as Record<string, unknown>,
      );
    } catch (err: unknown) {
      setPhase("failed");
      setNotices([String(err)]);
    }
  };

  const handleReset = () => {
    resetPluginSettings(DNS_PLUGIN_ID);
    dnsDefaultSettings()
      .then((defs) => setSettings(defs))
      .catch(() => setSettings(DEFAULT_DNS_SETTINGS));
  };

  const handleLoadDataset = async (id: string) => {
    try {
      const datasets = await listRangeDatasets();
      const found = datasets.find((d) => d.id === id);
      if (!found || found.cidrs.length === 0) {
        setNotices((prev) => [`Dataset '${id}' is empty.`, ...prev.slice(0, 4)]);
        return;
      }
      update({ custom_targets: found.cidrs.join("\n") });
      setNotices((prev) => [
        `Loaded ${found.cidrs.length} entries from ${found.name}.`,
        ...prev.slice(0, 4),
      ]);
    } catch (err: unknown) {
      setNotices((prev) => [String(err), ...prev.slice(0, 4)]);
    }
  };

  const handleTestSingle = async () => {
    setTestingSingle(true);
    setSingleResult(null);
    try {
      const res = await dnsTestResolver(testTarget, settings);
      if (!res) {
        setSingleResult(
          isFa ? "پاسخ معتبری دریافت نشد (تایم‌اوت یا فیلتر)." : "No valid reply (timeout or filtered).",
        );
      } else {
        const e = res.metrics.edge?.extra ?? {};
        setSingleResult(
          `${res.candidate.ip}:${res.candidate.port} · ${res.score.toFixed(1)} pts · ${res.metrics.http_p50_ms?.toFixed(1) ?? "?"}ms · ${e.checks ?? ""} [${e.flags ?? ""}] · EDNS=${e.edns ?? "-"} QNAME=${e.max_qname ?? "-"} · ${e.engines ?? "-"}`,
        );
      }
    } catch (err: unknown) {
      setSingleResult(String(err));
    } finally {
      setTestingSingle(false);
    }
  };

  const applyImportedConfig = async (raw: string) => {
    try {
      const res = await dnsImportConfig(raw, settings);
      setSettings(res.settings);
      setShowImportBox(false);
      setImportDraft("");
      setNotices((prev) => [
        `Imported ${res.detected_format} (${res.resolvers_imported} resolver(s))`,
        ...prev.slice(0, 4),
      ]);
    } catch (err: unknown) {
      setNotices((prev) => [String(err), ...prev.slice(0, 4)]);
    }
  };

  const handleImportClipboard = async () => {
    try {
      const txt = (await navigator.clipboard.readText()).trim();
      if (!txt) {
        setShowImportBox(true);
        return;
      }
      await applyImportedConfig(txt);
    } catch {
      setShowImportBox(true);
    }
  };

  const handleComboBenchmark = async () => {
    const topIps = filtered.slice(0, 5).map((r) => r.candidate.ip);
    if (topIps.length === 0) return;
    setRunningCombo(true);
    try {
      const rep = await dnsComboBenchmark(topIps, settings);
      setNotices((prev) => [rep.summary, ...prev.slice(0, 4)]);
    } catch (err: unknown) {
      setNotices((prev) => [String(err), ...prev.slice(0, 4)]);
    } finally {
      setRunningCombo(false);
    }
  };

  const openExport = async (formatId: string, label: string) => {
    try {
      const text = await exportPluginResults(
        DNS_PLUGIN_ID,
        formatId,
        filtered,
        settings as unknown as Record<string, unknown>,
      );
      setExportModal({ title: `${label} (${filtered.length})`, formatId, text });
    } catch (err: unknown) {
      setNotices((prev) => [String(err), ...prev.slice(0, 4)]);
    }
  };

  const pct =
    progress.total_candidates > 0
      ? Math.min(100, Math.round((progress.processed / progress.total_candidates) * 100))
      : 0;

  const sideBtn = (id: SideTab, label: string, Icon: typeof SlidersHorizontal) => {
    const active = tab === id;
    return (
      <button
        type="button"
        onClick={() => setTab(id)}
        className="flex flex-1 items-center justify-center gap-1 rounded-md px-1 py-1.5 text-[10px] font-medium cursor-pointer"
        style={{
          background: active ? "var(--bg-panel)" : "transparent",
          color: active ? "var(--text-primary)" : "var(--text-muted)",
        }}
      >
        <Icon className="h-3 w-3 shrink-0" />
        <span className="truncate">{label}</span>
      </button>
    );
  };

  const toggle = (label: string, checked: boolean, onToggle: (v: boolean) => void) => (
    <label className="flex items-center justify-between gap-2 py-0.5 text-xs cursor-pointer">
      <span style={{ color: "var(--text-secondary)" }}>{label}</span>
      <input
        type="checkbox"
        disabled={running}
        checked={checked}
        onChange={(e) => onToggle(e.target.checked)}
        className="h-3.5 w-3.5 accent-[var(--accent)]"
      />
    </label>
  );

  const latestNotice = notices[0] ?? null;
  const isInterceptWarn = latestNotice?.toLowerCase().includes("transparent") ?? false;

  return (
    <div className="flex min-h-0 flex-1 overflow-hidden">
      <aside
        className="flex h-full w-80 shrink-0 flex-col border-e"
        style={{ background: "var(--bg-panel)", borderColor: "var(--border-subtle)" }}
      >
        <div className="shrink-0 border-b p-3" style={{ borderColor: "var(--border-subtle)" }}>
          <div className="flex gap-1 rounded-lg p-1" style={{ background: "var(--bg-elevated)" }}>
            {sideBtn("scan", isFa ? "اسکن" : "Scan", SlidersHorizontal)}
            {sideBtn("protos", isFa ? "پروتکل" : "Protos", Lock)}
            {sideBtn("checks", isFa ? "تست‌ها" : "Checks", FlaskConical)}
            {sideBtn("core", isFa ? "هسته" : "Core", Shield)}
            {sideBtn("targets", isFa ? "اهداف" : "Targets", Globe)}
          </div>
        </div>

        <div className="pf-scroll flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto p-4">
          {tab === "scan" && (
            <>
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold">DNS Tunnel Scanner</span>
                <button
                  type="button"
                  disabled={running}
                  onClick={handleReset}
                  className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[10px] cursor-pointer"
                  style={{ background: "var(--bg-elevated)", color: "var(--text-muted)" }}
                >
                  <RotateCcw className="h-2.5 w-2.5" />
                  <span>{isFa ? "بازنشانی" : "Reset"}</span>
                </button>
              </div>

              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>
                  {isFa ? "پروتکل DNS" : "DNS Transport"}
                </span>
                <select
                  disabled={running}
                  className="pf-input"
                  value={settings.transport}
                  onChange={(e) => update({ transport: e.target.value as DnsTransport })}
                >
                  <option value="udp">UDP :53</option>
                  <option value="tcp">TCP :53</option>
                  <option value="udp_and_tcp">UDP + TCP :53</option>
                  <option value="dot">DoT :853 (TLS)</option>
                  <option value="doh">DoH :443 (HTTPS)</option>
                  <option value="doq">DoQ :853 (QUIC)</option>
                  <option value="doh3">DoH3 :443 (QUIC)</option>
                  <option value="dnscrypt">DNSCrypt v2</option>
                  <option value="odoh">ODoH (RFC 9230)</option>
                  <option value="all">{isFa ? "همه پروتکل‌ها (All)" : "All Protocols"}</option>
                </select>
              </label>

              <div className="grid grid-cols-2 gap-2.5">
                <label className="flex flex-col gap-1 text-xs">
                  <span style={{ color: "var(--text-secondary)" }}>{t(lang, "colPort")}</span>
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    disabled={running}
                    className="pf-input font-mono-num"
                    value={settings.port}
                    onChange={(e) =>
                      update({ port: Math.min(65535, Math.max(1, Number(e.target.value) || 53)) })
                    }
                  />
                </label>
                <label className="flex flex-col gap-1 text-xs">
                  <span style={{ color: "var(--text-secondary)" }}>{t(lang, "candidates")}</span>
                  <input
                    type="number"
                    min={1}
                    max={20000}
                    disabled={running}
                    className="pf-input font-mono-num"
                    value={settings.max_candidates}
                    onChange={(e) =>
                      update({ max_candidates: Math.max(1, Number(e.target.value) || 1) })
                    }
                  />
                </label>
                <label className="flex flex-col gap-1 text-xs">
                  <span style={{ color: "var(--text-secondary)" }}>{t(lang, "timeoutMs")}</span>
                  <input
                    type="number"
                    min={250}
                    max={15000}
                    disabled={running}
                    className="pf-input font-mono-num"
                    value={settings.timeout_ms}
                    onChange={(e) =>
                      update({ timeout_ms: Math.max(250, Number(e.target.value) || 1500) })
                    }
                  />
                </label>
                <label className="flex flex-col gap-1 text-xs">
                  <span style={{ color: "var(--text-secondary)" }}>{t(lang, "concurrency")}</span>
                  <input
                    type="number"
                    min={1}
                    max={512}
                    disabled={running}
                    className="pf-input font-mono-num"
                    value={settings.concurrency}
                    onChange={(e) =>
                      update({ concurrency: Math.max(1, Number(e.target.value) || 64) })
                    }
                  />
                </label>
              </div>

              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>
                  {isFa ? "تعداد تست Burst (برای Jitter / Loss)" : "Burst Samples (Jitter / Loss)"}
                </span>
                <input
                  type="number"
                  min={1}
                  max={20}
                  disabled={running}
                  className="pf-input font-mono-num"
                  value={settings.burst_count}
                  onChange={(e) =>
                    update({ burst_count: Math.min(20, Math.max(1, Number(e.target.value) || 3)) })
                  }
                />
              </label>

              <section
                className="flex flex-col gap-1 rounded-xl p-3"
                style={{ background: "var(--bg-elevated)", border: "1px solid var(--border-subtle)" }}
              >
                <span className="mb-0.5 text-xs font-semibold" style={{ color: "var(--text-primary)" }}>
                  {t(lang, "huntSection")}
                </span>
                {toggle(t(lang, "whitelistHunt"), settings.whitelist_hunt, (enabled) =>
                  update(
                    enabled
                      ? {
                          whitelist_hunt: true,
                          neighbor_expand: true,
                          continuous_scan: true,
                          stop_after_n: settings.stop_after_n > 0 ? settings.stop_after_n : 5,
                        }
                      : { whitelist_hunt: false },
                  ),
                )}
                {toggle(t(lang, "neighborExpand"), settings.neighbor_expand, (v) =>
                  update({ neighbor_expand: v }),
                )}
                {toggle(t(lang, "continuousScan"), settings.continuous_scan, (v) =>
                  update({ continuous_scan: v }),
                )}
                <label className="mt-1 flex flex-col gap-1 text-xs">
                  <span style={{ color: "var(--text-secondary)" }}>{t(lang, "stopAfterN")}</span>
                  <input
                    type="number"
                    min={0}
                    max={500}
                    disabled={running}
                    className="pf-input font-mono-num"
                    value={settings.stop_after_n}
                    onChange={(e) =>
                      update({ stop_after_n: Math.max(0, Number(e.target.value) || 0) })
                    }
                  />
                </label>
              </section>
            </>
          )}

          {tab === "protos" && (
            <>
              <p className="text-[11px] leading-relaxed" style={{ color: "var(--text-muted)" }}>
                {isFa
                  ? "تنظیمات پروتکل‌های رمزنگاری‌شده (DoT، DoH، ODoH، DNSCrypt). در حالت پورت ۵۳ پیش‌فرض، پورت استاندارد هر پروتکل (۸۵۳/۴۴۳) به‌صورت خودکار انتخاب می‌شود."
                  : "Settings for encrypted transports (DoT, DoH, ODoH, DNSCrypt). When Port is 53, standard ports (853/443) are chosen automatically."}
              </p>
              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>DoH / ODoH SNI</span>
                <input
                  type="text"
                  disabled={running}
                  placeholder="cloudflare-dns.com"
                  className="pf-input font-mono-num"
                  value={settings.doh_sni}
                  onChange={(e) => update({ doh_sni: e.target.value })}
                />
              </label>
              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>DoH Path</span>
                <input
                  type="text"
                  disabled={running}
                  placeholder="/dns-query"
                  className="pf-input font-mono-num"
                  value={settings.doh_path}
                  onChange={(e) => update({ doh_path: e.target.value })}
                />
              </label>
              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>DoT SNI</span>
                <input
                  type="text"
                  disabled={running}
                  placeholder="dns.google"
                  className="pf-input font-mono-num"
                  value={settings.dot_sni}
                  onChange={(e) => update({ dot_sni: e.target.value })}
                />
              </label>
              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>DNSCrypt Cert Name</span>
                <input
                  type="text"
                  disabled={running}
                  placeholder="2.dnscrypt-cert."
                  className="pf-input font-mono-num"
                  value={settings.dnscrypt_provider}
                  onChange={(e) => update({ dnscrypt_provider: e.target.value })}
                />
              </label>
              <section
                className="rounded-xl p-3"
                style={{ background: "var(--bg-elevated)", border: "1px solid var(--border-subtle)" }}
              >
                {toggle(
                  isFa ? "اجازه گواهی نامعتبر TLS (برای IP خام)" : "Allow Insecure TLS (Raw IP)",
                  settings.allow_insecure_tls,
                  (v) => update({ allow_insecure_tls: v }),
                )}
              </section>
            </>
          )}

          {tab === "checks" && (
            <>
              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>
                  {isFa ? "طول QNAME تست DPI" : "DPI QNAME Length"}
                </span>
                <input
                  type="number"
                  min={40}
                  max={230}
                  disabled={running}
                  className="pf-input font-mono-num"
                  value={settings.dpi_qname_len}
                  onChange={(e) =>
                    update({
                      dpi_qname_len: Math.min(230, Math.max(40, Number(e.target.value) || 100)),
                    })
                  }
                />
              </label>

              <section
                className="flex flex-col gap-1 rounded-xl p-3"
                style={{ background: "var(--bg-elevated)", border: "1px solid var(--border-subtle)" }}
              >
                {toggle(isFa ? "الزام NXDOMAIN واقعی" : "Require Valid NXDOMAIN", settings.require_nxdomain, (v) =>
                  update({ require_nxdomain: v }),
                )}
                {toggle(isFa ? "تشخیص شنود شفاف ISP" : "Detect ISP Intercept", settings.check_intercept_canary, (v) =>
                  update({ check_intercept_canary: v }),
                )}
                {toggle(isFa ? "ماتریس رکورد (TXT/CNAME/AAAA/...)" : "Record-Type Matrix", settings.check_record_matrix, (v) =>
                  update({ check_record_matrix: v }),
                )}
                {toggle(isFa ? "نردبان طول QNAME" : "QNAME Length Ladder", settings.check_qname_ladder, (v) =>
                  update({ check_qname_ladder: v }),
                )}
                {toggle(isFa ? "نردبان سایز EDNS0" : "EDNS0 Size Ladder", settings.check_edns_ladder, (v) =>
                  update({ check_edns_ladder: v }),
                )}
                {toggle(isFa ? "بررسی 0x20 (حروف)" : "0x20 Case Check", settings.check_case_0x20, (v) =>
                  update({ check_case_0x20: v }),
                )}
                {toggle("CHAOS id.server", settings.check_chaos_id, (v) =>
                  update({ check_chaos_id: v }),
                )}
              </section>

              <section
                className="flex flex-col gap-1.5 rounded-xl p-3"
                style={{ background: "var(--bg-elevated)", border: "1px solid var(--border-subtle)" }}
              >
                <span className="text-[11px] font-semibold" style={{ color: "var(--text-primary)" }}>
                  {isFa ? "تست زنده تک-Resolver" : "Live Single-Resolver Test"}
                </span>
                <div className="flex gap-1.5">
                  <input
                    type="text"
                    className="pf-input font-mono-num text-[11px]"
                    value={testTarget}
                    onChange={(e) => setTestTarget(e.target.value)}
                  />
                  <button
                    type="button"
                    disabled={testingSingle}
                    onClick={() => void handleTestSingle()}
                    className="shrink-0 rounded-lg px-2.5 py-1 text-[11px] font-medium text-white cursor-pointer disabled:opacity-60"
                    style={{ background: "var(--accent)" }}
                  >
                    {testingSingle ? "…" : isFa ? "تست" : "Test"}
                  </button>
                </div>
                {singleResult && (
                  <p className="font-mono-num break-all text-[10px]" style={{ color: "var(--text-secondary)" }}>
                    {singleResult}
                  </p>
                )}
              </section>
            </>
          )}

          {tab === "core" && (
            <>
              <section
                className="flex flex-col gap-2 rounded-xl p-3"
                style={{ background: "var(--bg-elevated)", border: "1px solid var(--border-subtle)" }}
              >
                {toggle(
                  isFa ? "تأیید واقعی E2E با هسته تانل" : "Enable Stage 4 Real E2E Verify",
                  settings.e2e_enabled,
                  (v) => update({ e2e_enabled: v }),
                )}
                <p className="text-[10px] leading-relaxed" style={{ color: "var(--text-muted)" }}>
                  {isFa
                    ? "برای VayDNS / MasterDnsVPN ابتدا باینری را از بخش مدیریت هسته دانلود کنید و دامنه تانل + کلید عمومی/رمزنگاری را وارد نمایید."
                    : "Download VayDNS or MasterDnsVPN in Core Manager first, then enter your Tunnel Domain & PubKey/Encryption Key."}
                </p>
              </section>

              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold">
                  {isFa ? "تنظیمات هسته و کانفیگ واقعی" : "Tunnel Core & Real Config"}
                </span>
                <button
                  type="button"
                  disabled={running}
                  onClick={() =>
                    update({
                      e2e_enabled: false,
                      e2e_engine: "off",
                      e2e_pubkey: "",
                      e2e_custom_bin: "",
                      e2e_custom_args: "",
                      e2e_socks_user: "",
                      e2e_socks_pass: "",
                      e2e_chain_xray_uri: "",
                      e2e_raw_config: "",
                      e2e_local_proto: "auto",
                      e2e_throughput_test: false,
                    })
                  }
                  className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[10px] cursor-pointer disabled:opacity-40"
                  style={{ background: "var(--danger-soft)", color: "var(--danger)" }}
                >
                  <RotateCcw className="h-2.5 w-2.5" />
                  <span>{isFa ? "پاک کردن Core" : "Clear Core"}</span>
                </button>
              </div>

              <div className="flex flex-col gap-1.5">
                <div className="flex gap-1.5">
                  <button
                    type="button"
                    disabled={running}
                    onClick={() => void handleImportClipboard()}
                    className="flex flex-1 items-center justify-center gap-1.5 rounded-lg px-2.5 py-1.5 text-[11px] font-medium cursor-pointer disabled:opacity-50"
                    style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                  >
                    <ClipboardPaste className="h-3.5 w-3.5" />
                    <span>
                      {isFa ? "ایمپورت کانفیگ واقعی (کلیپ‌بورد)" : "Import Real Config (Clipboard)"}
                    </span>
                  </button>
                  <button
                    type="button"
                    disabled={running}
                    onClick={() => setShowImportBox((v) => !v)}
                    className="rounded-lg px-2.5 py-1.5 text-[11px] font-medium cursor-pointer"
                    style={{ background: "var(--bg-elevated)", color: "var(--text-muted)" }}
                  >
                    {isFa ? "پیست" : "Paste"}
                  </button>
                </div>
                {showImportBox && (
                  <div
                    className="flex flex-col gap-1.5 rounded-xl p-2"
                    style={{ background: "var(--bg-elevated)", border: "1px solid var(--border-subtle)" }}
                  >
                    <textarea
                      rows={4}
                      spellCheck={false}
                      placeholder="MasterDnsVPN TOML | slipnet://... | JSON | vaydns/dnstt CLI"
                      className="pf-input pf-scroll font-mono-num text-[10px]"
                      value={importDraft}
                      onChange={(e) => setImportDraft(e.target.value)}
                    />
                    <button
                      type="button"
                      disabled={!importDraft.trim()}
                      onClick={() => void applyImportedConfig(importDraft)}
                      className="rounded-lg px-2.5 py-1 text-[11px] font-medium text-white cursor-pointer disabled:opacity-40"
                      style={{ background: "var(--accent)" }}
                    >
                      {isFa ? "تشخیص خودکار و ایمپورت" : "Auto-Detect & Import"}
                    </button>
                  </div>
                )}
              </div>

              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>
                  {isFa ? "موتور تانل (Stage 4)" : "Tunnel Engine"}
                </span>
                <select
                  disabled={running}
                  className="pf-input"
                  value={settings.e2e_engine}
                  onChange={(e) => update({ e2e_engine: e.target.value as DnsE2eEngine })}
                >
                  <option value="off">Off</option>
                  <option value="vaydns">VayDNS Client</option>
                  <option value="dnstt_compat">VayDNS (-dnstt-compat / DNSTT)</option>
                  <option value="master_dns">MasterDnsVPN</option>
                  <option value="custom">Custom Binary (Slipstream / Soar / DNSTT)</option>
                </select>
              </label>

              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>
                  {settings.e2e_engine === "master_dns"
                    ? "Encryption Key"
                    : "Server Public Key (Hex)"}
                </span>
                <input
                  type="password"
                  disabled={running}
                  className="pf-input font-mono-num"
                  value={settings.e2e_pubkey}
                  onChange={(e) => update({ e2e_pubkey: e.target.value })}
                />
              </label>

              {settings.e2e_engine === "master_dns" && (
                <label className="flex flex-col gap-1 text-xs">
                  <span style={{ color: "var(--text-secondary)" }}>Encryption Method</span>
                  <select
                    disabled={running}
                    className="pf-input"
                    value={settings.e2e_encrypt_method}
                    onChange={(e) => update({ e2e_encrypt_method: e.target.value })}
                  >
                    <option value="none">0 · None</option>
                    <option value="xor">1 · XOR</option>
                    <option value="chacha20">2 · ChaCha20</option>
                    <option value="aes-128-gcm">3 · AES-128-GCM</option>
                    <option value="aes-192-gcm">4 · AES-192-GCM</option>
                    <option value="aes-256-gcm">5 · AES-256-GCM</option>
                  </select>
                </label>
              )}

              <div className="grid grid-cols-3 gap-2">
                <label className="flex flex-col gap-1 text-xs">
                  <span style={{ color: "var(--text-secondary)" }}>Top N</span>
                  <input
                    type="number"
                    min={1}
                    max={50}
                    disabled={running}
                    className="pf-input font-mono-num"
                    value={settings.e2e_top_n}
                    onChange={(e) =>
                      update({ e2e_top_n: Math.min(50, Math.max(1, Number(e.target.value) || 8)) })
                    }
                  />
                </label>
                <label className="flex flex-col gap-1 text-xs">
                  <span style={{ color: "var(--text-secondary)" }}>Parallel</span>
                  <input
                    type="number"
                    min={1}
                    max={8}
                    disabled={running}
                    className="pf-input font-mono-num"
                    value={settings.e2e_concurrency}
                    onChange={(e) =>
                      update({
                        e2e_concurrency: Math.min(8, Math.max(1, Number(e.target.value) || 3)),
                      })
                    }
                  />
                </label>
                <label className="flex flex-col gap-1 text-xs">
                  <span style={{ color: "var(--text-secondary)" }}>Sec</span>
                  <input
                    type="number"
                    min={3}
                    max={45}
                    disabled={running}
                    className="pf-input font-mono-num"
                    value={settings.e2e_timeout_secs}
                    onChange={(e) =>
                      update({
                        e2e_timeout_secs: Math.min(45, Math.max(3, Number(e.target.value) || 12)),
                      })
                    }
                  />
                </label>
              </div>

              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>204 Test URL</span>
                <input
                  type="text"
                  disabled={running}
                  className="pf-input font-mono-num text-[11px]"
                  value={settings.e2e_test_url}
                  onChange={(e) => update({ e2e_test_url: e.target.value })}
                />
              </label>

              {settings.e2e_engine === "custom" && (
                <>
                  <label className="flex flex-col gap-1 text-xs">
                    <span style={{ color: "var(--text-secondary)" }}>Binary Path</span>
                    <input
                      type="text"
                      disabled={running}
                      placeholder="/path/to/slipstream-client"
                      className="pf-input font-mono-num text-[11px]"
                      value={settings.e2e_custom_bin}
                      onChange={(e) => update({ e2e_custom_bin: e.target.value })}
                    />
                  </label>
                  <label className="flex flex-col gap-1 text-xs">
                    <span style={{ color: "var(--text-secondary)" }}>Args Template</span>
                    <input
                      type="text"
                      disabled={running}
                      placeholder="-r {ip}:{port} -d {domain} -l {listen}"
                      className="pf-input font-mono-num text-[11px]"
                      value={settings.e2e_custom_args}
                      onChange={(e) => update({ e2e_custom_args: e.target.value })}
                    />
                  </label>
                </>
              )}

              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>
                  {isFa ? "پروتکل پورت محلی تانل" : "Local Tunnel Protocol"}
                </span>
                <select
                  disabled={running}
                  className="pf-input"
                  value={settings.e2e_local_proto}
                  onChange={(e) => update({ e2e_local_proto: e.target.value as DnsLocalProto })}
                >
                  <option value="auto">Auto (SOCKS5 → SSH → HTTP)</option>
                  <option value="socks5">SOCKS5 (RFC 1928/1929)</option>
                  <option value="http_proxy">HTTP CONNECT Proxy</option>
                  <option value="ssh_banner">SSH / Raw TCP Banner</option>
                </select>
              </label>

              <div className="grid grid-cols-2 gap-2">
                <label className="flex flex-col gap-1 text-xs">
                  <span style={{ color: "var(--text-secondary)" }}>SOCKS5 User</span>
                  <input
                    type="text"
                    disabled={running}
                    placeholder="Optional"
                    className="pf-input font-mono-num text-[11px]"
                    value={settings.e2e_socks_user}
                    onChange={(e) => update({ e2e_socks_user: e.target.value })}
                  />
                </label>
                <label className="flex flex-col gap-1 text-xs">
                  <span style={{ color: "var(--text-secondary)" }}>SOCKS5 Pass</span>
                  <input
                    type="password"
                    disabled={running}
                    placeholder="Optional"
                    className="pf-input font-mono-num text-[11px]"
                    value={settings.e2e_socks_pass}
                    onChange={(e) => update({ e2e_socks_pass: e.target.value })}
                  />
                </label>
              </div>

              <section
                className="rounded-xl p-3"
                style={{ background: "var(--bg-elevated)", border: "1px solid var(--border-subtle)" }}
              >
                {toggle(
                  isFa ? "تست دانلود/آپلود داخل تانل (32KB)" : "Tunnel DL/UL Speed Test (32KB)",
                  settings.e2e_throughput_test,
                  (v) => update({ e2e_throughput_test: v }),
                )}
              </section>

              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>
                  {isFa ? "لینک زنجیره‌ای Xray (اختیاری)" : "Chained Xray URI (DNS → Xray)"}
                </span>
                <input
                  type="password"
                  disabled={running}
                  placeholder="vless://... | vmess://... | trojan://..."
                  className="pf-input font-mono-num text-[11px]"
                  value={settings.e2e_chain_xray_uri}
                  onChange={(e) => update({ e2e_chain_xray_uri: e.target.value })}
                />
              </label>

              {settings.e2e_raw_config && (
                <div className="flex items-center justify-between text-[10px]" style={{ color: "var(--success)" }}>
                  <span>
                    {isFa ? "کانفیگ خام ایمپورت‌شده فعال است" : "Raw imported config template active"}
                  </span>
                  <button
                    type="button"
                    onClick={() => update({ e2e_raw_config: "" })}
                    className="underline cursor-pointer"
                    style={{ color: "var(--danger)" }}
                  >
                    {isFa ? "پاک" : "Clear"}
                  </button>
                </div>
              )}
            </>
          )}

          {tab === "targets" && (
            <>
              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>
                  {isFa ? "دامنه تست پایه" : "Baseline Test Domain"}
                </span>
                <input
                  type="text"
                  disabled={running}
                  className="pf-input font-mono-num"
                  value={settings.test_domain}
                  onChange={(e) => update({ test_domain: e.target.value })}
                />
              </label>
              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>
                  {isFa ? "دامنه تانل (NS Zone)" : "Tunnel Domain (NS Zone)"}
                </span>
                <input
                  type="text"
                  disabled={running}
                  placeholder="t.example.com"
                  className="pf-input font-mono-num"
                  value={settings.tunnel_domain}
                  onChange={(e) => update({ tunnel_domain: e.target.value })}
                />
              </label>
              <div className="flex flex-wrap items-center justify-between gap-1.5">
                <span className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                  {isFa ? "اهداف سفارشی" : "Custom Resolvers"} ({customCount})
                </span>
                <div className="flex gap-1">
                  <button
                    type="button"
                    disabled={running}
                    onClick={() => void handleLoadDataset("ir-resolvers")}
                    className="rounded px-2 py-0.5 text-[10px] font-medium cursor-pointer"
                    style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                  >
                    {isFa ? "لیست ایران" : "Iran IR"}
                  </button>
                  <button
                    type="button"
                    disabled={running}
                    onClick={() => void handleLoadDataset("dns-public")}
                    className="rounded px-2 py-0.5 text-[10px] font-medium cursor-pointer"
                    style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)" }}
                  >
                    Public
                  </button>
                  {settings.custom_targets && (
                    <button
                      type="button"
                      disabled={running}
                      onClick={() => update({ custom_targets: "" })}
                      className="rounded px-2 py-0.5 text-[10px] font-medium cursor-pointer"
                      style={{ background: "var(--danger-soft)", color: "var(--danger)" }}
                    >
                      {isFa ? "پاک" : "Clear"}
                    </button>
                  )}
                </div>
              </div>
              <textarea
                rows={10}
                disabled={running}
                placeholder={"1.1.1.1\n8.8.8.8\n178.22.122.100"}
                className="pf-input pf-scroll font-mono-num resize-y text-[11px]"
                value={settings.custom_targets}
                onChange={(e) => update({ custom_targets: e.target.value })}
              />
            </>
          )}
        </div>

        <div className="flex gap-2 border-t p-3" style={{ borderColor: "var(--border-subtle)" }}>
          {running ? (
            <button
              type="button"
              onClick={() => void cancelScan(DNS_PLUGIN_ID)}
              className="flex flex-1 items-center justify-center gap-1.5 rounded-lg px-3 py-2 text-xs font-medium text-white cursor-pointer"
              style={{ background: "var(--danger)" }}
            >
              <Square className="h-3.5 w-3.5" />
              <span>{t(lang, "stopScan")}</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={() => void handleStart()}
              className="flex flex-1 items-center justify-center gap-1.5 rounded-lg px-3 py-2 text-xs font-medium text-white cursor-pointer"
              style={{ background: "var(--accent)" }}
            >
              <Play className="h-3.5 w-3.5" />
              <span>{t(lang, "startScan")}</span>
            </button>
          )}
        </div>
      </aside>

      <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
        <div
          className="grid grid-cols-2 gap-2.5 border-b px-4 py-2.5 sm:grid-cols-3 lg:grid-cols-5"
          style={{ borderColor: "var(--border-subtle)" }}
        >
          {[
            [t(lang, "statProcessed"), `${progress.processed}/${progress.total_candidates}`],
            [t(lang, "statPassed"), String(progress.passed)],
            [t(lang, "statRejected"), String(progress.rejected)],
            [isFa ? "وضعیت" : "Phase", (progress.round ?? 0) > 1 ? `R#${progress.round} · ${phaseLabel(lang, phase)}` : phaseLabel(lang, phase)],
            [t(lang, "statElapsed"), `${(progress.elapsed_ms / 1000).toFixed(1)}s`],
          ].map(([label, val]) => (
            <div
              key={label}
              className="flex flex-col gap-0.5 rounded-xl px-3.5 py-2"
              style={{ background: "var(--bg-panel)", border: "1px solid var(--border-subtle)" }}
            >
              <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>{label}</span>
              <span className="font-mono-num truncate text-sm font-semibold">{val}</span>
            </div>
          ))}
        </div>

        <div className="h-0.5 w-full" style={{ background: "var(--bg-elevated)" }}>
          <div className="h-full transition-all duration-150" style={{ width: `${pct}%`, background: "var(--accent)" }} />
        </div>

        {latestNotice && (
          <div
            className="flex flex-col border-b font-mono-num text-[11px]"
            style={{
              background: isInterceptWarn ? "var(--danger-soft)" : "var(--bg-elevated)",
              borderColor: "var(--border-subtle)",
              color: isInterceptWarn ? "var(--danger)" : "var(--text-secondary)",
            }}
          >
            <div className="flex items-center justify-between gap-2 px-5 py-1.5">
              <span className={`inline-flex items-center gap-1.5 ${showAllNotices ? "whitespace-pre-wrap break-all" : "truncate"}`}>
                {isInterceptWarn && <AlertTriangle className="h-3.5 w-3.5 shrink-0" />}
                {latestNotice}
              </span>
              <div className="flex shrink-0 items-center gap-1.5">
                {notices.length > 1 && (
                  <button
                    type="button"
                    onClick={() => setShowAllNotices((v) => !v)}
                    className="rounded px-1.5 py-0.5 text-[10px] font-medium cursor-pointer"
                    style={{ background: "rgba(255,255,255,0.08)" }}
                  >
                    {showAllNotices ? "−" : `+${notices.length - 1}`}
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => {
                    setNotices([]);
                    setShowAllNotices(false);
                  }}
                  className="cursor-pointer"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
            {showAllNotices && notices.length > 1 && (
              <div className="flex flex-col gap-0.5 border-t px-5 py-1.5 opacity-85" style={{ borderColor: "var(--border-subtle)" }}>
                {notices.slice(1).map((n, i) => (
                  <span key={i} className="truncate">{n}</span>
                ))}
              </div>
            )}
          </div>
        )}

        <div
          className="flex flex-wrap items-center justify-between gap-2.5 border-b px-5 py-2.5"
          style={{ borderColor: "var(--border-subtle)" }}
        >
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative w-44">
              <Search
                className="pointer-events-none absolute top-1/2 h-3.5 w-3.5 -translate-y-1/2 start-2.5"
                style={{ color: "var(--text-muted)" }}
              />
              <input
                type="text"
                placeholder={isFa ? "فیلتر IP..." : "Filter IP..."}
                className="pf-input py-1 ps-8 text-[11px]"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
              />
            </div>

            <div
              className="flex items-center gap-0.5 rounded-lg p-0.5"
              style={{ background: "var(--bg-elevated)", border: "1px solid var(--border-subtle)" }}
            >
              {[
                ["", isFa ? "همه" : "All"],
                ["6/6", "6/6"],
                ["core", "Core OK"],
              ].map(([val, label]) => (
                <button
                  key={val || "all"}
                  type="button"
                  onClick={() => setFilterMode(val)}
                  className="rounded-md px-2.5 py-1 text-[11px] font-medium cursor-pointer transition"
                  style={{
                    background: filterMode === val ? "var(--accent-soft)" : "transparent",
                    color: filterMode === val ? "var(--accent)" : "var(--text-muted)",
                  }}
                >
                  {label}
                </button>
              ))}
            </div>

            <select
              className="pf-input w-auto py-1 text-[11px]"
              value={engineFilter}
              onChange={(e) => setEngineFilter(e.target.value)}
            >
              <option value="">{isFa ? "همه موتورها" : "All Engines"}</option>
              <option value="masterdns">MasterDnsVPN</option>
              <option value="vaydns">VayDNS</option>
              <option value="dnstt">DNSTT</option>
              <option value="noizdns">NoizDNS</option>
              <option value="slipstream">Slipstream</option>
              <option value="soar">Soar</option>
            </select>
          </div>

          <div className="flex items-center gap-1.5">
            <button
              type="button"
              disabled={filtered.length === 0 || runningCombo || running}
              onClick={() => void handleComboBenchmark()}
              className="inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-[11px] font-medium cursor-pointer disabled:opacity-40"
              style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
              title={
                isFa
                  ? "بنچمارک هم‌زمان ۵ Resolver برتر (MasterDnsVPN)"
                  : "Benchmark top 5 resolvers together (MasterDnsVPN)"
              }
            >
              {runningCombo ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Zap className="h-3.5 w-3.5" />}
              <span>{isFa ? "تست ترکیبی (۵)" : "Combo (Top 5)"}</span>
            </button>
            <button
              type="button"
              disabled={filtered.length === 0}
              onClick={() => void copy(filtered.map((r) => r.candidate.ip).join("\n"), "__dns_bulk__")}
              className="inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-[11px] font-medium cursor-pointer disabled:opacity-40"
              style={{
                background: "var(--bg-elevated)",
                color: copiedKey === "__dns_bulk__" ? "var(--success)" : "var(--text-secondary)",
              }}
            >
              {copiedKey === "__dns_bulk__" ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
              <span>{isFa ? `کپی (${filtered.length})` : `Copy (${filtered.length})`}</span>
            </button>
            <button
              type="button"
              disabled={filtered.length === 0}
              onClick={() => void openExport("ready_config", "Ready Config")}
              className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-[11px] font-medium text-white cursor-pointer disabled:opacity-40"
              style={{ background: "var(--accent)" }}
            >
              <Download className="h-3.5 w-3.5" />
              <span>{t(lang, "exportResults")}</span>
            </button>
          </div>
        </div>

        <div className="pf-scroll min-h-0 flex-1 overflow-auto">
          {filtered.length === 0 ? (
            <div className="flex h-full flex-col items-center justify-center gap-2 p-10 text-center">
              <Server className="h-8 w-8" style={{ color: "var(--accent)" }} />
              <p className="text-sm font-semibold">
                {isFa ? "آماده اسکن پیشرفته DNS" : "Ready to scan DNS Tunnel Resolvers"}
              </p>
              <p className="max-w-md text-xs" style={{ color: "var(--text-secondary)" }}>
                {isFa
                  ? "پروتکل‌ها، لیست ایران/سفارشی و تست E2E را تنظیم کنید و روی شروع اسکن بزنید."
                  : "Pick your transport, load Iran/custom resolvers or enable Stage 4 E2E, and click Start Scan."}
              </p>
            </div>
          ) : (
            <table className="w-full border-collapse text-xs">
              <thead className="sticky top-0 z-10" style={{ background: "var(--bg-panel)", borderBottom: "1px solid var(--border-subtle)" }}>
                <tr>
                  <th className="whitespace-nowrap px-2.5 py-2 text-start text-[11px] font-medium" style={{ color: "var(--text-muted)" }}>#</th>
                  <th className="whitespace-nowrap px-2.5 py-2 text-start text-[11px] font-medium" style={{ color: "var(--text-muted)" }}>Resolver</th>
                  <th className="whitespace-nowrap px-2.5 py-2 text-end text-[11px]">
                    <button type="button" onClick={() => setSortKey("score")} className="cursor-pointer font-medium" style={{ color: sortKey === "score" ? "var(--accent)" : "var(--text-muted)" }}>
                      {t(lang, "colScore")}
                    </button>
                  </th>
                  <th className="whitespace-nowrap px-2.5 py-2 text-end text-[11px]">
                    <button type="button" onClick={() => setSortKey("rtt")} className="cursor-pointer font-medium" style={{ color: sortKey === "rtt" ? "var(--accent)" : "var(--text-muted)" }}>
                      {t(lang, "colRtt")}
                    </button>
                  </th>
                  <th className="hidden whitespace-nowrap px-2 py-2 text-end text-[11px] xl:table-cell">
                    <button type="button" onClick={() => setSortKey("jitter")} className="cursor-pointer font-medium" style={{ color: sortKey === "jitter" ? "var(--accent)" : "var(--text-muted)" }}>
                      Jitter
                    </button>
                  </th>
                  <th className="hidden whitespace-nowrap px-2 py-2 text-end text-[11px] font-medium xl:table-cell" style={{ color: "var(--text-muted)" }}>Loss</th>
                  {showThroughputCols && (
                    <>
                      <th className="whitespace-nowrap px-2 py-2 text-end text-[11px] font-medium" style={{ color: "var(--text-muted)" }}>DL</th>
                      <th className="whitespace-nowrap px-2 py-2 text-end text-[11px] font-medium" style={{ color: "var(--text-muted)" }}>UL</th>
                    </>
                  )}
                  <th className="whitespace-nowrap px-2 py-2 text-center text-[11px] font-medium" style={{ color: "var(--text-muted)" }}>Checks</th>
                  <th className="hidden whitespace-nowrap px-2 py-2 text-start text-[11px] font-medium 2xl:table-cell" style={{ color: "var(--text-muted)" }}>Flags</th>
                  <th className="hidden whitespace-nowrap px-2 py-2 text-end text-[11px] lg:table-cell">
                    <button type="button" onClick={() => setSortKey("edns")} className="cursor-pointer font-medium" style={{ color: sortKey === "edns" ? "var(--accent)" : "var(--text-muted)" }}>
                      EDNS
                    </button>
                  </th>
                  <th className="hidden whitespace-nowrap px-2 py-2 text-end text-[11px] lg:table-cell">
                    <button type="button" onClick={() => setSortKey("qname")} className="cursor-pointer font-medium" style={{ color: sortKey === "qname" ? "var(--accent)" : "var(--text-muted)" }}>
                      QNAME
                    </button>
                  </th>
                  <th className="hidden whitespace-nowrap px-2 py-2 text-start text-[11px] font-medium 2xl:table-cell" style={{ color: "var(--text-muted)" }}>Protocols</th>
                  <th className="whitespace-nowrap px-2 py-2 text-start text-[11px] font-medium" style={{ color: "var(--text-muted)" }}>Engines</th>
                  <th className="hidden whitespace-nowrap px-2 py-2 text-center text-[11px] font-medium xl:table-cell" style={{ color: "var(--text-muted)" }}>Integrity</th>
                  {showCoreCol && (
                    <th className="whitespace-nowrap px-2 py-2 text-center text-[11px] font-medium" style={{ color: "var(--text-muted)" }}>{t(lang, "colCore")}</th>
                  )}
                  <th className="sticky end-0 px-2 py-2" style={{ background: "var(--bg-panel)" }} />
                </tr>
              </thead>
              <tbody>
                {filtered.map((r, idx) => {
                  const rowKey = `${r.candidate.ip}:${r.candidate.port}`;
                  const isOpen = expandedRow === rowKey;
                  const e = r.metrics.edge?.extra ?? {};
                  const activeFlags = new Set((e.flags ?? "").split(/\s+/).filter(Boolean));
                  const rtt = r.metrics.core_ttfb_ms ?? r.metrics.http_p50_ms;
                  const integrity = e.hijack ?? "—";
                  const cleanInt = integrity.startsWith("CLEAN") || integrity === "TLS/QUIC";
                  return (
                    <>
                      <tr
                        key={rowKey}
                        onClick={() => setExpandedRow(isOpen ? null : rowKey)}
                        className="cursor-pointer transition-colors"
                        style={{ borderBottom: isOpen ? "none" : "1px solid var(--border-subtle)" }}
                        onMouseEnter={(eRow) => (eRow.currentTarget.style.background = "var(--bg-hover)")}
                        onMouseLeave={(eRow) => (eRow.currentTarget.style.background = "transparent")}
                      >
                        <td className="font-mono-num whitespace-nowrap px-2.5 py-2 text-[11px]" style={{ color: "var(--text-muted)" }}>{idx + 1}</td>
                        <td className="font-mono-num whitespace-nowrap px-2.5 py-2 text-[11px] font-medium">
                          {r.candidate.ip}:{r.candidate.port}
                        </td>
                        <td className="whitespace-nowrap px-2.5 py-2 text-end">
                          <div className="inline-flex items-center gap-1.5">
                            <div className="hidden h-1.5 w-8 overflow-hidden rounded-full xl:block" style={{ background: "var(--bg-elevated)" }}>
                              <div className="h-full rounded-full" style={{ width: `${Math.min(100, Math.max(0, r.score))}%`, background: scoreColor(r.score) }} />
                            </div>
                            <span className="font-mono-num w-8 text-end text-[11px] font-semibold" style={{ color: scoreColor(r.score) }}>
                              {r.score.toFixed(1)}
                            </span>
                          </div>
                        </td>
                        <td className="font-mono-num whitespace-nowrap px-2.5 py-2 text-end text-[11px]">{rtt != null ? rtt.toFixed(1) : "—"}</td>
                        <td className="hidden font-mono-num whitespace-nowrap px-2 py-2 text-end text-[11px] xl:table-cell" style={{ color: "var(--text-secondary)" }}>
                          {r.metrics.jitter_ms != null ? r.metrics.jitter_ms.toFixed(1) : "—"}
                        </td>
                        <td className="hidden font-mono-num whitespace-nowrap px-2 py-2 text-end text-[11px] xl:table-cell">{e.loss_pct ?? "—"}</td>
                        {showThroughputCols && (
                          <>
                            <td className="font-mono-num whitespace-nowrap px-2 py-2 text-end text-[11px]">
                              {r.metrics.core_download_mbps != null ? r.metrics.core_download_mbps.toFixed(2) : "—"}
                            </td>
                            <td className="font-mono-num whitespace-nowrap px-2 py-2 text-end text-[11px]">
                              {r.metrics.core_upload_mbps != null ? r.metrics.core_upload_mbps.toFixed(2) : "—"}
                            </td>
                          </>
                        )}
                        <td className="whitespace-nowrap px-2 py-2 text-center">
                          <span
                            title={e.flags ?? ""}
                            className="rounded-full px-2 py-0.5 text-[10px] font-medium"
                            style={{
                              background: e.checks === "6/6" ? "var(--success-soft)" : "var(--bg-elevated)",
                              color: e.checks === "6/6" ? "var(--success)" : "var(--text-secondary)",
                            }}
                          >
                            {e.checks ?? "—"}
                          </span>
                        </td>
                        <td className="hidden whitespace-nowrap px-2 py-2 2xl:table-cell">
                          <div className="inline-flex items-center gap-1">
                            {FLAG_ORDER.map((flag) => {
                              const on = activeFlags.has(flag);
                              return (
                                <span
                                  key={flag}
                                  className="rounded px-1 py-0.5 font-mono-num text-[9px] font-medium"
                                  style={{
                                    background: on ? "var(--success-soft)" : "var(--bg-elevated)",
                                    color: on ? "var(--success)" : "var(--text-muted)",
                                    opacity: on ? 1 : 0.45,
                                  }}
                                >
                                  {flag}
                                </span>
                              );
                            })}
                          </div>
                        </td>
                        <td className="hidden font-mono-num whitespace-nowrap px-2 py-2 text-end text-[11px] lg:table-cell">{e.edns ?? "—"}</td>
                        <td className="hidden font-mono-num whitespace-nowrap px-2 py-2 text-end text-[11px] lg:table-cell">{e.max_qname ?? "—"}</td>
                        <td className="hidden font-mono-num max-w-[120px] truncate whitespace-nowrap px-2 py-2 text-[11px] 2xl:table-cell" title={e.protocols ?? ""}>
                          {e.protocols || "—"}
                        </td>
                        <td className="font-mono-num max-w-[145px] truncate whitespace-nowrap px-2 py-2 text-[11px]" title={e.engines ?? ""}>
                          {e.engines ?? "—"}
                        </td>
                        <td className="hidden whitespace-nowrap px-2 py-2 text-center xl:table-cell">
                          <span
                            className="rounded-full px-2 py-0.5 text-[10px] font-medium"
                            style={{
                              background: cleanInt ? "var(--success-soft)" : "var(--danger-soft)",
                              color: cleanInt ? "var(--success)" : "var(--danger)",
                            }}
                          >
                            {integrity}
                          </span>
                        </td>
                        {showCoreCol && (
                          <td className="whitespace-nowrap px-2 py-2 text-center">
                            {r.verified_by_core ? (
                              <span className="rounded-full px-2 py-0.5 text-[10px] font-medium" style={{ background: "var(--success-soft)", color: "var(--success)" }}>
                                OK
                              </span>
                            ) : r.failure_reason ? (
                              <span title={r.failure_reason} className="rounded-full px-2 py-0.5 text-[10px] font-medium" style={{ background: "var(--danger-soft)", color: "var(--danger)" }}>
                                Fail
                              </span>
                            ) : (
                              <span style={{ color: "var(--text-muted)" }}>—</span>
                            )}
                          </td>
                        )}
                        <td
                          className="sticky end-0 px-2 py-2 text-end"
                          style={{ background: "var(--bg-app)" }}
                          onClick={(ev) => ev.stopPropagation()}
                        >
                          <button
                            type="button"
                            onClick={() => void copy(r.candidate.ip)}
                            className="rounded-md p-1.5 cursor-pointer"
                            style={{ color: copiedKey === r.candidate.ip ? "var(--success)" : "var(--text-muted)" }}
                          >
                            {copiedKey === r.candidate.ip ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                          </button>
                        </td>
                      </tr>
                      {isOpen && (
                        <tr key={`${rowKey}:detail`} style={{ borderBottom: "1px solid var(--border-subtle)", background: "var(--bg-elevated)" }}>
                          <td colSpan={17} className="px-4 py-2.5 text-[11px]">
                            <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5">
                              <div className="inline-flex items-center gap-1">
                                {FLAG_ORDER.map((flag) => {
                                  const on = activeFlags.has(flag);
                                  return (
                                    <span
                                      key={flag}
                                      className="rounded px-1.5 py-0.5 font-mono-num text-[10px] font-medium"
                                      style={{
                                        background: on ? "var(--success-soft)" : "var(--bg-panel)",
                                        color: on ? "var(--success)" : "var(--text-muted)",
                                        opacity: on ? 1 : 0.5,
                                      }}
                                    >
                                      {flag}
                                    </span>
                                  );
                                })}
                              </div>
                              <span className="font-mono-num">EDNS: <b>{e.edns ?? "—"}</b></span>
                              <span className="font-mono-num">QNAME: <b>{e.max_qname ?? "—"}</b></span>
                              <span className="font-mono-num">Jitter: <b>{r.metrics.jitter_ms != null ? `${r.metrics.jitter_ms.toFixed(1)}ms` : "—"}</b></span>
                              <span className="font-mono-num">Loss: <b>{e.loss_pct ?? "—"}</b></span>
                              <span className="font-mono-num">Protos: <b>{e.protocols || "—"}</b></span>
                              <span className="font-mono-num">Records: <b>{e.records ?? "—"}</b></span>
                              <span className="font-mono-num">Engines: <b>{e.engines ?? "—"}</b></span>
                              <span className="font-mono-num">Integrity: <b>{integrity}</b></span>
                              {r.failure_reason && (
                                <span className="font-mono-num" style={{ color: "var(--danger)" }}>
                                  Core Error: {r.failure_reason}
                                </span>
                              )}
                            </div>
                          </td>
                        </tr>
                      )}
                    </>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </main>

      {exportModal && (() => {
        const ext = EXPORT_BUTTONS.find((b) => b.id === exportModal.formatId)?.ext ?? "txt";
        return (
          <div
            className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 p-4 backdrop-blur-sm"
            onClick={() => setExportModal(null)}
          >
            <div
              className="flex w-full max-w-2xl flex-col gap-3 rounded-2xl p-5 shadow-2xl"
              style={{ background: "var(--bg-panel)", border: "1px solid var(--border-strong)" }}
              onClick={(e) => e.stopPropagation()}
            >
              <div className="flex items-center justify-between">
                <span className="text-sm font-semibold">{exportModal.title}</span>
                <button type="button" onClick={() => setExportModal(null)} className="cursor-pointer">
                  <X className="h-4 w-4" style={{ color: "var(--text-muted)" }} />
                </button>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {EXPORT_BUTTONS.map((fmt) => {
                  const active = exportModal.formatId === fmt.id;
                  return (
                    <button
                      key={fmt.id}
                      type="button"
                      onClick={() => void openExport(fmt.id, fmt.label)}
                      className="rounded-lg px-2.5 py-1 text-[11px] font-medium cursor-pointer"
                      style={{
                        background: active ? "var(--accent)" : "var(--bg-elevated)",
                        color: active ? "#fff" : "var(--text-secondary)",
                      }}
                    >
                      {fmt.label}
                    </button>
                  );
                })}
              </div>
              <textarea
                readOnly
                rows={13}
                value={exportModal.text}
                className="pf-input pf-scroll font-mono-num resize-none text-[11px]"
              />
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => void copy(exportModal.text, "__dns_export__")}
                  className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer"
                  style={{ background: "var(--bg-elevated)", color: "var(--text-primary)" }}
                >
                  {copiedKey === "__dns_export__" ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  <span>{copiedKey === "__dns_export__" ? t(lang, "copied") : t(lang, "copyOutput")}</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    const blob = new Blob([exportModal.text], { type: "text/plain;charset=utf-8" });
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement("a");
                    a.href = url;
                    a.download = `probeforge-dns.${ext}`;
                    a.click();
                    URL.revokeObjectURL(url);
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium text-white cursor-pointer"
                  style={{ background: "var(--accent)" }}
                >
                  <Download className="h-3.5 w-3.5" />
                  <span>{t(lang, "downloadFile")}</span>
                </button>
              </div>
            </div>
          </div>
        );
      })()}
    </div>
  );
}