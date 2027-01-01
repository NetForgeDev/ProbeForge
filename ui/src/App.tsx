import {
  Activity,
  AlertTriangle,
  Download,
  ArrowUpCircle,
  ExternalLink,
  CheckCircle2,
  Info,
  RefreshCw,
  Languages,
  Moon,
  Play,
  Square,
  Sun,
  X,

} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { getVersion } from "@tauri-apps/api/app";
import {
  cancelScan,
  downloadXrayCore,
  getDefaultSettings,
  getInstalledCore,
  listPlugins,
  onScanEvent,
  startScan,
  type PluginDescriptor,
} from "./api";
import {
  checkAppUpdate,
  downloadAppUpdate,
  openExternalUrl,
  type AppUpdateInfo,
} from "./api";
import { ExportModal } from "./components/ExportModal";
import { AppRail } from "./components/AppRail";
import { CoreManagerView } from "./components/CoreManagerView";
import { HistoryView } from "./components/HistoryView";
import { RangesManagerView } from "./components/RangesManagerView";
import { PluginView } from "./components/PluginView";
import { WarpView } from "./components/WarpView";
import { DEFAULT_WARP_SETTINGS, WARP_PLUGIN_ID } from "./warpApi";
import { DnsView } from "./components/DnsView";
import { DEFAULT_DNS_SETTINGS, DNS_PLUGIN_ID } from "./dnsApi";
import { applyCdnProfile, CDN_PROFILES, saveActiveCdn } from "./cdnProfiles";
import { ResultsTable } from "./components/ResultsTable";
import { loadPluginSettings, resetPluginSettings, savePluginSettings } from "./pluginStorage";
import { SettingsPanel } from "./components/SettingsPanel";
import { isRtl, phaseLabel, t } from "./i18n";
import {
  DEFAULT_SETTINGS,
  type InstalledCoreInfo,
  APP_THEMES,

  type Lang,
  type ScanEvent,
  type ScanPhase,
  type ScanProgress,
  type ScanResult,
  type ScanSettings,
  type Theme,
} from "./types";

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
  core_queued: 0,
  core_in_flight: 0,
  core_checked: 0,
  core_ok: 0,
  core_failed: 0,
  round: 0,
  cumulative_scanned: 0,
  total_space: 0,
  has_ipv6_space: false,
};

const ACTIVE_PHASES = new Set<ScanPhase>([
  "calibrating",
  "generating_targets",
  "probing",
  "verifying_core",
  "rechecking",
  "scoring",
]);

function mergeResults(prev: ScanResult[], batch: ScanResult[], maxKept = 250): ScanResult[] {
  const map = new Map<string, ScanResult>();
  for (const r of prev) map.set(`${r.candidate.ip}:${r.candidate.port}`, r);
  for (const r of batch) map.set(`${r.candidate.ip}:${r.candidate.port}`, r);
  const sorted = [...map.values()].sort((a, b) => {
    if (a.verified_by_core !== b.verified_by_core) {
      return a.verified_by_core ? -1 : 1;
    }
    return b.score - a.score;
  });
  // Never evict verified `Core: OK` entries during long continuous scans.
  const okCount = sorted.filter((r) => r.verified_by_core).length;
  const keep = Math.max(maxKept, okCount);
  return sorted.length > keep ? sorted.slice(0, keep) : sorted;
}

const CLOUDFLARE_PLUGIN_ID = "cloudflare-edge";

function loadSavedSettings(): ScanSettings {
  return loadPluginSettings(CLOUDFLARE_PLUGIN_ID, DEFAULT_SETTINGS, (defs, saved) => ({
    ...defs,
    ...saved,
    weights: { ...defs.weights, ...(saved.weights ?? {}) },
    tls: { ...defs.tls, ...(saved.tls ?? {}) },
    core: { ...defs.core, ...(saved.core ?? {}) },
  }));
}

export function App() {
  const [lang, setLang] = useState<Lang>(() =>
    localStorage.getItem("pf_lang") === "fa" ? "fa" : "en",
  );
  const [section, setSection] = useState<string>("edge");
  const [theme, setTheme] = useState<Theme>(() => {
    const saved = localStorage.getItem("pf_theme") as Theme | null;
    return APP_THEMES.some((t) => t.id === saved) ? (saved as Theme) : "dark";
  });
  const [autoCheckUpdates, setAutoCheckUpdates] = useState<boolean>(
    () => localStorage.getItem("pf_auto_update") !== "false",
  );
  const [includePrereleases, setIncludePrereleases] = useState<boolean>(
    () => localStorage.getItem("pf_include_prereleases") === "true",
  );
  const [updateInfo, setUpdateInfo] = useState<AppUpdateInfo | null>(null);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [downloadingUpdate, setDownloadingUpdate] = useState(false);
  const [updateStatus, setUpdateStatus] = useState<string | null>(null);
  const [settings, setSettings] = useState<ScanSettings>(loadSavedSettings);
  const [phase, setPhase] = useState<ScanPhase>("idle");
  const [progress, setProgress] = useState<ScanProgress>(INITIAL_PROGRESS);
  const [results, setResults] = useState<ScanResult[]>([]);
  const [warnings, setWarnings] = useState<string[]>([]);
  const [coreInfo, setCoreInfo] = useState<InstalledCoreInfo | null>(null);
  const [downloadingCore, setDownloadingCore] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);
  const [showAllLogs, setShowAllLogs] = useState(false);
  const [plugins, setPlugins] = useState<PluginDescriptor[]>([]);
  const [warpReloadToken, setWarpReloadToken] = useState(0);
  const [dnsReloadToken, setDnsReloadToken] = useState(0);
  const [appVersion, setAppVersion] = useState<string>("2.0.0");
  const activeScanIdRef = useRef<number | null>(null);
  const maxKeptRef = useRef(settings.max_kept_results);
  maxKeptRef.current = settings.max_kept_results;

  const running = ACTIVE_PHASES.has(phase);

  useEffect(() => {
    const html = document.documentElement;
    html.lang = lang;
    html.dir = isRtl(lang) ? "rtl" : "ltr";
  }, [lang]);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  useEffect(() => {
    localStorage.setItem("pf_lang", lang);
  }, [lang]);

  useEffect(() => {
    localStorage.setItem("pf_theme", theme);
  }, [theme]);

  useEffect(() => {
    savePluginSettings(CLOUDFLARE_PLUGIN_ID, settings);
  }, [settings]);

  const handleResetSettings = () => {
    resetPluginSettings(CLOUDFLARE_PLUGIN_ID);
    getDefaultSettings()
      .then((defs) => setSettings(defs))
      .catch(() => setSettings(DEFAULT_SETTINGS));
  };

  useEffect(() => {
    localStorage.setItem("pf_auto_update", String(autoCheckUpdates));
  }, [autoCheckUpdates]);

  useEffect(() => {
    localStorage.setItem("pf_include_prereleases", String(includePrereleases));
  }, [includePrereleases]);

  useEffect(() => {
    if (!autoCheckUpdates) return;
    const timer = window.setTimeout(() => {
      checkAppUpdate(includePrereleases)
        .then((info) => setUpdateInfo(info))
        .catch(() => {
          // Silent failure on startup when offline or before first published release.
        });
    }, 1500);
    return () => window.clearTimeout(timer);
  }, [autoCheckUpdates, includePrereleases]);

  useEffect(() => {
    listPlugins()
      .then((items) => setPlugins(items))
      .catch(() => {
        // Ignore when previewed outside Tauri runtime.
      });
  }, []);

  useEffect(() => {
    getVersion()
      .then((v) => setAppVersion(v))
      .catch(() => {});
  }, []);

  useEffect(() => {
    getInstalledCore()
      .then((info) => {
        if (info) {
          setCoreInfo(info);
          setSettings((prev) => ({
            ...prev,
            core: { ...prev.core, binary_path: info.binary_path, expected_sha256: info.sha256 },
          }));
        }
      })
      .catch(() => {
        // Ignore when previewed outside Tauri runtime.
      });
  }, []);

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    let active = true;

    onScanEvent((ev: ScanEvent) => {
      if (!active) return;
      if (ev.plugin_id && ev.plugin_id !== CLOUDFLARE_PLUGIN_ID) return;
      if (
        activeScanIdRef.current !== null &&
        ev.scan_id !== undefined &&
        ev.scan_id !== activeScanIdRef.current
      ) {
        return;
      }
      switch (ev.type) {
        case "phase_changed":
          setPhase(ev.phase);
          break;
        case "progress":
          setProgress((prev) =>
            ev.total_candidates > 0
              ? ev
              : {
                  ...prev,
                  elapsed_ms: ev.elapsed_ms,
                  core_queued: ev.core_queued ?? prev.core_queued,
                  core_in_flight: ev.core_in_flight ?? prev.core_in_flight,
                  core_checked: ev.core_checked ?? prev.core_checked,
                  core_ok: ev.core_ok ?? prev.core_ok,
                  core_failed: ev.core_failed ?? prev.core_failed,
                  round: ev.round ?? prev.round,
                  cumulative_scanned: ev.cumulative_scanned ?? prev.cumulative_scanned,
                  total_space: ev.total_space ?? prev.total_space,
                  has_ipv6_space: ev.has_ipv6_space ?? prev.has_ipv6_space,
                },
          );
          break;
        case "result_batch":
          setResults((prev) => mergeResults(prev, ev.results, maxKeptRef.current));
          break;
        case "results_replaced":
          setResults(ev.results);
          break;
        case "warning":
          setWarnings((prev) => [ev.message, ...prev.slice(0, 4)]);
          break;
        case "finished":
          setPhase("completed");
          setProgress((prev) => ({ ...prev, passed: ev.total_passed, elapsed_ms: ev.elapsed_ms }));
          break;
        case "failed":
          setPhase("failed");
          setWarnings((prev) => [ev.error, ...prev.slice(0, 4)]);
          break;
      }
    })
      .then((fn) => {
        if (active) unlisten = fn;
        else fn();
      })
      .catch(() => {});

    return () => {
      active = false;
      unlisten?.();
    };
  }, []);

  const handleStart = async () => {
    setWarnings([]);
    setShowAllLogs(false);
    setResults([]);
    setProgress(INITIAL_PROGRESS);
    setPhase("generating_targets");
    try {
      activeScanIdRef.current = await startScan(settings);
    } catch (err: unknown) {
      setPhase("failed");
      setWarnings([String(err)]);
    }
  };

  const handleStop = async () => {
    try {
      await cancelScan(CLOUDFLARE_PLUGIN_ID);
    } catch (err: unknown) {
      setWarnings((prev) => [String(err), ...prev]);
    }
  };

  const handleDownloadCore = async () => {
    setDownloadingCore(true);
    try {
      const info = await downloadXrayCore();
      setCoreInfo(info);
      setSettings((prev) => ({
        ...prev,
        core: { ...prev.core, binary_path: info.binary_path, expected_sha256: info.sha256 },
      }));
    } catch (err: unknown) {
      setWarnings((prev) => [String(err), ...prev.slice(0, 4)]);
    } finally {
      setDownloadingCore(false);
    }
  };

  const pct =
    progress.total_candidates > 0
      ? Math.min(100, Math.round((progress.processed / progress.total_candidates) * 100))
      : 0;

  const phaseColor =
    phase === "failed"
      ? "var(--danger)"
      : phase === "completed"
        ? "var(--success)"
        : running
          ? "var(--accent)"
          : "var(--text-muted)";

  return (
    <div className="flex h-full flex-col overflow-hidden" style={{ background: "var(--bg-app)" }}>
      <header
        className="flex h-14 shrink-0 items-center justify-between gap-4 border-b px-5"
        style={{ background: "var(--bg-panel)", borderColor: "var(--border-subtle)" }}
      >
        <div className="flex items-center gap-3">
          <div
            className="flex h-8 w-8 items-center justify-center rounded-lg"
            style={{ background: "var(--accent)", color: "#fff" }}
          >
            <Activity className="h-4 w-4" />
          </div>
          <div className="flex flex-col leading-tight">
            <span className="text-sm font-semibold tracking-tight">{t(lang, "appName")}</span>
            <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
              {t(lang, "tagline")}
            </span>
          </div>
          {section === "edge" && (
            <span
              className="ms-2 inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-medium"
              style={{ background: "var(--bg-elevated)", color: phaseColor }}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${running ? "animate-pulse" : ""}`}
                style={{ background: phaseColor }}
              />
              {phaseLabel(lang, phase)}
            </span>
          )}
        </div>

        <div className="flex items-center gap-2">
          {updateInfo?.has_update && (
            <button
              type="button"
              onClick={() => setSection("settings")}
              title={`Update available: v${updateInfo.latest_version}`}
              className="inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-[11px] font-medium cursor-pointer transition hover:opacity-90"
              style={{ background: "var(--success-soft)", color: "var(--success)" }}
            >
              <ArrowUpCircle className="h-3.5 w-3.5" />
              <span className="font-mono-num">v{updateInfo.latest_version}</span>
            </button>
          )}
          <button
            type="button"
            onClick={() => setLang((cur) => (cur === "en" ? "fa" : "en"))}
            className="inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium cursor-pointer"
            style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)" }}
            title="Switch Language"
          >
            <Languages className="h-3.5 w-3.5" />
            <span>{lang === "en" ? "FA" : "EN"}</span>
          </button>
          <button
            type="button"
            onClick={() => setTheme((cur) => (APP_THEMES.find((t) => t.id === cur)?.isLight ? "dark" : "light"))}
            className="rounded-lg p-2 cursor-pointer"
            style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)" }}
            title="Toggle Theme"
          >
            {APP_THEMES.find((t) => t.id === theme)?.isLight ? <Moon className="h-3.5 w-3.5" /> : <Sun className="h-3.5 w-3.5" />}
          </button>
          {section === "edge" && (
            <>
              <button
                type="button"
                disabled={results.length === 0}
                onClick={() => setExportOpen(true)}
                className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer disabled:opacity-40"
                style={{ background: "var(--bg-elevated)", color: "var(--text-primary)" }}
              >
                <Download className="h-3.5 w-3.5" />
                <span>{t(lang, "exportResults")}</span>
              </button>
              {running ? (
                <button
                  type="button"
                  onClick={handleStop}
                  className="inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-medium text-white cursor-pointer"
                  style={{ background: "var(--danger)" }}
                >
                  <Square className="h-3.5 w-3.5" />
                  <span>{t(lang, "stopScan")}</span>
                </button>
              ) : (
                <button
                  type="button"
                  onClick={handleStart}
                  className="inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-medium text-white cursor-pointer transition hover:opacity-95"
                  style={{ background: "var(--accent)" }}
                >
                  <Play className="h-3.5 w-3.5" />
                  <span>{t(lang, "startScan")}</span>
                </button>
              )}
            </>
          )}
        </div>
      </header>

      <div className="flex min-h-0 flex-1 overflow-hidden">
        <AppRail lang={lang} active={section} plugins={plugins} onSelect={setSection} />

        {section === "edge" && (
          <>
            <SettingsPanel
              lang={lang}
              settings={settings}
              disabled={running}
              coreInfo={coreInfo}
              downloadingCore={downloadingCore}
              onChange={setSettings}
              onReset={handleResetSettings}
              onDownloadCore={handleDownloadCore}
            />

            <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <div
            className="grid grid-cols-5 gap-3 border-b px-5 py-3"
            style={{ borderColor: "var(--border-subtle)" }}
          >
            {[
              [t(lang, "statProcessed"), `${progress.processed}/${progress.total_candidates}`],
              [t(lang, "statPassed"), String(progress.passed)],
              [t(lang, "statRejected"), String(progress.rejected)],
              [t(lang, "statConcurrency"), String(progress.current_concurrency)],
              [t(lang, "statElapsed"), `${(progress.elapsed_ms / 1000).toFixed(1)}s`],
            ].map(([label, val]) => (
              <div
                key={label}
                className="flex flex-col gap-0.5 rounded-xl px-3.5 py-2.5"
                style={{ background: "var(--bg-panel)", border: "1px solid var(--border-subtle)" }}
              >
                <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                  {label}
                </span>
                <span className="font-mono-num text-sm font-semibold">{val}</span>
              </div>
            ))}
          </div>

          <div className="h-0.5 w-full overflow-hidden" style={{ background: "var(--bg-elevated)" }}>
            <div
              className="h-full transition-all duration-150"
              style={{ width: `${pct}%`, background: phaseColor }}
            />
          </div>

          {(() => {
            const coreQueued = progress.core_queued ?? 0;
            const coreInFlight = progress.core_in_flight ?? 0;
            const coreChecked = progress.core_checked ?? 0;
            const coreOk = progress.core_ok ?? 0;
            const coreFailed = progress.core_failed ?? 0;
            const coreTotal = coreChecked + coreInFlight + coreQueued;
            if (settings.mode !== "real_core" && coreTotal === 0) return null;
            if (coreTotal === 0 && !running) return null;
            const roundNum = progress.round ?? 0;
            const totalScanned = progress.cumulative_scanned ?? 0;
            const totalSpace = progress.total_space ?? 0;
            const showRound = settings.continuous_scan && (running || roundNum > 0);
            const remainingLabel =
              totalSpace > 0
                ? `${Math.max(0, totalSpace - totalScanned).toLocaleString()} left${progress.has_ipv6_space ? " + v6" : ""}`
                : progress.has_ipv6_space
                  ? "∞ (IPv6)"
                  : "";
            const corePct = coreTotal > 0 ? Math.min(100, Math.round((coreChecked / coreTotal) * 100)) : 0;

            return (
              <div
                className="flex items-center justify-between gap-3 border-b px-5 py-1.5 text-[11px]"
                style={{ background: "var(--bg-panel)", borderColor: "var(--border-subtle)" }}
              >
                <div className="flex flex-wrap items-center gap-3 font-mono-num">
                  <span className="font-sans font-semibold" style={{ color: "var(--text-secondary)" }}>
                    {lang === "fa" ? "هسته Xray" : "Xray Pool"}
                  </span>
                  <span style={{ color: "var(--success)" }}>{coreOk} OK</span>
                  <span style={{ color: "var(--danger)" }}>{coreFailed} Fail</span>
                  <span className="inline-flex items-center gap-1" style={{ color: "var(--accent)" }}>
                    {coreInFlight > 0 && (
                      <span
                        className="h-1.5 w-1.5 rounded-full animate-pulse"
                        style={{ background: "var(--accent)" }}
                      />
                    )}
                    {coreInFlight} {lang === "fa" ? "در حال تست" : "testing"}
                  </span>
                  <span style={{ color: "var(--text-muted)" }}>
                    {coreQueued} {lang === "fa" ? "در صف" : "queued"}
                  </span>
                  {showRound && (
                    <span
                      className="rounded px-1.5 py-0.5 text-[10px]"
                      style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)" }}
                    >
                      R#{roundNum || 1} · {totalScanned.toLocaleString()} {lang === "fa" ? "اسکن‌شده" : "scanned"}
                      {remainingLabel ? ` · ${remainingLabel}` : ""}
                    </span>
                  )}
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <div
                    className="h-1.5 w-28 overflow-hidden rounded-full"
                    style={{ background: "var(--bg-elevated)" }}
                  >
                    <div
                      className="h-full rounded-full transition-all duration-150"
                      style={{ width: `${corePct}%`, background: "var(--success)" }}
                    />
                  </div>
                  <span className="font-mono-num w-14 text-end" style={{ color: "var(--text-muted)" }}>
                    {coreChecked}/{coreTotal}
                  </span>
                </div>
              </div>
            );
          })()}

          {warnings.length > 0 && (() => {
            const latest = warnings[0] ?? "";
            const lower = latest.toLowerCase();
            const isSuccess =
              lower.startsWith("real-core verification:") && !/:\s*0\//.test(lower);
            const isInfo =
              isSuccess ||
              lower.startsWith("auto-selected") ||
              lower.startsWith("expanded ") ||
              lower.startsWith("stopped early") || lower.startsWith("continuous round");
            const isError =
              lower.includes("error") && !isSuccess ||
              lower.includes("exited early") ||
              lower.includes("failed:");
            const fg = isSuccess
              ? "var(--success)"
              : isError
                ? "var(--danger)"
                : isInfo
                  ? "var(--text-secondary)"
                  : "var(--warning)";
            const bg = isSuccess
              ? "var(--success-soft)"
              : isError
                ? "var(--danger-soft)"
                : isInfo
                  ? "var(--bg-elevated)"
                  : "var(--warning-soft)";
            const StatusIcon = isSuccess
              ? CheckCircle2
              : isError
                ? AlertTriangle
                : isInfo
                  ? Info
                  : AlertTriangle;

            return (
              <div
                className="flex flex-col border-b text-[11px]"
                style={{ background: bg, borderColor: "var(--border-subtle)", color: fg }}
              >
                <div className="flex items-center justify-between gap-2 px-5 py-1.5">
                  <div className="flex min-w-0 items-center gap-2">
                    <StatusIcon className="h-3.5 w-3.5 shrink-0" />
                    <span
                      className={`font-mono-num ${showAllLogs ? "whitespace-pre-wrap break-all" : "truncate"}`}
                      title={latest}
                    >
                      {latest}
                    </span>
                  </div>
                  <div className="flex shrink-0 items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => setShowAllLogs((v) => !v)}
                      className="rounded px-1.5 py-0.5 text-[10px] font-medium cursor-pointer"
                      style={{ background: "rgba(255,255,255,0.08)" }}
                    >
                      {showAllLogs ? "−" : warnings.length > 1 ? `+${warnings.length - 1}` : "⋯"}
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setWarnings([]);
                        setShowAllLogs(false);
                      }}
                      className="rounded p-0.5 cursor-pointer opacity-75 hover:opacity-100"
                    >
                      <X className="h-3 w-3" />
                    </button>
                  </div>
                </div>
                {showAllLogs && warnings.length > 1 && (
                  <div
                    className="flex flex-col gap-0.5 border-t px-5 py-1.5 font-mono-num opacity-85"
                    style={{ borderColor: "var(--border-subtle)", color: "var(--text-secondary)" }}
                  >
                    {warnings.slice(1).map((w, i) => (
                      <span key={i} className="truncate" title={w}>
                        {w}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            );
          })()}

              <ResultsTable lang={lang} phase={phase} results={results} />
            </main>
          </>
        )}

        {section === "cores" && (
          <CoreManagerView
            lang={lang}
            settings={settings}
            coreInfo={coreInfo}
            downloadingCore={downloadingCore}
            onChange={setSettings}
            onDownloadCore={handleDownloadCore}
          />
        )}

        {section === "history" && (
          <HistoryView
            lang={lang}
            pluginId={CLOUDFLARE_PLUGIN_ID}
            pluginOptions={
              plugins.length > 0
                ? plugins.map((p) => ({
                    id: p.manifest.id,
                    label: p.manifest.name[lang] || p.manifest.name.en,
                  }))
                : [
                    { id: CLOUDFLARE_PLUGIN_ID, label: "Edge / CDN" },
                    { id: WARP_PLUGIN_ID, label: "WARP / MASQUE" },
                  ]
            }
            onLoadResults={(loaded, pid) => {
              if (pid === CLOUDFLARE_PLUGIN_ID) {
                setResults(loaded);
                setPhase("completed");
                setSection("edge");
              }
            }}
          />
        )}

        {section === "ranges" && (
          <RangesManagerView
            lang={lang}
            extraTargets={plugins
              .filter(
                (p) =>
                  p.manifest.id !== CLOUDFLARE_PLUGIN_ID &&
                  p.manifest.id !== WARP_PLUGIN_ID &&
                  p.manifest.id !== DNS_PLUGIN_ID,
              )
              .map((p) => ({
                id: `plugin:${p.manifest.id}`,
                label: p.manifest.name[lang] || p.manifest.name.en,
              }))}
            onUseDataset={(ds, target) => {
              if (target === "warp") {
                const current = loadPluginSettings(WARP_PLUGIN_ID, DEFAULT_WARP_SETTINGS);
                const nextProto =
                  ds.id === "masque"
                    ? "masque_h3"
                    : ds.id === "warp"
                      ? "amnezia_wg"
                      : current.protocol;
                savePluginSettings(WARP_PLUGIN_ID, {
                  ...current,
                  protocol: nextProto,
                  custom_cidrs: ds.cidrs,
                });
                setWarpReloadToken((n) => n + 1);
                setSection("warp");
                return;
              }
              if (target === "dns") {
                const current = loadPluginSettings(DNS_PLUGIN_ID, DEFAULT_DNS_SETTINGS);
                savePluginSettings(DNS_PLUGIN_ID, {
                  ...current,
                  custom_targets: ds.cidrs.join("\n"),
                });
                setDnsReloadToken((n) => n + 1);
                setSection("dns");
                return;
              }
              if (target.startsWith("plugin:")) {
                const pid = target.slice("plugin:".length);
                const existing = loadPluginSettings<Record<string, unknown>>(pid, {});
                savePluginSettings(pid, { ...existing, custom_cidrs: ds.cidrs });
                setSection(target);
                return;
              }
              const matched = CDN_PROFILES.find((p) => p.id === ds.id);
              if (matched) {
                saveActiveCdn(matched.id);
                setSettings((prev) => applyCdnProfile(prev, matched, ds.cidrs));
              } else {
                setSettings((prev) => ({ ...prev, custom_cidrs: ds.cidrs }));
              }
              setSection("edge");
            }}
          />
        )}

        {/* Keep WarpView mounted so active scans and Stop button survive tab switches. */}
        <div className={section === "warp" ? "flex min-h-0 flex-1 overflow-hidden" : "hidden"}>
          <WarpView lang={lang} reloadToken={warpReloadToken} />
        </div>
        <div className={section === "dns" ? "flex min-h-0 flex-1 overflow-hidden" : "hidden"}>
          <DnsView lang={lang} reloadToken={dnsReloadToken} />
        </div>

        {section.startsWith("plugin:") && (() => {
          const id = section.slice("plugin:".length);
          const plugin = plugins.find((p) => p.manifest.id === id);
          return plugin ? <PluginView lang={lang} plugin={plugin} /> : null;
        })()}

        {section === "settings" && (
          <main className="pf-scroll flex flex-1 flex-col gap-5 overflow-y-auto p-6">
            <div className="flex flex-col gap-1">
              <h1 className="text-base font-semibold">{t(lang, "settingsTitle")}</h1>
              <p className="text-xs" style={{ color: "var(--text-secondary)" }}>
                {t(lang, "settingsDesc")}
              </p>
            </div>
            <div className="grid w-full max-w-5xl grid-cols-1 gap-4 lg:grid-cols-2">
              <section
                className="flex flex-col gap-3 rounded-2xl p-4"
                style={{ background: "var(--bg-panel)", border: "1px solid var(--border-subtle)" }}
              >
                <span className="text-xs font-semibold">{t(lang, "languageLabel")}</span>
                <div className="flex gap-1.5">
                  {(["en", "fa"] as Lang[]).map((code) => (
                    <button
                      key={code}
                      type="button"
                      onClick={() => setLang(code)}
                      className="flex-1 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer"
                      style={{
                        background: lang === code ? "var(--accent)" : "var(--bg-elevated)",
                        color: lang === code ? "#fff" : "var(--text-secondary)",
                      }}
                    >
                      {code === "en" ? "English (LTR)" : "فارسی (RTL)"}
                    </button>
                  ))}
                </div>
              </section>
              <section
                className="flex flex-col gap-3 rounded-2xl p-4"
                style={{ background: "var(--bg-panel)", border: "1px solid var(--border-subtle)" }}
              >
                <span className="text-xs font-semibold">{t(lang, "themeLabel")}</span>
                <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                  {APP_THEMES.map((item) => {
                    const active = theme === item.id;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        onClick={() => setTheme(item.id)}
                        className="flex items-center gap-2 rounded-xl px-3 py-2 text-xs font-medium cursor-pointer transition"
                        style={{
                          background: active ? "var(--accent-soft)" : "var(--bg-elevated)",
                          color: active ? "var(--text-primary)" : "var(--text-secondary)",
                          border: `1px solid ${active ? "var(--accent)" : "var(--border-subtle)"}`,
                        }}
                      >
                        <span
                          className="h-3 w-3 shrink-0 rounded-full"
                          style={{ background: item.swatch }}
                        />
                        <span className="truncate">{item.label}</span>
                      </button>
                    );
                  })}
                </div>
              </section>

              <section
                className="flex flex-col gap-3 rounded-2xl p-4"
                style={{ background: "var(--bg-panel)", border: "1px solid var(--border-subtle)" }}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-semibold">
                    {lang === "fa" ? "بروزرسانی برنامه" : "Application Updates"}
                  </span>
                  <button
                    type="button"
                    disabled={checkingUpdate}
                    onClick={async () => {
                      setCheckingUpdate(true);
                      setUpdateStatus(null);
                      try {
                        const info = await checkAppUpdate(includePrereleases);
                        setUpdateInfo(info);
                        setUpdateStatus(
                          info.has_update
                            ? lang === "fa"
                              ? `نسخه جدید v${info.latest_version} در دسترس است.`
                              : `New version v${info.latest_version} is available.`
                            : lang === "fa"
                              ? "شما آخرین نسخه را دارید."
                              : "You are on the latest version.",
                        );
                      } catch (err: unknown) {
                        setUpdateStatus(String(err));
                      } finally {
                        setCheckingUpdate(false);
                      }
                    }}
                    className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer disabled:opacity-60"
                    style={{ background: "var(--bg-elevated)", color: "var(--text-primary)" }}
                  >
                    <RefreshCw className={`h-3.5 w-3.5 ${checkingUpdate ? "animate-spin" : ""}`} />
                    <span>{lang === "fa" ? "بررسی آپدیت" : "Check for Updates"}</span>
                  </button>
                </div>

                <label className="flex items-center justify-between gap-2 text-xs cursor-pointer">
                  <span style={{ color: "var(--text-secondary)" }}>
                    {lang === "fa"
                      ? "بررسی خودکار آپدیت هنگام شروع برنامه"
                      : "Automatically check for updates on startup"}
                  </span>
                  <input
                    type="checkbox"
                    checked={autoCheckUpdates}
                    onChange={(e) => setAutoCheckUpdates(e.target.checked)}
                    className="h-3.5 w-3.5 accent-[var(--accent)]"
                  />
                </label>

                <label className="flex items-center justify-between gap-2 text-xs cursor-pointer">
                  <span style={{ color: "var(--text-secondary)" }}>
                    {lang === "fa"
                      ? "دریافت نسخه‌های آزمایشی (Pre-release / RC)"
                      : "Include pre-release updates (alpha / beta / rc)"}
                  </span>
                  <input
                    type="checkbox"
                    checked={includePrereleases}
                    onChange={(e) => setIncludePrereleases(e.target.checked)}
                    className="h-3.5 w-3.5 accent-[var(--accent)]"
                  />
                </label>

                {updateStatus && (
                  <p className="font-mono-num text-[11px]" style={{ color: "var(--text-muted)" }}>
                    {updateStatus}
                  </p>
                )}

                {updateInfo?.has_update && (
                  <div
                    className="flex flex-col gap-2 rounded-xl p-3"
                    style={{ background: "var(--success-soft)", color: "var(--text-primary)" }}
                  >
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-semibold" style={{ color: "var(--success)" }}>
                        ProbeForge v{updateInfo.latest_version}
                      </span>
                      {updateInfo.is_prerelease && (
                        <span
                          className="rounded-full px-2 py-0.5 text-[10px] font-medium"
                          style={{ background: "var(--warning-soft)", color: "var(--warning)" }}
                        >
                          Pre-release
                        </span>
                      )}
                    </div>
                    {updateInfo.notes && (
                      <pre className="pf-scroll max-h-28 overflow-auto whitespace-pre-wrap font-mono-num text-[11px] opacity-90">
                        {updateInfo.notes}
                      </pre>
                    )}
                    <div className="flex flex-wrap gap-2">
                      {updateInfo.download_url && updateInfo.asset_name && (
                        <button
                          type="button"
                          disabled={downloadingUpdate}
                          onClick={async () => {
                            if (!updateInfo.download_url || !updateInfo.asset_name) return;
                            setDownloadingUpdate(true);
                            try {
                              const saved = await downloadAppUpdate(
                                updateInfo.download_url,
                                updateInfo.asset_name,
                                updateInfo.sha256,
                              );
                              setUpdateStatus(`Downloaded: ${saved}`);
                            } catch (err: unknown) {
                              setUpdateStatus(String(err));
                            } finally {
                              setDownloadingUpdate(false);
                            }
                          }}
                          className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium text-white cursor-pointer disabled:opacity-60"
                          style={{ background: "var(--success)" }}
                        >
                          <Download className="h-3.5 w-3.5" />
                          <span>
                            {downloadingUpdate
                              ? lang === "fa"
                                ? "در حال دانلود..."
                                : "Downloading..."
                              : lang === "fa"
                                ? "دانلود و نصب"
                                : "Download & Install"}
                          </span>
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => void openExternalUrl(updateInfo.release_url)}
                        className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer"
                        style={{ background: "var(--bg-panel)", color: "var(--text-primary)" }}
                      >
                        <ExternalLink className="h-3.5 w-3.5" />
                        <span>{lang === "fa" ? "صفحه Release" : "Release Page"}</span>
                      </button>
                    </div>
                  </div>
                )}
              </section>

              <section
                className="flex flex-col gap-3 rounded-2xl p-4"
                style={{ background: "var(--bg-panel)", border: "1px solid var(--border-subtle)" }}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold">
                    {lang === "fa" ? "درباره برنامه" : "About ProbeForge"}
                  </span>
                  <span
                    className="font-mono-num rounded-full px-2.5 py-0.5 text-[11px] font-medium"
                    style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                  >
                    v{appVersion}
                  </span>
                </div>
                <p className="text-xs leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                  {lang === "fa"
                    ? "پلتفرم ماژولار اسکن دقیق شبکه و آی‌پی تمیز (IPv4/IPv6) ساخته‌شده با Rust، Tauri v2 و React."
                    : "Modular precision network & edge IP scanner (IPv4/IPv6) built with Rust, Tauri v2, and React."}
                </p>
                <div className="flex flex-wrap gap-2 text-[11px]" style={{ color: "var(--text-muted)" }}>
                  <span className="rounded-md px-2 py-0.5" style={{ background: "var(--bg-elevated)" }}>
                    License: GPL-3.0-or-later
                  </span>
                  <span className="rounded-md px-2 py-0.5" style={{ background: "var(--bg-elevated)" }}>
                    Author: NetForgeDev
                  </span>
                </div>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => void openExternalUrl("https://github.com/NetForgeDev/ProbeForge")}
                    className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer"
                    style={{ background: "var(--bg-elevated)", color: "var(--text-primary)" }}
                  >
                    <ExternalLink className="h-3.5 w-3.5" />
                    <span>ProbeForge on GitHub</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => void openExternalUrl("https://github.com/NetForgeDev")}
                    className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer"
                    style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)" }}
                  >
                    <ExternalLink className="h-3.5 w-3.5" />
                    <span>github.com/NetForgeDev</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => void openExternalUrl("https://github.com/patterniha/Xray-core")}
                    className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer"
                    style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)" }}
                  >
                    <ExternalLink className="h-3.5 w-3.5" />
                    <span>patterniha/Xray-core</span>
                  </button>
                </div>
              </section>
            </div>
          </main>
        )}
      </div>

      <ExportModal
        lang={lang}
        open={exportOpen}
        results={results}
        uriTemplate={settings.core.test_uri}
        onClose={() => setExportOpen(false)}
      />
    </div>
  );
}