import {
  Check,
  Copy,
  Download,
  Globe,
  KeyRound,
  Loader2,
  Play,
  RotateCcw,
  Shield,
  SlidersHorizontal,
  Sparkles,
  Square,
  X,
  Zap,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { cancelScan, exportPluginResults, onScanEvent, runPlugin } from "../api";
import { useCopy } from "../hooks/useCopy";
import { phaseLabel, t } from "../i18n";
import { loadPluginSettings, resetPluginSettings, savePluginSettings } from "../pluginStorage";
import type { Lang, ScanEvent, ScanPhase, ScanProgress, ScanResult } from "../types";
import {
  DEFAULT_WARP_SETTINGS,
  WARP_PLUGIN_ID,
  warpDefaultSettings,
  warpGenerateAwg,
  warpGenerateKeypair,
  warpRegisterAccount,
  warpRegisterMasque,
  warpTestEndpoint,
  warpImportConfig,
  warpAutotune,
  type AutoTuneReport,
  type AutoTuneResult,
  type AmneziaVersion,
  type NoisePreset,
  type WarpIpVersion,
  type WarpProtocol,
  type WarpScanPreset,
  type WarpSettings,
} from "../warpApi";

interface WarpViewProps {
  lang: Lang;
  reloadToken?: number;
}

type SideTab = "scan" | "account" | "amnezia" | "targets";
type SortKey = "score" | "rtt" | "jitter";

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
  { id: "wg_conf", label: "WG .conf", ext: "conf" },
  { id: "awg_conf", label: "AWG .conf", ext: "conf" },
  { id: "xray_json", label: "Xray JSON", ext: "json" },
  { id: "singbox_json", label: "sing-box", ext: "json" },
  { id: "usque_json", label: "usque", ext: "json" },
  { id: "mihomo_yaml", label: "Mihomo YAML", ext: "yaml" },
  { id: "txt", label: "TXT", ext: "txt" },
  { id: "csv", label: "CSV", ext: "csv" },
];

function parseList(raw: string): string[] {
  return raw
    .split(/[\n,]/)
    .map((v) => v.trim())
    .filter(Boolean);
}

function parsePorts(raw: string): number[] {
  return raw
    .split(/[\n,]/)
    .map((v) => Number.parseInt(v.trim(), 10))
    .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535);
}

function loadSavedWarpSettings(): WarpSettings {
  return loadPluginSettings(WARP_PLUGIN_ID, DEFAULT_WARP_SETTINGS, (defs, saved) => {
    const account = { ...defs.account, ...(saved.account ?? {}) };
    account.private_key = account.private_key.trim().replace(/ /g, "+");
    account.server_public_key = account.server_public_key.trim().replace(/ /g, "+");
    return {
      ...defs,
      ...saved,
      amnezia: { ...defs.amnezia, ...(saved.amnezia ?? {}) },
      account,
    };
  });
}

export function WarpView({ lang, reloadToken = 0 }: WarpViewProps) {
  const isFa = lang === "fa";
  const [tab, setTab] = useState<SideTab>("scan");
  const [settings, setSettings] = useState<WarpSettings>(loadSavedWarpSettings);
  const [phase, setPhase] = useState<ScanPhase>("idle");
  const [progress, setProgress] = useState<ScanProgress>(INITIAL_PROGRESS);
  const [results, setResults] = useState<ScanResult[]>([]);
  const [notices, setNotices] = useState<string[]>([]);
  const [showAllNotices, setShowAllNotices] = useState(false);
  const notice = notices[0] ?? null;
  const setNotice = (msg: string | null) => {
    if (msg === null) {
      setNotices([]);
      setShowAllNotices(false);
    } else {
      setNotices((prev) => [msg, ...prev.slice(0, 4)]);
    }
  };
  const [customPortsText, setCustomPortsText] = useState(() => settings.custom_ports.join(", "));
  const [customCidrsText, setCustomCidrsText] = useState(() => settings.custom_cidrs.join("\n"));
  const [masqueSniPoolText, setMasqueSniPoolText] = useState(() =>
    settings.masque_sni_candidates.join("\n"),
  );
  const [registering, setRegistering] = useState(false);
  const [registeringMasque, setRegisteringMasque] = useState(false);
  const [testEndpoint, setTestEndpoint] = useState("162.159.192.1:2408");
  const [testingEndpoint, setTestingEndpoint] = useState(false);
  const [testDiag, setTestDiag] = useState<string | null>(null);
  const [showImportBox, setShowImportBox] = useState(false);
  const [importDraft, setImportDraft] = useState("");
  const [autoTuning, setAutoTuning] = useState(false);
  const [tuneTargetOnly, setTuneTargetOnly] = useState(false);
  const [tuneReport, setTuneReport] = useState<AutoTuneReport | null>(null);
  const [generatingAwg, setGeneratingAwg] = useState(false);
  const [sortKey, setSortKey] = useState<SortKey>("score");
  const [protoFilter, setProtoFilter] = useState<string>("");
  const [exportModal, setExportModal] = useState<{
    title: string;
    formatId: string;
    rows: ScanResult[];
    text: string;
  } | null>(null);
  const activeScanIdRef = useRef<number | null>(null);
  const { copiedKey, copy } = useCopy(1300);

  const running = ACTIVE_PHASES.has(phase);

  useEffect(() => {
    savePluginSettings(WARP_PLUGIN_ID, settings);
  }, [settings]);

  useEffect(() => {
    if (reloadToken > 0) {
      setSettings(loadSavedWarpSettings());
    }
  }, [reloadToken]);

  useEffect(() => {
    setCustomPortsText(settings.custom_ports.join(", "));
  }, [settings.custom_ports]);

  useEffect(() => {
    setCustomCidrsText(settings.custom_cidrs.join("\n"));
  }, [settings.custom_cidrs]);

  useEffect(() => {
    setMasqueSniPoolText(settings.masque_sni_candidates.join("\n"));
  }, [settings.masque_sni_candidates]);

  useEffect(() => {
    if (!tuneReport && !exportModal) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setTuneReport(null);
        setExportModal(null);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [exportModal, tuneReport]);

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    let mounted = true;
    onScanEvent((ev: ScanEvent) => {
      if (!mounted || ev.plugin_id !== WARP_PLUGIN_ID) return;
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
      if (ev.type === "results_replaced") setResults(ev.results);
      if (ev.type === "result_batch") {
        setResults((prev) => {
          const map = new Map<string, ScanResult>();
          for (const r of prev) {
            const p = r.metrics.edge?.extra?.proto ?? "";
            map.set(`${p}:${r.candidate.ip}:${r.candidate.port}`, r);
          }
          for (const r of ev.results) {
            const p = r.metrics.edge?.extra?.proto ?? "";
            map.set(`${p}:${r.candidate.ip}:${r.candidate.port}`, r);
          }
          return [...map.values()];
        });
      }
      if (ev.type === "warning") setNotice(ev.message);
      if (ev.type === "finished") {
        setPhase("completed");
        setProgress((prev) => ({ ...prev, passed: ev.total_passed, elapsed_ms: ev.elapsed_ms }));
      }
      if (ev.type === "failed") {
        setPhase("failed");
        setNotice(ev.error);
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

  const update = (patch: Partial<WarpSettings>) => setSettings((s) => ({ ...s, ...patch }));
  const updateAmnezia = (patch: Partial<WarpSettings["amnezia"]>) =>
    setSettings((s) => ({ ...s, amnezia: { ...s.amnezia, ...patch } }));
  const updateAccount = (patch: Partial<WarpSettings["account"]>) =>
    setSettings((s) => ({ ...s, account: { ...s.account, ...patch } }));

  const filtered = useMemo(() => {
    const base = protoFilter
      ? results.filter((r) => (r.metrics.edge?.extra?.proto ?? "") === protoFilter)
      : results;
    return [...base].sort((a, b) => {
      if (sortKey === "rtt") {
        return (a.metrics.http_p50_ms ?? 99999) - (b.metrics.http_p50_ms ?? 99999);
      }
      if (sortKey === "jitter") {
        return (a.metrics.jitter_ms ?? 99999) - (b.metrics.jitter_ms ?? 99999);
      }
      return b.score - a.score;
    });
  }, [protoFilter, results, sortKey]);

  const handleStart = async () => {
    setResults([]);
    setNotice(null);
    setProgress(INITIAL_PROGRESS);
    setPhase("generating_targets");
    try {
      activeScanIdRef.current = await runPlugin(
        WARP_PLUGIN_ID,
        settings as unknown as Record<string, unknown>,
      );
    } catch (err: unknown) {
      setPhase("failed");
      setNotice(String(err));
    }
  };

  const handleReset = () => {
    resetPluginSettings(WARP_PLUGIN_ID);
    warpDefaultSettings()
      .then((defs) => setSettings(defs))
      .catch(() => setSettings(DEFAULT_WARP_SETTINGS));
  };

  const applyImportedText = async (raw: string) => {
    try {
      const res = await warpImportConfig(raw, settings);
      setSettings(res.settings);
      if (res.endpoint) {
        setTestEndpoint(res.endpoint);
      }
      setShowImportBox(false);
      setImportDraft("");
      setNotice(
        isFa
          ? `کانفیگ (${res.detected_format}) با موفقیت وارد شد${res.endpoint ? ` · ${res.endpoint}` : ""}.`
          : `Imported ${res.detected_format}${res.endpoint ? ` · ${res.endpoint}` : ""}.`,
      );
    } catch (err: unknown) {
      setNotice(String(err));
    }
  };

  const handleImportFromClipboard = async () => {
    try {
      const raw = (await navigator.clipboard.readText()).trim();
      if (!raw) {
        setShowImportBox(true);
        return;
      }
      await applyImportedText(raw);
    } catch {
      setShowImportBox(true);
    }
  };

  const handleRegister = async () => {
    setRegistering(true);
    setNotice(null);
    try {
      const account = await warpRegisterAccount(settings.account.license_key);
      updateAccount(account);
      setNotice(
        isFa
          ? `اکانت WARP با موفقیت ثبت شد (Reserved: ${account.reserved}).`
          : `WARP account registered (Reserved: ${account.reserved}).`,
      );
    } catch (err: unknown) {
      setNotice(String(err));
    } finally {
      setRegistering(false);
    }
  };

  const handleGenKeypair = async () => {
    try {
      const kp = await warpGenerateKeypair();
      updateAccount({ private_key: kp.private_key, public_key: kp.public_key });
      setNotice(isFa ? "جفت کلید X25519 جدید تولید شد." : "Generated fresh X25519 keypair.");
    } catch (err: unknown) {
      setNotice(String(err));
    }
  };

  const handleRegisterMasque = async () => {
    setRegisteringMasque(true);
    setNotice(null);
    try {
      const cfg = await warpRegisterMasque(settings.account.license_key);
      update({ usque_config_json: JSON.stringify(cfg, null, 2) });
      setNotice(
        isFa
          ? "اکانت MASQUE (secp256r1) ثبت و داخل usque config.json ذخیره شد."
          : "MASQUE (secp256r1) account enrolled and saved into usque config.json.",
      );
    } catch (err: unknown) {
      setNotice(String(err));
    } finally {
      setRegisteringMasque(false);
    }
  };

  const handleAutoTune = async () => {
    setAutoTuning(true);
    setNotice(null);
    try {
      const report = await warpAutotune(tuneTargetOnly ? testEndpoint : null, settings);
      setTuneReport(report);
      setNotice(report.note);
    } catch (err: unknown) {
      setNotice(String(err));
    } finally {
      setAutoTuning(false);
    }
  };

  const applyTunedRow = (row: AutoTuneResult) => {
    updateAmnezia(row.amnezia);
    update({
      protocol: row.preset === "off" ? "wire_guard" : "amnezia_wg",
      custom_ports: tuneTargetOnly ? settings.custom_ports : [row.port],
    });
    setNotice(
      isFa
        ? `تنظیم برنده اعمال شد: ${row.preset_label} (پورت ${row.port})`
        : `Applied tuned profile: ${row.preset_label} (port ${row.port})`,
    );
    setTuneReport(null);
  };

  const handleTestEndpoint = async () => {

    setTestingEndpoint(true);
    setTestDiag(null);
    try {
      const diag = await warpTestEndpoint(testEndpoint, settings);
      const prefix = diag.authentic_wg
        ? `OK · ${diag.endpoint} · ${diag.rtt_ms?.toFixed(1) ?? "?"} ms`
        : diag.non_wg_len !== null
          ? `Non-WG · len=${diag.non_wg_len} type=${diag.non_wg_type ?? "?"}`
          : `FAIL · ${diag.error ?? "no reply"}`;
      setTestDiag(diag.summary ? `${prefix}\n${diag.summary}` : prefix);
    } catch (err: unknown) {
      setTestDiag(`ERR · ${String(err)}`);
    } finally {
      setTestingEndpoint(false);
    }
  };

  const handleGenAwg = async (
    version = settings.amnezia.version,
    preset = settings.amnezia.noise_preset,
    coverDomain = settings.amnezia.cover_domain,
  ) => {
    setGeneratingAwg(true);
    try {
      const cfg = await warpGenerateAwg(version, preset, coverDomain);
      updateAmnezia(cfg);
      setNotice(
        isFa
          ? `پارامترهای AmneziaWG (${preset}) تولید شدند.`
          : `Generated AmneziaWG parameters (${preset}).`,
      );
    } catch (err: unknown) {
      setNotice(String(err));
    } finally {
      setGeneratingAwg(false);
    }
  };

  const openExport = async (formatId: string, rows: ScanResult[], title: string) => {
    try {
      const text = await exportPluginResults(
        WARP_PLUGIN_ID,
        formatId,
        rows,
        settings as unknown as Record<string, unknown>,
      );
      setExportModal({ title, formatId, rows, text });
    } catch (err: unknown) {
      setNotice(String(err));
    }
  };

  const handleExportSingle = (row: ScanResult) => {
    const proto = row.metrics.edge?.extra?.proto ?? "";
    const defaultFormat = proto.startsWith("masque")
      ? "usque_json"
      : proto === "awg" || settings.protocol === "amnezia_wg"
        ? "awg_conf"
        : "wg_conf";
    void openExport(
      defaultFormat,
      [row],
      `${row.candidate.ip}:${row.candidate.port}`,
    );
  };

  const handleExport = (formatId: string, label: string) => {
    void openExport(formatId, filtered, `${label} (${filtered.length})`);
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
        className="flex flex-1 items-center justify-center gap-1 rounded-md px-1.5 py-1.5 text-[11px] font-medium cursor-pointer"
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

  return (
    <div className="flex min-h-0 flex-1 overflow-hidden">
      <aside
        className="flex h-full w-80 shrink-0 flex-col border-e"
        style={{ background: "var(--bg-panel)", borderColor: "var(--border-subtle)" }}
      >
        <div className="shrink-0 border-b p-3" style={{ borderColor: "var(--border-subtle)" }}>
          <div className="flex gap-1 rounded-lg p-1" style={{ background: "var(--bg-elevated)" }}>
            {sideBtn("scan", isFa ? "اسکن" : "Scan", SlidersHorizontal)}
            {sideBtn("amnezia", "AWG", Shield)}
            {sideBtn("account", isFa ? "اکانت" : "Account", KeyRound)}
            {sideBtn("targets", isFa ? "رنج‌ها" : "Targets", Globe)}
          </div>
        </div>

        <div className="pf-scroll flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto p-4">
          {tab === "scan" && (
            <>
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold">WARP / MASQUE</span>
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
                <span style={{ color: "var(--text-secondary)" }}>{isFa ? "پروتکل" : "Protocol"}</span>
                <select
                  disabled={running}
                  className="pf-input"
                  value={settings.protocol}
                  onChange={(e) => update({ protocol: e.target.value as WarpProtocol })}
                >
                  <option value="dual">Dual (AWG + MASQUE)</option>
                  <option value="amnezia_wg">AmneziaWG (UDP + I1-I5)</option>
                  <option value="wire_guard">WireGuard (UDP)</option>
                  <option value="masque_h3">MASQUE H3 (QUIC/UDP)</option>
                  <option value="masque_h2">MASQUE H2 (TLS/TCP)</option>
                </select>
              </label>

              <div className="grid grid-cols-2 gap-2">
                <label className="flex flex-col gap-1 text-xs">
                  <span style={{ color: "var(--text-secondary)" }}>{t(lang, "ipVersion")}</span>
                  <select
                    disabled={running}
                    className="pf-input"
                    value={settings.ip_version}
                    onChange={(e) => update({ ip_version: e.target.value as WarpIpVersion })}
                  >
                    <option value="dual_stack">{t(lang, "dualStack")}</option>
                    <option value="v4_only">{t(lang, "v4Only")}</option>
                    <option value="v6_only">{t(lang, "v6Only")}</option>
                  </select>
                </label>
                <label className="flex flex-col gap-1 text-xs">
                  <span style={{ color: "var(--text-secondary)" }}>{t(lang, "preset")}</span>
                  <select
                    disabled={running}
                    className="pf-input"
                    value={settings.preset}
                    onChange={(e) => update({ preset: e.target.value as WarpScanPreset })}
                  >
                    <option value="standard">Standard</option>
                    <option value="durable">Durable</option>
                    <option value="full">Full (All Ports)</option>
                  </select>
                </label>
                <label className="flex flex-col gap-1 text-xs">
                  <span style={{ color: "var(--text-secondary)" }}>{t(lang, "candidates")}</span>
                  <input
                    type="number"
                    min={1}
                    max={10000}
                    disabled={running}
                    className="pf-input font-mono-num"
                    value={settings.max_candidates}
                    onChange={(e) => update({ max_candidates: Math.max(1, Number(e.target.value) || 1) })}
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
                    onChange={(e) => update({ timeout_ms: Math.max(250, Number(e.target.value) || 2500) })}
                  />
                </label>
                <label className="flex flex-col gap-1 text-xs">
                  <span style={{ color: "var(--text-secondary)" }}>{t(lang, "concurrency")}</span>
                  <input
                    type="number"
                    min={1}
                    max={256}
                    disabled={running}
                    className="pf-input font-mono-num"
                    value={settings.concurrency}
                    onChange={(e) => update({ concurrency: Math.max(1, Number(e.target.value) || 32) })}
                  />
                </label>
                <label className="flex flex-col gap-1 text-xs">
                  <span style={{ color: "var(--text-secondary)" }}>{isFa ? "تعداد نمونه" : "Samples"}</span>
                  <input
                    type="number"
                    min={1}
                    max={20}
                    disabled={running}
                    className="pf-input font-mono-num"
                    value={settings.sample_count}
                    onChange={(e) => update({ sample_count: Math.max(1, Number(e.target.value) || 3) })}
                  />
                </label>
              </div>

              <section
                className="flex flex-col gap-1 rounded-xl p-3"
                style={{ background: "var(--bg-elevated)", border: "1px solid var(--border-subtle)" }}
              >
                {toggle(isFa ? "جستجوی خودکار Noise / I1" : "Auto-Search Noise / I1", settings.auto_search_noise, (v) =>
                  update({ auto_search_noise: v }),
                )}
                {toggle(isFa ? "جستجوی خودکار MASQUE SNI" : "Auto-Search MASQUE SNI", settings.auto_search_sni, (v) =>
                  update({ auto_search_sni: v }),
                )}
                {toggle(isFa ? "خروجی زنجیره‌ای WARP-in-WARP" : "WARP-in-WARP Export", settings.warp_in_warp, (v) =>
                  update({ warp_in_warp: v }),
                )}
                {toggle(isFa ? "تأیید واقعی تونل (Xray / usque)" : "Real-Tunnel Verify (Xray / usque)", settings.verify_with_core, (v) =>
                  update({ verify_with_core: v }),
                )}
              </section>

              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>{t(lang, "stopAfterN")}</span>
                <input
                  type="number"
                  min={0}
                  max={500}
                  disabled={running}
                  className="pf-input font-mono-num"
                  value={settings.stop_after_n}
                  onChange={(e) => update({ stop_after_n: Math.max(0, Number(e.target.value) || 0) })}
                />
              </label>
              {settings.verify_with_core && (
                <label className="flex flex-col gap-1 text-xs">
                  <span style={{ color: "var(--text-secondary)" }}>
                    {isFa ? "تعداد برتر برای تست تونل" : "Top Candidates for Tunnel Verify"}
                  </span>
                  <input
                    type="number"
                    min={1}
                    max={64}
                    disabled={running}
                    className="pf-input font-mono-num"
                    value={settings.core_top_candidates}
                    onChange={(e) =>
                      update({ core_top_candidates: Math.max(1, Number(e.target.value) || 12) })
                    }
                  />
                </label>
              )}
            </>
          )}

          {tab === "amnezia" && (
            <>
              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>{isFa ? "نوع AmneziaWG" : "AmneziaWG Dialect"}</span>
                <select
                  disabled={running}
                  className="pf-input"
                  value={settings.amnezia.version}
                  onChange={(e) => updateAmnezia({ version: e.target.value as AmneziaVersion })}
                >
                  <option value="warp_compatible">WARP-Compatible (Jc + I1-I5)</option>
                  <option value="self_hosted_v10">Self-Hosted AWG 1.0</option>
                  <option value="self_hosted_v15">Self-Hosted AWG 1.5</option>
                  <option value="self_hosted_v20">Self-Hosted AWG 2.0 / 3.1</option>
                </select>
              </label>

              <p className="text-[10px] leading-relaxed" style={{ color: "var(--text-muted)" }}>
                {settings.amnezia.version === "warp_compatible"
                  ? isFa
                    ? "روی سرور رسمی WARP فقط پارامترهای سمت کلاینت (Jc/Jmin/Jmax و I1-I5) اثر دارند."
                    : "Official Cloudflare WARP accepts client-side junk (Jc/Jmin/Jmax) and CPS packets (I1-I5) only."
                  : isFa
                    ? "پارامترهای S1-S4 و H1-H4 نیازمند سرور شخصی AmneziaWG هستند."
                    : "S1-S4, H1-H4, and header keys require a matching self-hosted AmneziaWG server."}
              </p>
              {settings.amnezia.version !== "warp_compatible" && (
                <p className="text-[10px] leading-relaxed" style={{ color: "var(--warning)" }}>
                  {isFa
                    ? "توجه: پروب زنده داخلی فعلاً فقط سرورهای سازگار با WARP را تأیید می‌کند."
                    : "Note: built-in live probing currently verifies WARP-compatible endpoints only."}
                </p>
              )}

              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>
                  {isFa ? "دامنه دلخواه (Cover Domain برای I1/I2)" : "Cover Domain (for I1/I2 DNS/QUIC)"}
                </span>
                <input
                  type="text"
                  placeholder="www.example.com"
                  className="pf-input font-mono-num"
                  value={settings.amnezia.cover_domain}
                  onChange={(e) => updateAmnezia({ cover_domain: e.target.value })}
                />
              </label>

              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>{isFa ? "پریست Noise / I1" : "Noise / I1 Preset"}</span>
                <select
                  disabled={running}
                  className="pf-input"
                  value={settings.amnezia.noise_preset}
                  onChange={(e) => {
                    const preset = e.target.value as NoisePreset;
                    updateAmnezia({ noise_preset: preset });
                    if (preset !== "custom") void handleGenAwg(settings.amnezia.version, preset);
                  }}
                >
                  <option value="off">Plain WireGuard (Off)</option>
                  <option value="junk_light">Junk Light (Jc=3)</option>
                  <option value="junk_balanced">Junk Balanced (Jc=4)</option>
                  <option value="junk_heavy">Junk Heavy (Jc=6)</option>
                  <option value="quic">QUIC Initial + SNI</option>
                  <option value="quic_mimic">QUIC Mimic</option>
                  <option value="quic_multi_cycle">QUIC Multi-Cycle (I1-I3)</option>
                  <option value="dns_cloudflare">DNS Query (CF / Domain)</option>
                  <option value="dns_google">DNS Query (Google / Domain)</option>
                  <option value="stun">STUN + RTP</option>
                  <option value="sip">SIP + Media</option>
                  <option value="dtls_discord">DTLS / Discord Voice</option>
                  <option value="gaming_source">Gaming / Source Engine</option>
                  <option value="full_mimic_chain">Full Mimic Chain (I1-I5)</option>
                  <option value="xray_random">Xray Random</option>
                  <option value="custom">Custom</option>
                </select>
              </label>

              <button
                type="button"
                disabled={running || generatingAwg}
                onClick={() => void handleGenAwg()}
                className="flex items-center justify-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer disabled:opacity-60"
                style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
              >
                <Sparkles className="h-3.5 w-3.5" />
                <span>{isFa ? "تولید پارامترهای AWG" : "Generate AWG Params"}</span>
              </button>

              <div
                className="flex flex-col gap-1.5 rounded-xl p-2.5"
                style={{ background: "var(--bg-elevated)", border: "1px solid var(--border-subtle)" }}
              >
                <span className="text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                  {isFa ? "تست زنده تک‌Endpoint (تشخیص دقیق)" : "Live Single-Endpoint Test"}
                </span>
                <div className="flex gap-1.5">
                  <input
                    type="text"
                    className="pf-input font-mono-num text-[11px]"
                    value={testEndpoint}
                    onChange={(e) => setTestEndpoint(e.target.value)}
                  />
                  <button
                    type="button"
                    disabled={testingEndpoint}
                    onClick={() => void handleTestEndpoint()}
                    className="shrink-0 rounded-lg px-2.5 py-1 text-[11px] font-medium text-white cursor-pointer disabled:opacity-60"
                    style={{ background: "var(--accent)" }}
                  >
                    {testingEndpoint ? "…" : isFa ? "تست" : "Test"}
                  </button>
                </div>
                {testDiag && (
                  <span className="font-mono-num break-all text-[10px]" style={{ color: testDiag.startsWith("OK") ? "var(--success)" : "var(--warning)" }}>
                    {testDiag}
                  </span>
                )}
              </div>

              <div
                className="flex flex-col gap-1.5 rounded-xl p-2.5"
                style={{ background: "var(--bg-elevated)", border: "1px solid var(--border-subtle)" }}
              >
                <span className="text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                  {isFa ? "کشف خودکار بهترین تنظیمات (Auto-Tuner)" : "Auto-Tune Best Settings"}
                </span>
                <label className="flex items-center justify-between gap-2 text-[11px] cursor-pointer">
                  <span style={{ color: "var(--text-muted)" }}>
                    {isFa ? "بنچمارک فقط روی آدرس Test بالا" : "Benchmark only Test endpoint above"}
                  </span>
                  <input
                    type="checkbox"
                    checked={tuneTargetOnly}
                    onChange={(e) => setTuneTargetOnly(e.target.checked)}
                    className="h-3.5 w-3.5 accent-[var(--accent)]"
                  />
                </label>
                <button
                  type="button"
                  disabled={autoTuning || running}
                  onClick={() => void handleAutoTune()}
                  className="flex items-center justify-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium text-white cursor-pointer disabled:opacity-60"
                  style={{ background: "var(--accent)" }}
                >
                  {autoTuning ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Sparkles className="h-3.5 w-3.5" />}
                  <span>
                    {autoTuning
                      ? isFa
                        ? "در حال بنچمارک ۱۲ پروفایل..."
                        : "Benchmarking 12 presets..."
                      : isFa
                        ? "یافتن بهترین پریست و پورت"
                        : "Auto-Tune Best Preset & Port"}
                  </span>
                </button>
              </div>

              <div className="grid grid-cols-3 gap-2">
                {(["jc", "jmin", "jmax"] as const).map((k) => (
                  <label key={k} className="flex flex-col gap-1 text-xs">
                    <span className="uppercase" style={{ color: "var(--text-secondary)" }}>{k}</span>
                    <input
                      type="number"
                      min={0}
                      max={1200}
                      className="pf-input font-mono-num"
                      value={settings.amnezia[k]}
                      onChange={(e) => updateAmnezia({ [k]: Math.max(0, Number(e.target.value) || 0) })}
                    />
                  </label>
                ))}
              </div>

              {(["i1", "i2", "i3", "i4", "i5"] as const).map((k) => (
                <label key={k} className="flex flex-col gap-1 text-xs">
                  <span className="uppercase" style={{ color: "var(--text-secondary)" }}>{k}</span>
                  <input
                    type="text"
                    placeholder="<b 0xc000...><r 64>"
                    className="pf-input font-mono-num text-[11px]"
                    value={settings.amnezia[k]}
                    onChange={(e) => updateAmnezia({ [k]: e.target.value, noise_preset: "custom" })}
                  />
                </label>
              ))}

              {settings.amnezia.version !== "warp_compatible" && (
                <div className="grid grid-cols-2 gap-2">
                  {(["s1", "s2", "s3", "s4"] as const).map((k) => (
                    <label key={k} className="flex flex-col gap-1 text-xs">
                      <span className="uppercase" style={{ color: "var(--text-secondary)" }}>{k}</span>
                      <input
                        type="number"
                        className="pf-input font-mono-num"
                        value={settings.amnezia[k]}
                        onChange={(e) => updateAmnezia({ [k]: Math.max(0, Number(e.target.value) || 0) })}
                      />
                    </label>
                  ))}
                  {(["h1", "h2", "h3", "h4"] as const).map((k) => (
                    <label key={k} className="flex flex-col gap-1 text-xs">
                      <span className="uppercase" style={{ color: "var(--text-secondary)" }}>{k}</span>
                      <input
                        type="text"
                        className="pf-input font-mono-num text-[11px]"
                        value={settings.amnezia[k]}
                        onChange={(e) => updateAmnezia({ [k]: e.target.value })}
                      />
                    </label>
                  ))}
                  {settings.amnezia.version === "self_hosted_v20" && (
                    <>
                      <label className="col-span-2 flex flex-col gap-1 text-xs">
                        <span style={{ color: "var(--text-secondary)" }}>Header Protection Key</span>
                        <input
                          type="text"
                          className="pf-input font-mono-num text-[11px]"
                          value={settings.amnezia.header_protection_key ?? ""}
                          onChange={(e) =>
                            updateAmnezia({ header_protection_key: e.target.value || null })
                          }
                        />
                      </label>
                      <div className="col-span-2">
                        {toggle(
                          isFa ? "Random Trailers (AWG 2.0)" : "Random Trailers (AWG 2.0)",
                          settings.amnezia.random_trailers,
                          (v) => updateAmnezia({ random_trailers: v }),
                        )}
                      </div>
                    </>
                  )}
                </div>
              )}
            </>
          )}

          {tab === "account" && (
            <>
              <div className="flex gap-2">
                <button
                  type="button"
                  disabled={registering}
                  onClick={() => void handleRegister()}
                  className="flex flex-1 items-center justify-center gap-1.5 rounded-lg px-2.5 py-2 text-xs font-medium text-white cursor-pointer disabled:opacity-60"
                  style={{ background: "var(--accent)" }}
                >
                  {registering ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Zap className="h-3.5 w-3.5" />}
                  <span>{isFa ? "ثبت اکانت WARP" : "Register WARP"}</span>
                </button>
                <button
                  type="button"
                  onClick={() => void handleGenKeypair()}
                  className="inline-flex items-center gap-1 rounded-lg px-2.5 py-2 text-xs font-medium cursor-pointer"
                  style={{ background: "var(--bg-elevated)", color: "var(--text-primary)" }}
                  title="Generate X25519 Keypair"
                >
                  <KeyRound className="h-3.5 w-3.5" />
                </button>
              </div>
              <button
                type="button"
                disabled={registeringMasque}
                onClick={() => void handleRegisterMasque()}
                className="flex w-full items-center justify-center gap-1.5 rounded-lg px-2.5 py-2 text-xs font-medium cursor-pointer disabled:opacity-60"
                style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
              >
                {registeringMasque ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Shield className="h-3.5 w-3.5" />}
                <span>{isFa ? "ثبت اکانت MASQUE (secp256r1)" : "Register MASQUE (secp256r1)"}</span>
              </button>
              <div className="flex flex-col gap-1.5">
                <div className="flex gap-1.5">
                  <button
                    type="button"
                    onClick={() => void handleImportFromClipboard()}
                    className="flex flex-1 items-center justify-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium cursor-pointer"
                    style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)" }}
                  >
                    <Copy className="h-3.5 w-3.5" />
                    <span>
                      {isFa
                        ? "ایمپورت از کلیپ‌بورد (همه فرمت‌ها)"
                        : "Import Clipboard (WG/AWG/MASQUE)"}
                    </span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setShowImportBox((v) => !v)}
                    className="rounded-lg px-2.5 py-1.5 text-[11px] font-medium cursor-pointer"
                    style={{ background: "var(--bg-elevated)", color: "var(--text-muted)" }}
                  >
                    {isFa ? "پیست" : "Paste"}
                  </button>
                </div>
                {showImportBox && (
                  <div className="flex flex-col gap-1.5 rounded-xl p-2" style={{ background: "var(--bg-elevated)", border: "1px solid var(--border-subtle)" }}>
                    <textarea
                      rows={4}
                      spellCheck={false}
                      placeholder="wg://... | awg://... | [Interface]... | usque/Xray/sing-box JSON | Mihomo YAML | ip:port"
                      className="pf-input pf-scroll font-mono-num text-[10px]"
                      value={importDraft}
                      onChange={(e) => setImportDraft(e.target.value)}
                    />
                    <button
                      type="button"
                      disabled={!importDraft.trim()}
                      onClick={() => void applyImportedText(importDraft)}
                      className="rounded-lg px-2.5 py-1 text-[11px] font-medium text-white cursor-pointer disabled:opacity-40"
                      style={{ background: "var(--accent)" }}
                    >
                      {isFa ? "تشخیص خودکار و ایمپورت" : "Auto-Detect & Import"}
                    </button>
                  </div>
                )}
              </div>
              <p className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                {isFa
                  ? "کلید خصوصی و لایسنس هرگز داخل تاریخچه SQLite یا لاگ‌ها ذخیره نمی‌شوند."
                  : "Private keys and licenses are automatically stripped before saving SQLite scan history."}
              </p>
              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>License Key (Optional)</span>
                <input
                  type="password"
                  className="pf-input font-mono-num"
                  value={settings.account.license_key}
                  onChange={(e) => updateAccount({ license_key: e.target.value })}
                />
              </label>
              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>Private Key</span>
                <input
                  type="password"
                  className="pf-input font-mono-num"
                  value={settings.account.private_key}
                  onChange={(e) => updateAccount({ private_key: e.target.value })}
                />
              </label>
              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>Reserved (3 bytes)</span>
                <input
                  type="text"
                  placeholder="12,34,56"
                  className="pf-input font-mono-num"
                  value={settings.account.reserved}
                  onChange={(e) => updateAccount({ reserved: e.target.value })}
                />
              </label>
              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>Public Key</span>
                <input
                  type="text"
                  readOnly
                  className="pf-input font-mono-num text-[11px] opacity-80"
                  value={settings.account.public_key}
                />
              </label>
              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>Server Public Key</span>
                <input
                  type="text"
                  className="pf-input font-mono-num text-[11px]"
                  value={settings.account.server_public_key}
                  onChange={(e) => updateAccount({ server_public_key: e.target.value })}
                />
              </label>
              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>IPv6</span>
                <input
                  type="text"
                  placeholder="2606:4700:110::2"
                  className="pf-input font-mono-num text-[11px]"
                  value={settings.account.ipv6_address}
                  onChange={(e) => updateAccount({ ipv6_address: e.target.value })}
                />
              </label>
              <div className="grid grid-cols-2 gap-2">
                <label className="flex flex-col gap-1 text-xs">
                  <span style={{ color: "var(--text-secondary)" }}>MTU</span>
                  <input
                    type="number"
                    min={1200}
                    max={1500}
                    className="pf-input font-mono-num"
                    value={settings.account.mtu}
                    onChange={(e) => updateAccount({ mtu: Number(e.target.value) || 1280 })}
                  />
                </label>
                <label className="flex flex-col gap-1 text-xs">
                  <span style={{ color: "var(--text-secondary)" }}>IPv4</span>
                  <input
                    type="text"
                    placeholder="172.16.0.2"
                    className="pf-input font-mono-num"
                    value={settings.account.ipv4_address}
                    onChange={(e) => updateAccount({ ipv4_address: e.target.value })}
                  />
                </label>
              </div>
              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>DNS</span>
                <input
                  type="text"
                  className="pf-input font-mono-num"
                  value={settings.account.dns}
                  onChange={(e) => updateAccount({ dns: e.target.value })}
                />
              </label>
              <div className="flex flex-col gap-1 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span style={{ color: "var(--text-secondary)" }}>usque config.json (MASQUE)</span>
                  <div className="flex gap-1">
                    <button
                      type="button"
                      onClick={async () => {
                        try {
                          const txt = await navigator.clipboard.readText();
                          if (txt.trim()) update({ usque_config_json: txt.trim() });
                        } catch {
                          // Ignore clipboard errors.
                        }
                      }}
                      className="rounded px-1.5 py-0.5 text-[10px] cursor-pointer"
                      style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)" }}
                    >
                      {isFa ? "پیست" : "Paste"}
                    </button>
                    {settings.usque_config_json && (
                      <button
                        type="button"
                        onClick={() => update({ usque_config_json: "" })}
                        className="rounded px-1.5 py-0.5 text-[10px] cursor-pointer"
                        style={{ background: "var(--danger-soft)", color: "var(--danger)" }}
                      >
                        {isFa ? "پاک" : "Clear"}
                      </button>
                    )}
                  </div>
                </div>
                <textarea
                  rows={5}
                  spellCheck={false}
                  placeholder='{"private_key":"...","id":"...","access_token":"..."}'
                  className="pf-input pf-scroll font-mono-num resize-y text-[10px]"
                  value={settings.usque_config_json}
                  onChange={(e) => update({ usque_config_json: e.target.value })}
                />
              </div>
            </>
          )}

          {tab === "targets" && (
            <>
              {toggle(isFa ? "اسکن همه پورت‌های شناخته‌شده WARP (۵۳ پورت)" : "Use All 53 Known WARP Ports", settings.use_all_ports, (v) =>
                update({ use_all_ports: v }),
              )}
              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>{isFa ? "پورت‌های سفارشی (اختیاری)" : "Custom Ports (optional)"}</span>
                <input
                  type="text"
                  placeholder="2408, 500, 4500, 443"
                  className="pf-input font-mono-num"
                  value={customPortsText}
                  onChange={(e) => setCustomPortsText(e.target.value)}
                  onBlur={(e) => update({ custom_ports: parsePorts(e.target.value) })}
                />
              </label>
              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>{isFa ? "رنج‌های سفارشی (اختیاری)" : "Custom CIDRs (optional)"}</span>
                <textarea
                  rows={5}
                  placeholder={"162.159.192.0/24\n162.159.198.0/24"}
                  className="pf-input pf-scroll font-mono-num text-[11px]"
                  value={customCidrsText}
                  onChange={(e) => setCustomCidrsText(e.target.value)}
                  onBlur={(e) => update({ custom_cidrs: parseList(e.target.value) })}
                />
              </label>
              {(settings.custom_cidrs.length > 0 || settings.custom_ports.length > 0) && (
                <button
                  type="button"
                  disabled={running}
                  onClick={() => update({ custom_cidrs: [], custom_ports: [] })}
                  className="rounded-lg px-2.5 py-1 text-[11px] font-medium cursor-pointer"
                  style={{ background: "var(--danger-soft)", color: "var(--danger)" }}
                >
                  {isFa ? "پاک کردن رنج/پورت سفارشی (اسکن همه)" : "Clear Custom Targets (Scan All WARP)"}
                </button>
              )}
              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>MASQUE SNI</span>
                <input
                  type="text"
                  className="pf-input font-mono-num"
                  value={settings.masque_sni}
                  onChange={(e) => update({ masque_sni: e.target.value })}
                />
              </label>
              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>MASQUE SNI Pool</span>
                <textarea
                  rows={4}
                  className="pf-input pf-scroll font-mono-num text-[11px]"
                  value={masqueSniPoolText}
                  onChange={(e) => setMasqueSniPoolText(e.target.value)}
                  onBlur={(e) => update({ masque_sni_candidates: parseList(e.target.value) })}
                />
              </label>
            </>
          )}
        </div>

        <div className="flex gap-2 border-t p-3" style={{ borderColor: "var(--border-subtle)" }}>
          {running ? (
            <button
              type="button"
              onClick={() => void cancelScan(WARP_PLUGIN_ID)}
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
          className="grid grid-cols-5 gap-3 border-b px-5 py-3"
          style={{ borderColor: "var(--border-subtle)" }}
        >
          {[
            [t(lang, "statProcessed"), `${progress.processed}/${progress.total_candidates}`],
            [t(lang, "statPassed"), String(progress.passed)],
            [t(lang, "statRejected"), String(progress.rejected)],
            [isFa ? "وضعیت" : "Phase", phaseLabel(lang, phase)],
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

        {notice && (
          <div
            className="flex flex-col border-b font-mono-num text-[11px]"
            style={{ background: "var(--bg-elevated)", borderColor: "var(--border-subtle)", color: "var(--text-secondary)" }}
          >
            <div className="flex items-center justify-between gap-2 px-5 py-1.5">
              <span className={showAllNotices ? "whitespace-pre-wrap break-all" : "truncate"} title={notice}>
                {notice}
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
                <button type="button" onClick={() => setNotice(null)} className="cursor-pointer">
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
            {showAllNotices && notices.length > 1 && (
              <div className="flex flex-col gap-0.5 border-t px-5 py-1.5 opacity-80" style={{ borderColor: "var(--border-subtle)" }}>
                {notices.slice(1).map((n, i) => (
                  <span key={i} className="truncate" title={n}>
                    {n}
                  </span>
                ))}
              </div>
            )}
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-2 border-b px-5 py-2.5" style={{ borderColor: "var(--border-subtle)" }}>
          <div className="flex items-center gap-1.5">
            {["", "masque_h3", "masque_h2", "awg", "wg"].map((p) => (
              <button
                key={p || "all"}
                type="button"
                onClick={() => setProtoFilter(p)}
                className="rounded-md px-2 py-1 text-[11px] font-medium cursor-pointer"
                style={{
                  background: protoFilter === p ? "var(--accent-soft)" : "var(--bg-elevated)",
                  color: protoFilter === p ? "var(--accent)" : "var(--text-muted)",
                }}
              >
                {p ? p.toUpperCase() : isFa ? "همه" : "All"}
              </button>
            ))}
          </div>
          <div className="flex flex-wrap items-center gap-1">
            {EXPORT_BUTTONS.map((btn) => (
              <button
                key={btn.id}
                type="button"
                disabled={filtered.length === 0}
                onClick={() => void handleExport(btn.id, btn.label)}
                className="inline-flex items-center gap-1 rounded-md px-2 py-1 text-[11px] font-medium cursor-pointer disabled:opacity-40"
                style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)" }}
              >
                <Download className="h-3 w-3" />
                <span>{btn.label}</span>
              </button>
            ))}
          </div>
        </div>

        <div className="pf-scroll min-h-0 flex-1 overflow-auto">
          {filtered.length === 0 ? (
            <div className="flex h-full flex-col items-center justify-center gap-2 p-10 text-center">
              <Zap className="h-8 w-8" style={{ color: "var(--accent)" }} />
              <p className="text-sm font-semibold">
                {isFa ? "آماده اسکن WARP / AmneziaWG / MASQUE" : "Ready to scan WARP / AmneziaWG / MASQUE"}
              </p>
              <p className="max-w-md text-xs" style={{ color: "var(--text-secondary)" }}>
                {isFa
                  ? "پروتکل و تنظیمات AmneziaWG یا اکانت را مشخص کنید و روی شروع اسکن بزنید."
                  : "Pick your protocol, tune AmneziaWG/I1 or MASQUE SNI, and click Start Scan."}
              </p>
            </div>
          ) : (
            <table className="w-full border-collapse text-xs">
              <thead className="sticky top-0" style={{ background: "var(--bg-panel)", borderBottom: "1px solid var(--border-subtle)" }}>
                <tr>
                  <th className="px-4 py-2.5 text-start font-medium" style={{ color: "var(--text-muted)" }}>#</th>
                  <th className="px-4 py-2.5 text-start font-medium" style={{ color: "var(--text-muted)" }}>{t(lang, "colIp")}</th>
                  <th className="px-3 py-2.5 text-start font-medium" style={{ color: "var(--text-muted)" }}>{t(lang, "colPort")}</th>
                  <th className="px-3 py-2.5 text-center font-medium" style={{ color: "var(--text-muted)" }}>Proto</th>
                  <th className="px-3 py-2.5 text-start font-medium" style={{ color: "var(--text-muted)" }}>{t(lang, "colPop")}</th>
                  <th className="px-3 py-2.5 text-end">
                    <button type="button" onClick={() => setSortKey("score")} className="cursor-pointer font-medium" style={{ color: sortKey === "score" ? "var(--accent)" : "var(--text-muted)" }}>
                      {t(lang, "colScore")}
                    </button>
                  </th>
                  <th className="px-3 py-2.5 text-end">
                    <button type="button" onClick={() => setSortKey("rtt")} className="cursor-pointer font-medium" style={{ color: sortKey === "rtt" ? "var(--accent)" : "var(--text-muted)" }}>
                      {t(lang, "colRtt")}
                    </button>
                  </th>
                  <th className="px-3 py-2.5 text-end">
                    <button type="button" onClick={() => setSortKey("jitter")} className="cursor-pointer font-medium" style={{ color: sortKey === "jitter" ? "var(--accent)" : "var(--text-muted)" }}>
                      Jitter
                    </button>
                  </th>
                  <th className="px-3 py-2.5 text-end font-medium" style={{ color: "var(--text-muted)" }}>Loss</th>
                  <th className="px-3 py-2.5 text-start font-medium" style={{ color: "var(--text-muted)" }}>Profile / SNI</th>
                  <th className="px-3 py-2.5 text-center font-medium" style={{ color: "var(--text-muted)" }}>{t(lang, "colCore")}</th>
                  <th className="px-3 py-2.5" />
                </tr>
              </thead>
              <tbody>
                {filtered.map((r, idx) => {
                  const proto = r.metrics.edge?.extra?.proto ?? "-";
                  const loss = r.metrics.edge?.extra?.loss_pct ?? "-";
                  const profile = r.metrics.edge?.extra?.sni ?? r.metrics.edge?.extra?.profile ?? "-";
                  const ep = `${r.candidate.ip.includes(":") ? `[${r.candidate.ip}]` : r.candidate.ip}:${r.candidate.port}`;
                  return (
                    <tr key={`${proto}:${ep}`} style={{ borderBottom: "1px solid var(--border-subtle)" }}>
                      <td className="font-mono-num px-4 py-2" style={{ color: "var(--text-muted)" }}>{idx + 1}</td>
                      <td className="font-mono-num px-4 py-2 font-medium">{r.candidate.ip}</td>
                      <td className="font-mono-num px-3 py-2">{r.candidate.port}</td>
                      <td className="px-3 py-2 text-center">
                        <span className="rounded-full px-2 py-0.5 text-[10px] font-medium" style={{ background: "var(--accent-soft)", color: "var(--accent)" }}>
                          {proto.toUpperCase()}
                        </span>
                      </td>
                      <td className="font-mono-num px-3 py-2 text-[11px]" style={{ color: "var(--text-secondary)" }}>
                        {r.metrics.edge?.pop_code && r.metrics.edge.pop_code !== proto.toUpperCase()
                          ? r.metrics.edge.country
                            ? `${r.metrics.edge.pop_code} (${r.metrics.edge.country})`
                            : r.metrics.edge.pop_code
                          : "—"}
                      </td>
                      <td className="font-mono-num px-3 py-2 text-end font-semibold">{r.score.toFixed(1)}</td>
                      <td className="font-mono-num px-3 py-2 text-end">
                        {(r.metrics.core_ttfb_ms ?? r.metrics.http_p50_ms)?.toFixed(1) ?? "—"}
                      </td>
                      <td className="font-mono-num px-3 py-2 text-end">{r.metrics.jitter_ms?.toFixed(1) ?? "—"}</td>
                      <td className="font-mono-num px-3 py-2 text-end">{loss}</td>
                      <td className="font-mono-num max-w-[180px] truncate px-3 py-2 text-[11px]" style={{ color: "var(--text-secondary)" }} title={profile}>
                        {profile}
                      </td>
                      <td className="px-3 py-2 text-center">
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
                      <td className="px-3 py-2 text-end">
                        <div className="inline-flex items-center gap-0.5">
                          <button
                            type="button"
                            onClick={() => void handleExportSingle(r)}
                            className="rounded-md p-1.5 cursor-pointer"
                            style={{ color: "var(--text-muted)" }}
                            title={isFa ? "خروجی .conf این آی‌پی" : "Export .conf for this IP"}
                          >
                            <Download className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            onClick={() => void copy(ep)}
                            className="rounded-md p-1.5 cursor-pointer"
                            style={{ color: copiedKey === ep ? "var(--success)" : "var(--text-muted)" }}
                            title="Copy endpoint"
                          >
                            {copiedKey === ep ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </main>

      {tuneReport && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 p-4 backdrop-blur-sm"
          onClick={() => setTuneReport(null)}
        >
          <div
            className="flex max-h-[85vh] w-full max-w-3xl flex-col gap-3 rounded-2xl p-5 shadow-2xl"
            style={{ background: "var(--bg-panel)", border: "1px solid var(--border-strong)" }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex flex-col gap-0.5">
                <span className="text-sm font-semibold">
                  {isFa ? "نتایج بنچمارک Auto-Tuner (هندشیک Noise_IKpsk2)" : "Auto-Tuner Benchmark Results (Noise_IKpsk2)"}
                </span>
                <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                  {tuneReport.note} · {(tuneReport.elapsed_ms / 1000).toFixed(1)}s
                </span>
              </div>
              <button type="button" onClick={() => setTuneReport(null)} className="cursor-pointer">
                <X className="h-4 w-4" style={{ color: "var(--text-muted)" }} />
              </button>
            </div>
            <div className="pf-scroll min-h-0 flex-1 overflow-auto rounded-xl border" style={{ borderColor: "var(--border-subtle)" }}>
              <table className="w-full border-collapse text-xs">
                <thead className="sticky top-0" style={{ background: "var(--bg-elevated)", borderBottom: "1px solid var(--border-subtle)" }}>
                  <tr>
                    <th className="px-3 py-2 text-start font-medium" style={{ color: "var(--text-muted)" }}>Preset</th>
                    <th className="px-2 py-2 text-start font-medium" style={{ color: "var(--text-muted)" }}>Port</th>
                    <th className="px-2 py-2 text-center font-medium" style={{ color: "var(--text-muted)" }}>Pass</th>
                    <th className="px-2 py-2 text-end font-medium" style={{ color: "var(--text-muted)" }}>RTT</th>
                    <th className="px-2 py-2 text-end font-medium" style={{ color: "var(--text-muted)" }}>Jitter</th>
                    <th className="px-2 py-2 text-end font-medium" style={{ color: "var(--text-muted)" }}>Overhead</th>
                    <th className="px-2 py-2 text-end font-medium" style={{ color: "var(--text-muted)" }}>Score</th>
                    <th className="px-3 py-2" />
                  </tr>
                </thead>
                <tbody>
                  {tuneReport.results.map((row, i) => (
                    <tr key={`${row.preset}:${row.port}:${i}`} style={{ borderBottom: "1px solid var(--border-subtle)" }}>
                      <td className="px-3 py-2 font-medium">{row.preset_label}</td>
                      <td className="font-mono-num px-2 py-2">{row.port}</td>
                      <td className="font-mono-num px-2 py-2 text-center">
                        <span
                          className="rounded-full px-2 py-0.5 text-[10px] font-medium"
                          style={{
                            background: row.passed > 0 ? "var(--success-soft)" : "var(--danger-soft)",
                            color: row.passed > 0 ? "var(--success)" : "var(--danger)",
                          }}
                        >
                          {row.passed}/{row.total}
                        </span>
                      </td>
                      <td className="font-mono-num px-2 py-2 text-end">{row.rtt_p50_ms?.toFixed(1) ?? "—"}</td>
                      <td className="font-mono-num px-2 py-2 text-end">{row.jitter_ms?.toFixed(1) ?? "—"}</td>
                      <td className="font-mono-num px-2 py-2 text-end" style={{ color: "var(--text-muted)" }}>
                        {row.overhead_bytes}B
                      </td>
                      <td className="font-mono-num px-2 py-2 text-end font-semibold">{row.score.toFixed(1)}</td>
                      <td className="px-3 py-2 text-end">
                        <button
                          type="button"
                          onClick={() => applyTunedRow(row)}
                          className="rounded-md px-2.5 py-1 text-[11px] font-medium cursor-pointer"
                          style={{
                            background: row.passed > 0 ? "var(--accent)" : "var(--bg-elevated)",
                            color: row.passed > 0 ? "#fff" : "var(--text-secondary)",
                          }}
                        >
                          {isFa ? "اعمال" : "Apply"}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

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
                      onClick={() => void openExport(fmt.id, exportModal.rows, exportModal.title)}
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
                  onClick={() => void copy(exportModal.text, "__export__")}
                  className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer"
                  style={{ background: "var(--bg-elevated)", color: "var(--text-primary)" }}
                >
                  {copiedKey === "__export__" ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  <span>{copiedKey === "__export__" ? t(lang, "copied") : t(lang, "copyOutput")}</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    const blob = new Blob([exportModal.text], { type: "text/plain;charset=utf-8" });
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement("a");
                    a.href = url;
                    a.download = `probeforge-warp.${ext}`;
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