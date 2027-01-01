import {
  CheckCircle2, ClipboardPaste,
  Download,
  Globe,
  Loader2,
  RotateCcw, Trash2,
  Shield,
  SlidersHorizontal,
} from "lucide-react";
import { useEffect, useState } from "react";
import { listRangeDatasets, type CdnProvider } from "../api";
import {
  applyCdnProfile,
  CDN_PROFILES,
  getCdnProfile,
  loadActiveCdn,
  saveActiveCdn,
} from "../cdnProfiles";
import { presetLabel, t } from "../i18n";
import { ConfirmModal } from "./ConfirmModal";
import {
  CLOUDFLARE_DEFAULT_CIDRS,
  DEFAULT_SNI_CANDIDATES,
  PRESET_WEIGHTS,
  type InstalledCoreInfo,
  type IpVersionMode,
  type Lang,
  type ScanMode,
  type ScanPreset,
  type ScanSettings,
} from "../types";

interface SettingsPanelProps {
  lang: Lang;
  settings: ScanSettings;
  disabled: boolean;
  coreInfo: InstalledCoreInfo | null;
  downloadingCore: boolean;
  onChange: (next: ScanSettings) => void;
  onReset: () => void;
  onDownloadCore: () => void;
}

type SidebarTab = "general" | "targets" | "core";

const PRESETS: Exclude<ScanPreset, "custom">[] = [
  "balanced",
  "low_latency",
  "high_throughput",
  "upload_stability",
];

function parseList(raw: string): string[] {
  return raw
    .split(/[\n,]/)
    .map((v) => v.trim())
    .filter(Boolean);
}

function parsePorts(raw: string): number[] {
  const parsed = raw
    .split(",")
    .map((v) => Number.parseInt(v.trim(), 10))
    .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535);
  return parsed.length > 0 ? parsed : [443];
}

export function SettingsPanel({
  lang,
  settings,
  disabled,
  coreInfo,
  downloadingCore,
  onChange,
  onReset,
  onDownloadCore,
}: SettingsPanelProps) {
  const [tab, setTab] = useState<SidebarTab>("general");
  const [cidrText, setCidrText] = useState(() => settings.custom_cidrs.join("\n"));
  const [pendingReset, setPendingReset] = useState<"all" | "cidrs" | null>(null);
  const [fetchingCdn, setFetchingCdn] = useState<CdnProvider | null>(null);
  const [cdnHint, setCdnHint] = useState<string | null>(null);
  const [activeCdn, setActiveCdn] = useState<CdnProvider>(loadActiveCdn);
  const [sniPoolText, setSniPoolText] = useState(() =>
    (settings.tls.sni_candidates ?? DEFAULT_SNI_CANDIDATES).join("\n"),
  );
  const [portsText, setPortsText] = useState(() => settings.ports.join(", "));
  const [allowPopsText, setAllowPopsText] = useState(() => settings.allowed_pops.join(", "));
  const [blockedPopsText, setBlockedPopsText] = useState(() => settings.blocked_pops.join(", "));

  useEffect(() => {
    setCidrText(settings.custom_cidrs.join("\n"));
  }, [settings.custom_cidrs]);

  useEffect(() => {
    setSniPoolText((settings.tls.sni_candidates ?? DEFAULT_SNI_CANDIDATES).join("\n"));
  }, [settings.tls.sni_candidates]);

  useEffect(() => {
    setPortsText(settings.ports.join(", "));
  }, [settings.ports]);

  useEffect(() => {
    setAllowPopsText(settings.allowed_pops.join(", "));
  }, [settings.allowed_pops]);

  useEffect(() => {
    setBlockedPopsText(settings.blocked_pops.join(", "));
  }, [settings.blocked_pops]);

  const update = (patch: Partial<ScanSettings>) => onChange({ ...settings, ...patch });
  const updateTls = (patch: Partial<ScanSettings["tls"]>) =>
    onChange({ ...settings, tls: { ...settings.tls, ...patch } });
  const updateCore = (patch: Partial<ScanSettings["core"]>) =>
    onChange({ ...settings, core: { ...settings.core, ...patch } });

  const v4Count = settings.custom_cidrs.filter((c) => !c.includes(":")).length;
  const v6Count = settings.custom_cidrs.length - v4Count;

  const resetCdnToCloudflare = () => {
    setActiveCdn("cloudflare");
    saveActiveCdn("cloudflare");
    setCdnHint(null);
  };

  const resetDefaultCidrs = () => {
    resetCdnToCloudflare();
    const next = [...CLOUDFLARE_DEFAULT_CIDRS];
    setCidrText(next.join("\n"));
    update({ custom_cidrs: next });
  };

  const handleResetAll = () => {
    onReset();
    setCidrText(CLOUDFLARE_DEFAULT_CIDRS.join("\n"));
    setSniPoolText(DEFAULT_SNI_CANDIDATES.join("\n"));
    resetCdnToCloudflare();
  };

  const handleApplyCdnProfile = async (provider: CdnProvider) => {
    setFetchingCdn(provider);
    setCdnHint(null);
    try {
      const profile = getCdnProfile(provider);
      // Offline-first: read local SQLite override or embedded release snapshot; never block on internet.
      const datasets = await listRangeDatasets();
      const matched = datasets.find((d) => d.id === provider);
      const ranges = matched?.cidrs ?? [];
      if (ranges.length === 0) {
        setCdnHint(
          lang === "fa"
            ? `${profile.label}: رنجی به‌صورت آفلاین ذخیره نشده است. ابتدا از بخش مدیریت رنج‌ها بروزرسانی کنید تا رنج اشتباه اسکن نشود.`
            : `${profile.label}: no cached ranges yet. Update it in IP Ranges first so previous ranges are not scanned with ${profile.sni}.`,
        );
        return;
      }
      const nextSettings = applyCdnProfile(settings, profile, ranges);
      setActiveCdn(provider);
      saveActiveCdn(provider);
      onChange(nextSettings);
      const src = matched?.source === "updated" ? "updated" : "bundled";
      setCdnHint(`${profile.label} (${ranges.length}, ${src}): ${profile.note[lang]}`);
    } catch (err: unknown) {
      setCdnHint(String(err));
    } finally {
      setFetchingCdn(null);
    }
  };

  const tabBtn = (id: SidebarTab, label: string, Icon: typeof SlidersHorizontal) => {
    const active = tab === id;
    return (
      <button
        type="button"
        onClick={() => setTab(id)}
        className="flex flex-1 items-center justify-center gap-1.5 rounded-md px-2 py-1.5 text-xs font-medium transition cursor-pointer"
        style={{
          background: active ? "var(--bg-panel)" : "transparent",
          color: active ? "var(--text-primary)" : "var(--text-muted)",
          boxShadow: active ? "0 1px 2px rgba(0,0,0,0.22)" : "none",
        }}
      >
        <Icon className="h-3.5 w-3.5" />
        <span>{label}</span>
      </button>
    );
  };

  const modeBtn = (value: ScanMode, label: string) => {
    const active = settings.mode === value;
    return (
      <button
        type="button"
        disabled={disabled}
        onClick={() => update({ mode: value })}
        className="flex-1 rounded-md px-2 py-1.5 text-xs font-medium transition cursor-pointer disabled:opacity-50"
        style={{
          background: active ? "var(--accent)" : "transparent",
          color: active ? "#fff" : "var(--text-secondary)",
        }}
      >
        {label}
      </button>
    );
  };

  const ipBtn = (value: IpVersionMode, label: string) => {
    const active = settings.ip_version === value;
    return (
      <button
        type="button"
        disabled={disabled}
        onClick={() => update({ ip_version: value })}
        className="flex-1 rounded-md px-2 py-1.5 text-xs font-medium transition cursor-pointer disabled:opacity-50"
        style={{
          background: active ? "var(--accent-soft)" : "transparent",
          color: active ? "var(--accent)" : "var(--text-secondary)",
          border: `1px solid ${active ? "var(--accent)" : "transparent"}`,
        }}
      >
        {label}
      </button>
    );
  };

  const toggle = (label: string, checked: boolean, onToggle: (v: boolean) => void) => (
    <label className="flex items-center justify-between gap-2 py-1 text-xs cursor-pointer">
      <span style={{ color: "var(--text-secondary)" }}>{label}</span>
      <input
        type="checkbox"
        disabled={disabled}
        checked={checked}
        onChange={(e) => onToggle(e.target.checked)}
        className="h-3.5 w-3.5 accent-[var(--accent)]"
      />
    </label>
  );

  return (
    <aside
      className="flex h-full w-80 shrink-0 flex-col border-e"
      style={{ background: "var(--bg-panel)", borderColor: "var(--border-subtle)" }}
    >
      <div className="shrink-0 border-b p-3" style={{ borderColor: "var(--border-subtle)" }}>
        <div
          className="flex gap-1 rounded-lg p-1"
          style={{ background: "var(--bg-elevated)", border: "1px solid var(--border-subtle)" }}
        >
          {tabBtn("general", t(lang, "tabGeneral"), SlidersHorizontal)}
          {tabBtn("targets", t(lang, "tabTargets"), Globe)}
          {tabBtn("core", t(lang, "tabCore"), Shield)}
        </div>
      </div>

      <div className="pf-scroll flex min-h-0 flex-1 flex-col gap-3.5 overflow-y-auto p-4">
        {tab === "general" && (
          <>
            <div className="flex flex-col gap-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                  {t(lang, "mode")}
                </span>
                <button
                  type="button"
                  disabled={disabled}
                  onClick={() => setPendingReset("all")}
                  className="inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[10px] font-medium cursor-pointer disabled:opacity-50"
                  style={{ background: "var(--bg-elevated)", color: "var(--text-muted)" }}
                  title={lang === "fa" ? "بازگشت به تنظیمات پیش‌فرض" : "Reset plugin settings to defaults"}
                >
                  <RotateCcw className="h-2.5 w-2.5" />
                  <span>{lang === "fa" ? "بازنشانی" : "Reset"}</span>
                </button>
              </div>
              <div
                className="flex gap-1 rounded-lg p-1"
                style={{ background: "var(--bg-elevated)", border: "1px solid var(--border-subtle)" }}
              >
                {modeBtn("configless", t(lang, "configless"))}
                {modeBtn("real_core", t(lang, "realCore"))}
              </div>
            </div>

            <div className="flex flex-col gap-1.5">
              <span className="text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                {t(lang, "ipVersion")}
              </span>
              <div className="flex gap-1 rounded-lg p-1" style={{ background: "var(--bg-elevated)" }}>
                {ipBtn("dual_stack", t(lang, "dualStack"))}
                {ipBtn("v4_only", t(lang, "v4Only"))}
                {ipBtn("v6_only", t(lang, "v6Only"))}
              </div>
            </div>

            <label className="flex flex-col gap-1.5 text-xs">
              <span className="font-medium" style={{ color: "var(--text-secondary)" }}>
                {t(lang, "preset")}
              </span>
              <select
                className="pf-input"
                disabled={disabled}
                value={settings.preset}
                onChange={(e) => {
                  const p = e.target.value as ScanPreset;
                  if (p !== "custom") {
                    update({ preset: p, weights: PRESET_WEIGHTS[p] });
                  }
                }}
              >
                {PRESETS.map((p) => (
                  <option key={p} value={p}>
                    {presetLabel(lang, p)}
                  </option>
                ))}
              </select>
            </label>

            <div className="grid grid-cols-2 items-end gap-2.5">
              <label className="flex flex-col gap-1 text-xs">
                <span className="truncate" style={{ color: "var(--text-secondary)" }}>
                  {t(lang, "candidates")}
                </span>
                <input
                  type="number"
                  min={1}
                  max={20000}
                  disabled={disabled}
                  className="pf-input font-mono-num"
                  value={settings.max_candidates}
                  onChange={(e) =>
                    update({ max_candidates: Math.max(1, Number(e.target.value) || 1) })
                  }
                />
              </label>
              <label className="flex flex-col gap-1 text-xs">
                <span className="truncate" style={{ color: "var(--text-secondary)" }}>
                  {t(lang, "ports")}
                </span>
                <input
                  type="text"
                  disabled={disabled}
                  className="pf-input font-mono-num"
                  value={portsText}
                  onChange={(e) => setPortsText(e.target.value)}
                  onBlur={(e) => update({ ports: parsePorts(e.target.value) })}
                />
              </label>
              <label className="flex flex-col gap-1 text-xs">
                <span className="truncate" style={{ color: "var(--text-secondary)" }}>
                  {t(lang, "timeoutMs")}
                </span>
                <input
                  type="number"
                  min={250}
                  max={30000}
                  disabled={disabled}
                  className="pf-input font-mono-num"
                  value={settings.timeout_ms}
                  onChange={(e) =>
                    update({ timeout_ms: Math.max(250, Number(e.target.value) || 4000) })
                  }
                />
              </label>
              <label className="flex flex-col gap-1 text-xs">
                <span className="truncate" style={{ color: "var(--text-secondary)" }}>
                  {t(lang, "concurrency")}
                </span>
                <input
                  type="number"
                  min={1}
                  max={512}
                  disabled={disabled}
                  className="pf-input font-mono-num"
                  value={settings.initial_concurrency}
                  onChange={(e) => {
                    const init = Math.max(1, Number(e.target.value) || 1);
                    update({
                      min_concurrency: Math.max(1, Math.floor(init / 4)),
                      initial_concurrency: init,
                      max_concurrency: Math.max(init, init * 2),
                    });
                  }}
                />
              </label>
            </div>

            <section
              className="flex flex-col gap-0.5 rounded-xl p-3"
              style={{ background: "var(--bg-elevated)", border: "1px solid var(--border-subtle)" }}
            >
              <span className="mb-1 text-xs font-semibold" style={{ color: "var(--text-primary)" }}>
                {t(lang, "stages")}
              </span>
              {toggle(t(lang, "stageTls"), settings.enable_tls_probe, (v) =>
                update({ enable_tls_probe: v }),
              )}
              {toggle(t(lang, "stageTrace"), settings.enable_edge_trace, (v) =>
                update({ enable_edge_trace: v }),
              )}
              {toggle(t(lang, "stageThroughput"), settings.enable_throughput, (v) =>
                update({ enable_throughput: v }),
              )}
              {toggle(t(lang, "stageWs"), settings.enable_ws_upgrade, (v) =>
                update({ enable_ws_upgrade: v }),
              )}
            </section>

            <label
              className={`flex flex-col gap-1 text-xs ${
                settings.mode === "real_core" || settings.continuous_scan ? "opacity-55" : ""
              }`}
            >
              <span style={{ color: "var(--text-secondary)" }}>{t(lang, "recheckTop")}</span>
              <input
                type="number"
                min={0}
                max={100}
                disabled={disabled || settings.mode === "real_core" || settings.continuous_scan}
                className="pf-input font-mono-num"
                value={settings.recheck_top_n}
                onChange={(e) =>
                  update({ recheck_top_n: Math.max(0, Number(e.target.value) || 0) })
                }
              />
              {(settings.mode === "real_core" || settings.continuous_scan) && (
                <span className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                  {lang === "fa"
                    ? "فقط در حالت Config-less تک‌دوره اجرا می‌شود."
                    : "Applies only to single-pass Config-less mode."}
                </span>
              )}
            </label>

            <section
              className="flex flex-col gap-1 rounded-xl p-3"
              style={{ background: "var(--bg-elevated)", border: "1px solid var(--border-subtle)" }}
            >
              <span className="mb-1 text-xs font-semibold" style={{ color: "var(--text-primary)" }}>
                {t(lang, "huntSection")}
              </span>
              {toggle(t(lang, "whitelistHunt"), settings.whitelist_hunt, (enabled) =>
                update(
                  enabled
                    ? {
                        whitelist_hunt: true,
                        enable_pruner: false,
                        enable_neighbor_expansion: true,
                        allow_l4_only_fallback: true,
                        stop_after_n: settings.stop_after_n > 0 ? settings.stop_after_n : 5,
                      }
                    : {
                        whitelist_hunt: false,
                        enable_pruner: true,
                      },
                ),
              )}
              {toggle(t(lang, "neighborExpand"), settings.enable_neighbor_expansion, (v) =>
                update({ enable_neighbor_expansion: v }),
              )}
              {toggle(t(lang, "keepL4Only"), settings.allow_l4_only_fallback, (v) =>
                update({ allow_l4_only_fallback: v }),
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
                  disabled={disabled}
                  className="pf-input font-mono-num"
                  value={settings.stop_after_n}
                  onChange={(e) =>
                    update({ stop_after_n: Math.max(0, Number(e.target.value) || 0) })
                  }
                />
              </label>
              <label className="mt-1 flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>{t(lang, "maxKeptResults")}</span>
                <input
                  type="number"
                  min={20}
                  max={2000}
                  disabled={disabled}
                  className="pf-input font-mono-num"
                  value={settings.max_kept_results}
                  onChange={(e) =>
                    update({ max_kept_results: Math.max(20, Number(e.target.value) || 250) })
                  }
                />
              </label>
            </section>
          </>
        )}

        {tab === "targets" && (
          <>
            <section
              className="flex flex-col gap-2 rounded-xl p-3"
              style={{ background: "var(--bg-elevated)", border: "1px solid var(--border-subtle)" }}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold" style={{ color: "var(--text-primary)" }}>
                  {t(lang, "customCidrs")}
                </span>
                <button
                  type="button"
                  disabled={disabled}
                  onClick={() => setPendingReset("cidrs")}
                  className="inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[10px] font-medium cursor-pointer disabled:opacity-50"
                  style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                >
                  <RotateCcw className="h-2.5 w-2.5" />
                  <span>{t(lang, "resetDefaults")}</span>
                </button>
              </div>
              <div className="flex items-center justify-between text-[10px]" style={{ color: "var(--text-muted)" }}>
                <span>{t(lang, "rangesHint")}</span>
                <span className="font-mono-num shrink-0 font-medium">
                  {v4Count} v4 · {v6Count} v6
                </span>
              </div>
              <div className="grid grid-cols-3 gap-1.5">
                {CDN_PROFILES.map((profile) => {
                  const selected = activeCdn === profile.id;
                  return (
                    <button
                      key={profile.id}
                      type="button"
                      disabled={disabled || fetchingCdn !== null}
                      onClick={() => void handleApplyCdnProfile(profile.id)}
                      title={profile.note[lang]}
                      className="rounded-lg px-2 py-1 text-[10px] font-medium transition cursor-pointer disabled:opacity-50"
                      style={{
                        background: selected ? "var(--accent-soft)" : "var(--bg-panel)",
                        color: selected ? "var(--accent)" : "var(--text-secondary)",
                        border: `1px solid ${selected ? "var(--accent)" : "var(--border-subtle)"}`,
                      }}
                    >
                      {fetchingCdn === profile.id ? "…" : profile.shortLabel}
                    </button>
                  );
                })}
              </div>
              {cdnHint && (
                <p className="text-[10px] leading-relaxed" style={{ color: "var(--accent)" }}>
                  {cdnHint}
                </p>
              )}
              <textarea
                rows={11}
                disabled={disabled}
                placeholder={"104.16.0.0/13\n2606:4700::/32"}
                className="pf-input pf-scroll font-mono-num resize-y text-[11px] leading-relaxed"
                value={cidrText}
                onChange={(e) => {
                  setCidrText(e.target.value);
                  update({ custom_cidrs: parseList(e.target.value) });
                }}
              />
            </section>

            <div className="grid grid-cols-1 gap-2.5">
              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>{t(lang, "sni")}</span>
                <input
                  type="text"
                  disabled={disabled}
                  className="pf-input font-mono-num"
                  value={settings.tls.sni ?? ""}
                  onChange={(e) => updateTls({ sni: e.target.value || null })}
                />
              </label>
              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>{t(lang, "hostHeader")}</span>
                <input
                  type="text"
                  disabled={disabled}
                  className="pf-input font-mono-num"
                  value={settings.tls.host_header ?? ""}
                  onChange={(e) => updateTls({ host_header: e.target.value || null })}
                />
              </label>
              <section
                className="flex flex-col gap-1.5 rounded-xl p-3"
                style={{ background: "var(--bg-elevated)", border: "1px solid var(--border-subtle)" }}
              >
                <span className="text-xs font-semibold" style={{ color: "var(--text-primary)" }}>
                  {t(lang, "sniPool")}
                </span>
                <span className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                  {t(lang, "sniPoolHint")}
                </span>
                <textarea
                  rows={4}
                  disabled={disabled}
                  className="pf-input pf-scroll font-mono-num resize-y text-[11px] leading-relaxed"
                  value={sniPoolText}
                  onChange={(e) => {
                    setSniPoolText(e.target.value);
                    updateTls({ sni_candidates: parseList(e.target.value) });
                  }}
                />
              </section>
              {settings.enable_ws_upgrade && (
                <label className="flex flex-col gap-1 text-xs">
                  <span style={{ color: "var(--text-secondary)" }}>{t(lang, "wsPath")}</span>
                  <input
                    type="text"
                    disabled={disabled}
                    placeholder="/ws"
                    className="pf-input font-mono-num"
                    value={settings.ws_path ?? ""}
                    onChange={(e) => update({ ws_path: e.target.value || null })}
                  />
                </label>
              )}
              <div className="grid grid-cols-2 items-end gap-2">
                <label className="flex flex-col gap-1 text-xs">
                  <span className="truncate" style={{ color: "var(--text-secondary)" }}>
                    {t(lang, "allowPops")}
                  </span>
                  <input
                    type="text"
                    disabled={disabled}
                    placeholder="FRA, AMS"
                    className="pf-input font-mono-num"
                    value={allowPopsText}
                    onChange={(e) => setAllowPopsText(e.target.value)}
                    onBlur={(e) => update({ allowed_pops: parseList(e.target.value) })}
                  />
                </label>
                <label className="flex flex-col gap-1 text-xs">
                  <span className="truncate" style={{ color: "var(--text-secondary)" }}>
                    {t(lang, "blockedPops")}
                  </span>
                  <input
                    type="text"
                    disabled={disabled}
                    placeholder="DXB"
                    className="pf-input font-mono-num"
                    value={blockedPopsText}
                    onChange={(e) => setBlockedPopsText(e.target.value)}
                    onBlur={(e) => update({ blocked_pops: parseList(e.target.value) })}
                  />
                </label>
              </div>
            </div>
          </>
        )}

        {tab === "core" && (
          <section
            className="flex flex-col gap-3 rounded-xl p-3.5"
            style={{ background: "var(--bg-elevated)", border: "1px solid var(--border-subtle)" }}
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold">
                <Shield className="h-3.5 w-3.5" style={{ color: "var(--accent)" }} />
                <span>{t(lang, "coreSection")}</span>
              </div>
              {coreInfo ? (
                <span
                  className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-medium"
                  style={{ background: "var(--success-soft)", color: "var(--success)" }}
                >
                  <CheckCircle2 className="h-3 w-3" />
                  {coreInfo.tag}
                </span>
              ) : (
                <span
                  className="rounded-full px-2 py-0.5 text-[10px] font-medium"
                  style={{ background: "var(--warning-soft)", color: "var(--warning)" }}
                >
                  {t(lang, "coreMissing")}
                </span>
              )}
            </div>

            <button
              type="button"
              disabled={downloadingCore || disabled}
              onClick={onDownloadCore}
              className="flex w-full items-center justify-center gap-1.5 rounded-lg px-3 py-2 text-xs font-medium transition cursor-pointer disabled:opacity-60"
              style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
            >
              {downloadingCore ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Download className="h-3.5 w-3.5" />
              )}
              <span>{downloadingCore ? t(lang, "downloadingCore") : t(lang, "downloadCore")}</span>
            </button>

            <div className="flex flex-col gap-1.5 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span style={{ color: "var(--text-secondary)" }}>{t(lang, "testUri")}</span>
                <div className="flex items-center gap-1">
                  <button
                    type="button"
                    disabled={disabled}
                    onClick={async () => {
                      try {
                        const text = await navigator.clipboard.readText();
                        if (text.trim()) updateCore({ test_uri: text.trim() });
                      } catch {
                        // Ignore clipboard permission errors.
                      }
                    }}
                    title="Paste"
                    className="inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[10px] font-medium cursor-pointer disabled:opacity-50"
                    style={{ background: "var(--bg-panel)", color: "var(--text-secondary)" }}
                  >
                    <ClipboardPaste className="h-3 w-3" />
                    <span>{lang === "fa" ? "پیست" : "Paste"}</span>
                  </button>
                  <button
                    type="button"
                    disabled={disabled || !settings.core.test_uri}
                    onClick={() => updateCore({ test_uri: null })}
                    title="Clear"
                    className="inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[10px] font-medium cursor-pointer disabled:opacity-40"
                    style={{ background: "var(--danger-soft)", color: "var(--danger)" }}
                  >
                    <Trash2 className="h-3 w-3" />
                    <span>{lang === "fa" ? "پاک" : "Clear"}</span>
                  </button>
                </div>
              </div>
              {settings.core.raw_outbound_json?.trim() && (
                <span
                  className="inline-flex w-fit rounded-full px-2 py-0.5 text-[10px] font-medium"
                  style={{ background: "var(--success-soft)", color: "var(--success)" }}
                >
                  {t(lang, "rawJsonActive")}
                </span>
              )}
              <textarea
                rows={4}
                disabled={disabled}
                placeholder="vless://... | vmess://... | trojan://..."
                className="pf-input pf-scroll font-mono-num resize-y text-[11px]"
                value={settings.core.test_uri ?? ""}
                onChange={(e) => updateCore({ test_uri: e.target.value || null })}
              />
            </div>

            <div className="grid grid-cols-2 items-end gap-2.5">
              <label className="flex flex-col gap-1 text-xs" title="e.g. merge, oob, or raw JSON">
                <span className="truncate" style={{ color: "var(--text-secondary)" }}>
                  {t(lang, "finalmask")}
                </span>
                <input
                  type="text"
                  disabled={disabled}
                  placeholder="merge / oob"
                  className="pf-input font-mono-num"
                  value={settings.core.finalmask ?? ""}
                  onChange={(e) => updateCore({ finalmask: e.target.value || null })}
                />
              </label>
              <label className="flex flex-col gap-1 text-xs">
                <span className="truncate" style={{ color: "var(--text-secondary)" }}>
                  {t(lang, "fingerprint")}
                </span>
                <input
                  type="text"
                  disabled={disabled}
                  placeholder="chrome"
                  className="pf-input font-mono-num"
                  value={settings.tls.fingerprint ?? ""}
                  onChange={(e) => updateTls({ fingerprint: e.target.value || null })}
                />
              </label>
              <label className="flex flex-col gap-1 text-xs">
                <span className="truncate" style={{ color: "var(--text-secondary)" }}>
                  {t(lang, "poolBatch")}
                </span>
                <input
                  type="number"
                  min={1}
                  max={64}
                  disabled={disabled}
                  className="pf-input font-mono-num"
                  value={settings.core.pool_batch_size}
                  onChange={(e) =>
                    updateCore({ pool_batch_size: Math.max(1, Number(e.target.value) || 16) })
                  }
                />
              </label>
              <label className="flex flex-col gap-1 text-xs">
                <span className="truncate" style={{ color: "var(--text-secondary)" }}>
                  {t(lang, "topCore")}
                </span>
                <input
                  type="number"
                  min={1}
                  max={200}
                  disabled={disabled}
                  className="pf-input font-mono-num"
                  value={settings.core.top_candidates}
                  onChange={(e) =>
                    updateCore({ top_candidates: Math.max(1, Number(e.target.value) || 40) })
                  }
                />
              </label>
            </div>

            <label className="flex flex-col gap-1 text-xs">
              <span style={{ color: "var(--text-secondary)" }}>{t(lang, "cipherSuites")}</span>
              <input
                type="text"
                disabled={disabled}
                placeholder="TLS_AES_128_GCM_SHA256"
                className="pf-input font-mono-num"
                value={settings.tls.cipher_suites ?? ""}
                onChange={(e) => updateTls({ cipher_suites: e.target.value || null })}
              />
            </label>
          </section>
        )}
      </div>

      <ConfirmModal
        open={pendingReset !== null}
        lang={lang}
        title={
          pendingReset === "all"
            ? lang === "fa"
              ? "بازنشانی تنظیمات پلاگین؟"
              : "Reset plugin settings?"
            : lang === "fa"
              ? "بازنشانی رنج‌های کلودفلر؟"
              : "Reset Cloudflare CIDR ranges?"
        }
        message={
          pendingReset === "all"
            ? lang === "fa"
              ? "تمام تنظیمات فعلی این اسکنر به مقدار پیش‌فرض برمی‌گردند."
              : "All current scanner settings for this plugin will be reverted to defaults."
            : lang === "fa"
              ? "لیست فعلی آی‌پی‌ها با رنج‌های پیش‌فرض IPv4 و IPv6 کلودفلر جایگزین می‌شود."
              : "Your current target list will be replaced with the default Cloudflare IPv4 and active IPv6 /48 ranges."
        }
        confirmLabel={lang === "fa" ? "بازنشانی" : "Reset"}
        onConfirm={() => {
          if (pendingReset === "all") {
            handleResetAll();
          } else if (pendingReset === "cidrs") {
            resetDefaultCidrs();
          }
          setPendingReset(null);
        }}
        onCancel={() => setPendingReset(null)}
      />
    </aside>
  );
}