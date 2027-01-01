import { getCurrentWebview } from "@tauri-apps/api/webview";
import {
  Check,
  CheckCircle2,
  ClipboardPaste,
  Code2,
  Copy,
  Cpu,
  Download,
  FlaskConical,
  FolderOpen,
  Info,
  Loader2,
  RotateCcw,
  Shield,
  Trash2,
  XCircle,
} from "lucide-react";
import { useEffect, useState } from "react";
import {
  downloadCustomCore,
  downloadUsqueCore,
  getInstalledCustomCore,
  getInstalledUsque,
  listPlugins,
  previewOutboundJson,
  removeInstalledCore,
  setLocalCoreBinary,
  validateCoreConfig,
  type PluginDescriptor,
} from "../api";
import { useCopy } from "../hooks/useCopy";
import { t } from "../i18n";
import type { InstalledCoreInfo, Lang, ScanSettings } from "../types";
import { ConfirmModal } from "./ConfirmModal";

interface CoreManagerViewProps {
  lang: Lang;
  settings: ScanSettings;
  coreInfo: InstalledCoreInfo | null;
  downloadingCore: boolean;
  onChange: (next: ScanSettings) => void;
  onDownloadCore: () => void;
}

type CoreTab = "binaries" | "editor";
type ExternalCoreItem = NonNullable<PluginDescriptor["manifest"]["external_cores"]>[number];

interface CoreRowModel {
  engineId: string;
  name: string;
  badge: string;
  description: string;
  info: InstalledCoreInfo | null;
  downloading: boolean;
  error: string | null;
  onDownload: () => void;
}

export function CoreManagerView({
  lang,
  settings,
  coreInfo,
  downloadingCore,
  onChange,
  onDownloadCore,
}: CoreManagerViewProps) {
  const isFa = lang === "fa";
  const [tab, setTab] = useState<CoreTab>("binaries");
  const [validating, setValidating] = useState(false);
  const [usqueInfo, setUsqueInfo] = useState<InstalledCoreInfo | null>(null);
  const [downloadingUsque, setDownloadingUsque] = useState(false);
  const [usqueError, setUsqueError] = useState<string | null>(null);
  const [pluginCores, setPluginCores] = useState<ExternalCoreItem[]>([]);
  const [customCoreInfo, setCustomCoreInfo] = useState<Record<string, InstalledCoreInfo | null>>(
    {},
  );
  const [downloadingCustom, setDownloadingCustom] = useState<string | null>(null);
  const [coreErrs, setCoreErrs] = useState<Record<string, string>>({});
  const [localPaths, setLocalPaths] = useState<Record<string, string>>({});
  const [expandedLocal, setExpandedLocal] = useState<Record<string, boolean>>({});
  const [expandedDetails, setExpandedDetails] = useState<Record<string, boolean>>({});
  const [dropTargetCore, setDropTargetCore] = useState<string>("xray-patterniha");
  const [localBusy, setLocalBusy] = useState<string | null>(null);
  const [confirmClearRaw, setConfirmClearRaw] = useState(false);
  const [feedback, setFeedback] = useState<{ ok: boolean; text: string } | null>(null);
  const { copiedKey, copy } = useCopy(1300);

  useEffect(() => {
    getInstalledUsque()
      .then((info) => {
        if (info) setUsqueInfo(info);
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    listPlugins()
      .then((plugins) => {
        const seen = new Set<string>(["xray-patterniha", "usque"]);
        const extras: ExternalCoreItem[] = [];
        for (const p of plugins) {
          for (const c of p.manifest.external_cores ?? []) {
            if (!seen.has(c.engine_id)) {
              seen.add(c.engine_id);
              extras.push(c);
            }
          }
        }
        setPluginCores(extras);
        for (const c of extras) {
          getInstalledCustomCore(c.engine_id)
            .then((info) => setCustomCoreInfo((prev) => ({ ...prev, [c.engine_id]: info })))
            .catch(() => {});
        }
      })
      .catch(() => {});
  }, []);

  const handleDownloadCustomCore = async (engineId: string) => {
    setDownloadingCustom(engineId);
    setCoreErrs((prev) => ({ ...prev, [engineId]: "" }));
    try {
      const info = await downloadCustomCore(engineId);
      setCustomCoreInfo((prev) => ({ ...prev, [engineId]: info }));
    } catch (err: unknown) {
      setCoreErrs((prev) => ({ ...prev, [engineId]: String(err) }));
    } finally {
      setDownloadingCustom(null);
    }
  };

  const handleDownloadUsque = async () => {
    setDownloadingUsque(true);
    setUsqueError(null);
    try {
      setUsqueInfo(await downloadUsqueCore());
    } catch (err: unknown) {
      setUsqueError(String(err));
    } finally {
      setDownloadingUsque(false);
    }
  };

  const applyLocalBinary = async (engineId: string, path: string) => {
    const clean = path.trim();
    if (!clean) return;
    setLocalBusy(engineId);
    setCoreErrs((prev) => ({ ...prev, [engineId]: "" }));
    try {
      const info = await setLocalCoreBinary(engineId, clean);
      if (engineId === "xray-patterniha") {
        onChange({
          ...settings,
          core: { ...settings.core, binary_path: info.binary_path, expected_sha256: info.sha256 },
        });
      } else if (engineId === "usque") {
        setUsqueInfo(info);
      } else {
        setCustomCoreInfo((prev) => ({ ...prev, [engineId]: info }));
      }
      setLocalPaths((prev) => ({ ...prev, [engineId]: "" }));
      setExpandedLocal((prev) => ({ ...prev, [engineId]: false }));
    } catch (err: unknown) {
      setCoreErrs((prev) => ({ ...prev, [engineId]: String(err) }));
    } finally {
      setLocalBusy(null);
    }
  };

  const handleRemoveCore = async (engineId: string) => {
    setLocalBusy(engineId);
    try {
      await removeInstalledCore(engineId);
      if (engineId === "xray-patterniha") {
        onChange({
          ...settings,
          core: { ...settings.core, binary_path: null, expected_sha256: null },
        });
      } else if (engineId === "usque") {
        setUsqueInfo(null);
      } else {
        setCustomCoreInfo((prev) => ({ ...prev, [engineId]: null }));
      }
    } catch (err: unknown) {
      setCoreErrs((prev) => ({ ...prev, [engineId]: String(err) }));
    } finally {
      setLocalBusy(null);
    }
  };

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    let mounted = true;
    getCurrentWebview()
      .onDragDropEvent((event) => {
        if (!mounted || event.payload.type !== "drop") return;
        const dropped = event.payload.paths?.[0];
        if (dropped) {
          void applyLocalBinary(dropTargetCore, dropped);
        }
      })
      .then((fn) => {
        if (mounted) unlisten = fn;
        else fn();
      })
      .catch(() => {});
    return () => {
      mounted = false;
      unlisten?.();
    };
  });

  const updateCore = (patch: Partial<ScanSettings["core"]>) =>
    onChange({ ...settings, core: { ...settings.core, ...patch } });

  const handleConvertUri = async () => {
    const uri = settings.core.test_uri?.trim();
    if (!uri) {
      setFeedback({ ok: false, text: "Paste a vless://, vmess://, or trojan:// URI first." });
      return;
    }
    setFeedback(null);
    try {
      const json = await previewOutboundJson(uri, settings);
      updateCore({ raw_outbound_json: json });
    } catch (err: unknown) {
      setFeedback({ ok: false, text: String(err) });
    }
  };

  const handleValidate = async () => {
    const bin = settings.core.binary_path ?? coreInfo?.binary_path;
    const raw = settings.core.raw_outbound_json?.trim();
    if (!bin) {
      setFeedback({ ok: false, text: "Download Xray-core before running validation." });
      return;
    }
    if (!raw) {
      setFeedback({ ok: false, text: "Convert a URI to JSON or paste a raw outbound JSON first." });
      return;
    }
    setValidating(true);
    setFeedback(null);
    try {
      const output = await validateCoreConfig(bin, raw);
      setFeedback({ ok: true, text: `${t(lang, "validationOk")}: ${output}` });
    } catch (err: unknown) {
      setFeedback({ ok: false, text: String(err) });
    } finally {
      setValidating(false);
    }
  };

  const hasRaw = Boolean(settings.core.raw_outbound_json?.trim());

  const coreRows: CoreRowModel[] = [
    {
      engineId: "xray-patterniha",
      name: "Xray-core",
      badge: "patterniha/Xray-core",
      description: isFa
        ? "هسته اصلی تست واقعی VLESS / VMess / Trojan / WireGuard و FinalMask."
        : "Primary engine for VLESS, VMess, Trojan, WireGuard & FinalMask verification.",
      info: coreInfo,
      downloading: downloadingCore,
      error: coreErrs["xray-patterniha"] || null,
      onDownload: onDownloadCore,
    },
    {
      engineId: "usque",
      name: "usque",
      badge: "MASQUE H3/H2",
      description: isFa
        ? "هسته متن‌باز Cloudflare WARP MASQUE (RFC 9484 CONNECT-IP)."
        : "Open-source Cloudflare WARP MASQUE (RFC 9484 CONNECT-IP) core.",
      info: usqueInfo,
      downloading: downloadingUsque,
      error: usqueError || coreErrs["usque"] || null,
      onDownload: () => void handleDownloadUsque(),
    },
    ...pluginCores.map((core) => ({
      engineId: core.engine_id,
      name: core.name[lang] || core.name.en,
      badge: core.github_repo,
      description: core.description[lang] || core.description.en,
      info: customCoreInfo[core.engine_id] ?? null,
      downloading: downloadingCustom === core.engine_id,
      error: coreErrs[core.engine_id] || null,
      onDownload: () => void handleDownloadCustomCore(core.engine_id),
    })),
  ];

  const installedCount = coreRows.filter((c) => Boolean(c.info)).length;

  return (
    <div className="pf-scroll flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-col gap-0.5">
          <h1 className="text-base font-semibold">{t(lang, "coreManagerTitle")}</h1>
          <p className="text-xs" style={{ color: "var(--text-secondary)" }}>
            {t(lang, "coreManagerDesc")}
          </p>
        </div>

        <div
          className="flex gap-1 rounded-xl p-1"
          style={{ background: "var(--bg-panel)", border: "1px solid var(--border-subtle)" }}
        >
          <button
            type="button"
            onClick={() => setTab("binaries")}
            className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer"
            style={{
              background: tab === "binaries" ? "var(--accent-soft)" : "transparent",
              color: tab === "binaries" ? "var(--accent)" : "var(--text-secondary)",
            }}
          >
            <Cpu className="h-3.5 w-3.5" />
            <span>
              {isFa ? `هسته‌ها (${installedCount}/${coreRows.length})` : `Cores (${installedCount}/${coreRows.length})`}
            </span>
          </button>
          <button
            type="button"
            onClick={() => setTab("editor")}
            className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer"
            style={{
              background: tab === "editor" ? "var(--accent-soft)" : "transparent",
              color: tab === "editor" ? "var(--accent)" : "var(--text-secondary)",
            }}
          >
            <Code2 className="h-3.5 w-3.5" />
            <span>{isFa ? "ویرایشگر Xray JSON" : "Xray Outbound Editor"}</span>
          </button>
        </div>
      </div>

      {tab === "binaries" && (
        <div className="flex flex-col gap-3">
          <div className="grid grid-cols-1 items-start gap-3 xl:grid-cols-2">
            {coreRows.map((row) => {
              const showLocal = Boolean(expandedLocal[row.engineId]);
              const showDetails = Boolean(expandedDetails[row.engineId]);
              const busyLocal = localBusy === row.engineId;
              return (
                <section
                  key={row.engineId}
                  onMouseEnter={() => setDropTargetCore(row.engineId)}
                  className="flex flex-col gap-2.5 rounded-2xl p-3.5 transition-colors"
                  style={{
                    background: "var(--bg-panel)",
                    border: `1px solid ${dropTargetCore === row.engineId ? "var(--border-strong)" : "var(--border-subtle)"}`,
                  }}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                      <Shield className="h-4 w-4 shrink-0" style={{ color: "var(--accent)" }} />
                      <span className="text-sm font-semibold">{row.name}</span>
                      <span
                        className="font-mono-num rounded-full px-2 py-0.5 text-[10px]"
                        style={{ background: "var(--bg-elevated)", color: "var(--text-muted)" }}
                      >
                        {row.badge}
                      </span>
                      {row.info ? (
                        <span
                          className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-medium"
                          style={{ background: "var(--success-soft)", color: "var(--success)" }}
                        >
                          <CheckCircle2 className="h-3 w-3" />
                          {row.info.tag}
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

                    <div className="flex shrink-0 items-center gap-1">
                      <button
                        type="button"
                        disabled={row.downloading}
                        onClick={row.onDownload}
                        className="inline-flex items-center gap-1 rounded-lg px-2.5 py-1.5 text-[11px] font-medium text-white cursor-pointer disabled:opacity-60"
                        style={{ background: "var(--accent)" }}
                      >
                        {row.downloading ? (
                          <Loader2 className="h-3 w-3 animate-spin" />
                        ) : (
                          <Download className="h-3 w-3" />
                        )}
                        <span>
                          {row.downloading
                            ? "…"
                            : row.info
                              ? isFa
                                ? "بروزرسانی"
                                : "Update"
                              : isFa
                                ? "دانلود"
                                : "Download"}
                        </span>
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          setExpandedLocal((prev) => ({
                            ...prev,
                            [row.engineId]: !showLocal,
                          }))
                        }
                        title={isFa ? "نصب دستی / Drag & Drop" : "Local binary / Drag & Drop"}
                        className="inline-flex items-center gap-1 rounded-lg px-2 py-1.5 text-[11px] font-medium cursor-pointer"
                        style={{
                          background: showLocal ? "var(--accent-soft)" : "var(--bg-elevated)",
                          color: showLocal ? "var(--accent)" : "var(--text-secondary)",
                        }}
                      >
                        <FolderOpen className="h-3.5 w-3.5" />
                        <span>{isFa ? "دستی" : "Local"}</span>
                      </button>
                      {row.info && (
                        <>
                          <button
                            type="button"
                            onClick={() =>
                              setExpandedDetails((prev) => ({
                                ...prev,
                                [row.engineId]: !showDetails,
                              }))
                            }
                            title="SHA-256 & Path"
                            className="rounded-lg p-1.5 cursor-pointer"
                            style={{
                              background: showDetails ? "var(--accent-soft)" : "var(--bg-elevated)",
                              color: showDetails ? "var(--accent)" : "var(--text-muted)",
                            }}
                          >
                            <Info className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            disabled={busyLocal}
                            onClick={() => void handleRemoveCore(row.engineId)}
                            title={isFa ? "حذف هسته" : "Remove"}
                            className="rounded-lg p-1.5 cursor-pointer"
                            style={{ background: "var(--danger-soft)", color: "var(--danger)" }}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </>
                      )}
                    </div>
                  </div>

                  <p className="truncate text-[11px]" style={{ color: "var(--text-secondary)" }} title={row.description}>
                    {row.description}
                  </p>

                  {row.error && (
                    <span className="font-mono-num break-all text-[11px]" style={{ color: "var(--danger)" }}>
                      {row.error}
                    </span>
                  )}

                  {showDetails && row.info && (
                    <div
                      className="flex flex-col gap-1 rounded-xl p-2.5 text-[11px]"
                      style={{ background: "var(--bg-elevated)", color: "var(--text-muted)" }}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono-num truncate" title={row.info.binary_path}>
                          {t(lang, "binaryPathLabel")}: {row.info.binary_path}
                        </span>
                        <button
                          type="button"
                          onClick={() => void copy(row.info?.binary_path ?? "", `p:${row.engineId}`)}
                          className="shrink-0 cursor-pointer"
                        >
                          {copiedKey === `p:${row.engineId}` ? (
                            <Check className="h-3 w-3" style={{ color: "var(--success)" }} />
                          ) : (
                            <Copy className="h-3 w-3" />
                          )}
                        </button>
                      </div>
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono-num truncate" title={row.info.sha256}>
                          {t(lang, "sha256Label")}: {row.info.sha256}
                        </span>
                        <button
                          type="button"
                          onClick={() => void copy(row.info?.sha256 ?? "", `s:${row.engineId}`)}
                          className="shrink-0 cursor-pointer"
                        >
                          {copiedKey === `s:${row.engineId}` ? (
                            <Check className="h-3 w-3" style={{ color: "var(--success)" }} />
                          ) : (
                            <Copy className="h-3 w-3" />
                          )}
                        </button>
                      </div>
                    </div>
                  )}

                  {showLocal && (
                    <div
                      className="flex items-center gap-1.5 border-t pt-2"
                      style={{ borderColor: "var(--border-subtle)" }}
                    >
                      <input
                        type="text"
                        placeholder={
                          isFa
                            ? "مسیر فایل هسته یا Drag & Drop روی کارت..."
                            : "Binary path or Drag & Drop onto card..."
                        }
                        className="pf-input font-mono-num min-w-0 flex-1 text-[11px]"
                        value={localPaths[row.engineId] ?? ""}
                        onFocus={() => setDropTargetCore(row.engineId)}
                        onChange={(e) =>
                          setLocalPaths((prev) => ({ ...prev, [row.engineId]: e.target.value }))
                        }
                      />
                      <button
                        type="button"
                        disabled={busyLocal || !(localPaths[row.engineId] ?? "").trim()}
                        onClick={() => void applyLocalBinary(row.engineId, localPaths[row.engineId] ?? "")}
                        className="shrink-0 rounded-lg px-2.5 py-1.5 text-[11px] font-medium text-white cursor-pointer disabled:opacity-40"
                        style={{ background: "var(--accent)" }}
                      >
                        {isFa ? "ثبت" : "Install"}
                      </button>
                    </div>
                  )}
                </section>
              );
            })}
          </div>

          <section
            className="flex flex-wrap items-center justify-between gap-3 rounded-2xl px-4 py-3"
            style={{ background: "var(--bg-panel)", border: "1px solid var(--border-subtle)" }}
          >
            <div className="flex flex-wrap items-center gap-2">
              <Shield className="h-4 w-4" style={{ color: "var(--success)" }} />
              <span className="text-xs font-semibold">AmneziaWG / WireGuard & DNS Codecs</span>
              <span
                className="rounded-full px-2 py-0.5 text-[10px] font-medium"
                style={{ background: "var(--success-soft)", color: "var(--success)" }}
              >
                {isFa ? "داخلی (Rust)" : "Built-in (Rust)"}
              </span>
            </div>
            <div className="flex flex-wrap gap-1.5 text-[10px]" style={{ color: "var(--text-muted)" }}>
              {["Noise_IKpsk2", "I1–I5 CPS", "Auto-Tuner", "RFC 1035 / EDNS0", "DoT / DoH / QUIC"].map(
                (cap) => (
                  <span
                    key={cap}
                    className="font-mono-num rounded-md px-2 py-0.5"
                    style={{ background: "var(--bg-elevated)" }}
                  >
                    {cap}
                  </span>
                ),
              )}
            </div>
          </section>
        </div>
      )}

      {tab === "editor" && (
        <section
          className="flex flex-col gap-3 rounded-2xl p-4"
          style={{ background: "var(--bg-panel)", border: "1px solid var(--border-subtle)" }}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-semibold">{t(lang, "testUri")}</span>
            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                onClick={async () => {
                  try {
                    const text = await navigator.clipboard.readText();
                    if (text.trim()) updateCore({ test_uri: text.trim() });
                  } catch {
                    // Ignore clipboard permission errors.
                  }
                }}
                className="inline-flex items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs font-medium cursor-pointer"
                style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)" }}
              >
                <ClipboardPaste className="h-3.5 w-3.5" />
                <span>{isFa ? "پیست" : "Paste"}</span>
              </button>
              <button
                type="button"
                disabled={!settings.core.test_uri}
                onClick={() => updateCore({ test_uri: null })}
                className="inline-flex items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs font-medium cursor-pointer disabled:opacity-40"
                style={{ background: "var(--danger-soft)", color: "var(--danger)" }}
              >
                <Trash2 className="h-3.5 w-3.5" />
                <span>{isFa ? "پاک" : "Clear"}</span>
              </button>
              <button
                type="button"
                onClick={handleConvertUri}
                className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer"
                style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
              >
                <Code2 className="h-3.5 w-3.5" />
                <span>{t(lang, "convertUriToJson")}</span>
              </button>
            </div>
          </div>
          <textarea
            rows={4}
            placeholder="vless://... | vmess://... | trojan://..."
            className="pf-input pf-scroll font-mono-num resize-y text-[11px] leading-relaxed"
            value={settings.core.test_uri ?? ""}
            onChange={(e) => updateCore({ test_uri: e.target.value || null })}
          />

          <div className="mt-1 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="text-xs font-semibold">{t(lang, "rawJsonLabel")}</span>
              {hasRaw && (
                <span
                  className="rounded-full px-2 py-0.5 text-[10px] font-medium"
                  style={{ background: "var(--success-soft)", color: "var(--success)" }}
                >
                  {t(lang, "rawJsonActive")}
                </span>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                onClick={async () => {
                  try {
                    const text = await navigator.clipboard.readText();
                    if (text.trim()) updateCore({ raw_outbound_json: text.trim() });
                  } catch {
                    // Ignore clipboard permission errors.
                  }
                }}
                className="inline-flex items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs font-medium cursor-pointer"
                style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)" }}
              >
                <ClipboardPaste className="h-3.5 w-3.5" />
                <span>{isFa ? "پیست" : "Paste"}</span>
              </button>
              {hasRaw && (
                <button
                  type="button"
                  onClick={() => setConfirmClearRaw(true)}
                  className="inline-flex items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs font-medium cursor-pointer"
                  style={{ background: "var(--danger-soft)", color: "var(--danger)" }}
                >
                  <RotateCcw className="h-3 w-3" />
                  <span>{t(lang, "clearRawJson")}</span>
                </button>
              )}
              <button
                type="button"
                disabled={validating}
                onClick={handleValidate}
                className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer disabled:opacity-60"
                style={{ background: "var(--bg-elevated)", color: "var(--text-primary)" }}
              >
                {validating ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <FlaskConical className="h-3.5 w-3.5" />
                )}
                <span>{validating ? t(lang, "validating") : t(lang, "validateWithCore")}</span>
              </button>
            </div>
          </div>

          <p className="text-[11px]" style={{ color: "var(--text-muted)" }}>
            {t(lang, "rawJsonHint")}
          </p>

          <textarea
            rows={14}
            spellCheck={false}
            placeholder={`{\n  "protocol": "vless",\n  "settings": { "vnext": [{ "address": "example.com", "port": 443, "users": [] }] },\n  "streamSettings": { "network": "ws", "security": "tls", "finalmask": {} }\n}`}
            className="pf-input pf-scroll font-mono-num resize-y text-[11px] leading-relaxed"
            value={settings.core.raw_outbound_json ?? ""}
            onChange={(e) => updateCore({ raw_outbound_json: e.target.value || null })}
          />

          {feedback && (
            <div
              className="flex items-start gap-2 rounded-xl p-3 text-xs"
              style={{
                background: feedback.ok ? "var(--success-soft)" : "var(--danger-soft)",
                color: feedback.ok ? "var(--success)" : "var(--danger)",
              }}
            >
              {feedback.ok ? (
                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              ) : (
                <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              )}
              <pre className="font-mono-num whitespace-pre-wrap break-all text-[11px]">
                {feedback.text}
              </pre>
            </div>
          )}
        </section>
      )}

      <ConfirmModal
        open={confirmClearRaw}
        lang={lang}
        title={isFa ? "پاک کردن Raw Outbound JSON؟" : "Clear Raw Outbound JSON?"}
        message={
          isFa
            ? "ویرایش‌های دستی JSON حذف می‌شوند و برنامه دوباره از لینک URI استفاده می‌کند."
            : "Your custom outbound JSON will be cleared and ProbeForge will switch back to URI mode."
        }
        confirmLabel={isFa ? "پاک کردن" : "Clear"}
        onConfirm={() => {
          updateCore({ raw_outbound_json: null });
          setFeedback(null);
          setConfirmClearRaw(false);
        }}
        onCancel={() => setConfirmClearRaw(false)}
      />
    </div>
  );
}