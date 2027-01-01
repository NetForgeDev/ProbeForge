import {
  CheckCircle2, ClipboardPaste,
  Code2,
  Download,
  FlaskConical,
  Loader2,
  RotateCcw,
  Shield, Trash2,
  XCircle,
} from "lucide-react";
import { useEffect, useState } from "react";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { FolderOpen } from "lucide-react";
import {
  downloadCustomCore,
  downloadUsqueCore,
  getInstalledCustomCore,
  getInstalledUsque,
  listPlugins,
  previewOutboundJson,
  validateCoreConfig,
  type PluginDescriptor,
} from "../api";
import { removeInstalledCore, setLocalCoreBinary } from "../api";
import { t } from "../i18n";
import { ConfirmModal } from "./ConfirmModal";
import type { InstalledCoreInfo, Lang, ScanSettings } from "../types";

interface CoreManagerViewProps {
  lang: Lang;
  settings: ScanSettings;
  coreInfo: InstalledCoreInfo | null;
  downloadingCore: boolean;
  onChange: (next: ScanSettings) => void;
  onDownloadCore: () => void;
}

export function CoreManagerView({
  lang,
  settings,
  coreInfo,
  downloadingCore,
  onChange,
  onDownloadCore,
}: CoreManagerViewProps) {
  const [validating, setValidating] = useState(false);
  const [usqueInfo, setUsqueInfo] = useState<InstalledCoreInfo | null>(null);
  const [downloadingUsque, setDownloadingUsque] = useState(false);
  const [usqueError, setUsqueError] = useState<string | null>(null);
  type ExternalCoreItem = NonNullable<PluginDescriptor["manifest"]["external_cores"]>[number];
  const [pluginCores, setPluginCores] = useState<ExternalCoreItem[]>([]);
  const [customCoreInfo, setCustomCoreInfo] = useState<Record<string, InstalledCoreInfo | null>>({});
  const [downloadingCustom, setDownloadingCustom] = useState<string | null>(null);
  const [customCoreErr, setCustomCoreErr] = useState<Record<string, string>>({});
  const [localPaths, setLocalPaths] = useState<Record<string, string>>({});
  const [dropTargetCore, setDropTargetCore] = useState<string>("xray-patterniha");
  const [localBusy, setLocalBusy] = useState<string | null>(null);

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
            .then((info) =>
              setCustomCoreInfo((prev) => ({ ...prev, [c.engine_id]: info })),
            )
            .catch(() => {});
        }
      })
      .catch(() => {});
  }, []);

  const handleDownloadCustomCore = async (engineId: string) => {
    setDownloadingCustom(engineId);
    setCustomCoreErr((prev) => ({ ...prev, [engineId]: "" }));
    try {
      const info = await downloadCustomCore(engineId);
      setCustomCoreInfo((prev) => ({ ...prev, [engineId]: info }));
    } catch (err: unknown) {
      setCustomCoreErr((prev) => ({ ...prev, [engineId]: String(err) }));
    } finally {
      setDownloadingCustom(null);
    }
  };

  const applyLocalBinary = async (engineId: string, path: string) => {
    const clean = path.trim();
    if (!clean) return;
    setLocalBusy(engineId);
    setCustomCoreErr((prev) => ({ ...prev, [engineId]: "" }));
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
    } catch (err: unknown) {
      setCustomCoreErr((prev) => ({ ...prev, [engineId]: String(err) }));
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
      setCustomCoreErr((prev) => ({ ...prev, [engineId]: String(err) }));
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

  const renderLocalImportBar = (engineId: string, installed: boolean) => (
    <div
      className="mt-1 flex flex-wrap items-center gap-1.5 border-t pt-2.5"
      style={{ borderColor: "var(--border-subtle)" }}
      onMouseEnter={() => setDropTargetCore(engineId)}
    >
      <input
        type="text"
        placeholder={
          lang === "fa"
            ? "مسیر فایل هسته یا کشیدن و رها کردن (Drag & Drop)..."
            : "Local binary path or Drag & Drop file..."
        }
        className="pf-input font-mono-num min-w-[180px] flex-1 text-[11px]"
        value={localPaths[engineId] ?? ""}
        onFocus={() => setDropTargetCore(engineId)}
        onChange={(e) => setLocalPaths((prev) => ({ ...prev, [engineId]: e.target.value }))}
      />
      <button
        type="button"
        disabled={localBusy === engineId || !(localPaths[engineId] ?? "").trim()}
        onClick={() => void applyLocalBinary(engineId, localPaths[engineId] ?? "")}
        className="inline-flex items-center gap-1 rounded-lg px-2.5 py-1.5 text-[11px] font-medium cursor-pointer disabled:opacity-40"
        style={{ background: "var(--bg-elevated)", color: "var(--text-primary)" }}
      >
        <FolderOpen className="h-3.5 w-3.5" />
        <span>{lang === "fa" ? "نصب دستی" : "Use File"}</span>
      </button>
      {installed && (
        <button
          type="button"
          disabled={localBusy === engineId}
          onClick={() => void handleRemoveCore(engineId)}
          className="inline-flex items-center gap-1 rounded-lg px-2 py-1.5 text-[11px] font-medium cursor-pointer"
          style={{ background: "var(--danger-soft)", color: "var(--danger)" }}
          title={lang === "fa" ? "حذف هسته" : "Remove"}
        >
          <Trash2 className="h-3.5 w-3.5" />
        </button>
      )}
    </div>
  );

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
  const [confirmClearRaw, setConfirmClearRaw] = useState(false);
  const [feedback, setFeedback] = useState<{ ok: boolean; text: string } | null>(null);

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

  return (
    <div className="pf-scroll flex min-h-0 flex-1 flex-col gap-5 overflow-y-auto p-6">
      <div className="flex flex-col gap-1">
        <h1 className="text-base font-semibold">{t(lang, "coreManagerTitle")}</h1>
        <p className="text-xs" style={{ color: "var(--text-secondary)" }}>
          {t(lang, "coreManagerDesc")}
        </p>
      </div>

      <section
        onMouseEnter={() => setDropTargetCore("xray-patterniha")}
        className="flex flex-col gap-3 rounded-2xl p-4"
        style={{
          background: "var(--bg-panel)",
          border: `1px solid ${dropTargetCore === "xray-patterniha" ? "var(--accent)" : "var(--border-subtle)"}`,
        }}
      >
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex min-w-0 flex-1 flex-col gap-1.5">
            <div className="flex items-center gap-2">
              <Shield className="h-4 w-4" style={{ color: "var(--accent)" }} />
              <span className="text-sm font-semibold">patterniha/Xray-core</span>
              {coreInfo ? (
                <span
                  className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-medium"
                  style={{ background: "var(--success-soft)", color: "var(--success)" }}
                >
                  <CheckCircle2 className="h-3 w-3" />
                  {coreInfo.tag}
                </span>
              ) : (
                <span
                  className="rounded-full px-2 py-0.5 text-[11px] font-medium"
                  style={{ background: "var(--warning-soft)", color: "var(--warning)" }}
                >
                  {t(lang, "coreMissing")}
                </span>
              )}
            </div>
            {coreInfo && (
              <div className="flex flex-col gap-0.5 text-[11px]" style={{ color: "var(--text-muted)" }}>
                <span className="font-mono-num truncate">
                  {t(lang, "binaryPathLabel")}: {coreInfo.binary_path}
                </span>
                <span className="font-mono-num truncate">
                  {t(lang, "sha256Label")}: {coreInfo.sha256}
                </span>
              </div>
            )}
            {customCoreErr["xray-patterniha"] && (
              <span className="font-mono-num text-[11px]" style={{ color: "var(--danger)" }}>
                {customCoreErr["xray-patterniha"]}
              </span>
            )}
          </div>

          <button
            type="button"
            disabled={downloadingCore}
            onClick={onDownloadCore}
            className="inline-flex shrink-0 items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-medium text-white cursor-pointer disabled:opacity-60"
            style={{ background: "var(--accent)" }}
          >
            {downloadingCore ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Download className="h-3.5 w-3.5" />
            )}
            <span>
              {downloadingCore
                ? t(lang, "downloadingCore")
                : coreInfo
                  ? lang === "fa"
                    ? "بروزرسانی Xray-core"
                    : "Update Xray-core"
                  : t(lang, "downloadCore")}
            </span>
          </button>
        </div>
        {renderLocalImportBar("xray-patterniha", Boolean(coreInfo))}
      </section>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <section
          className="flex flex-col justify-between gap-3 rounded-2xl p-4"
          style={{ background: "var(--bg-panel)", border: "1px solid var(--border-subtle)" }}
        >
          <div className="flex flex-col gap-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <Shield className="h-4 w-4" style={{ color: "var(--accent)" }} />
              <span className="text-sm font-semibold">Diniboy1123/usque</span>
              <span
                className="rounded-full px-2 py-0.5 text-[10px] font-medium"
                style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
              >
                MASQUE H3/H2
              </span>
              {usqueInfo ? (
                <span
                  className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-medium"
                  style={{ background: "var(--success-soft)", color: "var(--success)" }}
                >
                  <CheckCircle2 className="h-3 w-3" />
                  {usqueInfo.tag}
                </span>
              ) : (
                <span
                  className="rounded-full px-2 py-0.5 text-[11px] font-medium"
                  style={{ background: "var(--warning-soft)", color: "var(--warning)" }}
                >
                  {t(lang, "coreMissing")}
                </span>
              )}
            </div>
            <p className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
              {lang === "fa"
                ? "هسته متن‌باز Cloudflare WARP MASQUE (RFC 9484 CONNECT-IP) با دانلود مستقیم از گیت‌هاب و تأیید SHA-256."
                : "Open-source Cloudflare WARP MASQUE (RFC 9484 CONNECT-IP) core with SHA-256 verification."}
            </p>
            {usqueInfo && (
              <div className="flex flex-col gap-0.5 text-[11px]" style={{ color: "var(--text-muted)" }}>
                <span className="font-mono-num truncate">
                  {t(lang, "binaryPathLabel")}: {usqueInfo.binary_path}
                </span>
                <span className="font-mono-num truncate">
                  {t(lang, "sha256Label")}: {usqueInfo.sha256}
                </span>
              </div>
            )}
            {(usqueError || customCoreErr["usque"]) && (
              <span className="font-mono-num text-[11px]" style={{ color: "var(--danger)" }}>
                {usqueError || customCoreErr["usque"]}
              </span>
            )}
          </div>
          <button
            type="button"
            disabled={downloadingUsque}
            onClick={() => void handleDownloadUsque()}
            className="inline-flex w-fit items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-medium text-white cursor-pointer disabled:opacity-60"
            style={{ background: "var(--accent)" }}
          >
            {downloadingUsque ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Download className="h-3.5 w-3.5" />
            )}
            <span>
              {downloadingUsque
                ? t(lang, "downloadingCore")
                : usqueInfo
                  ? lang === "fa"
                    ? "بروزرسانی usque"
                    : "Update usque"
                  : lang === "fa"
                    ? "دانلود usque"
                    : "Download usque"}
            </span>
          </button>
          {renderLocalImportBar("usque", Boolean(usqueInfo))}
        </section>

        <section
          className="flex flex-col gap-2 rounded-2xl p-4"
          style={{ background: "var(--bg-panel)", border: "1px solid var(--border-subtle)" }}
        >
          <div className="flex flex-wrap items-center gap-2">
            <Shield className="h-4 w-4" style={{ color: "var(--success)" }} />
            <span className="text-sm font-semibold">AmneziaWG / WireGuard</span>
            <span
              className="rounded-full px-2 py-0.5 text-[10px] font-medium"
              style={{ background: "var(--success-soft)", color: "var(--success)" }}
            >
              {lang === "fa" ? "داخلی (Rust)" : "Built-in (Rust)"}
            </span>
          </div>
          <p className="text-[11px] leading-relaxed" style={{ color: "var(--text-secondary)" }}>
            {lang === "fa"
              ? "مخزن amneziawg-go باینری از پیش‌ساخته‌شده روی GitHub منتشر نمی‌کند. اسکن سریع UDP و ارسال پکت‌های AmneziaWG (Jc/Jmin/Jmax و I1-I5) و تولید کلید X25519 همگی به‌صورت داخلی در Rust اجرا می‌شوند و برای WireGuard استاندارد نیز از همین Xray-core استفاده می‌شود."
              : "amneziawg-go publishes no prebuilt GitHub releases. ProbeForge runs WireGuard/AmneziaWG decoy & CPS (I1-I5) probing and X25519 keygen natively in pure Rust, and uses Xray-core for stock WireGuard tunnels."}
          </p>
        </section>
      </div>

      {pluginCores.length > 0 && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {pluginCores.map((core) => {
            const info = customCoreInfo[core.engine_id] ?? null;
            const busy = downloadingCustom === core.engine_id;
            const err = customCoreErr[core.engine_id];
            return (
              <section
                key={core.engine_id}
                className="flex flex-col justify-between gap-3 rounded-2xl p-4"
                style={{ background: "var(--bg-panel)", border: "1px solid var(--border-subtle)" }}
              >
                <div className="flex flex-col gap-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <Shield className="h-4 w-4" style={{ color: "var(--accent)" }} />
                    <span className="text-sm font-semibold">
                      {core.name[lang] || core.name.en}
                    </span>
                    <span
                      className="font-mono-num rounded-full px-2 py-0.5 text-[10px]"
                      style={{ background: "var(--bg-elevated)", color: "var(--text-muted)" }}
                    >
                      {core.github_repo}
                    </span>
                    {info ? (
                      <span
                        className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-medium"
                        style={{ background: "var(--success-soft)", color: "var(--success)" }}
                      >
                        <CheckCircle2 className="h-3 w-3" />
                        {info.tag}
                      </span>
                    ) : (
                      <span
                        className="rounded-full px-2 py-0.5 text-[11px] font-medium"
                        style={{ background: "var(--warning-soft)", color: "var(--warning)" }}
                      >
                        {t(lang, "coreMissing")}
                      </span>
                    )}
                  </div>
                  <p className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                    {core.description[lang] || core.description.en}
                  </p>
                  {info && (
                    <div className="flex flex-col gap-0.5 text-[11px]" style={{ color: "var(--text-muted)" }}>
                      <span className="font-mono-num truncate">
                        {t(lang, "binaryPathLabel")}: {info.binary_path}
                      </span>
                      <span className="font-mono-num truncate">
                        {t(lang, "sha256Label")}: {info.sha256}
                      </span>
                    </div>
                  )}
                  {err && (
                    <span className="font-mono-num text-[11px]" style={{ color: "var(--danger)" }}>
                      {err}
                    </span>
                  )}
                </div>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleDownloadCustomCore(core.engine_id)}
                  className="inline-flex w-fit items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-medium text-white cursor-pointer disabled:opacity-60"
                  style={{ background: "var(--accent)" }}
                >
                  {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Download className="h-3.5 w-3.5" />}
                  <span>
                    {busy
                      ? t(lang, "downloadingCore")
                      : info
                        ? lang === "fa"
                          ? "بروزرسانی"
                          : "Update"
                        : lang === "fa"
                          ? "دانلود"
                          : "Download"}
                  </span>
                </button>
                {renderLocalImportBar(core.engine_id, Boolean(info))}
              </section>
            );
          })}
        </div>
      )}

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
              <span>{lang === "fa" ? "پیست" : "Paste"}</span>
            </button>
            <button
              type="button"
              disabled={!settings.core.test_uri}
              onClick={() => updateCore({ test_uri: null })}
              className="inline-flex items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs font-medium cursor-pointer disabled:opacity-40"
              style={{ background: "var(--danger-soft)", color: "var(--danger)" }}
            >
              <Trash2 className="h-3.5 w-3.5" />
              <span>{lang === "fa" ? "پاک" : "Clear"}</span>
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
          rows={5}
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
              <span>{lang === "fa" ? "پیست" : "Paste"}</span>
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

      <ConfirmModal
        open={confirmClearRaw}
        lang={lang}
        title={lang === "fa" ? "پاک کردن Raw Outbound JSON؟" : "Clear Raw Outbound JSON?"}
        message={
          lang === "fa"
            ? "ویرایش‌های دستی JSON حذف می‌شوند و برنامه دوباره از لینک URI استفاده می‌کند."
            : "Your custom outbound JSON will be cleared and ProbeForge will switch back to URI mode."
        }
        confirmLabel={lang === "fa" ? "پاک کردن" : "Clear"}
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