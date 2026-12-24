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
import { useState } from "react";
import { previewOutboundJson, validateCoreConfig } from "../api";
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
        className="flex flex-wrap items-center justify-between gap-4 rounded-2xl p-4"
        style={{ background: "var(--bg-panel)", border: "1px solid var(--border-subtle)" }}
      >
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
          <span>{downloadingCore ? t(lang, "downloadingCore") : t(lang, "downloadCore")}</span>
        </button>
      </section>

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