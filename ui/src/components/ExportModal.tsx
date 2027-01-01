import { Check, Copy, Download, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { exportResults } from "../api";
import { t } from "../i18n";
import { useCopy } from "../hooks/useCopy";
import type { ExportFormat, Lang, ScanResult } from "../types";

interface ExportModalProps {
  lang: Lang;
  open: boolean;
  results: ScanResult[];
  uriTemplate: string | null;
  onClose: () => void;
}

const FORMATS: { id: ExportFormat; label: string; ext: string }[] = [
  { id: "txt", label: "TXT", ext: "txt" },
  { id: "csv", label: "CSV", ext: "csv" },
  { id: "json", label: "JSON", ext: "json" },
  { id: "share_uri", label: "Share URI", ext: "txt" },
];

export function ExportModal({ lang, open, results, uriTemplate, onClose }: ExportModalProps) {
  const [format, setFormat] = useState<ExportFormat>("txt");
  const [scope, setScope] = useState<"all" | "core">("all");
  const [preview, setPreview] = useState("");
  const [error, setError] = useState<string | null>(null);
  const { copiedKey, copy } = useCopy(1400);
  const copied = copiedKey === "__export_modal__";

  const coreOkResults = useMemo(
    () => results.filter((r) => r.verified_by_core),
    [results],
  );
  const scopedResults = scope === "core" ? coreOkResults : results;

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose, open]);

  useEffect(() => {
    if (!open) return;
    if (scopedResults.length === 0) {
      setPreview("");
      setError(null);
      return;
    }
    let active = true;
    setError(null);
    exportResults(scopedResults, format, uriTemplate)
      .then((text) => {
        if (active) setPreview(text);
      })
      .catch((err: unknown) => {
        if (active) {
          setPreview("");
          setError(String(err));
        }
      });
    return () => {
      active = false;
    };
  }, [format, open, scopedResults, uriTemplate]);

  if (!open) return null;

  const handleCopy = () => {
    void copy(preview, "__export_modal__");
  };

  const handleDownload = () => {
    const ext = FORMATS.find((f) => f.id === format)?.ext ?? "txt";
    const blob = new Blob([preview], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `probeforge-results.${ext}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 p-4 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="flex w-full max-w-2xl flex-col gap-4 rounded-2xl p-5 shadow-2xl"
        style={{ background: "var(--bg-panel)", border: "1px solid var(--border-strong)" }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold">{t(lang, "exportModalTitle")}</h3>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 cursor-pointer"
            style={{ color: "var(--text-muted)" }}
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex gap-1.5">
            {FORMATS.map((f) => {
              const active = format === f.id;
              return (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => setFormat(f.id)}
                  className="rounded-lg px-3 py-1.5 text-xs font-medium transition cursor-pointer"
                  style={{
                    background: active ? "var(--accent)" : "var(--bg-elevated)",
                    color: active ? "#fff" : "var(--text-secondary)",
                  }}
                >
                  {f.label}
                </button>
              );
            })}
          </div>
          <div
            className="flex gap-1 rounded-lg p-0.5"
            style={{ background: "var(--bg-elevated)", border: "1px solid var(--border-subtle)" }}
          >
            <button
              type="button"
              onClick={() => setScope("all")}
              className="rounded-md px-2.5 py-1 text-[11px] font-medium cursor-pointer"
              style={{
                background: scope === "all" ? "var(--accent-soft)" : "transparent",
                color: scope === "all" ? "var(--accent)" : "var(--text-muted)",
              }}
            >
              {lang === "fa" ? `همه (${results.length})` : `All (${results.length})`}
            </button>
            <button
              type="button"
              disabled={coreOkResults.length === 0}
              onClick={() => setScope("core")}
              className="rounded-md px-2.5 py-1 text-[11px] font-medium cursor-pointer disabled:opacity-40"
              style={{
                background: scope === "core" ? "var(--success-soft)" : "transparent",
                color: scope === "core" ? "var(--success)" : "var(--text-muted)",
              }}
            >
              Core OK ({coreOkResults.length})
            </button>
          </div>
        </div>

        {error ? (
          <div
            className="rounded-xl p-3 text-xs"
            style={{ background: "var(--danger-soft)", color: "var(--danger)" }}
          >
            {error}
          </div>
        ) : (
          <textarea
            readOnly
            rows={12}
            value={preview}
            className="pf-input pf-scroll font-mono-num resize-none text-[11px]"
          />
        )}

        <div className="flex items-center justify-end gap-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer"
            style={{ color: "var(--text-secondary)" }}
          >
            {t(lang, "close")}
          </button>
          <button
            type="button"
            disabled={!preview}
            onClick={handleCopy}
            className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer disabled:opacity-50"
            style={{ background: "var(--bg-elevated)", color: "var(--text-primary)" }}
          >
            {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
            {copied ? t(lang, "copied") : t(lang, "copyOutput")}
          </button>
          <button
            type="button"
            disabled={!preview}
            onClick={handleDownload}
            className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium text-white cursor-pointer disabled:opacity-50"
            style={{ background: "var(--accent)" }}
          >
            <Download className="h-3.5 w-3.5" />
            {t(lang, "downloadFile")}
          </button>
        </div>
      </div>
    </div>
  );
}