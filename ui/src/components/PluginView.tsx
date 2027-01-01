import { Check, Copy, Download, Play, RotateCcw, Square } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import {
  cancelScan,
  exportPluginResults,
  onScanEvent,
  runPlugin,
  type ColumnDef,
  type PluginDescriptor,
} from "../api";
import { phaseLabel, t } from "../i18n";
import { useCopy } from "../hooks/useCopy";
import { loadPluginSettings, resetPluginSettings, savePluginSettings } from "../pluginStorage";
import type { Lang, ScanEvent, ScanPhase, ScanProgress, ScanResult } from "../types";
import { DynamicSettingsForm } from "./DynamicSettingsForm";

interface PluginViewProps {
  lang: Lang;
  plugin: PluginDescriptor;
}

const ACTIVE_PHASES = new Set<ScanPhase>([
  "calibrating",
  "generating_targets",
  "probing",
  "verifying_core",
  "rechecking",
  "scoring",
]);

function readCell(res: ScanResult, fieldPath: string): string | number | null {
  const m = res.metrics;
  switch (fieldPath) {
    case "ip":
      return res.candidate.ip;
    case "port":
      return res.candidate.port;
    case "score":
      return res.score;
    case "pop":
      return m.edge?.pop_code ?? "—";
    case "rtt":
      return m.core_ttfb_ms ?? m.http_p50_ms ?? m.tls_rtt_ms ?? m.tcp_rtt_ms;
    case "jitter":
      return m.jitter_ms;
    case "dl":
      return m.core_download_mbps ?? m.download_mbps;
    case "ul":
      return m.core_upload_mbps ?? m.upload_mbps;
    case "core":
      return res.verified_by_core ? "OK" : res.failure_reason ? "Fail" : "—";
    default:
      return m.edge?.extra?.[fieldPath] ?? "—";
  }
}

function fmtCell(col: ColumnDef, raw: string | number | null): string {
  if (raw == null) return "—";
  if (typeof raw === "number") return col.field_path === "port" ? String(raw) : raw.toFixed(1);
  return raw;
}

function alignClass(align: ColumnDef["align"]): string {
  if (align === "end") return "text-end";
  if (align === "center") return "text-center";
  return "text-start";
}

export function PluginView({ lang, plugin }: PluginViewProps) {
  const { manifest, schema, default_settings: defaultSettings } = plugin;
  const pluginId = manifest.id;

  const [values, setValues] = useState<Record<string, unknown>>(() =>
    loadPluginSettings(pluginId, defaultSettings),
  );
  const [phase, setPhase] = useState<ScanPhase>("idle");
  const [progress, setProgress] = useState<ScanProgress | null>(null);
  const [results, setResults] = useState<ScanResult[]>([]);
  const [warnings, setWarnings] = useState<string[]>([]);
  const [sortCol, setSortCol] = useState<string>("score");
  const [sortAsc, setSortAsc] = useState(false);
  const { copiedKey, copy } = useCopy(1200);
  const [exportMsg, setExportMsg] = useState<string | null>(null);
  const activeScanIdRef = useRef<number | null>(null);

  useEffect(() => {
    setValues(loadPluginSettings(pluginId, defaultSettings));
    setPhase("idle");
    setProgress(null);
    setResults([]);
    setWarnings([]);
    setExportMsg(null);
    activeScanIdRef.current = null;
  }, [defaultSettings, pluginId]);

  useEffect(() => {
    savePluginSettings(pluginId, values);
  }, [pluginId, values]);

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    let mounted = true;
    onScanEvent((ev: ScanEvent) => {
      if (!mounted || ev.plugin_id !== pluginId) return;
      if (activeScanIdRef.current !== null && ev.scan_id !== undefined && ev.scan_id !== activeScanIdRef.current) {
        return;
      }
      if (ev.type === "phase_changed") setPhase(ev.phase);
      if (ev.type === "progress") {
        setProgress((prev) =>
          ev.total_candidates > 0 || !prev ? ev : { ...prev, elapsed_ms: ev.elapsed_ms },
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
      if (ev.type === "warning") setWarnings((prev) => [ev.message, ...prev.slice(0, 4)]);
      if (ev.type === "finished") {
        setPhase("completed");
        setProgress((prev) =>
          prev ? { ...prev, passed: ev.total_passed, elapsed_ms: ev.elapsed_ms } : prev,
        );
      }
      if (ev.type === "failed") {
        setPhase("failed");
        setWarnings((prev) => [ev.error, ...prev.slice(0, 4)]);
      }
    }).then((fn) => {
      if (mounted) unlisten = fn;
      else fn();
    });
    return () => {
      mounted = false;
      unlisten?.();
    };
  }, [pluginId]);

  const running = ACTIVE_PHASES.has(phase);

  const sortedResults = useMemo(() => {
    return [...results].sort((a, b) => {
      const av = readCell(a, sortCol);
      const bv = readCell(b, sortCol);
      const cmp =
        typeof av === "number" && typeof bv === "number"
          ? av - bv
          : String(av ?? "").localeCompare(String(bv ?? ""));
      return sortAsc ? cmp : -cmp;
    });
  }, [results, sortAsc, sortCol]);

  const handleStart = async () => {
    setWarnings([]);
    setResults([]);
    setProgress(null);
    setExportMsg(null);
    setPhase("generating_targets");
    try {
      const scanId = await runPlugin(pluginId, values);
      activeScanIdRef.current = scanId;
    } catch (err: unknown) {
      setPhase("failed");
      setWarnings([String(err)]);
    }
  };

  const handleExport = async (formatId: string, ext: string) => {
    try {
      const content = await exportPluginResults(pluginId, formatId, sortedResults, values);
      const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${pluginId}-results.${ext}`;
      a.click();
      URL.revokeObjectURL(url);
      setExportMsg(`${formatId.toUpperCase()} exported.`);
    } catch (err: unknown) {
      setExportMsg(String(err));
    }
  };

  const exportFormats = [
    { id: "txt", label: "TXT", ext: "txt" },
    { id: "csv", label: "CSV", ext: "csv" },
    { id: "json", label: "JSON", ext: "json" },
    ...manifest.export_formats.map((f) => ({
      id: f.id,
      label: f.label[lang] || f.label.en,
      ext: f.file_extension,
    })),
  ];

  return (
    <div className="flex min-h-0 flex-1 overflow-hidden">
      <aside
        className="flex h-full w-80 shrink-0 flex-col border-e"
        style={{ background: "var(--bg-panel)", borderColor: "var(--border-subtle)" }}
      >
        <div className="flex items-center justify-between gap-2 border-b p-4" style={{ borderColor: "var(--border-subtle)" }}>
          <div className="min-w-0">
            <h2 className="truncate text-sm font-semibold">{manifest.name[lang] || manifest.name.en}</h2>
            <p className="truncate text-[11px]" style={{ color: "var(--text-muted)" }}>
              v{manifest.version}
            </p>
          </div>
          <button
            type="button"
            disabled={running}
            onClick={() => {
              resetPluginSettings(pluginId);
              setValues(defaultSettings);
            }}
            className="rounded-md p-1.5 cursor-pointer disabled:opacity-50"
            style={{ background: "var(--bg-elevated)", color: "var(--text-muted)" }}
            title="Reset"
          >
            <RotateCcw className="h-3.5 w-3.5" />
          </button>
        </div>

        <div className="pf-scroll min-h-0 flex-1 overflow-y-auto p-4">
          <DynamicSettingsForm
            lang={lang}
            schema={schema}
            values={values}
            disabled={running}
            onChange={setValues}
          />
        </div>

        <div className="flex gap-2 border-t p-3" style={{ borderColor: "var(--border-subtle)" }}>
          {running ? (
            <button
              type="button"
              onClick={() => void cancelScan(pluginId)}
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
          className="flex flex-wrap items-center justify-between gap-2 border-b px-5 py-3 text-xs"
          style={{ borderColor: "var(--border-subtle)", background: "var(--bg-panel)" }}
        >
          <span className="font-medium">
            {phaseLabel(lang, phase)}
            {progress ? ` · ${progress.processed}/${progress.total_candidates}` : ""}
          </span>
          <div className="flex flex-wrap items-center gap-1.5">
            {exportFormats.map((f) => (
              <button
                key={f.id}
                type="button"
                disabled={sortedResults.length === 0}
                onClick={() => void handleExport(f.id, f.ext)}
                className="inline-flex items-center gap-1 rounded-md px-2 py-1 text-[11px] font-medium cursor-pointer disabled:opacity-40"
                style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)" }}
              >
                <Download className="h-3 w-3" />
                <span>{f.label}</span>
              </button>
            ))}
          </div>
        </div>

        {(warnings.length > 0 || exportMsg) && (
          <div
            className="border-b px-5 py-1.5 font-mono-num text-[11px]"
            style={{ background: "var(--bg-elevated)", borderColor: "var(--border-subtle)", color: "var(--text-secondary)" }}
          >
            {exportMsg ?? warnings[0]}
          </div>
        )}

        <div className="pf-scroll min-h-0 flex-1 overflow-auto">
          <table className="w-full border-collapse text-xs">
            <thead className="sticky top-0" style={{ background: "var(--bg-panel)", borderBottom: "1px solid var(--border-subtle)" }}>
              <tr>
                {manifest.columns.map((col) => (
                  <th key={col.field_path} className={`px-4 py-2.5 font-medium ${alignClass(col.align)}`} style={{ color: "var(--text-muted)" }}>
                    {col.sortable ? (
                      <button
                        type="button"
                        onClick={() => {
                          if (sortCol === col.field_path) setSortAsc((v) => !v);
                          else {
                            setSortCol(col.field_path);
                            setSortAsc(false);
                          }
                        }}
                        className="cursor-pointer"
                        style={{ color: sortCol === col.field_path ? "var(--accent)" : "var(--text-muted)" }}
                      >
                        {col.label[lang] || col.label.en}
                      </button>
                    ) : (
                      col.label[lang] || col.label.en
                    )}
                  </th>
                ))}
                <th className="px-3 py-2.5" />
              </tr>
            </thead>
            <tbody>
              {sortedResults.map((res) => {
                const key = `${res.candidate.ip}:${res.candidate.port}`;
                return (
                  <tr key={key} style={{ borderBottom: "1px solid var(--border-subtle)" }}>
                    {manifest.columns.map((col) => {
                      const raw = readCell(res, col.field_path);
                      const text = fmtCell(col, raw);
                      if (col.kind === "badge") {
                        const badgeBg =
                          text === "OK"
                            ? "var(--success-soft)"
                            : text === "Fail"
                              ? "var(--danger-soft)"
                              : "var(--bg-elevated)";
                        const badgeFg =
                          text === "OK"
                            ? "var(--success)"
                            : text === "Fail"
                              ? "var(--danger)"
                              : "var(--text-secondary)";
                        return (
                          <td key={col.field_path} className={`px-4 py-2.5 ${alignClass(col.align)}`}>
                            <span
                              className="rounded-full px-2 py-0.5 text-[10px] font-medium"
                              style={{ background: badgeBg, color: badgeFg }}
                            >
                              {text}
                            </span>
                          </td>
                        );
                      }
                      return (
                        <td key={col.field_path} className={`font-mono-num px-4 py-2.5 ${alignClass(col.align)}`}>
                          {text}
                        </td>
                      );
                    })}
                    <td className="px-3 py-2.5 text-end">
                      <button
                        type="button"
                        onClick={() => void copy(res.candidate.ip)}
                        className="rounded-md p-1.5 cursor-pointer"
                        style={{ color: copiedKey === res.candidate.ip ? "var(--success)" : "var(--text-muted)" }}
                      >
                        {copiedKey === res.candidate.ip ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </main>
    </div>
  );
}