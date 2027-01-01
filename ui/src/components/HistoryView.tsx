import { Check, Clock, Copy, Download, FolderOpen, History, RefreshCw, Trash2 } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import {
  deleteHistorySession,
  clearHistory,
  getHistoryResults,
  listHistory, exportResults,
  type StoredSessionSummary,
} from "../api";
import { useCopy } from "../hooks/useCopy";
import type { Lang, ScanResult } from "../types";
import { ConfirmModal } from "./ConfirmModal";

export interface HistoryPluginOption {
  id: string;
  label: string;
}

interface HistoryViewProps {
  lang: Lang;
  pluginId: string;
  pluginOptions?: HistoryPluginOption[];
  onLoadResults: (results: ScanResult[], pluginId: string) => void;
}

function formatDate(unixSecs: number, lang: Lang): string {
  const date = new Date(unixSecs * 1000);
  return date.toLocaleString(lang === "fa" ? "fa-IR" : "en-US");
}

export function HistoryView({
  lang,
  pluginId,
  pluginOptions,
  onLoadResults,
}: HistoryViewProps) {
  const [activePluginId, setActivePluginId] = useState(pluginId);
  const [sessions, setSessions] = useState<StoredSessionSummary[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [previewRows, setPreviewRows] = useState<{ id: number; rows: ScanResult[] } | null>(null);
  const { copiedKey, copy } = useCopy(1300);
  const [pendingConfirm, setPendingConfirm] = useState<
    { kind: "one"; id: number } | { kind: "all" } | null
  >(null);

  const options: HistoryPluginOption[] = pluginOptions?.length
    ? pluginOptions
    : [{ id: pluginId, label: pluginId }];

  const refresh = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const items = await listHistory(activePluginId, 50);
      setSessions(items);
    } catch (err: unknown) {
      setError(String(err));
    } finally {
      setLoading(false);
    }
  }, [activePluginId]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const handleOpen = async (id: number) => {
    try {
      const res = await getHistoryResults(activePluginId, id);
      if (!res) return;
      if (activePluginId === "cloudflare-edge") {
        onLoadResults(res, activePluginId);
      } else {
        setPreviewRows({ id, rows: res });
      }
    } catch (err: unknown) {
      setError(String(err));
    }
  };

  const handleDelete = async (id: number) => {
    try {
      await deleteHistorySession(activePluginId, id);
      setSessions((prev) => prev.filter((s) => s.id !== id));
    } catch (err: unknown) {
      setError(String(err));
    }
  };

  const handleClearAll = async () => {
    try {
      await clearHistory(activePluginId);
      setSessions([]);
    } catch (err: unknown) {
      setError(String(err));
    }
  };

  const executeConfirm = async () => {
    const target = pendingConfirm;
    setPendingConfirm(null);
    if (!target) return;
    if (target.kind === "one") {
      await handleDelete(target.id);
    } else {
      await handleClearAll();
    }
  };

  const isFa = lang === "fa";

  return (
    <main className="pf-scroll flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto p-6">
      <div className="flex items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <History className="h-4 w-4" style={{ color: "var(--accent)" }} />
          <h1 className="text-base font-semibold">
            {isFa ? "تاریخچه اسکن‌ها" : "Scan History"}
          </h1>
          <div className="flex flex-wrap items-center gap-1">
            {options.map((opt) => {
              const active = activePluginId === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => {
                    setPreviewRows(null);
                    setActivePluginId(opt.id);
                  }}
                  className="rounded-md px-2 py-0.5 text-[11px] font-medium cursor-pointer"
                  style={{
                    background: active ? "var(--accent-soft)" : "var(--bg-elevated)",
                    color: active ? "var(--accent)" : "var(--text-muted)",
                  }}
                >
                  {opt.label}
                </button>
              );
            })}
          </div>
        </div>
        <div className="flex items-center gap-2">
          {sessions.length > 0 && (
            <button
              type="button"
              onClick={() => setPendingConfirm({ kind: "all" })}
              className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer"
              style={{ background: "var(--danger-soft)", color: "var(--danger)" }}
            >
              <Trash2 className="h-3.5 w-3.5" />
              <span>{isFa ? "پاک کردن همه" : "Clear All"}</span>
            </button>
          )}
          <button
            type="button"
            onClick={() => void refresh()}
            className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer"
            style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)" }}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            <span>{isFa ? "بروزرسانی" : "Refresh"}</span>
          </button>
        </div>
      </div>

      {error && (
        <div
          className="rounded-xl p-3 text-xs"
          style={{ background: "var(--danger-soft)", color: "var(--danger)" }}
        >
          {error}
        </div>
      )}

      {previewRows && (() => {
        const formatEp = (r: ScanResult) =>
          `${r.candidate.ip.includes(":") ? `[${r.candidate.ip}]` : r.candidate.ip}:${r.candidate.port}`;
        const exportSession = async (format: "txt" | "csv" | "json") => {
          try {
            const content = await exportResults(previewRows.rows, format, null);
            const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
            const url = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = `${activePluginId}-session-${previewRows.id}.${format}`;
            a.click();
            URL.revokeObjectURL(url);
          } catch (err: unknown) {
            setError(String(err));
          }
        };
        return (
          <div
            className="flex flex-col gap-2.5 rounded-2xl p-4"
            style={{ background: "var(--bg-panel)", border: "1px solid var(--accent)" }}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono-num text-xs font-semibold">
                #{previewRows.id} · {previewRows.rows.length} {isFa ? "نتیجه" : "results"}
              </span>
              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => void copy(previewRows.rows.map(formatEp).join("\n"), "__hist_all__")}
                  className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-medium cursor-pointer"
                  style={{
                    background: "var(--bg-elevated)",
                    color: copiedKey === "__hist_all__" ? "var(--success)" : "var(--text-secondary)",
                  }}
                >
                  {copiedKey === "__hist_all__" ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                  <span>{isFa ? "کپی همه" : "Copy All"}</span>
                </button>
                {(["txt", "csv", "json"] as const).map((fmt) => (
                  <button
                    key={fmt}
                    type="button"
                    onClick={() => void exportSession(fmt)}
                    className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-medium uppercase cursor-pointer"
                    style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)" }}
                  >
                    <Download className="h-3 w-3" />
                    <span>{fmt}</span>
                  </button>
                ))}
                <button
                  type="button"
                  onClick={() => setPreviewRows(null)}
                  className="rounded px-2 py-0.5 text-[11px] cursor-pointer"
                  style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)" }}
                >
                  {isFa ? "بستن" : "Close"}
                </button>
              </div>
            </div>
            <div
              className="pf-scroll max-h-64 overflow-auto rounded-xl border"
              style={{ borderColor: "var(--border-subtle)" }}
            >
              <table className="w-full border-collapse text-xs">
                <thead
                  className="sticky top-0"
                  style={{ background: "var(--bg-elevated)", borderBottom: "1px solid var(--border-subtle)" }}
                >
                  <tr>
                    <th className="px-3 py-1.5 text-start font-medium" style={{ color: "var(--text-muted)" }}>#</th>
                    <th className="px-3 py-1.5 text-start font-medium" style={{ color: "var(--text-muted)" }}>Endpoint</th>
                    <th className="px-2 py-1.5 text-start font-medium" style={{ color: "var(--text-muted)" }}>Proto</th>
                    <th className="px-2 py-1.5 text-end font-medium" style={{ color: "var(--text-muted)" }}>Score</th>
                    <th className="px-2 py-1.5 text-end font-medium" style={{ color: "var(--text-muted)" }}>RTT (ms)</th>
                    <th className="px-2 py-1.5" />
                  </tr>
                </thead>
                <tbody>
                  {previewRows.rows.map((r, i) => {
                    const ep = formatEp(r);
                    const proto = r.metrics.edge?.extra?.proto ?? r.metrics.edge?.pop_code ?? "—";
                    const rtt = r.metrics.core_ttfb_ms ?? r.metrics.http_p50_ms ?? r.metrics.tcp_rtt_ms;
                    return (
                      <tr key={`${proto}:${ep}:${i}`} style={{ borderBottom: "1px solid var(--border-subtle)" }}>
                        <td className="font-mono-num px-3 py-1.5" style={{ color: "var(--text-muted)" }}>{i + 1}</td>
                        <td className="font-mono-num px-3 py-1.5">{ep}</td>
                        <td className="px-2 py-1.5">
                          <span
                            className="rounded-full px-2 py-0.5 text-[10px] font-medium"
                            style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                          >
                            {proto.toUpperCase()}
                          </span>
                        </td>
                        <td className="font-mono-num px-2 py-1.5 text-end font-semibold">{r.score.toFixed(1)}</td>
                        <td className="font-mono-num px-2 py-1.5 text-end">{rtt != null ? rtt.toFixed(1) : "—"}</td>
                        <td className="px-2 py-1.5 text-end">
                          <button
                            type="button"
                            onClick={() => void copy(ep)}
                            className="rounded p-1 cursor-pointer"
                            style={{ color: copiedKey === ep ? "var(--success)" : "var(--text-muted)" }}
                          >
                            {copiedKey === ep ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        );
      })()}

      {sessions.length === 0 ? (
        <div
          className="flex flex-1 flex-col items-center justify-center gap-2 rounded-2xl p-10 text-center"
          style={{ background: "var(--bg-panel)", border: "1px solid var(--border-subtle)" }}
        >
          <Clock className="h-6 w-6" style={{ color: "var(--text-muted)" }} />
          <p className="text-sm font-medium">
            {isFa ? "هنوز اسکنی ذخیره نشده است" : "No saved scans yet"}
          </p>
          <p className="text-xs" style={{ color: "var(--text-secondary)" }}>
            {isFa
              ? "نتایج هر اسکن موفق به‌صورت خودکار در SQLite ذخیره می‌شوند."
              : "Successful scans are automatically saved to SQLite."}
          </p>
        </div>
      ) : (
        <div className="flex flex-col gap-2">
          {sessions.map((s) => (
            <div
              key={s.id}
              className="flex flex-wrap items-center justify-between gap-3 rounded-xl px-4 py-3"
              style={{ background: "var(--bg-panel)", border: "1px solid var(--border-subtle)" }}
            >
              <div className="flex flex-col gap-0.5">
                <span className="font-mono-num text-xs font-semibold">
                  #{s.id} · {s.total_passed} {isFa ? "نتیجه موفق" : "passed"}
                </span>
                <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                  {formatDate(s.created_at, lang)} · {(s.elapsed_ms / 1000).toFixed(1)}s
                </span>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => void handleOpen(s.id)}
                  className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer"
                  style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                >
                  <FolderOpen className="h-3.5 w-3.5" />
                  <span>{isFa ? "بارگذاری" : "Open"}</span>
                </button>
                <button
                  type="button"
                  onClick={() => setPendingConfirm({ kind: "one", id: s.id })}
                  className="rounded-lg p-1.5 cursor-pointer"
                  style={{ background: "var(--danger-soft)", color: "var(--danger)" }}
                  title={isFa ? "حذف" : "Delete"}
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          ))}
        </div>
      )}

      <ConfirmModal
        open={pendingConfirm !== null}
        lang={lang}
        title={
          pendingConfirm?.kind === "all"
            ? isFa
              ? "پاک کردن کل تاریخچه؟"
              : "Clear all scan history?"
            : isFa
              ? "حذف این اسکن؟"
              : "Delete this scan?"
        }
        message={
          pendingConfirm?.kind === "all"
            ? isFa
              ? `همه ${sessions.length} رکورد ذخیره‌شده برای این پلاگین به‌طور دائمی حذف می‌شوند.`
              : `All ${sessions.length} saved scan sessions for this plugin will be permanently deleted.`
            : isFa
              ? `نتایج اسکن #${pendingConfirm?.id ?? ""} به‌طور دائمی حذف خواهد شد.`
              : `Scan session #${pendingConfirm?.id ?? ""} will be permanently deleted.`
        }
        confirmLabel={isFa ? "حذف" : "Delete"}
        onConfirm={() => void executeConfirm()}
        onCancel={() => setPendingConfirm(null)}
      />
    </main>
  );
}