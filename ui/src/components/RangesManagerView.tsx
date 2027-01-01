import {
  CheckCircle2,
  Database,
  Download,
  Edit3,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  Save,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  listRangeDatasets,
  resetOrDeleteRangeDataset,
  saveRangeDataset,
  updateAllRangeDatasets,
  updateRangeDataset,
  type RangeDataset,
} from "../api";
import type { Lang } from "../types";
import { ConfirmModal } from "./ConfirmModal";

export interface RangeTargetOption {
  id: string;
  label: string;
}

interface RangesManagerViewProps {
  lang: Lang;
  extraTargets?: RangeTargetOption[];
  onUseDataset: (dataset: RangeDataset, targetId: string) => void;
}

function defaultTargetForDataset(id: string): string {
  if (id === "warp" || id === "masque") return "warp";
  if (id === "ir-resolvers" || id === "dns-public") return "dns";
  return "edge";
}

function slugify(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48);
}

function formatDate(unixSecs: number, lang: Lang): string {
  if (!unixSecs) return "—";
  return new Date(unixSecs * 1000).toLocaleDateString(lang === "fa" ? "fa-IR" : "en-US");
}

function sourceBadgeStyle(source: string): { bg: string; fg: string } {
  if (source === "updated") return { bg: "var(--success-soft)", fg: "var(--success)" };
  if (source === "custom") return { bg: "var(--accent-soft)", fg: "var(--accent)" };
  return { bg: "var(--bg-elevated)", fg: "var(--text-muted)" };
}

export function RangesManagerView({
  lang,
  extraTargets = [],
  onUseDataset,
}: RangesManagerViewProps) {
  const [selectedTargets, setSelectedTargets] = useState<Record<string, string>>({});
  const targetOptions: RangeTargetOption[] = [
    { id: "edge", label: "Edge / CDN" },
    { id: "warp", label: "WARP / MASQUE" },
    { id: "dns", label: "DNS Tunnel" },
    ...extraTargets,
  ];
  const isFa = lang === "fa";
  const [datasets, setDatasets] = useState<RangeDataset[]>([]);
  const [loading, setLoading] = useState(false);
  const [updatingId, setUpdatingId] = useState<string | null>(null);
  const [updatingAll, setUpdatingAll] = useState(false);
  const [status, setStatus] = useState<{ ok: boolean; text: string } | null>(null);

  const [editing, setEditing] = useState<{
    isNew: boolean;
    id: string;
    name: string;
    sourceUrl: string;
    text: string;
    builtin: boolean;
  } | null>(null);
  const [confirmTarget, setConfirmTarget] = useState<RangeDataset | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      setDatasets(await listRangeDatasets());
    } catch (err: unknown) {
      setStatus({ ok: false, text: String(err) });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const handleUpdateOne = async (ds: RangeDataset) => {
    setUpdatingId(ds.id);
    setStatus(null);
    try {
      const updated = await updateRangeDataset(ds.id);
      setDatasets((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
      setStatus({
        ok: true,
        text: isFa
          ? `${updated.name} بروزرسانی شد (${updated.cidrs.length} رنج).`
          : `Updated ${updated.name} (${updated.cidrs.length} ranges).`,
      });
    } catch (err: unknown) {
      setStatus({ ok: false, text: `${ds.name}: ${String(err)}` });
    } finally {
      setUpdatingId(null);
    }
  };

  const handleUpdateAll = async () => {
    setUpdatingAll(true);
    setStatus(null);
    try {
      const report = await updateAllRangeDatasets();
      setDatasets(report.datasets);
      const failedKeys = Object.keys(report.failed);
      if (failedKeys.length === 0) {
        setStatus({
          ok: true,
          text: isFa
            ? `همه ${report.updated_ids.length} لیست بروزرسانی شدند.`
            : `Updated all ${report.updated_ids.length} datasets.`,
        });
      } else {
        setStatus({
          ok: report.updated_ids.length > 0,
          text: isFa
            ? `${report.updated_ids.length} موفق · ${failedKeys.length} ناموفق (${failedKeys.join(", ")}) — نسخه‌های قبلی حفظ شدند.`
            : `${report.updated_ids.length} updated · ${failedKeys.length} skipped (${failedKeys.join(", ")}) — previous snapshots preserved.`,
        });
      }
    } catch (err: unknown) {
      setStatus({ ok: false, text: String(err) });
    } finally {
      setUpdatingAll(false);
    }
  };

  const handleSaveEdit = async () => {
    if (!editing) return;
    const name = editing.name.trim();
    const id = editing.isNew ? slugify(name || editing.id) : editing.id;
    if (!id) {
      setStatus({ ok: false, text: isFa ? "یک نام معتبر وارد کنید." : "Enter a valid list name." });
      return;
    }
    const cidrs = editing.text
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter((s) => s && !s.startsWith("#"));
    const sourceUrl = editing.builtin ? null : editing.sourceUrl.trim() || null;

    try {
      await saveRangeDataset(id, name || id, cidrs, sourceUrl);
      await refresh();
      setEditing(null);
      setStatus({
        ok: true,
        text: isFa
          ? `لیست "${name || id}" ذخیره شد (${cidrs.length} رنج).`
          : `Saved "${name || id}" (${cidrs.length} ranges).`,
      });
    } catch (err: unknown) {
      setStatus({ ok: false, text: String(err) });
    }
  };

  const handleExportTxt = (ds: RangeDataset) => {
    const blob = new Blob([ds.cidrs.join("\n") + "\n"], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${ds.id}-ranges.txt`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleImportFile = async (file: File) => {
    const text = await file.text();
    setEditing((cur) => (cur ? { ...cur, text: cur.text ? `${cur.text}\n${text}` : text } : cur));
  };

  const handleConfirmResetOrDelete = async () => {
    if (!confirmTarget) return;
    const target = confirmTarget;
    setConfirmTarget(null);
    try {
      const next = await resetOrDeleteRangeDataset(target.id);
      setDatasets(next);
      setStatus({
        ok: true,
        text: target.builtin
          ? isFa
            ? `${target.name} به اسنپ‌شات آفلاین پیش‌فرض برگردانده شد.`
            : `Reset ${target.name} to bundled snapshot.`
          : isFa
            ? `لیست "${target.name}" حذف شد.`
            : `Deleted "${target.name}".`,
      });
    } catch (err: unknown) {
      setStatus({ ok: false, text: String(err) });
    }
  };

  return (
    <main className="pf-scroll flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <Database className="h-4 w-4" style={{ color: "var(--accent)" }} />
          <h1 className="text-base font-semibold">
            {isFa ? "مدیریت رنج‌های آی‌پی (آفلاین و آنلاین)" : "Shared IP Range Manager"}
          </h1>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() =>
              setEditing({
                isNew: true,
                id: "",
                name: "",
                sourceUrl: "",
                text: "",
                builtin: false,
              })
            }
            className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer"
            style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
          >
            <Plus className="h-3.5 w-3.5" />
            <span>{isFa ? "لیست جدید" : "New List"}</span>
          </button>
          <button
            type="button"
            disabled={updatingAll || loading}
            onClick={() => void handleUpdateAll()}
            className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium text-white cursor-pointer disabled:opacity-60"
            style={{ background: "var(--accent)" }}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${updatingAll ? "animate-spin" : ""}`} />
            <span>{isFa ? "بروزرسانی همه" : "Update All"}</span>
          </button>
        </div>
      </div>

      <p className="text-xs" style={{ color: "var(--text-secondary)" }}>
        {isFa
          ? "رنج‌های داخلی به‌صورت آفلاین داخل برنامه قرار دارند و در زمان قطع اینترنت نیز کار می‌کنند. می‌توانید بی‌نهایت لیست سفارشی (با لینک آپدیت اختیاری) بسازید."
          : "Built-in ranges ship offline inside every release so switching CDNs never requires internet. Create unlimited custom lists with an optional HTTPS auto-update URL."}
      </p>

      {status && (
        <div
          className="flex items-center justify-between gap-2 rounded-xl px-3.5 py-2 text-xs"
          style={{
            background: status.ok ? "var(--success-soft)" : "var(--warning-soft)",
            color: status.ok ? "var(--success)" : "var(--warning)",
          }}
        >
          <span className="inline-flex items-center gap-1.5 font-mono-num">
            {status.ok && <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />}
            {status.text}
          </span>
          <button type="button" onClick={() => setStatus(null)} className="cursor-pointer">
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {editing && (
        <section
          className="flex flex-col gap-3 rounded-2xl p-4"
          style={{ background: "var(--bg-panel)", border: "1px solid var(--accent)" }}
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold">
              {editing.isNew
                ? isFa
                  ? "ایجاد لیست سفارشی جدید"
                  : "Create Custom Range List"
                : `${isFa ? "ویرایش" : "Edit"}: ${editing.name}`}
            </span>
            <button type="button" onClick={() => setEditing(null)} className="cursor-pointer">
              <X className="h-4 w-4" style={{ color: "var(--text-muted)" }} />
            </button>
          </div>

          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            <label className="flex flex-col gap-1 text-xs">
              <span style={{ color: "var(--text-secondary)" }}>
                {isFa ? "نام لیست" : "List Name"}
              </span>
              <input
                type="text"
                disabled={editing.builtin}
                placeholder={isFa ? "مثلاً: وایت‌لیست من" : "e.g. My ArvanCloud"}
                className="pf-input"
                value={editing.name}
                onChange={(e) => setEditing({ ...editing, name: e.target.value })}
              />
            </label>
            {!editing.builtin && (
              <label className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>
                  {isFa ? "آدرس بروزرسانی (اختیاری - HTTPS)" : "Source URL (Optional HTTPS)"}
                </span>
                <input
                  type="text"
                  placeholder="https://example.com/ips.txt"
                  className="pf-input font-mono-num"
                  value={editing.sourceUrl}
                  onChange={(e) => setEditing({ ...editing, sourceUrl: e.target.value })}
                />
              </label>
            )}
          </div>

          <div className="flex items-center justify-between">
            <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
              {isFa ? "هر خط یک IP یا CIDR" : "One IP or CIDR per line (lines starting with # are ignored)"}
            </span>
            <div className="flex items-center gap-1.5">
              <input
                ref={fileInputRef}
                type="file"
                accept=".txt,.csv,.list"
                className="hidden"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  if (file) void handleImportFile(file);
                  e.target.value = "";
                }}
              />
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="inline-flex items-center gap-1 rounded-md px-2 py-1 text-[11px] font-medium cursor-pointer"
                style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)" }}
              >
                <Upload className="h-3 w-3" />
                <span>{isFa ? "ایمپورت فایل" : "Import .txt"}</span>
              </button>
            </div>
          </div>

          <textarea
            rows={8}
            className="pf-input pf-scroll font-mono-num resize-y text-[11px] leading-relaxed"
            placeholder={"104.16.0.0/13\n2606:4700:9c60::/48"}
            value={editing.text}
            onChange={(e) => setEditing({ ...editing, text: e.target.value })}
          />

          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setEditing(null)}
              className="rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer"
              style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)" }}
            >
              {isFa ? "انصراف" : "Cancel"}
            </button>
            <button
              type="button"
              onClick={() => void handleSaveEdit()}
              className="inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-medium text-white cursor-pointer"
              style={{ background: "var(--accent)" }}
            >
              <Save className="h-3.5 w-3.5" />
              <span>{isFa ? "ذخیره" : "Save"}</span>
            </button>
          </div>
        </section>
      )}

      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        {datasets.map((ds) => {
          const v4 = ds.cidrs.filter((c) => !c.includes(":")).length;
          const v6 = ds.cidrs.length - v4;
          const badge = sourceBadgeStyle(ds.source);
          const canUpdate = ds.builtin || Boolean(ds.source_url);
          return (
            <div
              key={ds.id}
              className="flex flex-col gap-3 rounded-2xl p-4"
              style={{ background: "var(--bg-panel)", border: "1px solid var(--border-subtle)" }}
            >
              <div className="flex items-start justify-between gap-2">
                <div className="flex min-w-0 flex-col gap-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-semibold">{ds.name}</span>
                    <span
                      className="rounded-full px-2 py-0.5 text-[10px] font-medium"
                      style={{ background: badge.bg, color: badge.fg }}
                    >
                      {ds.source}
                    </span>
                  </div>
                  <span className="font-mono-num text-[11px]" style={{ color: "var(--text-muted)" }}>
                    {v4} IPv4 · {v6} IPv6 · {formatDate(ds.updated_at, lang)}
                  </span>
                  {ds.source_url && (
                    <span
                      className="font-mono-num truncate text-[10px]"
                      style={{ color: "var(--text-muted)" }}
                      title={ds.source_url}
                    >
                      {ds.source_url}
                    </span>
                  )}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                {(() => {
                  const chosen = selectedTargets[ds.id] ?? defaultTargetForDataset(ds.id);
                  return (
                    <div className="inline-flex items-center gap-1">
                      <select
                        className="pf-input w-auto py-1 text-[11px]"
                        value={chosen}
                        onChange={(e) =>
                          setSelectedTargets((prev) => ({ ...prev, [ds.id]: e.target.value }))
                        }
                        title={isFa ? "انتخاب پلاگین مقصد" : "Target scanner plugin"}
                      >
                        {targetOptions.map((opt) => (
                          <option key={opt.id} value={opt.id}>
                            {opt.label}
                          </option>
                        ))}
                      </select>
                      <button
                        type="button"
                        disabled={ds.cidrs.length === 0}
                        onClick={() => onUseDataset(ds, chosen)}
                        className="inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-[11px] font-medium text-white cursor-pointer disabled:opacity-40"
                        style={{ background: "var(--accent)" }}
                      >
                        <Play className="h-3 w-3" />
                        <span>{isFa ? "استفاده" : "Use"}</span>
                      </button>
                    </div>
                  );
                })()}
                {canUpdate && (
                  <button
                    type="button"
                    disabled={updatingId === ds.id || updatingAll}
                    onClick={() => void handleUpdateOne(ds)}
                    className="inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-[11px] font-medium cursor-pointer disabled:opacity-50"
                    style={{ background: "var(--bg-elevated)", color: "var(--text-primary)" }}
                  >
                    <RefreshCw className={`h-3 w-3 ${updatingId === ds.id ? "animate-spin" : ""}`} />
                    <span>{isFa ? "بروزرسانی" : "Update"}</span>
                  </button>
                )}
                <button
                  type="button"
                  onClick={() =>
                    setEditing({
                      isNew: false,
                      id: ds.id,
                      name: ds.name,
                      sourceUrl: ds.source_url ?? "",
                      text: ds.cidrs.join("\n"),
                      builtin: ds.builtin,
                    })
                  }
                  className="inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-[11px] font-medium cursor-pointer"
                  style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)" }}
                >
                  <Edit3 className="h-3 w-3" />
                  <span>{isFa ? "ویرایش" : "Edit"}</span>
                </button>
                <button
                  type="button"
                  disabled={ds.cidrs.length === 0}
                  onClick={() => handleExportTxt(ds)}
                  className="inline-flex items-center gap-1 rounded-lg px-2 py-1 text-[11px] font-medium cursor-pointer disabled:opacity-40"
                  style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)" }}
                  title="Export .txt"
                >
                  <Download className="h-3 w-3" />
                </button>
                {(!ds.builtin || ds.source === "updated") && (
                  <button
                    type="button"
                    onClick={() => setConfirmTarget(ds)}
                    className="ms-auto inline-flex items-center gap-1 rounded-lg px-2 py-1 text-[11px] font-medium cursor-pointer"
                    style={{ background: "var(--danger-soft)", color: "var(--danger)" }}
                    title={ds.builtin ? "Reset to bundled" : "Delete"}
                  >
                    {ds.builtin ? <RotateCcw className="h-3 w-3" /> : <Trash2 className="h-3 w-3" />}
                  </button>
                )}
              </div>
            </div>
          );
        })}
      </div>

      <ConfirmModal
        open={confirmTarget !== null}
        lang={lang}
        title={
          confirmTarget?.builtin
            ? isFa
              ? "بازنشانی به اسنپ‌شات آفلاین؟"
              : "Reset to bundled snapshot?"
            : isFa
              ? "حذف این لیست؟"
              : "Delete this range list?"
        }
        message={
          confirmTarget?.builtin
            ? isFa
              ? `تغییرات محلی "${confirmTarget?.name ?? ""}" حذف و نسخه آفلاین همراه برنامه بازیابی می‌شود.`
              : `Local updates for "${confirmTarget?.name ?? ""}" will be replaced with the bundled release snapshot.`
            : isFa
              ? `لیست سفارشی "${confirmTarget?.name ?? ""}" برای همیشه حذف می‌شود.`
              : `Custom list "${confirmTarget?.name ?? ""}" will be permanently deleted.`
        }
        confirmLabel={confirmTarget?.builtin ? (isFa ? "بازنشانی" : "Reset") : isFa ? "حذف" : "Delete"}
        onConfirm={() => void handleConfirmResetOrDelete()}
        onCancel={() => setConfirmTarget(null)}
      />
    </main>
  );
}