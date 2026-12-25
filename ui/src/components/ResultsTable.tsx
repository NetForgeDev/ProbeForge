import { Check, Copy, Radio, Search } from "lucide-react";
import { useMemo, useState } from "react";
import { t } from "../i18n";
import type { Lang, ScanPhase, ScanResult } from "../types";

interface ResultsTableProps {
  lang: Lang;
  phase: ScanPhase;
  results: ScanResult[];
}

type SortKey = "score" | "rtt" | "jitter" | "dl" | "ul";
type StatusFilter = "all" | "core" | "l4";

function pickRtt(r: ScanResult): number | null {
  const m = r.metrics;
  return m.core_ttfb_ms ?? m.http_p50_ms ?? m.tls_rtt_ms ?? m.tcp_rtt_ms;
}

function pickDl(r: ScanResult): number | null {
  return r.metrics.core_download_mbps ?? r.metrics.download_mbps;
}

function pickUl(r: ScanResult): number | null {
  return r.metrics.core_upload_mbps ?? r.metrics.upload_mbps;
}

function fmt(v: number | null | undefined, digits = 1): string {
  return v == null || Number.isNaN(v) ? "—" : v.toFixed(digits);
}

function scoreColor(score: number): string {
  if (score >= 75) return "var(--success)";
  if (score >= 50) return "var(--warning)";
  return "var(--danger)";
}

export function ResultsTable({ lang, phase, results }: ResultsTableProps) {
  const [query, setQuery] = useState("");
  const [sortKey, setSortKey] = useState<SortKey>("score");
  const [statusFilter, setStatusFilter] = useState<StatusFilter>("all");
  const [popFilter, setPopFilter] = useState<string>("");
  const [copiedIp, setCopiedIp] = useState<string | null>(null);
  const [copiedBulk, setCopiedBulk] = useState(false);

  const availablePops = useMemo(() => {
    const set = new Set<string>();
    for (const r of results) {
      const p = r.metrics.edge?.pop_code;
      if (p) set.add(p);
    }
    return [...set].sort();
  }, [results]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    const base = results.filter((r) => {
      if (statusFilter === "core" && !r.verified_by_core) return false;
      if (statusFilter === "l4" && !r.candidate.tags.includes("l4_only")) return false;
      if (popFilter && r.metrics.edge?.pop_code !== popFilter) return false;
      if (!q) return true;
      return (
        r.candidate.ip.toLowerCase().includes(q) ||
        (r.metrics.edge?.pop_code ?? "").toLowerCase().includes(q)
      );
    });

    return [...base].sort((a, b) => {
      if (sortKey === "score") return b.score - a.score;
      if (sortKey === "rtt") return (pickRtt(a) ?? 99999) - (pickRtt(b) ?? 99999);
      if (sortKey === "jitter")
        return (a.metrics.jitter_ms ?? 99999) - (b.metrics.jitter_ms ?? 99999);
      if (sortKey === "dl") return (pickDl(b) ?? -1) - (pickDl(a) ?? -1);
      return (pickUl(b) ?? -1) - (pickUl(a) ?? -1);
    });
  }, [popFilter, query, results, sortKey, statusFilter]);

  const handleCopy = async (ip: string) => {
    await navigator.clipboard.writeText(ip);
    setCopiedIp(ip);
    setTimeout(() => setCopiedIp((cur) => (cur === ip ? null : cur)), 1400);
  };

  const coreOkCount = useMemo(
    () => results.filter((r) => r.verified_by_core).length,
    [results],
  );

  const handleCopyBulk = async () => {
    const targetRows =
      coreOkCount > 0 && statusFilter !== "l4"
        ? filtered.filter((r) => r.verified_by_core)
        : filtered;
    const text = targetRows.map((r) => r.candidate.ip).join("\n");
    if (!text) return;
    await navigator.clipboard.writeText(text);
    setCopiedBulk(true);
    setTimeout(() => setCopiedBulk(false), 1500);
  };

  if (results.length === 0) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-12 text-center">
        <div
          className="flex h-12 w-12 items-center justify-center rounded-2xl"
          style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
        >
          <Radio className="h-6 w-6" />
        </div>
        <h2 className="text-base font-semibold">
          {phase === "completed" || phase === "failed"
            ? t(lang, "emptyDoneTitle")
            : t(lang, "emptyTitle")}
        </h2>
        <p className="max-w-sm text-sm" style={{ color: "var(--text-secondary)" }}>
          {phase === "completed" || phase === "failed"
            ? t(lang, "emptyDoneDesc")
            : t(lang, "emptyDesc")}
        </p>
      </div>
    );
  }

  const headerBtn = (key: SortKey, label: string) => (
    <button
      type="button"
      onClick={() => setSortKey(key)}
      className="cursor-pointer font-medium transition hover:opacity-100"
      style={{ color: sortKey === key ? "var(--accent)" : "var(--text-muted)" }}
    >
      {label}
    </button>
  );

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex flex-wrap items-center gap-2.5 px-5 py-3">
        <div className="relative min-w-[200px] max-w-xs flex-1">
          <Search
            className="pointer-events-none absolute top-1/2 h-3.5 w-3.5 -translate-y-1/2 start-3"
            style={{ color: "var(--text-muted)" }}
          />
          <input
            type="text"
            className="pf-input ps-9"
            placeholder={t(lang, "searchPlaceholder")}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>

        <div
          className="flex items-center gap-1 rounded-lg p-0.5"
          style={{ background: "var(--bg-elevated)", border: "1px solid var(--border-subtle)" }}
        >
          {(
            [
              ["all", lang === "fa" ? "همه" : "All"],
              ["core", "Core OK"],
              ["l4", "L4"],
            ] as [StatusFilter, string][]
          ).map(([id, label]) => {
            const active = statusFilter === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => setStatusFilter(id)}
                className="rounded-md px-2.5 py-1 text-[11px] font-medium transition cursor-pointer"
                style={{
                  background: active ? "var(--accent-soft)" : "transparent",
                  color: active ? "var(--accent)" : "var(--text-muted)",
                }}
              >
                {label}
              </button>
            );
          })}
        </div>

        {availablePops.length > 0 && (
          <select
            className="pf-input w-auto min-w-[100px] text-[11px]"
            value={popFilter}
            onChange={(e) => setPopFilter(e.target.value)}
          >
            <option value="">{lang === "fa" ? "همه PoPها" : "All PoPs"}</option>
            {availablePops.map((pop) => (
              <option key={pop} value={pop}>
                {pop}
              </option>
            ))}
          </select>
        )}

        <button
          type="button"
          onClick={() => void handleCopyBulk()}
          className="inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-[11px] font-medium cursor-pointer transition"
          style={{
            background: copiedBulk ? "var(--success-soft)" : "var(--bg-elevated)",
            color: copiedBulk ? "var(--success)" : "var(--text-secondary)",
            border: "1px solid var(--border-subtle)",
          }}
        >
          {copiedBulk ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
          <span>
            {copiedBulk
              ? t(lang, "copied")
              : coreOkCount > 0 && statusFilter !== "l4"
                ? lang === "fa"
                  ? `کپی OK (${filtered.filter((r) => r.verified_by_core).length})`
                  : `Copy OK (${filtered.filter((r) => r.verified_by_core).length})`
                : lang === "fa"
                  ? `کپی لیست (${filtered.length})`
                  : `Copy List (${filtered.length})`}
          </span>
        </button>

        <span className="font-mono-num ms-auto shrink-0 text-xs" style={{ color: "var(--text-muted)" }}>
          {filtered.length} / {results.length}
        </span>
      </div>

      <div className="pf-scroll min-h-0 flex-1 overflow-auto border-t" style={{ borderColor: "var(--border-subtle)" }}>
        <table className="w-full border-collapse text-xs">
          <thead
            className="sticky top-0 z-10 text-start backdrop-blur"
            style={{ background: "var(--bg-panel)", borderBottom: "1px solid var(--border-subtle)" }}
          >
            <tr>
              <th className="px-4 py-2.5 text-start font-medium" style={{ color: "var(--text-muted)" }}>
                {t(lang, "colRank")}
              </th>
              <th className="px-4 py-2.5 text-start font-medium" style={{ color: "var(--text-muted)" }}>
                {t(lang, "colIp")}
              </th>
              <th className="px-3 py-2.5 text-start font-medium" style={{ color: "var(--text-muted)" }}>
                {t(lang, "colPort")}
              </th>
              <th className="px-3 py-2.5 text-start font-medium" style={{ color: "var(--text-muted)" }}>
                {t(lang, "colPop")}
              </th>
              <th className="px-3 py-2.5 text-start">{headerBtn("score", t(lang, "colScore"))}</th>
              <th className="px-3 py-2.5 text-end">{headerBtn("rtt", t(lang, "colRtt"))}</th>
              <th className="px-3 py-2.5 text-end">{headerBtn("jitter", t(lang, "colJitter"))}</th>
              <th className="px-3 py-2.5 text-end">{headerBtn("dl", t(lang, "colDl"))}</th>
              <th className="px-3 py-2.5 text-end">{headerBtn("ul", t(lang, "colUl"))}</th>
              <th className="px-3 py-2.5 text-center font-medium" style={{ color: "var(--text-muted)" }}>
                {t(lang, "colCore")}
              </th>
              <th className="px-3 py-2.5" />
            </tr>
          </thead>
          <tbody>
            {filtered.map((res, idx) => {
              const pop = res.metrics.edge?.pop_code ?? "—";
              const key = `${res.candidate.ip}:${res.candidate.port}`;
              return (
                <tr
                  key={key}
                  className="transition-colors"
                  style={{ borderBottom: "1px solid var(--border-subtle)" }}
                  onMouseEnter={(e) => (e.currentTarget.style.background = "var(--bg-hover)")}
                  onMouseLeave={(e) => (e.currentTarget.style.background = "transparent")}
                >
                  <td className="font-mono-num px-4 py-2.5" style={{ color: "var(--text-muted)" }}>
                    {idx + 1}
                  </td>
                  <td className="font-mono-num px-4 py-2.5 font-medium">{res.candidate.ip}</td>
                  <td className="font-mono-num px-3 py-2.5" style={{ color: "var(--text-secondary)" }}>
                    {res.candidate.port}
                  </td>
                  <td className="px-3 py-2.5">
                    <span
                      className="font-mono-num rounded-md px-1.5 py-0.5 text-[11px] font-medium"
                      style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)" }}
                    >
                      {pop}
                    </span>
                  </td>
                  <td className="px-3 py-2.5">
                    <div className="flex items-center gap-2">
                      <div className="h-1.5 w-16 overflow-hidden rounded-full" style={{ background: "var(--bg-elevated)" }}>
                        <div
                          className="h-full rounded-full"
                          style={{
                            width: `${Math.min(100, Math.max(0, res.score))}%`,
                            background: scoreColor(res.score),
                          }}
                        />
                      </div>
                      <span className="font-mono-num w-9 text-end font-semibold">
                        {res.score.toFixed(1)}
                      </span>
                    </div>
                  </td>
                  <td className="font-mono-num px-3 py-2.5 text-end">{fmt(pickRtt(res))}</td>
                  <td className="font-mono-num px-3 py-2.5 text-end" style={{ color: "var(--text-secondary)" }}>
                    {fmt(res.metrics.jitter_ms)}
                  </td>
                  <td className="font-mono-num px-3 py-2.5 text-end">{fmt(pickDl(res))}</td>
                  <td className="font-mono-num px-3 py-2.5 text-end">{fmt(pickUl(res))}</td>
                  <td className="px-3 py-2.5 text-center">
                    {res.verified_by_core ? (
                      <span
                        className="rounded-full px-2 py-0.5 text-[10px] font-medium"
                        style={{ background: "var(--success-soft)", color: "var(--success)" }}
                      >
                        OK
                      </span>
                    ) : res.failure_reason ? (
                      <span
                        title={res.failure_reason}
                        className="rounded-full px-2 py-0.5 text-[10px] font-medium"
                        style={{ background: "var(--danger-soft)", color: "var(--danger)" }}
                      >
                        Fail
                      </span>
                    ) : res.candidate.tags.includes("l4_only") ? (
                      <span
                        title={res.metrics.edge?.extra?.fallback_reason ?? "TCP passed, TLS/SNI failed"}
                        className="rounded-full px-2 py-0.5 text-[10px] font-medium"
                        style={{ background: "var(--warning-soft)", color: "var(--warning)" }}
                      >
                        {t(lang, "badgeL4Only")}
                      </span>
                    ) : (
                      <span style={{ color: "var(--text-muted)" }}>—</span>
                    )}
                  </td>
                  <td className="px-3 py-2.5 text-end">
                    <button
                      type="button"
                      title={t(lang, "copyIp")}
                      onClick={() => handleCopy(res.candidate.ip)}
                      className="rounded-md p-1.5 transition cursor-pointer hover:opacity-100"
                      style={{ color: copiedIp === res.candidate.ip ? "var(--success)" : "var(--text-muted)" }}
                    >
                      {copiedIp === res.candidate.ip ? (
                        <Check className="h-3.5 w-3.5" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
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
}