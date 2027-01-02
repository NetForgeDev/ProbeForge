import {
  Activity,
  Check,
  Download,
  ExternalLink,
  RefreshCw,
  RotateCcw,
  Sparkles,
} from "lucide-react";
import { useState } from "react";
import {
  checkAppUpdate,
  downloadAppUpdate,
  openExternalUrl,
  type AppUpdateInfo,
} from "../api";
import { t } from "../i18n";
import { resetPluginSettings } from "../pluginStorage";
import { APP_THEMES, type Lang, type Theme } from "../types";
import { ConfirmModal } from "./ConfirmModal";

interface SettingsViewProps {
  lang: Lang;
  theme: Theme;
  appVersion: string;
  autoCheckUpdates: boolean;
  includePrereleases: boolean;
  updateInfo: AppUpdateInfo | null;
  onChangeLang: (lang: Lang) => void;
  onChangeTheme: (theme: Theme) => void;
  onChangeAutoCheck: (v: boolean) => void;
  onChangeIncludePrereleases: (v: boolean) => void;
  onUpdateInfo: (info: AppUpdateInfo | null) => void;
  onResetAllPlugins: () => void;
}

export function SettingsView({
  lang,
  theme,
  appVersion,
  autoCheckUpdates,
  includePrereleases,
  updateInfo,
  onChangeLang,
  onChangeTheme,
  onChangeAutoCheck,
  onChangeIncludePrereleases,
  onUpdateInfo,
  onResetAllPlugins,
}: SettingsViewProps) {
  const isFa = lang === "fa";
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [downloadingUpdate, setDownloadingUpdate] = useState(false);
  const [updateStatus, setUpdateStatus] = useState<string | null>(null);
  const [confirmResetAll, setConfirmResetAll] = useState(false);
  const [resetDone, setResetDone] = useState(false);

  const handleCheckUpdate = async () => {
    setCheckingUpdate(true);
    setUpdateStatus(null);
    try {
      const info = await checkAppUpdate(includePrereleases);
      onUpdateInfo(info);
      setUpdateStatus(
        info.has_update
          ? isFa
            ? `نسخه جدید v${info.latest_version} در دسترس است.`
            : `New version v${info.latest_version} is available.`
          : isFa
            ? "شما آخرین نسخه را دارید."
            : "You are on the latest version.",
      );
    } catch (err: unknown) {
      setUpdateStatus(String(err));
    } finally {
      setCheckingUpdate(false);
    }
  };

  const handleDownloadUpdate = async () => {
    if (!updateInfo?.download_url || !updateInfo.asset_name) return;
    setDownloadingUpdate(true);
    try {
      const saved = await downloadAppUpdate(
        updateInfo.download_url,
        updateInfo.asset_name,
        updateInfo.sha256,
      );
      setUpdateStatus(`Downloaded: ${saved}`);
    } catch (err: unknown) {
      setUpdateStatus(String(err));
    } finally {
      setDownloadingUpdate(false);
    }
  };

  return (
    <main className="pf-scroll flex min-h-0 flex-1 overflow-y-auto p-6">
      <div className="mx-auto flex w-full max-w-4xl flex-col gap-5">
        <div className="flex flex-col gap-1">
          <h1 className="text-base font-semibold">{t(lang, "settingsTitle")}</h1>
          <p className="text-xs" style={{ color: "var(--text-secondary)" }}>
            {t(lang, "settingsDesc")}
          </p>
        </div>

        {/* Hero Identity & Links Bar */}
        <section
          className="flex flex-wrap items-center justify-between gap-4 rounded-2xl p-4"
          style={{ background: "var(--bg-panel)", border: "1px solid var(--border-subtle)" }}
        >
          <div className="flex items-center gap-3.5">
            <div
              className="flex h-11 w-11 shrink-0 items-center justify-center rounded-2xl text-white"
              style={{ background: "var(--accent)" }}
            >
              <Activity className="h-5 w-5" />
            </div>
            <div className="flex flex-col gap-0.5">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-sm font-semibold">ProbeForge</span>
                <span
                  className="font-mono-num rounded-full px-2.5 py-0.5 text-[11px] font-medium"
                  style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                >
                  v{appVersion}
                </span>
                <span
                  className="rounded-full px-2 py-0.5 text-[10px]"
                  style={{ background: "var(--bg-elevated)", color: "var(--text-muted)" }}
                >
                  GPL-3.0-or-later
                </span>
              </div>
              <span className="text-xs" style={{ color: "var(--text-secondary)" }}>
                {isFa
                  ? "پلتفرم ماژولار اسکن دقیق شبکه و تانل (Edge, WARP, DNS) ساخته‌شده با Rust و Tauri v2"
                  : "Modular network & tunnel scanner (Edge, WARP, DNS) built with Rust, Tauri v2 & React"}
              </span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {[
              ["ProbeForge", "https://github.com/NetForgeDev/ProbeForge"],
              ["NetForgeDev", "https://github.com/NetForgeDev"],
              ["Xray-core", "https://github.com/patterniha/Xray-core"],
            ].map(([label, url]) => (
              <button
                key={label}
                type="button"
                onClick={() => void openExternalUrl(url)}
                className="inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-[11px] font-medium cursor-pointer"
                style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)" }}
              >
                <ExternalLink className="h-3 w-3" />
                <span>{label}</span>
              </button>
            ))}
          </div>
        </section>

        {/* Appearance & Language */}
        <section
          className="flex flex-col gap-4 rounded-2xl p-4"
          style={{ background: "var(--bg-panel)", border: "1px solid var(--border-subtle)" }}
        >
          <div className="flex flex-wrap items-center justify-between gap-3 border-b pb-3.5" style={{ borderColor: "var(--border-subtle)" }}>
            <div className="flex flex-col gap-0.5">
              <span className="text-xs font-semibold">{t(lang, "languageLabel")}</span>
              <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                {isFa ? "انتخاب زبان و جهت چیدمان رابط کاربری" : "Choose interface language and text direction"}
              </span>
            </div>
            <div
              className="flex gap-1 rounded-xl p-1"
              style={{ background: "var(--bg-elevated)", border: "1px solid var(--border-subtle)" }}
            >
              {(["en", "fa"] as Lang[]).map((code) => (
                <button
                  key={code}
                  type="button"
                  onClick={() => onChangeLang(code)}
                  className="rounded-lg px-3.5 py-1.5 text-xs font-medium cursor-pointer transition"
                  style={{
                    background: lang === code ? "var(--accent)" : "transparent",
                    color: lang === code ? "#fff" : "var(--text-secondary)",
                  }}
                >
                  {code === "en" ? "English (LTR)" : "فارسی (RTL)"}
                </button>
              ))}
            </div>
          </div>

          <div className="flex flex-col gap-2.5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold">{t(lang, "themeLabel")}</span>
              <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                {APP_THEMES.find((x) => x.id === theme)?.label}
              </span>
            </div>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
              {APP_THEMES.map((item) => {
                const active = theme === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => onChangeTheme(item.id)}
                    className="flex items-center justify-between gap-2 rounded-xl px-3 py-2 text-xs font-medium cursor-pointer transition"
                    style={{
                      background: active ? "var(--accent-soft)" : "var(--bg-elevated)",
                      color: active ? "var(--text-primary)" : "var(--text-secondary)",
                      border: `1px solid ${active ? "var(--accent)" : "var(--border-subtle)"}`,
                    }}
                  >
                    <span className="flex min-w-0 items-center gap-2">
                      <span
                        className="h-3 w-3 shrink-0 rounded-full"
                        style={{ background: item.swatch }}
                      />
                      <span className="truncate text-[11px]">{item.label}</span>
                    </span>
                    {active && <Check className="h-3 w-3 shrink-0" style={{ color: "var(--accent)" }} />}
                  </button>
                );
              })}
            </div>
          </div>
        </section>

        {/* Updates & Workspace Maintenance */}
        <div className="grid grid-cols-1 items-start gap-4 md:grid-cols-3">
          <section
            className="flex flex-col gap-3 rounded-2xl p-4 md:col-span-2"
            style={{ background: "var(--bg-panel)", border: "1px solid var(--border-subtle)" }}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Sparkles className="h-4 w-4" style={{ color: "var(--accent)" }} />
                <span className="text-xs font-semibold">
                  {isFa ? "بروزرسانی برنامه" : "Application Updates"}
                </span>
              </div>
              <button
                type="button"
                disabled={checkingUpdate}
                onClick={() => void handleCheckUpdate()}
                className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer disabled:opacity-60"
                style={{ background: "var(--bg-elevated)", color: "var(--text-primary)" }}
              >
                <RefreshCw className={`h-3.5 w-3.5 ${checkingUpdate ? "animate-spin" : ""}`} />
                <span>{isFa ? "بررسی آپدیت" : "Check for Updates"}</span>
              </button>
            </div>

            <div className="flex flex-col gap-2 rounded-xl p-3" style={{ background: "var(--bg-elevated)" }}>
              <label className="flex items-center justify-between gap-2 text-xs cursor-pointer">
                <span style={{ color: "var(--text-secondary)" }}>
                  {isFa
                    ? "بررسی خودکار آپدیت هنگام شروع برنامه"
                    : "Automatically check for updates on startup"}
                </span>
                <input
                  type="checkbox"
                  checked={autoCheckUpdates}
                  onChange={(e) => onChangeAutoCheck(e.target.checked)}
                  className="h-3.5 w-3.5 accent-[var(--accent)]"
                />
              </label>

              <label className="flex items-center justify-between gap-2 text-xs cursor-pointer">
                <span style={{ color: "var(--text-secondary)" }}>
                  {isFa
                    ? "دریافت نسخه‌های آزمایشی (Pre-release / RC)"
                    : "Include pre-release updates (alpha / beta / rc)"}
                </span>
                <input
                  type="checkbox"
                  checked={includePrereleases}
                  onChange={(e) => onChangeIncludePrereleases(e.target.checked)}
                  className="h-3.5 w-3.5 accent-[var(--accent)]"
                />
              </label>
            </div>

            {updateStatus && (
              <p className="font-mono-num text-[11px]" style={{ color: "var(--text-muted)" }}>
                {updateStatus}
              </p>
            )}

            {updateInfo?.has_update && (
              <div
                className="flex flex-col gap-2 rounded-xl p-3"
                style={{ background: "var(--success-soft)", color: "var(--text-primary)" }}
              >
                <div className="flex items-center gap-2">
                  <span className="text-xs font-semibold" style={{ color: "var(--success)" }}>
                    ProbeForge v{updateInfo.latest_version}
                  </span>
                  {updateInfo.is_prerelease && (
                    <span
                      className="rounded-full px-2 py-0.5 text-[10px] font-medium"
                      style={{ background: "var(--warning-soft)", color: "var(--warning)" }}
                    >
                      Pre-release
                    </span>
                  )}
                </div>
                {updateInfo.notes && (
                  <pre className="pf-scroll max-h-28 overflow-auto whitespace-pre-wrap font-mono-num text-[11px] opacity-90">
                    {updateInfo.notes}
                  </pre>
                )}
                <div className="flex flex-wrap gap-2">
                  {updateInfo.download_url && updateInfo.asset_name && (
                    <button
                      type="button"
                      disabled={downloadingUpdate}
                      onClick={() => void handleDownloadUpdate()}
                      className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium text-white cursor-pointer disabled:opacity-60"
                      style={{ background: "var(--success)" }}
                    >
                      <Download className="h-3.5 w-3.5" />
                      <span>
                        {downloadingUpdate
                          ? isFa
                            ? "در حال دانلود..."
                            : "Downloading..."
                          : isFa
                            ? "دانلود و نصب"
                            : "Download & Install"}
                      </span>
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => void openExternalUrl(updateInfo.release_url)}
                    className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer"
                    style={{ background: "var(--bg-panel)", color: "var(--text-primary)" }}
                  >
                    <ExternalLink className="h-3.5 w-3.5" />
                    <span>{isFa ? "صفحه Release" : "Release Page"}</span>
                  </button>
                </div>
              </div>
            )}
          </section>

          <section
            className="flex flex-col gap-3 rounded-2xl p-4"
            style={{ background: "var(--bg-panel)", border: "1px solid var(--border-subtle)" }}
          >
            <span className="text-xs font-semibold">
              {isFa ? "نگهداری محیط کاری" : "Workspace"}
            </span>
            <p className="text-[11px] leading-relaxed" style={{ color: "var(--text-secondary)" }}>
              {isFa
                ? "بازگرداندن تنظیمات ذخیره‌شده تمام اسکنرها (Edge، WARP، DNS) به حالت پیش‌فرض بدون حذف تاریخچه SQLite یا هسته‌ها."
                : "Reset cached scanner settings (Edge, WARP, DNS) back to defaults without deleting SQLite history or cores."}
            </p>
            <button
              type="button"
              onClick={() => setConfirmResetAll(true)}
              className="inline-flex items-center justify-center gap-1.5 rounded-lg px-3 py-2 text-xs font-medium cursor-pointer"
              style={{ background: "var(--danger-soft)", color: "var(--danger)" }}
            >
              <RotateCcw className="h-3.5 w-3.5" />
              <span>{isFa ? "بازنشانی تنظیمات اسکنرها" : "Reset Cached Settings"}</span>
            </button>
            {resetDone && (
              <span className="text-[11px]" style={{ color: "var(--success)" }}>
                {isFa ? "تنظیمات با موفقیت بازنشانی شدند." : "Cached settings cleared."}
              </span>
            )}
          </section>
        </div>
      </div>

      <ConfirmModal
        open={confirmResetAll}
        lang={lang}
        title={isFa ? "بازنشانی تمام تنظیمات؟" : "Reset all cached plugin settings?"}
        message={
          isFa
            ? "تنظیمات ذخیره‌شده برای Edge، WARP و DNS پاک می‌شوند (تاریخچه و هسته‌های نصب‌شده حفظ می‌شوند)."
            : "Cached settings for Edge, WARP, and DNS will revert to defaults (SQLite history and installed cores stay untouched)."
        }
        confirmLabel={isFa ? "بازنشانی" : "Reset"}
        onConfirm={() => {
          resetPluginSettings("cloudflare-edge");
          resetPluginSettings("warp-masque");
          resetPluginSettings("dns-tunnel");
          onResetAllPlugins();
          setResetDone(true);
          setConfirmResetAll(false);
        }}
        onCancel={() => setConfirmResetAll(false)}
      />
    </main>
  );
}