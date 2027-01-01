import type { SettingField } from "../api";
import type { Lang } from "../types";

interface DynamicSettingsFormProps {
  lang: Lang;
  schema: SettingField[];
  values: Record<string, unknown>;
  disabled?: boolean;
  onChange: (next: Record<string, unknown>) => void;
}

/**
 * Renders settings forms automatically from any `ScannerPlugin`'s schema
 * so adding new scanner crates never requires editing React UI files.
 */
export function DynamicSettingsForm({
  lang,
  schema,
  values,
  disabled = false,
  onChange,
}: DynamicSettingsFormProps) {
  const groups = new Map<string, SettingField[]>();
  for (const field of schema) {
    const groupTitle = field.group[lang] || field.group.en;
    const bucket = groups.get(groupTitle) ?? [];
    bucket.push(field);
    groups.set(groupTitle, bucket);
  }

  const setKey = (key: string, val: unknown) => onChange({ ...values, [key]: val });

  return (
    <div className="flex flex-col gap-3">
      {[...groups.entries()].map(([groupTitle, fields]) => (
        <section
          key={groupTitle}
          className="flex flex-col gap-2.5 rounded-xl p-3"
          style={{ background: "var(--bg-elevated)", border: "1px solid var(--border-subtle)" }}
        >
          <span className="text-xs font-semibold" style={{ color: "var(--text-primary)" }}>
            {groupTitle}
          </span>
          {fields.map((field) => {
            const label = field.label[lang] || field.label.en;
            const hint = field.hint ? field.hint[lang] || field.hint.en : null;
            const raw = values[field.key] ?? field.default_value;

            if (field.kind === "toggle") {
              return (
                <label key={field.key} className="flex items-center justify-between gap-2 text-xs cursor-pointer">
                  <span style={{ color: "var(--text-secondary)" }} title={hint ?? undefined}>
                    {label}
                  </span>
                  <input
                    type="checkbox"
                    disabled={disabled}
                    checked={Boolean(raw)}
                    onChange={(e) => setKey(field.key, e.target.checked)}
                    className="h-3.5 w-3.5 accent-[var(--accent)]"
                  />
                </label>
              );
            }

            if (field.kind === "select") {
              return (
                <label key={field.key} className="flex flex-col gap-1 text-xs">
                  <span style={{ color: "var(--text-secondary)" }}>{label}</span>
                  <select
                    disabled={disabled}
                    className="pf-input"
                    value={String(raw ?? "")}
                    onChange={(e) => setKey(field.key, e.target.value)}
                  >
                    {field.options.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.label[lang] || opt.label.en}
                      </option>
                    ))}
                  </select>
                  {hint && (
                    <span className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                      {hint}
                    </span>
                  )}
                </label>
              );
            }

            if (field.kind === "textarea") {
              return (
                <label key={field.key} className="flex flex-col gap-1 text-xs">
                  <span style={{ color: "var(--text-secondary)" }}>{label}</span>
                  <textarea
                    rows={4}
                    disabled={disabled}
                    placeholder={field.placeholder ?? undefined}
                    className="pf-input pf-scroll font-mono-num resize-y text-[11px]"
                    value={String(raw ?? "")}
                    onChange={(e) => setKey(field.key, e.target.value)}
                  />
                  {hint && (
                    <span className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                      {hint}
                    </span>
                  )}
                </label>
              );
            }

            return (
              <label key={field.key} className="flex flex-col gap-1 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>{label}</span>
                <input
                  type={
                    field.kind === "number"
                      ? "number"
                      : field.kind === "secret"
                        ? "password"
                        : "text"
                  }
                  min={field.min ?? undefined}
                  max={field.max ?? undefined}
                  disabled={disabled}
                  placeholder={field.placeholder ?? undefined}
                  className="pf-input font-mono-num"
                  value={raw == null ? "" : String(raw)}
                  onChange={(e) => {
                    if (field.kind === "number") {
                      const rawNum = e.target.value.trim();
                      if (rawNum === "") {
                        setKey(field.key, field.default_value);
                        return;
                      }
                      const num = Number(rawNum);
                      if (Number.isFinite(num)) setKey(field.key, num);
                    } else {
                      setKey(field.key, e.target.value);
                    }
                  }}
                />
                {hint && (
                  <span className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                    {hint}
                  </span>
                )}
              </label>
            );
          })}
        </section>
      ))}
    </div>
  );
}