import { AlertTriangle, X } from "lucide-react";
import { useEffect } from "react";
import type { Lang } from "../types";

interface ConfirmModalProps {
  open: boolean;
  lang: Lang;
  title: string;
  message: string;
  confirmLabel?: string;
  cancelLabel?: string;
  danger?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}

/** Theme-aware confirmation dialog for destructive or high-impact actions. */
export function ConfirmModal({
  open,
  lang,
  title,
  message,
  confirmLabel,
  cancelLabel,
  danger = true,
  onConfirm,
  onCancel,
}: ConfirmModalProps) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onCancel();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onCancel, open]);

  if (!open) return null;
  const isFa = lang === "fa";

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 p-4 backdrop-blur-sm"
      onClick={onCancel}
    >
      <div
        className="flex w-full max-w-md flex-col gap-4 rounded-2xl p-5 shadow-2xl"
        style={{ background: "var(--bg-panel)", border: "1px solid var(--border-strong)" }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div
              className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg"
              style={{
                background: danger ? "var(--danger-soft)" : "var(--accent-soft)",
                color: danger ? "var(--danger)" : "var(--accent)",
              }}
            >
              <AlertTriangle className="h-4 w-4" />
            </div>
            <h3 className="text-sm font-semibold">{title}</h3>
          </div>
          <button
            type="button"
            onClick={onCancel}
            className="rounded-lg p-1 cursor-pointer"
            style={{ color: "var(--text-muted)" }}
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <p className="text-xs leading-relaxed" style={{ color: "var(--text-secondary)" }}>
          {message}
        </p>

        <div className="flex items-center justify-end gap-2">
          <button
            type="button"
            onClick={onCancel}
            className="rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer"
            style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)" }}
          >
            {cancelLabel ?? (isFa ? "انصراف" : "Cancel")}
          </button>
          <button
            type="button"
            onClick={onConfirm}
            className="rounded-lg px-3.5 py-1.5 text-xs font-medium text-white cursor-pointer"
            style={{ background: danger ? "var(--danger)" : "var(--accent)" }}
          >
            {confirmLabel ?? (isFa ? "تأیید" : "Confirm")}
          </button>
        </div>
      </div>
    </div>
  );
}