import { useCallback, useEffect, useRef, useState } from "react";

/** Copies text to the clipboard and exposes the recently copied key for brief UI feedback. */
export function useCopy(resetMs = 1400) {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    };
  }, []);

  const copy = useCallback(
    async (text: string, key = text) => {
      if (!text) return;
      try {
        await navigator.clipboard.writeText(text);
        setCopiedKey(key);
        if (timerRef.current !== null) window.clearTimeout(timerRef.current);
        timerRef.current = window.setTimeout(() => setCopiedKey(null), resetMs);
      } catch {
        // Ignore clipboard permission errors inside restricted webviews.
      }
    },
    [resetMs],
  );

  return { copiedKey, copy };
}