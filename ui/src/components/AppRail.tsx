import { Cpu, Database, Globe, History, Settings, Zap } from "lucide-react";
import { t, type TranslationKey } from "../i18n";
import type { AppSection, Lang } from "../types";

interface AppRailProps {
  lang: Lang;
  active: AppSection;
  onSelect: (section: AppSection) => void;
}

const ITEMS: { id: AppSection; labelKey: TranslationKey; Icon: typeof Globe }[] = [
  { id: "edge", labelKey: "navEdge", Icon: Globe },
  { id: "ranges", labelKey: "navRanges", Icon: Database },
  { id: "warp", labelKey: "navWarp", Icon: Zap },
  { id: "cores", labelKey: "navCores", Icon: Cpu },
  { id: "history", labelKey: "navHistory", Icon: History },
  { id: "settings", labelKey: "navSettings", Icon: Settings },
];

export function AppRail({ lang, active, onSelect }: AppRailProps) {
  return (
    <nav
      className="flex h-full w-14 shrink-0 flex-col items-center gap-2 border-e py-3"
      style={{ background: "var(--bg-panel)", borderColor: "var(--border-subtle)" }}
      aria-label="Modules"
    >
      {ITEMS.map(({ id, labelKey, Icon }) => {
        const selected = active === id;
        const label = t(lang, labelKey);
        return (
          <button
            key={id}
            type="button"
            title={label}
            aria-label={label}
            onClick={() => onSelect(id)}
            className="flex h-10 w-10 items-center justify-center rounded-xl transition cursor-pointer"
            style={{
              background: selected ? "var(--accent-soft)" : "transparent",
              color: selected ? "var(--accent)" : "var(--text-muted)",
              border: `1px solid ${selected ? "var(--accent)" : "transparent"}`,
            }}
          >
            <Icon className="h-[18px] w-[18px]" />
          </button>
        );
      })}
    </nav>
  );
}