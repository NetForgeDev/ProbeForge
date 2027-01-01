import {
  Activity,
  Cpu,
  Database,
  Globe,
  History,
  Network,
  Radar,
  Search,
  Server,
  Settings,
  Shield,
  Wifi,
  Zap,
} from "lucide-react";
import type { PluginDescriptor } from "../api";
import { t, type TranslationKey } from "../i18n";
import type { AppSection, Lang } from "../types";

interface AppRailProps {
  lang: Lang;
  active: AppSection | string;
  plugins?: PluginDescriptor[];
  onSelect: (section: AppSection | string) => void;
}

const PLUGIN_ICONS: Record<string, typeof Globe> = {
  globe: Globe,
  zap: Zap,
  shield: Shield,
  radar: Radar,
  activity: Activity,
  cpu: Cpu,
  network: Network,
  server: Server,
  wifi: Wifi,
  search: Search,
};

const PLUGIN_ITEMS: { id: AppSection; label: Record<Lang, string>; Icon: typeof Globe }[] = [
  { id: "edge", label: { en: "Edge / CDN", fa: "Edge / CDN" }, Icon: Globe },
  { id: "warp", label: { en: "WARP", fa: "WARP" }, Icon: Zap },
  { id: "dns", label: { en: "DNS Tunnel", fa: "اسکنر DNS" }, Icon: Server },
];

const SYSTEM_ITEMS: { id: AppSection; labelKey: TranslationKey; Icon: typeof Globe }[] = [
  { id: "ranges", labelKey: "navRanges", Icon: Database },
  { id: "cores", labelKey: "navCores", Icon: Cpu },
  { id: "history", labelKey: "navHistory", Icon: History },
  { id: "settings", labelKey: "navSettings", Icon: Settings },
];

export function AppRail({ lang, active, plugins = [], onSelect }: AppRailProps) {
  // Built-in tabs already represent `cloudflare-edge` and the upcoming `warp` workspace.
  const extraPlugins = plugins.filter(
    (p) =>
      p.manifest.id !== "cloudflare-edge" &&
      p.manifest.id !== "warp-masque" &&
      p.manifest.id !== "dns-tunnel",
  );
  const renderBtn = (
    key: string,
    label: string,
    Icon: typeof Globe,
    selected: boolean,
    onClick: () => void,
  ) => (
    <button
      key={key}
      type="button"
      title={label}
      aria-label={label}
      onClick={onClick}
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

  return (
    <nav
      className="flex h-full w-14 shrink-0 flex-col items-center gap-2 border-e py-3"
      style={{ background: "var(--bg-panel)", borderColor: "var(--border-subtle)" }}
      aria-label="Modules"
    >
      {PLUGIN_ITEMS.map(({ id, label, Icon }) =>
        renderBtn(id, label[lang], Icon, active === id, () => onSelect(id)),
      )}
      {extraPlugins.map((plugin) => {
        const route = `plugin:${plugin.manifest.id}`;
        const label = plugin.manifest.name[lang] || plugin.manifest.name.en;
        const Icon = PLUGIN_ICONS[plugin.manifest.icon] ?? Radar;
        return renderBtn(route, label, Icon, active === route, () => onSelect(route));
      })}
      <div className="my-1 h-px w-7" style={{ background: "var(--border-subtle)" }} />
      {SYSTEM_ITEMS.map(({ id, labelKey, Icon }) =>
        renderBtn(id, t(lang, labelKey), Icon, active === id, () => onSelect(id)),
      )}
    </nav>
  );
}