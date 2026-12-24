const KEY_PREFIX = "pf_plugin_settings_";

export function pluginSettingsKey(pluginId: string): string {
  return `${KEY_PREFIX}${pluginId}`;
}

/**
 * Loads persisted settings for a specific plugin namespace, merging shallowly
 * with defaults so future schema additions never break older saved configs.
 */
export function loadPluginSettings<T extends object>(
  pluginId: string,
  defaults: T,
  merge?: (defaults: T, saved: Partial<T>) => T,
): T {
  try {
    const raw =
      localStorage.getItem(pluginSettingsKey(pluginId)) ??
      (pluginId === "cloudflare-edge" ? localStorage.getItem("pf_settings_v1") : null);
    if (!raw) return defaults;
    const parsed = JSON.parse(raw) as Partial<T>;
    return merge ? merge(defaults, parsed) : { ...defaults, ...parsed };
  } catch {
    return defaults;
  }
}

export function savePluginSettings<T>(pluginId: string, value: T): void {
  try {
    localStorage.setItem(pluginSettingsKey(pluginId), JSON.stringify(value));
  } catch {
    // Ignore storage quota issues.
  }
}

export function resetPluginSettings(pluginId: string): void {
  try {
    localStorage.removeItem(pluginSettingsKey(pluginId));
    if (pluginId === "cloudflare-edge") {
      localStorage.removeItem("pf_settings_v1");
    }
  } catch {
    // Ignore storage access errors.
  }
}