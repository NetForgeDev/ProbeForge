use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use nf_core::PluginStorage;
use nf_storage::SqliteStorage;
use serde::{Deserialize, Serialize};

use crate::cdn_lists::fetch_cdn_ranges;

/// Shared SQLite namespace accessible to all built-in and future scanner plugins.
pub const RANGES_NAMESPACE: &str = "__ranges__";
const DATASET_INDEX_KEY: &str = "datasets_v1";
const EMBEDDED_SNAPSHOT: &str = include_str!("../data/ranges/default_ranges.json");

const BUILTIN_PROVIDERS: &[(&str, &str)] = &[
    ("cloudflare", "Cloudflare"),
    ("fastly", "Fastly"),
    ("gcore", "Gcore"),
    ("cloudfront", "AWS CloudFront"),
    ("akamai", "Akamai"),
    ("warp", "Cloudflare WARP"),
    ("masque", "WARP MASQUE"),
    ("dns-public", "DNS Public"),
    ("ir-resolvers", "Iran DNS (ir-resolvers)"),
];

#[derive(Debug, Deserialize)]
struct BundledSnapshot {
    updated_at: i64,
    providers: BTreeMap<String, Vec<String>>,
}

/// A named CIDR/IP dataset shared across ProbeForge plugins.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RangeDataset {
    pub id: String,
    pub name: String,
    pub builtin: bool,
    /// `"bundled"`, `"updated"`, or `"custom"`.
    pub source: String,
    pub updated_at: i64,
    pub cidrs: Vec<String>,
    /// Optional `https://` source URL allowing custom lists to refresh with one click.
    #[serde(default)]
    pub source_url: Option<String>,
}

/// Outcome returned after attempting a bulk refresh across built-in providers.
#[derive(Debug, Clone, Serialize)]
pub struct BulkUpdateReport {
    pub datasets: Vec<RangeDataset>,
    pub updated_ids: Vec<String>,
    pub failed: BTreeMap<String, String>,
}

fn bundled_snapshot() -> BundledSnapshot {
    serde_json::from_str(EMBEDDED_SNAPSHOT).unwrap_or(BundledSnapshot {
        updated_at: 0,
        providers: BTreeMap::new(),
    })
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

async fn load_overrides(storage: &SqliteStorage) -> BTreeMap<String, RangeDataset> {
    let Ok(Some(raw)) = storage.load_kv(RANGES_NAMESPACE, DATASET_INDEX_KEY).await else {
        return BTreeMap::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

async fn save_overrides(
    storage: &SqliteStorage,
    overrides: &BTreeMap<String, RangeDataset>,
) -> Result<(), String> {
    let json = serde_json::to_string(overrides)
        .map_err(|e| format!("failed serializing range datasets: {e}"))?;
    storage
        .save_kv(RANGES_NAMESPACE, DATASET_INDEX_KEY, &json)
        .await
        .map_err(|e| e.to_string())
}

/// Returns all built-in CDN datasets (merging user/updated SQLite overrides over bundled snapshots)
/// followed by user-created custom datasets.
pub async fn list_datasets(storage: &SqliteStorage) -> Vec<RangeDataset> {
    let snap = bundled_snapshot();
    let overrides = load_overrides(storage).await;
    let mut out = Vec::new();

    for &(id, name) in BUILTIN_PROVIDERS {
        if let Some(custom) = overrides.get(id) {
            out.push(custom.clone());
        } else {
            let cidrs = snap.providers.get(id).cloned().unwrap_or_default();
            out.push(RangeDataset {
                id: id.to_string(),
                name: name.to_string(),
                builtin: true,
                source: "bundled".to_string(),
                updated_at: snap.updated_at,
                cidrs,
                source_url: None,
            });
        }
    }

    for (id, ds) in overrides {
        if !BUILTIN_PROVIDERS.iter().any(|&(b, _)| b == id) {
            out.push(ds);
        }
    }

    out
}

/// Filters raw entries to syntactically valid IP literals or CIDRs using `nf_targets`.
fn filter_valid_cidrs(entries: Vec<String>) -> Vec<String> {
    entries
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .filter(|s| nf_targets::parse_cidrs(std::slice::from_ref(s)).is_ok())
        .collect()
}

/// Saves or updates a dataset in SQLite (works for both custom lists and edited built-ins).
pub async fn save_dataset(
    storage: &SqliteStorage,
    id: &str,
    name: &str,
    cidrs: Vec<String>,
    source_url: Option<String>,
) -> Result<RangeDataset, String> {
    let slug = id.trim().to_ascii_lowercase();
    if slug.is_empty() {
        return Err("dataset id cannot be empty".to_string());
    }
    let cleaned = filter_valid_cidrs(cidrs);
    if cleaned.is_empty() {
        return Err("no valid IP or CIDR entries found".to_string());
    }
    let builtin = BUILTIN_PROVIDERS.iter().any(|&(b, _)| b == slug);
    let display_name = if name.trim().is_empty() {
        BUILTIN_PROVIDERS
            .iter()
            .find(|&&(b, _)| b == slug)
            .map(|&(_, n)| n.to_string())
            .unwrap_or_else(|| slug.clone())
    } else {
        name.trim().to_string()
    };

    let normalized_url = source_url
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty());
    if let Some(ref url) = normalized_url {
        if !url.starts_with("https://") {
            return Err("source URL must start with https://".to_string());
        }
    }

    let entry = RangeDataset {
        id: slug.clone(),
        name: display_name,
        builtin,
        source: if builtin {
            "updated".to_string()
        } else {
            "custom".to_string()
        },
        updated_at: unix_now(),
        cidrs: cleaned,
        source_url: normalized_url,
    };

    let mut overrides = load_overrides(storage).await;
    overrides.insert(slug, entry.clone());
    save_overrides(storage, &overrides).await?;
    Ok(entry)
}

/// Resets a built-in provider back to its embedded offline snapshot, or deletes a custom dataset.
pub async fn remove_override(
    storage: &SqliteStorage,
    id: &str,
) -> Result<Vec<RangeDataset>, String> {
    let slug = id.trim().to_ascii_lowercase();
    let mut overrides = load_overrides(storage).await;
    overrides.remove(&slug);
    save_overrides(storage, &overrides).await?;
    Ok(list_datasets(storage).await)
}

/// Attempts to fetch the latest official ranges for one built-in CDN and persist them offline.
pub async fn update_builtin_dataset(
    storage: &SqliteStorage,
    provider: &str,
) -> Result<RangeDataset, String> {
    let slug = provider.trim().to_ascii_lowercase();
    let Some(&(_, display_name)) = BUILTIN_PROVIDERS.iter().find(|&&(b, _)| b == slug) else {
        return Err(format!("'{provider}' is not a built-in CDN provider"));
    };
    if matches!(slug.as_str(), "warp" | "masque" | "dns-public") {
        return Err(
            "This dataset ships as a bundled offline snapshot (edit locally or create a custom HTTPS list)."
                .to_string(),
        );
    }
    let cidrs = filter_valid_cidrs(fetch_cdn_ranges(&slug).await?);
    if cidrs.is_empty() {
        return Err(format!("upstream returned no valid CIDRs for '{slug}'"));
    }
    save_dataset(storage, &slug, display_name, cidrs, None).await
}

/// Fetches plain-text or JSON CIDR lists from a custom dataset's `https://` source URL.
async fn fetch_custom_url(url: &str) -> Result<Vec<String>, String> {
    if !url.starts_with("https://") {
        return Err("source URL must start with https://".to_string());
    }
    let client = reqwest::Client::builder()
        .user_agent(concat!("ProbeForge/", env!("CARGO_PKG_VERSION")))
        .timeout(std::time::Duration::from_secs(12))
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))?;

    let text = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("custom range fetch failed: {e}"))?
        .error_for_status()
        .map_err(|e| format!("custom range HTTP error: {e}"))?
        .text()
        .await
        .map_err(|e| format!("failed reading custom range response: {e}"))?;

    let trimmed = text.trim();
    if trimmed.starts_with('[') || trimmed.starts_with('{') {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
            let mut out = Vec::new();
            if let Some(arr) = val.as_array() {
                out.extend(arr.iter().filter_map(|v| v.as_str().map(ToOwned::to_owned)));
            } else if let Some(obj) = val.as_object() {
                for key in [
                    "addresses",
                    "addresses_v6",
                    "ipv6_addresses",
                    "cidrs",
                    "prefixes",
                ] {
                    if let Some(arr) = obj.get(key).and_then(serde_json::Value::as_array) {
                        out.extend(arr.iter().filter_map(|v| v.as_str().map(ToOwned::to_owned)));
                    }
                }
            }
            if !out.is_empty() {
                return Ok(out);
            }
        }
    }

    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(ToOwned::to_owned)
        .collect())
}

/// Refreshes either a built-in CDN dataset or a custom dataset that has a `source_url`.
pub async fn update_any_dataset(storage: &SqliteStorage, id: &str) -> Result<RangeDataset, String> {
    let slug = id.trim().to_ascii_lowercase();
    if BUILTIN_PROVIDERS.iter().any(|&(b, _)| b == slug) {
        return update_builtin_dataset(storage, &slug).await;
    }
    let overrides = load_overrides(storage).await;
    let existing = overrides
        .get(&slug)
        .ok_or_else(|| format!("unknown range dataset: '{slug}'"))?;
    let url = existing
        .source_url
        .as_deref()
        .filter(|u| !u.trim().is_empty())
        .ok_or_else(|| format!("dataset '{slug}' has no source URL configured"))?;
    let cidrs = filter_valid_cidrs(fetch_custom_url(url).await?);
    if cidrs.is_empty() {
        return Err(format!("source URL returned no valid CIDRs for '{slug}'"));
    }
    save_dataset(
        storage,
        &slug,
        &existing.name,
        cidrs,
        existing.source_url.clone(),
    )
    .await
}

/// Refreshes all built-in providers plus any custom datasets that define a `source_url`.
pub async fn update_all_builtin(storage: &SqliteStorage) -> BulkUpdateReport {
    let mut updated_ids = Vec::new();
    let mut failed = BTreeMap::new();
    let all = list_datasets(storage).await;
    for ds in all {
        if !ds.builtin && ds.source_url.as_deref().is_none_or(|u| u.trim().is_empty()) {
            continue;
        }
        match update_any_dataset(storage, &ds.id).await {
            Ok(_) => updated_ids.push(ds.id),
            Err(err) => {
                failed.insert(ds.id, err);
            }
        }
    }
    let datasets = list_datasets(storage).await;
    BulkUpdateReport {
        datasets,
        updated_ids,
        failed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_snapshot_parses_cleanly() {
        let snap = bundled_snapshot();
        assert!(snap.providers.contains_key("cloudflare"));
        assert!(snap.providers.contains_key("fastly"));
        assert!(snap.providers.contains_key("akamai"));
        assert!(snap.providers.contains_key("cloudfront"));
    }
    #[test]
    fn filter_valid_cidrs_rejects_html_and_garbage() {
        let input = vec![
            "# comment".to_string(),
            "<html>error</html>".to_string(),
            "104.16.0.0/13".to_string(),
            "2606:4700:9c60::/48".to_string(),
            "1.1.1.1".to_string(),
            "not-an-ip".to_string(),
        ];
        let valid = filter_valid_cidrs(input);
        assert_eq!(
            valid,
            vec!["104.16.0.0/13", "2606:4700:9c60::/48", "1.1.1.1"]
        );
    }
}
