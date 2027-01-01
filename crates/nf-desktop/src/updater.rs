use std::path::PathBuf;

use nf_engines::verify_sha256;
use serde::{Deserialize, Serialize};

const REPO_SLUG: &str = "NetForgeDev/ProbeForge";
const USER_AGENT: &str = concat!("ProbeForge/", env!("CARGO_PKG_VERSION"));

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppUpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub has_update: bool,
    pub release_url: String,
    pub notes: String,
    pub asset_name: Option<String>,
    pub download_url: Option<String>,
    pub sha256: Option<String>,
    #[serde(default)]
    pub is_prerelease: bool,
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Clone, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PreId {
    Num(u64),
    Str(String),
}

impl Ord for PreId {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match (self, other) {
            (Self::Num(a), Self::Num(b)) => a.cmp(b),
            (Self::Num(_), Self::Str(_)) => std::cmp::Ordering::Less,
            (Self::Str(_), Self::Num(_)) => std::cmp::Ordering::Greater,
            (Self::Str(a), Self::Str(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreId {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Option<Vec<PreId>>,
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.pre, &other.pre) {
                (None, None) => std::cmp::Ordering::Equal,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (Some(_), None) => std::cmp::Ordering::Less,
                (Some(a), Some(b)) => a.cmp(b),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Parses a SemVer 2.0 string including optional pre-release identifiers (e.g. `v2.0.0-rc.1`).
fn parse_semver(raw: &str) -> Option<SemVer> {
    let without_build = raw
        .trim()
        .trim_start_matches(['v', 'V'])
        .split('+')
        .next()?;
    let (core, pre_raw) = match without_build.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (without_build, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let pre = pre_raw.filter(|p| !p.trim().is_empty()).map(|p| {
        p.split('.')
            .map(|id| match id.parse::<u64>() {
                Ok(n) => PreId::Num(n),
                Err(_) => PreId::Str(id.to_ascii_lowercase()),
            })
            .collect()
    });
    Some(SemVer {
        major,
        minor,
        patch,
        pre,
    })
}

/// Returns `true` when `latest` represents a strictly newer SemVer than `current`.
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    }
}

fn pick_installer_asset<'a>(assets: &'a [GithubAsset], os: &str) -> Option<&'a GithubAsset> {
    let preferred_exts: &[&str] = match os {
        "windows" => &["setup.exe", ".msi", ".exe"],
        "macos" => &[".dmg"],
        "linux" => &[".appimage", ".deb"],
        _ => &[],
    };
    for ext in preferred_exts {
        if let Some(found) = assets.iter().find(|a| {
            let lower = a.name.to_ascii_lowercase();
            lower.ends_with(ext) && !lower.contains("cli")
        }) {
            return Some(found);
        }
    }
    None
}

fn extract_sha256(digest: Option<&str>) -> Option<String> {
    let hex = digest?.strip_prefix("sha256:")?.trim();
    (hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()))
        .then(|| hex.to_ascii_lowercase())
}

/// Checks GitHub Releases for a newer version of ProbeForge (optionally including pre-releases).
pub async fn check_app_update(include_prereleases: bool) -> Result<AppUpdateInfo, String> {
    let current = option_env!("PROBEFORGE_VERSION")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(env!("CARGO_PKG_VERSION"))
        .trim_start_matches(['v', 'V'])
        .to_string();
    let client = reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .timeout(std::time::Duration::from_secs(12))
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))?;

    let release: GithubRelease = if include_prereleases {
        let api_url = format!("https://api.github.com/repos/{REPO_SLUG}/releases?per_page=10");
        let list: Vec<GithubRelease> = client
            .get(&api_url)
            .send()
            .await
            .map_err(|e| format!("update check failed: {e}"))?
            .error_for_status()
            .map_err(|e| format!("no published release found yet: {e}"))?
            .json()
            .await
            .map_err(|e| format!("invalid GitHub release JSON: {e}"))?;
        list.into_iter()
            .filter(|r| !r.draft)
            .max_by(|a, b| parse_semver(&a.tag_name).cmp(&parse_semver(&b.tag_name)))
            .ok_or_else(|| "no published release found yet".to_string())?
    } else {
        let api_url = format!("https://api.github.com/repos/{REPO_SLUG}/releases/latest");
        client
            .get(&api_url)
            .send()
            .await
            .map_err(|e| format!("update check failed: {e}"))?
            .error_for_status()
            .map_err(|e| format!("no published release found yet: {e}"))?
            .json()
            .await
            .map_err(|e| format!("invalid GitHub release JSON: {e}"))?
    };

    let latest = release.tag_name.trim_start_matches(['v', 'V']).to_string();
    let has_update = is_newer_version(&current, &latest);
    let asset = pick_installer_asset(&release.assets, std::env::consts::OS);

    Ok(AppUpdateInfo {
        current_version: current,
        latest_version: latest,
        has_update,
        release_url: release.html_url,
        notes: release.body.unwrap_or_default(),
        asset_name: asset.map(|a| a.name.clone()),
        download_url: asset.map(|a| a.browser_download_url.clone()),
        sha256: asset.and_then(|a| extract_sha256(a.digest.as_deref())),
        is_prerelease: release.prerelease,
    })
}

/// Opens an external `https://` link safely using the OS default browser.
fn is_safe_https_url(url: &str) -> bool {
    url.starts_with("https://")
        && !url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '"')
}

pub fn open_external_url(raw_url: &str) -> Result<(), String> {
    let url = raw_url.trim();
    if !is_safe_https_url(url) {
        return Err("only valid https:// links are allowed".to_string());
    }
    // Avoid `cmd /C start` so shell metacharacters inside URLs are never interpreted.
    #[cfg(target_os = "windows")]
    let status = {
        use std::os::windows::process::CommandExt;
        std::process::Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", url])
            .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
            .spawn()
    };
    #[cfg(target_os = "macos")]
    let status = std::process::Command::new("open").arg(url).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let status = std::process::Command::new("xdg-open").arg(url).spawn();

    status
        .map(|_| ())
        .map_err(|e| format!("failed to open URL: {e}"))
}

/// Downloads a release installer asset directly inside the app and launches/reveals it.
pub async fn download_app_update(
    download_url: &str,
    asset_name: &str,
    expected_sha256: Option<&str>,
) -> Result<String, String> {
    let url = download_url.trim();
    let allowed_repo = format!("https://github.com/{REPO_SLUG}/releases/download/");
    if !url.starts_with(&allowed_repo) && !url.starts_with("https://objects.githubusercontent.com/")
    {
        return Err(
            "update download URL must come from NetForgeDev/ProbeForge GitHub Releases".to_string(),
        );
    }

    let safe_name = std::path::Path::new(asset_name)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| "invalid installer filename".to_string())?;

    let client = reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .connect_timeout(std::time::Duration::from_secs(15))
        .timeout(std::time::Duration::from_secs(120))
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))?;

    let bytes = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("installer download failed: {e}"))?
        .error_for_status()
        .map_err(|e| format!("installer HTTP error: {e}"))?
        .bytes()
        .await
        .map_err(|e| format!("failed reading installer bytes: {e}"))?;

    let dest_dir: PathBuf = std::env::temp_dir().join("probeforge-updates");
    tokio::fs::create_dir_all(&dest_dir)
        .await
        .map_err(|e| format!("failed creating update directory: {e}"))?;
    let dest_path = dest_dir.join(safe_name);
    tokio::fs::write(&dest_path, &bytes)
        .await
        .map_err(|e| format!("failed saving installer: {e}"))?;

    let verified = if let Some(expected) = expected_sha256.filter(|s| !s.trim().is_empty()) {
        if let Err(err) = verify_sha256(&dest_path, expected).await {
            let _ = tokio::fs::remove_file(&dest_path).await;
            return Err(err.to_string());
        }
        true
    } else {
        false
    };
    #[cfg(not(target_os = "windows"))]
    let _ = verified;

    let path_str = dest_path.to_string_lossy().into_owned();
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let lower = safe_name.to_ascii_lowercase();
        // Only auto-execute installers whose SHA-256 digest was verified.
        let _ = if verified && lower.ends_with(".exe") {
            std::process::Command::new(&dest_path)
                .creation_flags(0x0800_0000)
                .spawn()
        } else {
            std::process::Command::new("explorer")
                .arg(format!("/select,{path_str}"))
                .creation_flags(0x0800_0000)
                .spawn()
        };
    }
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(&dest_path).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = std::process::Command::new("xdg-open")
        .arg(&dest_dir)
        .spawn();

    Ok(path_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_semver_versions_accurately() {
        assert!(is_newer_version("1.0.0", "v1.0.1"));
        assert!(is_newer_version("1.0.0", "1.2.0"));
        assert!(is_newer_version("1.9.9", "2.0.0"));
        assert!(!is_newer_version("1.0.0", "v1.0.0"));
        assert!(!is_newer_version("1.2.0", "1.1.9"));
    }

    #[test]
    fn compares_prerelease_semver_accurately() {
        assert!(is_newer_version("1.5.0", "v2.0.0-rc.1"));
        assert!(is_newer_version("2.0.0-alpha.1", "2.0.0-rc.1"));
        assert!(is_newer_version("2.0.0-rc.1", "2.0.0-rc.2"));
        assert!(is_newer_version("2.0.0-rc.2", "2.0.0"));
        assert!(!is_newer_version("2.0.0", "2.0.0-rc.9"));
    }

    #[test]
    fn picks_desktop_installer_over_cli_binary() {
        let assets = vec![
            GithubAsset {
                name: "probeforge-cli-windows-x64.exe".to_string(),
                browser_download_url: "https://github.com/NetForgeDev/ProbeForge/releases/a"
                    .to_string(),
                digest: None,
            },
            GithubAsset {
                name: "ProbeForge_1.1.0_x64-setup.exe".to_string(),
                browser_download_url: "https://github.com/NetForgeDev/ProbeForge/releases/b"
                    .to_string(),
                digest: None,
            },
        ];
        let chosen = pick_installer_asset(&assets, "windows");
        assert_eq!(
            chosen.map(|a| a.name.as_str()),
            Some("ProbeForge_1.1.0_x64-setup.exe")
        );
    }
    #[test]
    fn rejects_unsafe_external_urls() {
        assert!(is_safe_https_url(
            "https://github.com/NetForgeDev/ProbeForge"
        ));
        assert!(!is_safe_https_url("http://example.com"));
        assert!(!is_safe_https_url("https://example.com/\"bad"));
        assert!(!is_safe_https_url("https://example.com/\nbad"));
    }
}
