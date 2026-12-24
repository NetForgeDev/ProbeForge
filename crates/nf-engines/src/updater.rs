use std::io::Cursor;
use std::path::{Path, PathBuf};

use nf_core::{CoreError, CoreResult};
use serde::Deserialize;

use crate::checksum::{sha256_file, verify_sha256};

const DEFAULT_REPO: &str = "patterniha/Xray-core";
const USER_AGENT: &str = "ProbeForge/0.1";

/// Result metadata returned after downloading and installing a proxy core binary.
#[derive(Debug, Clone)]
pub struct InstalledCore {
    pub tag: String,
    pub asset_name: String,
    pub binary_path: PathBuf,
    pub sha256: String,
    pub checksum_verified: bool,
}

#[derive(Debug, Deserialize)]
struct ReleaseInfo {
    tag_name: String,
    assets: Vec<ReleaseAsset>,
}

#[derive(Debug, Deserialize)]
struct ReleaseAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    digest: Option<String>,
}

/// Maps `(os, arch)` to the standard Xray-core release archive name.
pub fn xray_asset_name(os: &str, arch: &str) -> CoreResult<&'static str> {
    match (os, arch) {
        ("windows", "x86_64") => Ok("Xray-windows-64.zip"),
        ("windows", "aarch64") => Ok("Xray-windows-arm64-v8a.zip"),
        ("linux", "x86_64") => Ok("Xray-linux-64.zip"),
        ("linux", "aarch64") => Ok("Xray-linux-arm64-v8a.zip"),
        ("macos", "x86_64") => Ok("Xray-macos-64.zip"),
        ("macos", "aarch64") => Ok("Xray-macos-arm64-v8a.zip"),
        _ => Err(CoreError::Engine(format!(
            "unsupported platform for automatic Xray-core download: {os}/{arch}"
        ))),
    }
}

/// Returns the expected Xray executable file name for `os`.
pub fn xray_binary_name(os: &str) -> &'static str {
    if matches!(os, "windows") {
        "xray.exe"
    } else {
        "xray"
    }
}

/// Downloads the latest (or specified `tag`) `patterniha/Xray-core` release into `dest_dir`,
/// verifies SHA-256 when published via GitHub asset digest or `.dgst` sidecar, and extracts
/// only the `xray` executable safely.
pub async fn download_xray_core(
    dest_dir: &Path,
    tag: Option<&str>,
    repo: Option<&str>,
) -> CoreResult<InstalledCore> {
    let repo_slug = repo.unwrap_or(DEFAULT_REPO).trim();
    let api_url = match tag.map(str::trim).filter(|t| !t.is_empty()) {
        Some(t) => format!("https://api.github.com/repos/{repo_slug}/releases/tags/{t}"),
        None => format!("https://api.github.com/repos/{repo_slug}/releases/latest"),
    };

    let client = reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .build()
        .map_err(|e| CoreError::Engine(format!("failed to build HTTP client: {e}")))?;

    let release: ReleaseInfo = client
        .get(&api_url)
        .send()
        .await
        .map_err(|e| CoreError::Network(format!("GitHub API request failed: {e}")))?
        .error_for_status()
        .map_err(|e| CoreError::Network(format!("GitHub release lookup failed: {e}")))?
        .json()
        .await
        .map_err(|e| CoreError::Engine(format!("invalid GitHub release JSON: {e}")))?;

    let asset_name = xray_asset_name(std::env::consts::OS, std::env::consts::ARCH)?;
    let asset = release
        .assets
        .iter()
        .find(|a| a.name == asset_name)
        .ok_or_else(|| {
            CoreError::Engine(format!(
                "asset '{asset_name}' not found in release {}",
                release.tag_name
            ))
        })?;

    let archive_bytes = client
        .get(&asset.browser_download_url)
        .send()
        .await
        .map_err(|e| CoreError::Network(format!("core download failed: {e}")))?
        .error_for_status()
        .map_err(|e| CoreError::Network(format!("core download HTTP error: {e}")))?
        .bytes()
        .await
        .map_err(|e| CoreError::Network(format!("failed reading downloaded archive: {e}")))?;

    tokio::fs::create_dir_all(dest_dir).await?;
    let tmp_zip = dest_dir.join(format!("{asset_name}.part"));
    tokio::fs::write(&tmp_zip, &archive_bytes).await?;

    let expected_sha256 = resolve_expected_sha256(&client, &release, asset).await;
    let checksum_verified = if let Some(ref expected) = expected_sha256 {
        if let Err(err) = verify_sha256(&tmp_zip, expected).await {
            let _ = tokio::fs::remove_file(&tmp_zip).await;
            return Err(err);
        }
        true
    } else {
        false
    };

    let bin_name = xray_binary_name(std::env::consts::OS);
    let binary_path = dest_dir.join(bin_name);
    let bytes_for_unzip = archive_bytes.to_vec();
    let out_path = binary_path.clone();
    let bin_name_owned = bin_name.to_string();

    let extract_res = tokio::task::spawn_blocking(move || {
        extract_binary_from_zip(&bytes_for_unzip, &bin_name_owned, &out_path)
    })
    .await
    .map_err(|e| CoreError::Engine(format!("unzip worker panicked: {e}")))?;

    let _ = tokio::fs::remove_file(&tmp_zip).await;
    extract_res?;

    let final_sha256 = sha256_file(&binary_path).await?;
    Ok(InstalledCore {
        tag: release.tag_name,
        asset_name: asset_name.to_string(),
        binary_path,
        sha256: final_sha256,
        checksum_verified,
    })
}

async fn resolve_expected_sha256(
    client: &reqwest::Client,
    release: &ReleaseInfo,
    asset: &ReleaseAsset,
) -> Option<String> {
    if let Some(ref raw) = asset.digest {
        if let Some(hex) = raw.strip_prefix("sha256:") {
            let trimmed = hex.trim();
            if trimmed.len() == 64 {
                return Some(trimmed.to_ascii_lowercase());
            }
        }
    }
    let dgst_name = format!("{}.dgst", asset.name);
    let dgst_asset = release.assets.iter().find(|a| a.name == dgst_name)?;
    let text = client
        .get(&dgst_asset.browser_download_url)
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?
        .text()
        .await
        .ok()?;
    parse_dgst_sha256(&text)
}

/// Extracts the SHA-256 hex digest from an Xray `.dgst` sidecar file.
pub fn parse_dgst_sha256(content: &str) -> Option<String> {
    for line in content.lines() {
        let trimmed = line.trim();
        let value = trimmed
            .strip_prefix("SHA2-256=")
            .or_else(|| trimmed.strip_prefix("SHA256="))
            .or_else(|| trimmed.strip_prefix("SHA2-256:"))
            .map(str::trim);
        if let Some(hex) = value {
            if hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
                return Some(hex.to_ascii_lowercase());
            }
        }
    }
    None
}

fn extract_binary_from_zip(
    zip_bytes: &[u8],
    binary_name: &str,
    dest_path: &Path,
) -> CoreResult<()> {
    let reader = Cursor::new(zip_bytes);
    let mut archive = zip::ZipArchive::new(reader)
        .map_err(|e| CoreError::Engine(format!("failed to open Xray zip archive: {e}")))?;

    for idx in 0..archive.len() {
        let mut entry = archive
            .by_index(idx)
            .map_err(|e| CoreError::Engine(format!("failed reading zip entry: {e}")))?;
        let Some(file_name) = entry
            .enclosed_name()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        else {
            continue;
        };
        if file_name.eq_ignore_ascii_case(binary_name) {
            let mut out = std::fs::File::create(dest_path)?;
            std::io::copy(&mut entry, &mut out)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut perms = out.metadata()?.permissions();
                perms.set_mode(0o755);
                std::fs::set_permissions(dest_path, perms)?;
            }
            return Ok(());
        }
    }

    Err(CoreError::Engine(format!(
        "executable '{binary_name}' not found inside archive"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_supported_platforms_to_xray_assets() -> CoreResult<()> {
        assert_eq!(xray_asset_name("windows", "x86_64")?, "Xray-windows-64.zip");
        assert_eq!(
            xray_asset_name("linux", "aarch64")?,
            "Xray-linux-arm64-v8a.zip"
        );
        assert_eq!(
            xray_asset_name("macos", "aarch64")?,
            "Xray-macos-arm64-v8a.zip"
        );
        assert!(xray_asset_name("freebsd", "x86_64").is_err());
        Ok(())
    }

    #[test]
    fn parses_dgst_sha256_line() {
        let sample =
            "MD5=abc\nSHA2-256= BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD\n";
        assert_eq!(
            parse_dgst_sha256(sample).as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
    }
}
