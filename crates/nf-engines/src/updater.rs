use std::io::Cursor;
use std::path::{Path, PathBuf};

use nf_core::{CoreError, CoreResult};
use serde::Deserialize;

use crate::checksum::{sha256_file, verify_sha256};

const DEFAULT_REPO: &str = "patterniha/Xray-core";
const DEFAULT_USQUE_REPO: &str = "Diniboy1123/usque";
const USER_AGENT: &str = concat!("ProbeForge/", env!("CARGO_PKG_VERSION"));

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

/// Maps `(tag, os, arch)` to the official `Diniboy1123/usque` release archive name.
pub fn usque_asset_name(tag: &str, os: &str, arch: &str) -> CoreResult<String> {
    let ver = tag.trim().trim_start_matches(['v', 'V']);
    let os_slug = match os {
        "windows" => "windows",
        "linux" => "linux",
        "macos" => "darwin",
        _ => {
            return Err(CoreError::Engine(format!(
                "unsupported OS for automatic usque download: {os}/{arch}"
            )));
        }
    };
    let arch_slug = match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        _ => {
            return Err(CoreError::Engine(format!(
                "unsupported arch for automatic usque download: {os}/{arch}"
            )));
        }
    };
    Ok(format!("usque_{ver}_{os_slug}_{arch_slug}.zip"))
}

/// Returns the expected `usque` executable file name for `os`.
pub fn usque_binary_name(os: &str) -> &'static str {
    if matches!(os, "windows") {
        "usque.exe"
    } else {
        "usque"
    }
}

/// Shared GitHub Release downloader, SHA-256 verifier, and safe single-binary zip extractor.
async fn download_github_zip_core<F>(
    dest_dir: &Path,
    tag: Option<&str>,
    repo_slug: &str,
    bin_name: &str,
    pick_asset: F,
) -> CoreResult<InstalledCore>
where
    F: Fn(&str) -> CoreResult<String>,
{
    let api_url = match tag.map(str::trim).filter(|t| !t.is_empty()) {
        Some(t) => format!("https://api.github.com/repos/{repo_slug}/releases/tags/{t}"),
        None => format!("https://api.github.com/repos/{repo_slug}/releases/latest"),
    };

    let client = reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .connect_timeout(std::time::Duration::from_secs(15))
        .timeout(std::time::Duration::from_secs(120))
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

    let asset_name = pick_asset(&release.tag_name)?;
    let asset = release
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(&asset_name))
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
    let tmp_part = dest_dir.join(format!("{}.part", asset.name));
    tokio::fs::write(&tmp_part, &archive_bytes).await?;

    let expected_sha256 = resolve_expected_sha256(&client, &release, asset).await;
    let checksum_verified = if let Some(ref expected) = expected_sha256 {
        if let Err(err) = verify_sha256(&tmp_part, expected).await {
            let _ = tokio::fs::remove_file(&tmp_part).await;
            return Err(err);
        }
        true
    } else {
        false
    };

    let binary_path = dest_dir.join(bin_name);
    if asset.name.to_ascii_lowercase().ends_with(".zip") {
        let out_path = binary_path.clone();
        let bin_name_owned = bin_name.to_string();

        let extract_res = tokio::task::spawn_blocking(move || {
            extract_binary_from_zip(&archive_bytes, &bin_name_owned, &out_path)
        })
        .await
        .map_err(|e| CoreError::Engine(format!("unzip worker panicked: {e}")))?;

        let _ = tokio::fs::remove_file(&tmp_part).await;
        extract_res?;
    } else {
        let _ = tokio::fs::remove_file(&binary_path).await;
        tokio::fs::rename(&tmp_part, &binary_path).await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = tokio::fs::metadata(&binary_path).await?.permissions();
            perms.set_mode(0o755);
            tokio::fs::set_permissions(&binary_path, perms).await?;
        }
    }

    let final_sha256 = sha256_file(&binary_path).await?;
    Ok(InstalledCore {
        tag: release.tag_name,
        asset_name: asset.name.clone(),
        binary_path,
        sha256: final_sha256,
        checksum_verified,
    })
}

/// Downloads and SHA-256 verifies any plugin-declared external GitHub Release core binary.
///
/// `asset_template` may use `{ver}` for the release tag stripped of any leading `v`.
pub async fn download_generic_github_core(
    dest_dir: &Path,
    repo_slug: &str,
    asset_template: &str,
    base_binary_name: &str,
    tag: Option<&str>,
) -> CoreResult<InstalledCore> {
    let bin_name = if cfg!(windows) && !base_binary_name.to_ascii_lowercase().ends_with(".exe") {
        format!("{base_binary_name}.exe")
    } else {
        base_binary_name.to_string()
    };
    download_github_zip_core(dest_dir, tag, repo_slug.trim(), &bin_name, |rel_tag| {
        let ver = rel_tag.trim().trim_start_matches(['v', 'V']);
        Ok(asset_template.replace("{ver}", ver))
    })
    .await
}

/// Downloads and SHA-256 verifies `patterniha/Xray-core` into `dest_dir`.
pub async fn download_xray_core(
    dest_dir: &Path,
    tag: Option<&str>,
    repo: Option<&str>,
) -> CoreResult<InstalledCore> {
    let repo_slug = repo.unwrap_or(DEFAULT_REPO).trim();
    download_github_zip_core(
        dest_dir,
        tag,
        repo_slug,
        xray_binary_name(std::env::consts::OS),
        |_| xray_asset_name(std::env::consts::OS, std::env::consts::ARCH).map(ToOwned::to_owned),
    )
    .await
}

/// Downloads and SHA-256 verifies `Diniboy1123/usque` (MASQUE H3/H2 core) into `dest_dir`.
pub async fn download_usque_core(
    dest_dir: &Path,
    tag: Option<&str>,
    repo: Option<&str>,
) -> CoreResult<InstalledCore> {
    let repo_slug = repo.unwrap_or(DEFAULT_USQUE_REPO).trim();
    download_github_zip_core(
        dest_dir,
        tag,
        repo_slug,
        usque_binary_name(std::env::consts::OS),
        |rel_tag| usque_asset_name(rel_tag, std::env::consts::OS, std::env::consts::ARCH),
    )
    .await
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
        .map_err(|e| CoreError::Engine(format!("failed to open zip archive: {e}")))?;

    let mut exact_idx: Option<usize> = None;
    let mut prefix_idx: Option<usize> = None;
    let stem = binary_name
        .strip_suffix(".exe")
        .or_else(|| binary_name.strip_suffix(".EXE"))
        .unwrap_or(binary_name)
        .to_ascii_lowercase();
    let want_exe = binary_name.to_ascii_lowercase().ends_with(".exe");

    for idx in 0..archive.len() {
        let entry = archive
            .by_index(idx)
            .map_err(|e| CoreError::Engine(format!("failed reading zip entry: {e}")))?;
        if entry.is_dir() {
            continue;
        }
        let Some(file_name) = entry
            .enclosed_name()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        else {
            continue;
        };
        if file_name.eq_ignore_ascii_case(binary_name) {
            exact_idx = Some(idx);
            break;
        }
        if prefix_idx.is_none() {
            let lower = file_name.to_ascii_lowercase();
            let is_exec = if want_exe {
                lower.ends_with(".exe")
            } else {
                !lower.contains('.')
            };
            if is_exec && lower.starts_with(&stem) {
                prefix_idx = Some(idx);
            }
        }
    }

    let chosen_idx = exact_idx.or(prefix_idx).ok_or_else(|| {
        CoreError::Engine(format!(
            "executable '{binary_name}' not found inside archive"
        ))
    })?;

    let mut entry = archive
        .by_index(chosen_idx)
        .map_err(|e| CoreError::Engine(format!("failed reading zip entry: {e}")))?;
    let mut out = std::fs::File::create(dest_path)?;
    std::io::copy(&mut entry, &mut out)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = out.metadata()?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(dest_path, perms)?;
    }
    Ok(())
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
    fn maps_supported_platforms_to_usque_assets() -> CoreResult<()> {
        assert_eq!(
            usque_asset_name("v2.0.1", "windows", "x86_64")?,
            "usque_2.0.1_windows_amd64.zip"
        );
        assert_eq!(
            usque_asset_name("2.0.1", "macos", "aarch64")?,
            "usque_2.0.1_darwin_arm64.zip"
        );
        assert!(usque_asset_name("v2.0.1", "freebsd", "x86_64").is_err());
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

    #[test]
    fn extracts_prefixed_binary_from_masterdnsvpn_style_zip() -> CoreResult<()> {
        use std::io::Write;
        let mut buf = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut buf);
            let opts = zip::write::SimpleFileOptions::default();
            writer
                .start_file("client_config.toml", opts)
                .map_err(|e| CoreError::Engine(e.to_string()))?;
            writer.write_all(b"DOMAIN = \"a\"")?;
            writer
                .start_file("MasterDnsVPN_Client_Windows_AMD64.exe", opts)
                .map_err(|e| CoreError::Engine(e.to_string()))?;
            writer.write_all(b"MZ-fake-bin")?;
            writer
                .finish()
                .map_err(|e| CoreError::Engine(e.to_string()))?;
        }
        let dest = std::env::temp_dir().join("pf-test-mdns-extract.exe");
        extract_binary_from_zip(buf.get_ref(), "MasterDnsVPN.exe", &dest)?;
        let saved = std::fs::read(&dest)?;
        let _ = std::fs::remove_file(&dest);
        assert_eq!(saved, b"MZ-fake-bin");
        Ok(())
    }
}
