use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::{CoreError, Result};

#[derive(Debug, Clone)]
pub struct UpdateInfo {
    pub latest_version: String,
    pub html_url: String,
    pub installer_url: Option<String>,
    pub installer_name: Option<String>,
    pub is_newer: bool,
}

#[derive(Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
}

#[derive(Deserialize)]
struct GithubRelease {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

/// Check GitHub Releases for a newer version using the system curl binary.
pub async fn check_github_update(repo: &str, current_version: &str) -> Result<Option<UpdateInfo>> {
    if repo.trim().is_empty() || !repo.contains('/') {
        return Ok(None);
    }
    let url = format!("https://api.github.com/repos/{repo}/releases/latest");

    #[cfg(target_os = "windows")]
    let curl_bin = r"C:\Windows\System32\curl.exe";
    #[cfg(not(target_os = "windows"))]
    let curl_bin = "curl";

    let mut cmd = tokio::process::Command::new(curl_bin);
    cmd.args([
        "-fsSL",
        "--max-time",
        "8",
        "-H",
        "User-Agent: GramDrive",
        &url,
    ]);
    #[cfg(target_os = "windows")]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let output = cmd.output().await?;
    if !output.status.success() {
        return Ok(None);
    }

    let release: GithubRelease = serde_json::from_slice(&output.stdout)
        .map_err(|e| CoreError::Config(format!("invalid GitHub release JSON: {e}")))?;

    // Strict URL origin validation before surfacing link to UI
    if !release.html_url.starts_with("https://github.com/") {
        return Ok(None);
    }

    let latest = release.tag_name.trim_start_matches('v').to_string();
    let current = current_version.trim_start_matches('v');
    let is_newer = compare_semver(&latest, current) == std::cmp::Ordering::Greater;

    // Locate Windows installer asset (.exe) with strict GitHub HTTPS origin check
    let installer_asset = release.assets.into_iter().find(|a| {
        a.name.to_ascii_lowercase().ends_with(".exe")
            && a.name.to_ascii_lowercase().contains("setup")
            && a.browser_download_url.starts_with("https://github.com/")
    });

    Ok(Some(UpdateInfo {
        latest_version: latest,
        html_url: release.html_url,
        installer_url: installer_asset.as_ref().map(|a| a.browser_download_url.clone()),
        installer_name: installer_asset.map(|a| a.name),
        is_newer,
    }))
}

/// Download a verified GitHub Release Windows installer `.exe` atomically into `dest_dir`.
pub async fn download_installer_update(
    installer_url: &str,
    installer_name: &str,
    dest_dir: &Path,
) -> Result<PathBuf> {
    if !installer_url.starts_with("https://github.com/") {
        return Err(CoreError::Config(
            "refusing to download installer from non-GitHub URL".into(),
        ));
    }
    let safe_name = Path::new(installer_name)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| n.to_ascii_lowercase().ends_with(".exe"))
        .ok_or_else(|| CoreError::Config("invalid installer filename".into()))?;

    tokio::fs::create_dir_all(dest_dir).await?;
    let final_path = dest_dir.join(safe_name);
    let tmp_path = dest_dir.join(format!("{safe_name}.dl.tmp"));

    #[cfg(target_os = "windows")]
    let curl_bin = r"C:\Windows\System32\curl.exe";
    #[cfg(not(target_os = "windows"))]
    let curl_bin = "curl";

    let mut cmd = tokio::process::Command::new(curl_bin);
    cmd.args([
        "-fSL",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-time",
        "180",
        "-H",
        "User-Agent: GramDrive",
        "-o",
        &tmp_path.to_string_lossy(),
        installer_url,
    ]);
    #[cfg(target_os = "windows")]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let status = cmd.status().await?;
    if !status.success() {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(CoreError::Config("failed to download installer update".into()));
    }

    // Verify downloaded file is a non-trivial Windows PE executable ("MZ" magic, >= 100 KB)
    let meta = tokio::fs::metadata(&tmp_path).await?;
    let mut header = [0u8; 2];
    {
        use tokio::io::AsyncReadExt;
        let mut f = tokio::fs::File::open(&tmp_path).await?;
        let _ = f.read_exact(&mut header).await;
    }
    if meta.len() < 100 * 1024 || &header != b"MZ" {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(CoreError::Config(
            "downloaded update file failed PE executable integrity check".into(),
        ));
    }

    tokio::fs::rename(&tmp_path, &final_path).await?;
    Ok(final_path)
}

pub fn compare_semver(a: &str, b: &str) -> std::cmp::Ordering {
    let parse = |s: &str| -> (u32, u32, u32) {
        let mut parts = s.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
        (
            parts.next().unwrap_or(0),
            parts.next().unwrap_or(0),
            parts.next().unwrap_or(0),
        )
    };
    parse(a).cmp(&parse(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison() {
        assert_eq!(compare_semver("0.5.0", "0.4.1"), std::cmp::Ordering::Greater);
        assert_eq!(compare_semver("0.5.0", "0.5.0"), std::cmp::Ordering::Equal);
        assert_eq!(compare_semver("0.3.9", "0.5.0"), std::cmp::Ordering::Less);
    }
}
