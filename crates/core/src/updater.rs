use serde::Deserialize;

use crate::error::{CoreError, Result};

#[derive(Debug, Clone)]
pub struct UpdateInfo {
    pub latest_version: String,
    pub html_url: String,
    pub is_newer: bool,
}

#[derive(Deserialize)]
struct GithubRelease {
    tag_name: String,
    html_url: String,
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
        "User-Agent: Tele2Drive-rs",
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

    Ok(Some(UpdateInfo {
        latest_version: latest,
        html_url: release.html_url,
        is_newer,
    }))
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
