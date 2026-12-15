use std::fs;
use std::path::Path;
use std::time::SystemTime;

use crate::error::Result;

#[derive(Debug, Clone, Default)]
pub struct CacheCleanReport {
    pub files_removed: usize,
    pub bytes_freed: u64,
    pub bytes_remaining: u64,
}

/// Enforce an LRU-style disk cache size cap on `cache_dir` (`*.bin` files).
/// Deletes least-recently-modified cached files until total size <= `limit_mb` MiB.
pub fn enforce_cache_limit(cache_dir: &Path, limit_mb: u64) -> Result<CacheCleanReport> {
    if !cache_dir.exists() {
        return Ok(CacheCleanReport::default());
    }

    let limit_bytes = limit_mb.saturating_mul(1024 * 1024);
    let mut entries: Vec<(std::path::PathBuf, u64, SystemTime)> = Vec::new();
    let mut total_bytes = 0u64;

    for entry in fs::read_dir(cache_dir)?.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("bin") {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            let size = meta.len();
            let ts = meta
                .accessed()
                .or_else(|_| meta.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            total_bytes += size;
            entries.push((path, size, ts));
        }
    }

    if total_bytes <= limit_bytes {
        return Ok(CacheCleanReport {
            files_removed: 0,
            bytes_freed: 0,
            bytes_remaining: total_bytes,
        });
    }

    // Oldest accessed/modified first
    entries.sort_by_key(|(_, _, ts)| *ts);

    let mut removed = 0usize;
    let mut freed = 0u64;
    for (path, size, _) in entries {
        if total_bytes <= limit_bytes {
            break;
        }
        if fs::remove_file(&path).is_ok() {
            total_bytes = total_bytes.saturating_sub(size);
            freed += size;
            removed += 1;
        }
    }

    Ok(CacheCleanReport {
        files_removed: removed,
        bytes_freed: freed,
        bytes_remaining: total_bytes,
    })
}

/// Classify a filename into a clean media/storage category.
pub fn classify_filename(name: &str) -> &'static str {
    let ext = Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    match ext.as_str() {
        "jpg" | "jpeg" | "png" | "gif" | "webp" | "bmp" | "svg" | "heic" | "ico" => "Photos",
        "mp4" | "mkv" | "avi" | "mov" | "webm" | "flv" | "wmv" | "m4v" => "Videos",
        "mp3" | "wav" | "flac" | "ogg" | "aac" | "m4a" | "opus" => "Music",
        "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "txt" | "md" | "csv" | "json" => {
            "Documents"
        }
        "zip" | "rar" | "7z" | "tar" | "gz" | "xz" | "bz2" => "Archives",
        "exe" | "msi" | "apk" | "dmg" | "deb" | "AppImage" => "Programs",
        _ => "Other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lru_cache_evicts_oldest_files() {
        let dir = std::env::temp_dir().join(format!("t2d_cache_test_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let f1 = dir.join("old.bin");
        let f2 = dir.join("new.bin");
        fs::write(&f1, vec![0u8; 600 * 1024]).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(&f2, vec![0u8; 600 * 1024]).unwrap();

        let report = enforce_cache_limit(&dir, 1).unwrap();
        assert_eq!(report.files_removed, 1);
        assert!(report.bytes_remaining <= 1024 * 1024);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn classify_common_extensions() {
        assert_eq!(classify_filename("movie.mkv"), "Videos");
        assert_eq!(classify_filename("photo.PNG"), "Photos");
        assert_eq!(classify_filename("report.pdf"), "Documents");
        assert_eq!(classify_filename("setup.exe"), "Programs");
        assert_eq!(classify_filename("backup.7z"), "Archives");
    }
}
