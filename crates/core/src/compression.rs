use std::fs::File;
use std::io::{BufReader, BufWriter};
use std::path::Path;

use crate::error::{CoreError, Result};

/// Minimum file size to bother compressing (1 KiB).
const MIN_COMPRESS_SIZE: u64 = 1024;
/// Maximum file size for automatic smart compression (512 MiB) to keep upload snappy.
const MAX_COMPRESS_SIZE: u64 = 512 * 1024 * 1024;

/// Returns `true` if the filename extension is typically compressible and the size
/// is within reasonable bounds. Already-compressed media/archive formats are skipped.
pub fn should_compress(filename: &str, size: u64) -> bool {
    if !(MIN_COMPRESS_SIZE..=MAX_COMPRESS_SIZE).contains(&size) {
        return false;
    }
    let ext = Path::new(filename)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    matches!(
        ext.as_str(),
        "txt"
            | "md"
            | "json"
            | "xml"
            | "csv"
            | "tsv"
            | "sql"
            | "log"
            | "html"
            | "htm"
            | "css"
            | "js"
            | "ts"
            | "jsx"
            | "tsx"
            | "rs"
            | "py"
            | "c"
            | "cpp"
            | "h"
            | "hpp"
            | "java"
            | "go"
            | "rb"
            | "php"
            | "yaml"
            | "yml"
            | "toml"
            | "ini"
            | "cfg"
            | "conf"
            | "svg"
            | "bmp"
            | "wav"
            | "tar"
            | "ps1"
            | "bat"
            | "sh"
            | "rtf"
            | "doc"
            | "xls"
            | "ppt"
    )
}

/// Compress `src` into `dst` using Zstd level 3 (fast, strong ratio).
/// Returns the compressed file size in bytes.
pub fn compress_file_zstd(src: &Path, dst: &Path) -> Result<u64> {
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let input = File::open(src)?;
    let output = File::create(dst)?;
    let mut reader = BufReader::new(input);
    let mut encoder = zstd::stream::Encoder::new(BufWriter::new(output), 3)
        .map_err(CoreError::Io)?;
    std::io::copy(&mut reader, &mut encoder)?;
    encoder.finish()?;
    Ok(std::fs::metadata(dst)?.len())
}

/// Decompress a Zstd file `src` into `dst`.
/// Returns the decompressed size in bytes.
pub fn decompress_file_zstd(src: &Path, dst: &Path) -> Result<u64> {
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let input = File::open(src)?;
    let output = File::create(dst)?;
    let mut decoder = zstd::stream::Decoder::new(BufReader::new(input))?;
    let mut writer = BufWriter::new(output);
    let written = std::io::copy(&mut decoder, &mut writer)?;
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_compress_skips_media_and_archives() {
        assert!(should_compress("backup.sql", 50_000));
        assert!(should_compress("notes.json", 4096));
        assert!(!should_compress("movie.mp4", 50_000));
        assert!(!should_compress("archive.zip", 50_000));
        assert!(!should_compress("photo.jpg", 50_000));
        assert!(!should_compress("tiny.txt", 100));
    }

    #[test]
    fn zstd_compress_and_decompress_roundtrip() {
        let dir = std::env::temp_dir().join(format!("t2d_zstd_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("sample.sql");
        let zst = dir.join("sample.sql.zst");
        let out = dir.join("sample_out.sql");

        let payload = "INSERT INTO logs VALUES (1, 'Tele2Drive-rs smart compression');\n".repeat(500);
        std::fs::write(&src, &payload).unwrap();

        let compressed_size = compress_file_zstd(&src, &zst).unwrap();
        assert!(compressed_size < payload.len() as u64 / 5);

        let restored_size = decompress_file_zstd(&zst, &out).unwrap();
        assert_eq!(restored_size, payload.len() as u64);
        assert_eq!(std::fs::read_to_string(&out).unwrap(), payload);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
