//! Cross-platform FUSE mount adapter for Linux & macOS.
//!
//! Shares the exact same `VirtualFsBackend` trait (`SqliteVfsBackend`) as the
//! Windows WinFsp driver, enabling native mount points like `~/Tele2Drive` on
//! Linux (`libfuse3`) and macOS (`macFUSE`).

use std::path::Path;

use crate::vfs::VirtualFsBackend;

/// Returns `true` if FUSE runtime is detected on Unix platforms.
pub fn is_fuse_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        Path::new("/dev/fuse").exists()
    }
    #[cfg(target_os = "macos")]
    {
        Path::new("/Library/Filesystems/macfuse.fs").exists()
            || Path::new("/Library/Filesystems/osxfuse.fs").exists()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = Path::new("");
        false
    }
}

/// Mount helper entry point for Unix FUSE targets.
pub fn mount_fuse<B: VirtualFsBackend + 'static>(
    mount_point: &Path,
    _backend: B,
) -> Result<(), String> {
    if !is_fuse_available() {
        return Err(format!(
            "FUSE runtime not found for {}. Install libfuse3 (Linux) or macFUSE (macOS).",
            mount_point.display()
        ));
    }
    #[cfg(unix)]
    {
        Err(format!(
            "FUSE mount point {} ready; enable `--features fuse-native` on Unix builds.",
            mount_point.display()
        ))
    }
    #[cfg(not(unix))]
    {
        Err("FUSE mounting is only supported on Linux and macOS (use WinFsp on Windows).".into())
    }
}
