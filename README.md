# GramDrive

<p align="center">
  <img src="assets/icon.png" width="112" height="112" alt="GramDrive Logo" />
</p>

**GramDrive** *(formerly Tele2Drive-rs)* is a fast, encrypted, native **Rust** desktop cloud drive powered by Telegram MTProto, SQLite (WAL + FTS5), and Windows WinFsp — with zero Electron/WebView overhead and zero `rclone` dependency.

## Highlights (`v0.7.0`)

- **Native Windows Virtual Drive (`T:`)**: Mount your Telegram cloud as a real Windows drive via WinFsp with full CRUD, on-demand 512 KB range streaming for large videos, and **Pin Always Available Offline** protection.
- **Zero-Knowledge Encryption**: Per-file seekable **AES-256-CTR**, **scrypt + AES-256-GCM** master key & multi-PC snapshot encryption, **Recovery Key** export/reset, and **Windows Credential Manager** secret storage.
- **High-Speed Transfer Engine**: Parallel multi-part & **Bot Pool** transfers, **true resumable upload checkpoints** (with `mtime` validation), **Smart Zstd Compression**, SHA-256 deduplication, pause/resume, bandwidth limiter, and automatic retry on transient network drops / `FLOOD_WAIT`.
- **Desktop Integration**: Frameless Swiss-minimalist Dark/Light UI (`ID` / `EN`), System Tray background mode, Windows Auto-Start, **Windows Explorer right-click menu ("Upload to GramDrive")**, Drag-and-Drop folders, Watch Folder auto-backup, Grid View real photo thumbnails, and In-App Preview.
- **0-Byte Telegram Imports & Multi-Account**: Import media from Saved Messages or any Group/Channel without re-uploading, switch between multiple Telegram accounts with isolated SQLite indexes, and sync metadata across PCs via encrypted snapshots.

## Architecture

- **`crates/core`**: SQLite WAL + FTS5 metadata index, AES-256-CTR/GCM + Recovery Key crypto, Smart Zstd compression, transfer queue, Telegram MTProto (`grammers-client`) with Bot Pool & resumable multi-part streaming, LRU/thumbnail cache, and Windows Credential Manager integration.
- **`crates/mount`**: `VirtualDriveBackend` + native Windows **WinFsp** filesystem driver (`--features winfsp-native`) and cross-platform FUSE stub.
- **`crates/app`**: Native `egui` / `eframe` desktop GUI, custom titlebar, Win32 System Tray, Watch Folder engine, and background Tokio worker.

## Prerequisites (Windows)

1. **Rust toolchain** (`x86_64-pc-windows-msvc`)
2. **WinFsp** (required for live virtual drive mounting, e.g. `T:`):
   ```powershell
   winget install WinFsp.WinFsp
   ```

## Quick Start & Build Installer

```powershell
# Run strict Clippy & all unit tests
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Run GramDrive with native WinFsp mounting
cargo run -p tele2drive-app --features winfsp-native

# Build Windows Setup Installer (dist/GramDrive-Setup-0.7.0.exe)
.\build-installer.ps1
```
