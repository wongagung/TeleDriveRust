# Tele2Drive-rs

Clean-room native **Rust** rewrite of a Telegram-backed unlimited virtual drive for Windows.

## Architecture

- **`crates/core` (`tele2drive-core`)**:
  - **SQLite Index + FTS5 Search (`index.rs`)**: Fast local metadata database with hierarchical folders, multi-part file chunks (>1.9 GB), SHA-256 deduplication, soft-delete trash, and instant full-text search.
  - **Zero-Knowledge Crypto (`crypto.rs`)**: Per-file AES-256-CTR (supports random-access seeking for video streaming & thumbnails), scrypt + AES-256-GCM master key wrapping, and OS credential storage (`keyring`).
  - **Transfer & Chunk Engine (`transfer.rs`)**: Async upload/download queue with 512 KB chunking, concurrency limits, progress tracking, pause/resume, and FloodWait backoff.
  - **Telegram MTProto (`telegram.rs`)**: Pure Rust Telegram client adapter built on `grammers-client` (QR & phone login, private channel storage, streaming chunk upload/download).
- **`crates/mount` (`tele2drive-mount`)**:
  - Clean `VirtualDriveBackend` abstraction + **Native WinFsp** filesystem driver (gated behind `--features winfsp-native` so the workspace compiles and tests cleanly even before WinFsp SDK is installed).
- **`crates/app` (`tele2drive-app`)**:
  - 100% Native Rust Desktop GUI (`egui` / `eframe`) with zero WebView overhead: Telegram login & API key setup, Drive Mount controller, In-App File Explorer with instant SQLite FTS5 search, Transfer Queue monitor, and Encryption settings.

## Prerequisites (Windows)

1. **Rust toolchain** (`rustc` + `cargo` with `x86_64-pc-windows-msvc`)
2. **WinFsp** (required only for live drive mounting, e.g. `T:`):
   ```powershell
   winget install WinFsp.WinFsp
   ```

## Quick Start

```powershell
# Run all unit tests
cargo test

# Run the native desktop GUI
cargo run -p tele2drive-app

# Run with native WinFsp mounting enabled (after installing WinFsp)
cargo run -p tele2drive-app --features winfsp-native
```
