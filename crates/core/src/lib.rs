pub mod autostart;
pub mod cache;
pub mod compression;
pub mod config;
pub mod crypto;
pub mod error;
pub mod index;
pub mod share;
pub mod sync;
pub mod telegram;
pub mod transfer;
pub mod updater;
pub mod watcher;

pub use cache::{
    CacheCleanReport, classify_filename, clean_orphan_cache, enforce_cache_limit,
    generate_thumbnail, is_thumbnail_image, thumbnail_path,
};
pub use compression::{compress_file_zstd, decompress_file_zstd, should_compress};
pub use config::{AccountProfile, AppConfig, AppLanguage, WatchFolderConfig};
pub use crypto::{
    MasterKey, WrappedMasterKey, export_recovery_key, import_recovery_key,
    rewrap_with_recovery_key,
};
pub use error::{CoreError, Result};
pub use index::{
    DirEntry, DriveStats, FilePartRecord, FileRecord, FileVersionRecord, FolderRecord, IndexStore,
    UploadCheckpoint,
};
pub use share::{ShareBundle, export_share_bundle, import_share_bundle};
pub use sync::{DriveSnapshot, MergeReport};
pub use telegram::{
    AuthState, DialogSummary, ImportedMediaItem, QrLoginStatus, TelegramCredentials,
    UploadedFileResult, is_transient_network_error, normalize_phone_number,
};
pub use transfer::{TransferDirection, TransferQueue, TransferStatus, TransferTask};
pub use updater::{UpdateInfo, check_github_update, download_installer_update};
pub use watcher::{FolderWatcher, WatchFileEvent};
