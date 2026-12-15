pub mod autostart;
pub mod cache;
pub mod config;
pub mod crypto;
pub mod error;
pub mod index;
pub mod sync;
pub mod telegram;
pub mod transfer;
pub mod updater;
pub mod watcher;

pub use cache::{CacheCleanReport, classify_filename, enforce_cache_limit};
pub use config::{AccountProfile, AppConfig, AppLanguage, WatchFolderConfig};
pub use crypto::{MasterKey, WrappedMasterKey};
pub use error::{CoreError, Result};
pub use index::{
    DirEntry, DriveStats, FilePartRecord, FileRecord, FileVersionRecord, FolderRecord, IndexStore,
};
pub use sync::{DriveSnapshot, MergeReport};
pub use telegram::{
    AuthState, DialogSummary, ImportedMediaItem, QrLoginStatus, TelegramCredentials,
    UploadedFileResult, is_transient_network_error, normalize_phone_number,
};
pub use transfer::{TransferDirection, TransferQueue, TransferStatus, TransferTask};
pub use updater::{UpdateInfo, check_github_update};
pub use watcher::{FolderWatcher, WatchFileEvent};
