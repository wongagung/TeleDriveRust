use std::fs;
use std::path::{Path, PathBuf};

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto::WrappedMasterKey;
use crate::error::{CoreError, Result};

const KEYRING_SERVICE: &str = "com.gramdrive.app";
const LEGACY_KEYRING_SERVICE: &str = "com.tele2drive.rs";
const KEYRING_API_HASH_USER: &str = "telegram_api_hash";
const KEYRING_BOT_POOL_USER: &str = "telegram_bot_pool_tokens";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum AppLanguage {
    #[default]
    Id,
    En,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchFolderConfig {
    pub id: String,
    pub local_path: PathBuf,
    pub remote_folder_name: String,
    pub enabled: bool,
}

impl WatchFolderConfig {
    pub fn new(local_path: PathBuf, remote_folder_name: String) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            local_path,
            remote_folder_name,
            enabled: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountProfile {
    pub id: String,
    pub label: String,
    pub api_id: Option<i32>,
    pub channel_title: String,
}

impl AccountProfile {
    pub fn default_primary() -> Self {
        Self {
            id: "default".to_string(),
            label: "Primary Account".to_string(),
            api_id: None,
            channel_title: "GramDrive".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    /// Windows drive letter, e.g. "T:"
    pub drive_letter: String,
    /// Telegram API ID from https://my.telegram.org
    pub api_id: Option<i32>,
    /// Private channel title created in Telegram
    pub channel_title: String,
    /// Whether AES-256-CTR client-side encryption is enabled
    pub encryption_enabled: bool,
    /// Wrapped master key (protected by user password via scrypt + AES-256-GCM)
    pub wrapped_master_key: Option<WrappedMasterKey>,
    /// Local read/write LRU cache size in MB (0 = disabled / pure streaming)
    pub cache_limit_mb: u64,
    /// Background sync interval in minutes
    pub sync_interval_mins: u32,
    /// Number of parallel 512 KB upload/download workers
    pub parallel_workers: usize,
    /// Automatically mount virtual drive on startup
    pub auto_mount: bool,
    /// Launch Tele2Drive-rs automatically when Windows starts
    pub auto_start_windows: bool,
    /// Bandwidth limit in KB/s (0 = unlimited)
    pub bandwidth_limit_kbps: u64,
    /// UI language (Indonesian / English)
    pub language: AppLanguage,
    /// Dark mode vs Light mode
    pub dark_mode: bool,
    /// Local folders watched for automatic backup to Telegram
    pub watch_folders: Vec<WatchFolderConfig>,
    /// Multi-account profiles
    pub accounts: Vec<AccountProfile>,
    /// Currently active account profile ID
    pub active_account_id: String,
    /// Legacy field kept only for one-time migration into Windows Credential Manager.
    #[serde(default, skip_serializing)]
    pub bot_pool_tokens: Vec<String>,
    /// Automatically compress text/document files with Zstd before encrypting & uploading
    pub smart_compression: bool,
    /// Register "Upload to Tele2Drive" in Windows Explorer right-click menu
    pub explorer_context_menu: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            drive_letter: "T:".to_string(),
            api_id: None,
            channel_title: "GramDrive".to_string(),
            encryption_enabled: false,
            wrapped_master_key: None,
            cache_limit_mb: 1024,
            sync_interval_mins: 15,
            parallel_workers: 4,
            auto_mount: false,
            auto_start_windows: false,
            bandwidth_limit_kbps: 0,
            language: AppLanguage::Id,
            dark_mode: true,
            watch_folders: Vec::new(),
            accounts: vec![AccountProfile::default_primary()],
            active_account_id: "default".to_string(),
            bot_pool_tokens: Vec::new(),
            smart_compression: true,
            explorer_context_menu: false,
        }
    }
}

impl AppConfig {
    pub fn default_data_dir() -> Result<PathBuf> {
        // Preserve existing user data seamlessly if upgrading from Tele2Drive-rs
        if let Some(legacy) = ProjectDirs::from("com", "Tele2Drive", "tele2drive-rs") {
            let legacy_dir = legacy.data_local_dir().to_path_buf();
            if legacy_dir.join("config.json").exists() || legacy_dir.join("index.db").exists() {
                return Ok(legacy_dir);
            }
        }
        let proj = ProjectDirs::from("com", "GramDrive", "GramDrive")
            .ok_or_else(|| CoreError::Config("cannot determine OS data directory".into()))?;
        let dir = proj.data_local_dir().to_path_buf();
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    pub fn config_path(data_dir: &Path) -> PathBuf {
        data_dir.join("config.json")
    }

    pub fn db_path(data_dir: &Path) -> PathBuf {
        data_dir.join("index.db")
    }

    pub fn db_path_for_account(data_dir: &Path, account_id: &str) -> PathBuf {
        if account_id == "default" || account_id.is_empty() {
            Self::db_path(data_dir)
        } else {
            data_dir.join(format!("index_{account_id}.db"))
        }
    }

    pub fn session_path(data_dir: &Path) -> PathBuf {
        data_dir.join("telegram.session")
    }

    pub fn session_path_for_account(data_dir: &Path, account_id: &str) -> PathBuf {
        if account_id == "default" || account_id.is_empty() {
            Self::session_path(data_dir)
        } else {
            data_dir.join(format!("telegram_{account_id}.session"))
        }
    }

    pub fn load(data_dir: &Path) -> Result<Self> {
        let path = Self::config_path(data_dir);
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(&path)?;
        let mut cfg: Self = serde_json::from_str(&raw)?;
        if cfg.accounts.is_empty() {
            cfg.accounts.push(AccountProfile::default_primary());
            cfg.active_account_id = "default".to_string();
        }
        Ok(cfg)
    }

    pub fn save(&self, data_dir: &Path) -> Result<()> {
        fs::create_dir_all(data_dir)?;
        let path = Self::config_path(data_dir);
        let json = serde_json::to_string_pretty(self)?;
        fs::write(path, json)?;
        Ok(())
    }

    pub fn store_api_hash(api_hash: &str) -> Result<()> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_API_HASH_USER)
            .map_err(|e| CoreError::Keyring(e.to_string()))?;
        entry
            .set_password(api_hash)
            .map_err(|e| CoreError::Keyring(e.to_string()))
    }

    pub fn load_api_hash() -> Result<Option<String>> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_API_HASH_USER)
            .map_err(|e| CoreError::Keyring(e.to_string()))?;
        match entry.get_password() {
            Ok(secret) => return Ok(Some(secret)),
            Err(keyring::Error::NoEntry) => {}
            Err(e) => return Err(CoreError::Keyring(e.to_string())),
        }
        // Seamless migration from legacy Tele2Drive-rs Credential Manager entry
        if let Ok(legacy) = keyring::Entry::new(LEGACY_KEYRING_SERVICE, KEYRING_API_HASH_USER)
            && let Ok(secret) = legacy.get_password()
        {
            let _ = entry.set_password(&secret);
            return Ok(Some(secret));
        }
        Ok(None)
    }

    pub fn delete_api_hash() -> Result<()> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_API_HASH_USER)
            .map_err(|e| CoreError::Keyring(e.to_string()))?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(CoreError::Keyring(e.to_string())),
        }
    }

    /// Store Bot Pool tokens securely in Windows Credential Manager (never plaintext in config.json).
    pub fn store_bot_pool_tokens(tokens: &[String]) -> Result<()> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_BOT_POOL_USER)
            .map_err(|e| CoreError::Keyring(e.to_string()))?;
        if tokens.is_empty() {
            match entry.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                Err(e) => Err(CoreError::Keyring(e.to_string())),
            }
        } else {
            let json = serde_json::to_string(tokens)?;
            entry
                .set_password(&json)
                .map_err(|e| CoreError::Keyring(e.to_string()))
        }
    }

    /// Load Bot Pool tokens from Windows Credential Manager (auto-migrating from legacy key if present).
    pub fn load_bot_pool_tokens() -> Result<Vec<String>> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_BOT_POOL_USER)
            .map_err(|e| CoreError::Keyring(e.to_string()))?;
        match entry.get_password() {
            Ok(json) => return Ok(serde_json::from_str(&json).unwrap_or_default()),
            Err(keyring::Error::NoEntry) => {}
            Err(e) => return Err(CoreError::Keyring(e.to_string())),
        }
        if let Ok(legacy) = keyring::Entry::new(LEGACY_KEYRING_SERVICE, KEYRING_BOT_POOL_USER)
            && let Ok(json) = legacy.get_password()
        {
            let _ = entry.set_password(&json);
            return Ok(serde_json::from_str(&json).unwrap_or_default());
        }
        Ok(Vec::new())
    }
}
