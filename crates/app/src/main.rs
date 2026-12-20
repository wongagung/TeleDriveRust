#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod i18n;
mod streaming;
mod theme;
mod tray;
mod ui_helpers;
mod worker;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock, mpsc as std_mpsc};

use eframe::egui;
use streaming::{LocalStreamServer, open_stream_url};
use tele2drive_core::autostart::{
    is_explorer_context_menu_enabled, is_windows_autostart_enabled, set_explorer_context_menu,
    set_windows_autostart,
};
use tele2drive_core::crypto::{
    MasterKey, WrappedMasterKey, export_recovery_key, rewrap_with_recovery_key,
};
use tele2drive_core::{
    AccountProfile, AppConfig, AppLanguage, AuthState, CoreError, DialogSummary, DirEntry,
    FileRecord, FolderWatcher, IndexStore, ShareBundle, TransferDirection, TransferQueue,
    TransferStatus, UpdateInfo, WatchFileEvent, WatchFolderConfig, export_share_bundle,
    import_share_bundle, normalize_phone_number, thumbnail_path,
};
use tele2drive_mount::{
    CloudVfsHooks, DriveMounter, MountState, SqliteVfsBackend, is_winfsp_installed,
};
use theme::{NavIcon, Palette};
use tray::{extract_win32_hwnd, setup_system_tray};
use tray_icon::TrayIcon;
use ui_helpers::{category_color, clean_display_name, format_bytes, render_qr_code};
use uuid::Uuid;
use worker::{BackgroundWorker, WorkerCommand, WorkerEvent};
use zeroize::Zeroize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NavTab {
    Drive,
    Explorer,
    Watch,
    Transfers,
    Account,
    Settings,
}

enum PreviewContent {
    Text { file_name: String, body: String },
    Image { file_name: String, texture: egui::TextureHandle, size: [usize; 2] },
}

struct AppCloudHooks {
    cmd_tx: tokio::sync::mpsc::UnboundedSender<WorkerCommand>,
    channel_title: String,
    encryption_enabled: bool,
    smart_compression: bool,
    parallel_workers: usize,
    cache_dir: PathBuf,
    master_key: Arc<RwLock<Option<MasterKey>>>,
}

impl CloudVfsHooks for AppCloudHooks {
    fn ensure_cached(&self, file_id: &str, cache_path: &Path) -> tele2drive_core::Result<()> {
        let (tx, rx) = std_mpsc::channel();
        let mk = self.master_key.read().ok().and_then(|g| g.clone());
        self.cmd_tx
            .send(WorkerCommand::DownloadForVfs {
                file_id: file_id.to_string(),
                dest_path: cache_path.to_path_buf(),
                channel_title: self.channel_title.clone(),
                master_key: mk,
                reply: tx,
            })
            .map_err(|_| CoreError::Telegram("worker channel closed".into()))?;

        rx.recv()
            .map_err(|_| CoreError::Telegram("download canceled".into()))?
    }

    fn read_remote_range(
        &self,
        file_id: &str,
        offset: u64,
        len: usize,
    ) -> tele2drive_core::Result<Vec<u8>> {
        let (tx, rx) = std_mpsc::channel();
        let mk = self.master_key.read().ok().and_then(|g| g.clone());
        self.cmd_tx
            .send(WorkerCommand::ReadRangeForVfs {
                file_id: file_id.to_string(),
                offset,
                len,
                channel_title: self.channel_title.clone(),
                master_key: mk,
                reply: tx,
            })
            .map_err(|_| CoreError::Telegram("worker channel closed".into()))?;

        rx.recv()
            .map_err(|_| CoreError::Telegram("range stream canceled".into()))?
    }

    fn on_file_written(&self, folder_id: &str, file_name: &str, local_cache_path: &Path) {
        let mk = self.master_key.read().ok().and_then(|g| g.clone());
        if self.encryption_enabled && mk.is_none() {
            tracing::warn!(
                "Skipping VFS upload for '{file_name}': encryption is enabled but Master Key is locked"
            );
            return;
        }
        let _ = self.cmd_tx.send(WorkerCommand::UploadFile {
            folder_id: folder_id.to_string(),
            local_path: local_cache_path.to_path_buf(),
            override_name: Some(file_name.to_string()),
            channel_title: self.channel_title.clone(),
            master_key: mk,
            smart_compression: self.smart_compression,
            parallel_workers: self.parallel_workers,
            cache_dir: self.cache_dir.clone(),
        });
    }
}

struct Tele2DriveApp {
    tab: NavTab,
    data_dir: PathBuf,
    config: AppConfig,
    store: Arc<Mutex<IndexStore>>,
    mounter: DriveMounter,
    transfers: TransferQueue,
    worker: BackgroundWorker,
    auth_state: AuthState,
    unlocked_master_key: Arc<RwLock<Option<MasterKey>>>,
    show_trash: bool,
    grid_view: bool,
    brand_icon: Option<egui::TextureHandle>,
    thumb_cache: std::collections::HashMap<String, egui::TextureHandle>,

    // Watch folders
    folder_watcher: Option<FolderWatcher>,
    watch_rx: std_mpsc::Receiver<WatchFileEvent>,
    watch_tx: std_mpsc::Sender<WatchFileEvent>,

    // Preview, File Versioning, Streaming, Health & Share
    stream_server: Option<LocalStreamServer>,
    preview: Option<PreviewContent>,
    versions_file: Option<(String, String)>,
    dialogs_picker: Option<Vec<DialogSummary>>,
    duplicate_groups: Option<Vec<(String, Vec<FileRecord>)>>,
    cloud_integrity_result: Option<(usize, Vec<(String, String)>)>,
    share_export_file: Option<(String, String)>,
    share_import_path: Option<PathBuf>,
    share_password_input: String,
    active_bots_count: usize,
    available_update: Option<UpdateInfo>,

    // UI form states
    api_id_input: String,
    api_hash_input: String,
    saved_api_hash: Option<String>,
    country_code: String,
    phone_input: String,
    code_input: String,
    twofa_input: String,
    qr_login_url: Option<String>,
    new_account_label: String,
    new_bot_token: String,

    enc_password_input: String,
    enc_confirm_input: String,
    recovery_key_display: Option<String>,
    recovery_key_input: String,
    recovery_new_pass_input: String,
    last_heartbeat: std::time::Instant,
    last_inbox_poll: std::time::Instant,

    current_folder_id: String,
    folder_breadcrumb: Vec<(String, String)>,
    new_folder_name: String,
    search_query: String,
    status_banner: Option<(bool, String)>,
    _tray_icon: Option<TrayIcon>,
    allow_exit: Arc<AtomicBool>,
}

impl Tele2DriveApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::configure_fonts(&cc.egui_ctx);
        let data_dir = AppConfig::default_data_dir().unwrap_or_else(|_| PathBuf::from("."));
        let mut config = AppConfig::load(&data_dir).unwrap_or_default();
        config.auto_start_windows = is_windows_autostart_enabled();
        config.explorer_context_menu = is_explorer_context_menu_enabled();

        // Migrate any legacy plaintext bot_pool_tokens from config.json into Windows Credential Manager
        if !config.bot_pool_tokens.is_empty() {
            let _ = AppConfig::store_bot_pool_tokens(&config.bot_pool_tokens);
            let _ = config.save(&data_dir);
        } else if let Ok(tokens) = AppConfig::load_bot_pool_tokens() {
            config.bot_pool_tokens = tokens;
        }

        let db_path = AppConfig::db_path_for_account(&data_dir, &config.active_account_id);
        let session_path =
            AppConfig::session_path_for_account(&data_dir, &config.active_account_id);
        let store = Arc::new(Mutex::new(
            IndexStore::open(&db_path)
                .unwrap_or_else(|_| IndexStore::open_in_memory().expect("in-memory sqlite")),
        ));
        let transfers = TransferQueue::new();
        transfers.set_bandwidth_limit_kbps(config.bandwidth_limit_kbps);

        let worker = BackgroundWorker::spawn(session_path, Arc::clone(&store), transfers.clone());
        let saved_api_hash = AppConfig::load_api_hash().ok().flatten();
        let api_id_input = config.api_id.map(|v| v.to_string()).unwrap_or_default();

        if let (Some(id), Some(hash)) = (config.api_id, saved_api_hash.clone()) {
            worker.send(WorkerCommand::Connect {
                api_id: id,
                api_hash: hash.clone(),
            });
            if !config.bot_pool_tokens.is_empty() {
                worker.send(WorkerCommand::ConnectBotPool {
                    api_id: id,
                    api_hash: hash,
                    tokens: config.bot_pool_tokens.clone(),
                });
            }
        }

        worker.send(WorkerCommand::SetMasterKey {
            master_key: None,
            encryption_enabled: config.encryption_enabled,
        });

        // Configure scheduled background auto-sync & LRU cache eviction
        worker.send(WorkerCommand::ConfigureMaintenance {
            channel_title: config.channel_title.clone(),
            sync_interval_mins: config.sync_interval_mins,
            cache_dir: data_dir.join("cache"),
            cache_limit_mb: config.cache_limit_mb,
        });
        worker.send(WorkerCommand::CheckUpdate {
            repo: "wongagung/TeleDriveRust".to_string(),
            current_version: env!("CARGO_PKG_VERSION").to_string(),
        });

        let (watch_tx, watch_rx) = std_mpsc::channel();
        let folder_watcher = FolderWatcher::start(&config.watch_folders, watch_tx.clone()).ok();

        let allow_exit = Arc::new(AtomicBool::new(false));
        let hwnd = extract_win32_hwnd(cc);
        let tray_icon = setup_system_tray(cc.egui_ctx.clone(), Arc::clone(&allow_exit), hwnd);
        let unlocked_master_key = Arc::new(RwLock::new(None));

        let mut mounter = DriveMounter::new();
        let mut initial_banner = None;
        if config.auto_mount && is_winfsp_installed() {
            let hooks = Arc::new(AppCloudHooks {
                cmd_tx: worker.sender_clone(),
                channel_title: config.channel_title.clone(),
                encryption_enabled: config.encryption_enabled,
                smart_compression: config.smart_compression,
                parallel_workers: config.parallel_workers,
                cache_dir: data_dir.join("cache"),
                master_key: Arc::clone(&unlocked_master_key),
            });
            let backend = SqliteVfsBackend::with_cache_and_hooks(
                Arc::clone(&store),
                data_dir.join("cache"),
                hooks,
            );
            match mounter.mount(&config.drive_letter, backend) {
                Ok(()) => {
                    initial_banner = Some((
                        true,
                        format!("Auto-mounted {} via WinFsp.", config.drive_letter),
                    ));
                }
                Err(e) => initial_banner = Some((false, e)),
            }
        }

        let brand_icon = image::load_from_memory(include_bytes!("../../../assets/icon.png"))
            .ok()
            .map(|img| {
                let rgba = img.resize_exact(64, 64, image::imageops::FilterType::Lanczos3).to_rgba8();
                let ci = egui::ColorImage::from_rgba_unmultiplied([64, 64], rgba.as_raw());
                cc.egui_ctx
                    .load_texture("gramdrive_brand_icon", ci, egui::TextureOptions::LINEAR)
            });

        let stream_server = LocalStreamServer::start(
            Arc::clone(&store),
            data_dir.join("cache"),
            worker.sender_clone(),
            Arc::clone(&unlocked_master_key),
            config.channel_title.clone(),
        );

        Self {
            tab: NavTab::Drive,
            data_dir,
            config,
            store,
            mounter,
            transfers,
            worker,
            auth_state: AuthState::Disconnected,
            unlocked_master_key,
            show_trash: false,
            grid_view: false,
            brand_icon,
            thumb_cache: std::collections::HashMap::new(),
            folder_watcher,
            watch_rx,
            watch_tx,
            stream_server,
            preview: None,
            versions_file: None,
            dialogs_picker: None,
            duplicate_groups: None,
            cloud_integrity_result: None,
            share_export_file: None,
            share_import_path: None,
            share_password_input: String::new(),
            active_bots_count: 0,
            available_update: None,
            api_id_input,
            api_hash_input: String::new(),
            saved_api_hash,
            country_code: "+62".to_string(),
            phone_input: String::new(),
            code_input: String::new(),
            twofa_input: String::new(),
            qr_login_url: None,
            new_account_label: String::new(),
            new_bot_token: String::new(),
            enc_password_input: String::new(),
            enc_confirm_input: String::new(),
            recovery_key_display: None,
            recovery_key_input: String::new(),
            recovery_new_pass_input: String::new(),
            last_heartbeat: std::time::Instant::now()
                .checked_sub(std::time::Duration::from_secs(10))
                .unwrap_or_else(std::time::Instant::now),
            last_inbox_poll: std::time::Instant::now()
                .checked_sub(std::time::Duration::from_secs(10))
                .unwrap_or_else(std::time::Instant::now),
            current_folder_id: IndexStore::ROOT_FOLDER_ID.to_string(),
            folder_breadcrumb: vec![(
                IndexStore::ROOT_FOLDER_ID.to_string(),
                "Drive Root".to_string(),
            )],
            new_folder_name: String::new(),
            search_query: String::new(),
            status_banner: initial_banner,
            _tray_icon: tray_icon,
            allow_exit,
        }
    }

    fn restart_watchers(&mut self) {
        self.folder_watcher =
            FolderWatcher::start(&self.config.watch_folders, self.watch_tx.clone()).ok();
    }

    fn set_ok(&mut self, msg: impl Into<String>) {
        self.status_banner = Some((true, msg.into()));
    }

    fn set_err(&mut self, msg: impl Into<String>) {
        self.status_banner = Some((false, msg.into()));
    }

    fn save_config(&mut self) {
        if let Err(e) = self.config.save(&self.data_dir) {
            self.set_err(format!("Failed to save config: {e}"));
        }
    }

    fn process_background_events(&mut self, ctx: &egui::Context) {
        for evt in self.worker.poll_events() {
            match evt {
                WorkerEvent::AuthUpdated(state) => self.auth_state = state,
                WorkerEvent::QrCodeUpdated(url) => self.qr_login_url = url,
                WorkerEvent::DialogsLoaded(dialogs) => {
                    self.dialogs_picker = Some(dialogs);
                    self.set_ok("Loaded Telegram groups & channels — pick one to import.");
                }
                WorkerEvent::BotPoolConnected(n) => self.active_bots_count = n,
                WorkerEvent::UpdateAvailable(info) => self.available_update = Some(info),
                WorkerEvent::PreviewReady { file_name, path } => {
                    self.load_preview_into_ui(ctx, &file_name, &path);
                }
                WorkerEvent::StatusOk(msg) => self.set_ok(msg),
                WorkerEvent::StatusErr(msg) => self.set_err(msg),
                WorkerEvent::SyncMerged(r) => self.set_ok(format!(
                    "Synced from Telegram: {} folders, {} files merged.",
                    r.folders_merged, r.files_merged
                )),
                WorkerEvent::CloudIntegrityChecked { checked, missing } => {
                    if missing.is_empty() {
                        self.set_ok(format!(
                            "Cloud Integrity OK: all {checked} checked files are intact in Telegram!"
                        ));
                    } else {
                        self.set_err(format!(
                            "Cloud Integrity: {} of {checked} files are missing in Telegram.",
                            missing.len()
                        ));
                    }
                    self.cloud_integrity_result = Some((checked, missing));
                }
            }
        }

        // Process live Watch Folder auto-backup events
        while let Ok(watch_ev) = self.watch_rx.try_recv() {
            let folder_id = self.ensure_remote_folder(&watch_ev.remote_folder_name);
            let key = if self.config.encryption_enabled {
                let unlocked = self.unlocked_master_key.read().ok().and_then(|g| g.clone());
                if unlocked.is_none() {
                    self.set_err(
                        "Auto-backup paused: AES-256 is enabled but Master Key is locked. Unlock in Security & Options.",
                    );
                    continue;
                }
                unlocked
            } else {
                None
            };
            self.worker.send(WorkerCommand::UploadFile {
                folder_id,
                local_path: watch_ev.local_path,
                override_name: None,
                channel_title: self.config.channel_title.clone(),
                master_key: key,
                smart_compression: self.config.smart_compression,
                parallel_workers: self.config.parallel_workers,
                cache_dir: self.data_dir.join("cache"),
            });
        }

        // Write single-instance heartbeat every 2s so Explorer right-click can hand off paths
        if self.last_heartbeat.elapsed() >= std::time::Duration::from_secs(2) {
            self.last_heartbeat = std::time::Instant::now();
            let hb_path = self.data_dir.join("instance.alive");
            let now_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let _ = std::fs::write(&hb_path, now_secs.to_string());
        }

        // Poll Windows Explorer right-click atomic inbox directory once connected (race-free)
        if matches!(self.auth_state, AuthState::Connected { .. })
            && self.last_inbox_poll.elapsed() >= std::time::Duration::from_secs(1)
        {
            self.last_inbox_poll = std::time::Instant::now();
            let inbox_dir = self.data_dir.join("inbox");
            if inbox_dir.is_dir()
                && let Ok(entries) = std::fs::read_dir(&inbox_dir)
            {
                let mut total = 0usize;
                for entry in entries.flatten() {
                    let entry_path = entry.path();
                    if entry_path.extension().and_then(|e| e.to_str()) != Some("path") {
                        continue;
                    }
                    if let Ok(contents) = std::fs::read_to_string(&entry_path) {
                        let _ = std::fs::remove_file(&entry_path);
                        let trimmed = contents.trim();
                        if !trimmed.is_empty() {
                            let p = PathBuf::from(trimmed);
                            if p.exists() {
                                total += self.queue_upload_path(IndexStore::ROOT_FOLDER_ID, &p);
                            }
                        }
                    }
                }
                if total > 0 {
                    self.set_ok(format!(
                        "Explorer Context Menu: queued {total} file(s) for upload!"
                    ));
                }
            }
        }
    }

    fn zeroize_sensitive_inputs(&mut self) {
        if let Some(ref mut rk) = self.recovery_key_display {
            rk.zeroize();
        }
        self.recovery_key_display = None;
        self.recovery_key_input.zeroize();
        self.recovery_new_pass_input.zeroize();
        self.enc_password_input.zeroize();
        self.enc_confirm_input.zeroize();
        self.share_password_input.zeroize();
    }

    fn ensure_remote_folder(&self, name: &str) -> String {
        self.ensure_child_folder(IndexStore::ROOT_FOLDER_ID, name)
    }

    fn ensure_child_folder(&self, parent_id: &str, name: &str) -> String {
        if let Ok(store) = self.store.lock() {
            if let Ok(Some(existing)) = store.find_child_folder(parent_id, name) {
                return existing.id;
            }
            if let Ok(created) = store.create_folder(parent_id, name, None) {
                return created.id;
            }
        }
        parent_id.to_string()
    }

    fn queue_upload_path(&mut self, target_folder_id: &str, path: &Path) -> usize {
        let key = if self.config.encryption_enabled {
            let unlocked = self.unlocked_master_key.read().ok().and_then(|g| g.clone());
            if unlocked.is_none() {
                self.set_err(
                    "Upload blocked: AES-256 encryption is enabled but Master Key is locked. Unlock it in Security & Options first.",
                );
                return 0;
            }
            unlocked
        } else {
            None
        };
        if path.is_file() {
            self.worker.send(WorkerCommand::UploadFile {
                folder_id: target_folder_id.to_string(),
                local_path: path.to_path_buf(),
                override_name: None,
                channel_title: self.config.channel_title.clone(),
                master_key: key,
                smart_compression: self.config.smart_compression,
                parallel_workers: self.config.parallel_workers,
                cache_dir: self.data_dir.join("cache"),
            });
            return 1;
        }
        if path.is_dir() {
            let root_name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "Folder".to_string());
            let base_folder_id = self.ensure_child_folder(target_folder_id, &root_name);
            let mut count = 0usize;
            for entry in walkdir::WalkDir::new(path).into_iter().flatten() {
                if !entry.file_type().is_file() {
                    continue;
                }
                let rel = entry.path().strip_prefix(path).unwrap_or(entry.path());
                let mut folder_id = base_folder_id.clone();
                if let Some(parent) = rel.parent() {
                    for comp in parent.components() {
                        let seg = comp.as_os_str().to_string_lossy();
                        if !seg.is_empty() {
                            folder_id = self.ensure_child_folder(&folder_id, &seg);
                        }
                    }
                }
                self.worker.send(WorkerCommand::UploadFile {
                    folder_id,
                    local_path: entry.path().to_path_buf(),
                    override_name: None,
                    channel_title: self.config.channel_title.clone(),
                    master_key: key.clone(),
                    smart_compression: self.config.smart_compression,
                    parallel_workers: self.config.parallel_workers,
                    cache_dir: self.data_dir.join("cache"),
                });
                count += 1;
            }
            return count;
        }
        0
    }

    fn load_preview_into_ui(&mut self, ctx: &egui::Context, file_name: &str, path: &Path) {
        let ext = Path::new(file_name)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_lowercase();

        if matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp")
            && let Ok(bytes) = std::fs::read(path)
            && let Ok(img) = image::load_from_memory(&bytes)
        {
            let rgba = img.to_rgba8();
            let size = [rgba.width() as usize, rgba.height() as usize];
            let color_img = egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
            let texture = ctx.load_texture(
                format!("preview_{file_name}"),
                color_img,
                egui::TextureOptions::LINEAR,
            );
            self.preview = Some(PreviewContent::Image {
                file_name: file_name.to_string(),
                texture,
                size,
            });
            return;
        }

        // Fallback: text preview (up to 64 KB)
        match std::fs::read(path) {
            Ok(bytes) => {
                let slice = &bytes[..bytes.len().min(65_536)];
                let body = String::from_utf8_lossy(slice).to_string();
                self.preview = Some(PreviewContent::Text {
                    file_name: file_name.to_string(),
                    body,
                });
            }
            Err(e) => self.set_err(format!("Preview read failed: {e}")),
        }
    }

    fn current_credentials(&self) -> (Option<i32>, Option<String>) {
        let api_id = self
            .config
            .api_id
            .or_else(|| self.api_id_input.trim().parse().ok());
        let api_hash = if !self.api_hash_input.trim().is_empty() {
            Some(self.api_hash_input.trim().to_string())
        } else {
            self.saved_api_hash
                .clone()
                .or_else(|| AppConfig::load_api_hash().ok().flatten())
        };
        (api_id, api_hash)
    }

    fn render_sidebar(&mut self, ctx: &egui::Context, p: Palette) {
        let s = i18n::tr(self.config.language);
        let panel_frame = egui::Frame::new()
            .fill(p.sidebar)
            .stroke(egui::Stroke::new(1.0_f32, p.border))
            .inner_margin(egui::Margin::symmetric(14, 16));

        egui::SidePanel::left("nav_sidebar")
            .resizable(false)
            .default_width(228.0)
            .frame(panel_frame)
            .show(ctx, |ui| {
                // Brand header
                ui.horizontal(|ui| {
                    if let Some(tex) = &self.brand_icon {
                        ui.add(egui::Image::new(tex).fit_to_exact_size(egui::vec2(30.0, 30.0)));
                    } else {
                        let (badge_rect, _) =
                            ui.allocate_exact_size(egui::vec2(28.0, 28.0), egui::Sense::hover());
                        ui.painter().rect_filled(badge_rect, 7.0, p.primary);
                        ui.painter().text(
                            badge_rect.center(),
                            egui::Align2::CENTER_CENTER,
                            "G",
                            egui::FontId::proportional(15.0),
                            p.on_primary,
                        );
                    }
                    ui.add_space(2.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        ui.label(egui::RichText::new("GramDrive").size(16.0).strong());
                        ui.label(
                            egui::RichText::new("v0.8.1 · Cloud Drive")
                                .size(11.0)
                                .color(p.fg_muted),
                        );
                    });
                });

                ui.add_space(12.0);
                // Quick Language & Theme toggles
                ui.horizontal(|ui| {
                    let lang_btn = match self.config.language {
                        AppLanguage::Id => "ID",
                        AppLanguage::En => "EN",
                    };
                    if ui
                        .small_button(format!("Lang: {lang_btn}"))
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        self.config.language = match self.config.language {
                            AppLanguage::Id => AppLanguage::En,
                            AppLanguage::En => AppLanguage::Id,
                        };
                        self.save_config();
                    }
                    let theme_btn = if self.config.dark_mode { "Dark" } else { "Light" };
                    if ui
                        .small_button(format!("Mode: {theme_btn}"))
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        self.config.dark_mode = !self.config.dark_mode;
                        self.save_config();
                    }
                });

                ui.add_space(10.0);
                ui.separator();
                ui.add_space(8.0);

                let items = [
                    (NavTab::Drive, NavIcon::Drive, s.nav_drive),
                    (NavTab::Explorer, NavIcon::Folder, s.nav_explorer),
                    (NavTab::Watch, NavIcon::Watch, s.nav_watch),
                    (NavTab::Transfers, NavIcon::Transfer, s.nav_transfers),
                    (NavTab::Account, NavIcon::Account, s.nav_account),
                    (NavTab::Settings, NavIcon::Shield, s.nav_settings),
                ];

                for (tab, icon, label) in items {
                    if theme::nav_button(ui, p, self.tab == tab, icon, label).clicked() {
                        if self.tab != tab {
                            self.zeroize_sensitive_inputs();
                            if self.tab == NavTab::Explorer {
                                self.share_export_file = None;
                                self.share_import_path = None;
                            }
                        }
                        self.tab = tab;
                    }
                    ui.add_space(3.0);
                }

                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    ui.add_space(4.0);
                    let (m_color, m_text) = match self.mounter.state() {
                        MountState::Mounted { drive_letter } => {
                            (p.success, format!("Mounted {drive_letter}"))
                        }
                        MountState::Unmounted => (p.fg_muted, "Drive Unmounted".to_string()),
                        MountState::Error(_) => (p.danger, "Mount Error".to_string()),
                    };
                    theme::status_pill(ui, p, m_color, &m_text);

                    let (tg_color, tg_text) = match &self.auth_state {
                        AuthState::Connected {
                            display_name,
                            username,
                            ..
                        } => {
                            let label = match username {
                                Some(u) if !u.is_empty() => format!("@{u}"),
                                _ => clean_display_name(display_name),
                            };
                            (p.primary_hover, label)
                        }
                        AuthState::AwaitingPhoneCode => (p.warning, "Enter Code".to_string()),
                        AuthState::AwaitingPassword { .. } => (p.warning, "Enter 2FA".to_string()),
                        AuthState::Disconnected => (p.fg_muted, "Offline".to_string()),
                    };
                    theme::status_pill(ui, p, tg_color, &tg_text);

                    let enc_unlocked = self
                        .unlocked_master_key
                        .read()
                        .ok()
                        .and_then(|g| g.as_ref().map(|_| ()))
                        .is_some();
                    let (e_color, e_text) = if self.config.encryption_enabled {
                        if enc_unlocked {
                            (p.success, "AES-256 Unlocked")
                        } else {
                            (p.warning, "AES-256 Locked")
                        }
                    } else {
                        (p.fg_muted, "AES-256 Off")
                    };
                    theme::status_pill(ui, p, e_color, e_text);
                    ui.separator();
                });
            });
    }

    fn render_drive_tab(&mut self, ui: &mut egui::Ui, p: Palette) {
        let s = i18n::tr(self.config.language);
        let content_w = ui.available_width().max(320.0);

        ui.heading(s.virtual_drive);
        ui.label(
            egui::RichText::new("Native Windows virtual drive powered by Telegram MTProto & SQLite.")
                .small()
                .color(p.fg_muted),
        );
        ui.add_space(10.0);

        let stats = self
            .store
            .lock()
            .ok()
            .and_then(|st| st.stats().ok())
            .unwrap_or_default();

        ui.horizontal_wrapped(|ui| {
            theme::kpi_card(ui, p, "Files", &stats.total_files.to_string(), p.primary);
            theme::kpi_card(ui, p, "Folders", &stats.total_folders.to_string(), p.accent_amber);
            theme::kpi_card(ui, p, "Indexed Size", &format_bytes(stats.total_bytes), p.success);
            theme::kpi_card(ui, p, "Trash", &stats.trashed_files.to_string(), p.fg_muted);
        });

        ui.add_space(10.0);
        theme::card_frame(p).show(ui, |ui| {
            ui.set_width((content_w - 30.0).max(260.0));
            ui.label(egui::RichText::new("Windows Virtual Drive (Native WinFsp)").strong());
            ui.add_space(6.0);

            if is_winfsp_installed() {
                ui.label(
                    egui::RichText::new("WinFsp runtime detected & ready.")
                        .small()
                        .color(p.success),
                );
            } else {
                ui.label(
                    egui::RichText::new(
                        "WinFsp runtime not installed. Run: winget install WinFsp.WinFsp",
                    )
                    .small()
                    .color(p.warning),
                );
            }

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label("Drive Letter:");
                egui::ComboBox::from_id_salt("drive_letter_picker")
                    .selected_text(&self.config.drive_letter)
                    .show_ui(ui, |ui| {
                        for letter in ["T:", "U:", "V:", "W:", "X:", "Y:", "Z:"] {
                            if ui
                                .selectable_value(
                                    &mut self.config.drive_letter,
                                    letter.to_string(),
                                    letter,
                                )
                                .clicked()
                            {
                                self.save_config();
                            }
                        }
                    });

                ui.add_space(10.0);
                match self.mounter.state() {
                    MountState::Mounted { .. } => {
                        if theme::danger_button(ui, p, s.unmount_drive).clicked() {
                            self.mounter.unmount();
                            self.set_ok("Virtual drive unmounted.");
                        }
                    }
                    _ => {
                        if theme::primary_button(ui, p, s.mount_drive).clicked() {
                            let hooks = Arc::new(AppCloudHooks {
                                cmd_tx: self.worker.sender_clone(),
                                channel_title: self.config.channel_title.clone(),
                                encryption_enabled: self.config.encryption_enabled,
                                smart_compression: self.config.smart_compression,
                                parallel_workers: self.config.parallel_workers,
                                cache_dir: self.data_dir.join("cache"),
                                master_key: Arc::clone(&self.unlocked_master_key),
                            });
                            let cache_dir = self.data_dir.join("cache");
                            let backend = SqliteVfsBackend::with_cache_and_hooks(
                                Arc::clone(&self.store),
                                cache_dir,
                                hooks,
                            );
                            let letter = self.config.drive_letter.clone();
                            match self.mounter.mount(&letter, backend) {
                                Ok(()) => self.set_ok(format!("Mounted {letter} via WinFsp.")),
                                Err(err) => self.set_err(err),
                            }
                        }
                    }
                }
            });

            ui.add_space(8.0);
            if ui
                .checkbox(&mut self.config.auto_mount, s.auto_mount_label)
                .changed()
            {
                self.save_config();
            }
            if ui
                .checkbox(&mut self.config.auto_start_windows, s.auto_start_label)
                .changed()
            {
                match set_windows_autostart(self.config.auto_start_windows) {
                    Ok(()) => {
                        self.save_config();
                        self.set_ok(if self.config.auto_start_windows {
                            "Windows Auto-Start enabled."
                        } else {
                            "Windows Auto-Start disabled."
                        });
                    }
                    Err(e) => {
                        self.config.auto_start_windows = !self.config.auto_start_windows;
                        self.set_err(e.to_string());
                    }
                }
            }
            let ctx_label = match self.config.language {
                AppLanguage::Id => "Menu klik kanan Windows Explorer (\"Upload to GramDrive\")",
                AppLanguage::En => "Windows Explorer right-click menu (\"Upload to GramDrive\")",
            };
            if ui
                .checkbox(&mut self.config.explorer_context_menu, ctx_label)
                .changed()
            {
                match set_explorer_context_menu(self.config.explorer_context_menu) {
                    Ok(()) => {
                        self.save_config();
                        self.set_ok(if self.config.explorer_context_menu {
                            "Windows Explorer right-click menu enabled."
                        } else {
                            "Windows Explorer right-click menu removed."
                        });
                    }
                    Err(e) => {
                        self.config.explorer_context_menu = !self.config.explorer_context_menu;
                        self.set_err(e.to_string());
                    }
                }
            }
        });

        ui.add_space(10.0);
        theme::card_frame(p).show(ui, |ui| {
            let inner_w = (content_w - 30.0).max(260.0);
            ui.set_width(inner_w);
            ui.label(egui::RichText::new("Storage Analytics by Category").strong());
            ui.add_space(8.0);
            let cats = self
                .store
                .lock()
                .ok()
                .and_then(|st| st.category_stats().ok())
                .unwrap_or_default();
            if cats.is_empty() || stats.total_bytes == 0 {
                ui.label(
                    egui::RichText::new("Belum ada file terindeks.")
                        .small()
                        .color(p.fg_muted),
                );
            } else {
                let bar_w = inner_w;
                let (rect, _) =
                    ui.allocate_exact_size(egui::vec2(bar_w, 14.0), egui::Sense::hover());
                let painter = ui.painter();
                painter.rect_filled(rect, 7.0, p.muted);
                let mut x = rect.min.x;
                for (cat, _cnt, bytes) in &cats {
                    let frac = (*bytes as f32 / stats.total_bytes.max(1) as f32).clamp(0.0, 1.0);
                    let seg_w = (bar_w * frac).max(if *bytes > 0 { 4.0 } else { 0.0 });
                    let seg = egui::Rect::from_min_max(
                        egui::pos2(x, rect.min.y),
                        egui::pos2((x + seg_w).min(rect.max.x), rect.max.y),
                    );
                    painter.rect_filled(seg, 3.0, category_color(cat));
                    x += seg_w;
                }
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    for (cat, cnt, bytes) in &cats {
                        ui.label(
                            egui::RichText::new(format!(
                                "● {cat}: {cnt} ({})",
                                format_bytes(*bytes)
                            ))
                            .small()
                            .color(category_color(cat)),
                        );
                        ui.add_space(10.0);
                    }
                });
            }
        });

        ui.add_space(10.0);
        theme::card_frame(p).show(ui, |ui| {
            ui.set_width((content_w - 30.0).max(260.0));
            ui.label(egui::RichText::new(s.sync_section).strong());
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                if theme::primary_button(ui, p, s.push_sync).clicked() {
                    let key = if self.config.encryption_enabled {
                        self.unlocked_master_key.read().ok().and_then(|g| g.clone())
                    } else {
                        None
                    };
                    self.worker.send(WorkerCommand::PushSync {
                        channel_title: self.config.channel_title.clone(),
                        master_key: key,
                    });
                    self.set_ok("Pushing SQLite snapshot to Telegram...");
                }
                if ui.button(s.pull_sync).clicked() {
                    let key = self.unlocked_master_key.read().ok().and_then(|g| g.clone());
                    self.worker.send(WorkerCommand::PullSync {
                        channel_title: self.config.channel_title.clone(),
                        master_key: key,
                    });
                    self.set_ok("Pulling index snapshot from Telegram...");
                }
                if ui.button("Import Saved Messages (0B)").clicked() {
                    self.worker
                        .send(WorkerCommand::ImportSavedMessages { max_messages: 300 });
                    self.set_ok("Scanning Telegram Saved Messages...");
                }
                if ui.button("Import Group / Channel...").clicked() {
                    self.worker.send(WorkerCommand::ListDialogs);
                    self.set_ok("Loading your Telegram groups & channels...");
                }
                if ui.button("Clean Cache Now").clicked() {
                    self.worker.send(WorkerCommand::CleanCacheNow {
                        cache_dir: self.data_dir.join("cache"),
                        cache_limit_mb: self.config.cache_limit_mb,
                    });
                }
            });
        });

        // Group / Channel Import Picker card
        if let Some(dialogs) = self.dialogs_picker.clone() {
            let mut close_picker = false;
            let mut pick_dialog: Option<(i64, String)> = None;
            ui.add_space(10.0);
            theme::card_frame(p).show(ui, |ui| {
                ui.set_width((content_w - 30.0).max(260.0));
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "Import from Telegram Group / Channel ({})",
                            dialogs.len()
                        ))
                        .strong(),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("Close").clicked() {
                            close_picker = true;
                        }
                    });
                });
                ui.add_space(6.0);
                egui::ScrollArea::vertical()
                    .id_salt("dialogs_import_scroll")
                    .max_height(180.0)
                    .show(ui, |ui| {
                        for d in &dialogs {
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new(format!("[{}]", d.kind))
                                        .small()
                                        .color(p.primary_hover),
                                );
                                ui.label(&d.title);
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if theme::primary_button(ui, p, "Import (0B)").clicked() {
                                            pick_dialog = Some((d.id, d.title.clone()));
                                        }
                                    },
                                );
                            });
                        }
                    });
            });
            if let Some((did, title)) = pick_dialog {
                self.worker.send(WorkerCommand::ImportDialog {
                    dialog_id: did,
                    dialog_title: title.clone(),
                    max_messages: 300,
                });
                self.set_ok(format!("Importing files from '{title}'..."));
                close_picker = true;
            }
            if close_picker {
                self.dialogs_picker = None;
            }
        }

        ui.add_space(10.0);
        theme::card_frame(p).show(ui, |ui| {
            ui.set_width((content_w - 30.0).max(260.0));
            ui.label(egui::RichText::new("Storage Health & Duplicate Cleaner").strong());
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if ui.button("Scan Duplicates (SHA-256)").clicked() {
                    match self.store.lock().ok().and_then(|st| st.find_duplicate_groups().ok()) {
                        Some(groups) => {
                            let n = groups.len();
                            self.duplicate_groups = Some(groups);
                            if n == 0 {
                                self.set_ok("No duplicate files found in your drive!");
                            } else {
                                self.set_ok(format!("Found {n} duplicate file group(s)."));
                            }
                        }
                        None => self.set_err("Failed to scan duplicates."),
                    }
                }
                if ui.button("Clean Orphan Cache").clicked() {
                    self.worker.send(WorkerCommand::CleanOrphanCache {
                        cache_dir: self.data_dir.join("cache"),
                    });
                    self.set_ok("Scanning & removing orphan cache files...");
                }
                if ui.button("Verify Cloud Integrity").clicked() {
                    self.worker.send(WorkerCommand::VerifyCloudIntegrity {
                        channel_title: self.config.channel_title.clone(),
                    });
                    self.set_ok("Verifying cloud messages in Telegram...");
                }
            });

            if let Some(groups) = self.duplicate_groups.clone() {
                ui.add_space(6.0);
                ui.separator();
                if groups.is_empty() {
                    ui.label(egui::RichText::new("Tidak ada file duplikat.").small().color(p.success));
                } else {
                    let mut trash_dup_id: Option<String> = None;
                    egui::ScrollArea::vertical().max_height(150.0).show(ui, |ui| {
                        for (sha, files) in &groups {
                            ui.label(
                                egui::RichText::new(format!(
                                    "SHA {}... ({} copies · {} each)",
                                    &sha[..sha.len().min(10)],
                                    files.len(),
                                    format_bytes(files[0].size)
                                ))
                                .small()
                                .strong(),
                            );
                            for (idx, f) in files.iter().enumerate() {
                                ui.horizontal(|ui| {
                                    ui.add_space(10.0);
                                    ui.label(egui::RichText::new(&f.name).small());
                                    if idx == 0 {
                                        ui.label(
                                            egui::RichText::new("(Original)")
                                                .small()
                                                .color(p.success),
                                        );
                                    } else if ui.small_button("Move to Trash").clicked() {
                                        trash_dup_id = Some(f.id.clone());
                                    }
                                });
                            }
                        }
                    });
                    if let Some(fid) = trash_dup_id {
                        if let Ok(st) = self.store.lock() {
                            let _ = st.soft_delete_file(&fid);
                            self.duplicate_groups = st.find_duplicate_groups().ok();
                        }
                        self.set_ok("Duplicate moved to Trash.");
                    }
                }
            }

            if let Some((checked, missing)) = self.cloud_integrity_result.clone() {
                ui.add_space(6.0);
                if missing.is_empty() {
                    ui.label(
                        egui::RichText::new(format!(
                            "Cloud Integrity: {checked}/{checked} files verified intact."
                        ))
                        .small()
                        .color(p.success),
                    );
                } else {
                    ui.label(
                        egui::RichText::new(format!(
                            "Cloud Integrity Warning: {} missing of {checked} checked:",
                            missing.len()
                        ))
                        .small()
                        .color(p.danger),
                    );
                    for (_fid, fname) in missing.iter().take(10) {
                        ui.label(egui::RichText::new(format!("  • {fname}")).small().weak());
                    }
                }
            }
        });

        ui.add_space(10.0);
        ui.label(
            egui::RichText::new(format!("Local data directory: {}", self.data_dir.display()))
                .small()
                .color(p.fg_muted),
        );
    }

    fn render_explorer_tab(&mut self, ui: &mut egui::Ui) {
        let s = i18n::tr(self.config.language);
        ui.horizontal(|ui| {
            ui.heading(s.explorer_title);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let trash_label = if self.show_trash {
                    s.back_to_drive
                } else {
                    s.view_trash
                };
                if ui.button(trash_label).clicked() {
                    self.show_trash = !self.show_trash;
                }
                if !self.show_trash {
                    let view_lbl = if self.grid_view { "List View" } else { "Grid View" };
                    if ui.button(view_lbl).clicked() {
                        self.grid_view = !self.grid_view;
                    }
                    if ui.button("Import .gdshare").clicked()
                        && let Some(path) = rfd::FileDialog::new()
                            .add_filter("GramDrive Share", &["gdshare"])
                            .pick_file()
                    {
                        self.share_import_path = Some(path);
                        self.share_export_file = None;
                        self.share_password_input.zeroize();
                    }
                    if ui.button("Upload Folder...").clicked()
                        && let Some(dir) = rfd::FileDialog::new().pick_folder()
                    {
                        let target = self.current_folder_id.clone();
                        let n = self.queue_upload_path(&target, &dir);
                        if n > 0 {
                            self.set_ok(format!("Queued {n} files from folder for upload..."));
                        }
                    }
                    if ui.button(s.upload_file).clicked()
                        && let Some(path) = rfd::FileDialog::new().pick_file()
                    {
                        let target = self.current_folder_id.clone();
                        if self.queue_upload_path(&target, &path) > 0 {
                            self.set_ok("Upload queued...");
                        }
                    }
                }
            });
        });
        ui.add_space(6.0);

        // Share Export (.gdshare) Modal Panel
        if let Some((share_fid, share_fname)) = self.share_export_file.clone() {
            ui.group(|ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    egui::RichText::new(format!("Export .gdshare Pointer: {share_fname}")).strong(),
                );
                ui.horizontal(|ui| {
                    ui.label("Share Password:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.share_password_input)
                            .password(true)
                            .hint_text("Password to protect .gdshare"),
                    );
                    if ui.button("Save .gdshare").clicked() {
                        let mut pass = self.share_password_input.clone();
                        let bundle_res = self.store.lock().ok().and_then(|st| {
                            let rec = st.get_file(&share_fid).ok()?;
                            let parts = st.get_file_parts(&share_fid).ok()?;
                            let tuples = parts
                                .into_iter()
                                .map(|p| {
                                    (
                                        p.part_index,
                                        p.offset,
                                        p.size,
                                        p.telegram_channel_id,
                                        p.telegram_message_id,
                                    )
                                })
                                .collect();
                            Some(ShareBundle {
                                version: 1,
                                file_name: rec.name,
                                size: rec.size,
                                sha256: rec.sha256,
                                mime_type: rec.mime_type,
                                compressed: rec.compressed,
                                encrypted: rec.encrypted,
                                encryption_nonce_hex: rec.encryption_nonce_hex,
                                parts: tuples,
                            })
                        });
                        if let Some(bundle) = bundle_res {
                            let enc_res = export_share_bundle(&bundle, &pass);
                            pass.zeroize();
                            match enc_res {
                                Ok(bytes) => {
                                    if let Some(dest) = rfd::FileDialog::new()
                                        .set_file_name(format!("{share_fname}.gdshare"))
                                        .save_file()
                                    {
                                        match std::fs::write(&dest, bytes) {
                                            Ok(()) => {
                                                self.set_ok("Exported encrypted .gdshare file!");
                                                self.share_export_file = None;
                                                self.share_password_input.zeroize();
                                            }
                                            Err(e) => self.set_err(e.to_string()),
                                        }
                                    }
                                }
                                Err(e) => self.set_err(e.to_string()),
                            }
                        }
                    }
                    if ui.small_button("Cancel").clicked() {
                        self.share_export_file = None;
                        self.share_password_input.zeroize();
                    }
                });
            });
            ui.add_space(6.0);
        }

        // Share Import (.gdshare) Modal Panel
        if let Some(import_path) = self.share_import_path.clone() {
            ui.group(|ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    egui::RichText::new(format!(
                        "Import .gdshare: {}",
                        import_path.file_name().unwrap_or_default().to_string_lossy()
                    ))
                    .strong(),
                );
                ui.horizontal(|ui| {
                    ui.label("Share Password:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.share_password_input)
                            .password(true)
                            .hint_text("Enter password from sender"),
                    );
                    if ui.button("Import (0-Byte)").clicked() {
                        match std::fs::read(&import_path)
                            .map_err(CoreError::Io)
                            .and_then(|bytes| import_share_bundle(&bytes, &self.share_password_input))
                        {
                            Ok(bundle) => {
                                let res = self.store.lock().ok().map(|st| {
                                    let rec = st.upsert_file(
                                        &self.current_folder_id,
                                        &bundle.file_name,
                                        bundle.size,
                                        bundle.sha256.as_deref(),
                                        bundle.mime_type.as_deref(),
                                        bundle.encrypted,
                                        bundle.encryption_nonce_hex.as_deref(),
                                        &bundle.parts,
                                    )?;
                                    if bundle.compressed {
                                        let _ = st.set_file_compressed(&rec.id, true);
                                    }
                                    Ok::<_, CoreError>(rec)
                                });
                                match res {
                                    Some(Ok(rec)) => {
                                        self.set_ok(format!(
                                            "Imported '{}' (0 bytes uploaded)!",
                                            rec.name
                                        ));
                                        self.share_import_path = None;
                                        self.share_password_input.zeroize();
                                    }
                                    Some(Err(e)) => self.set_err(e.to_string()),
                                    None => self.set_err("Database lock failed"),
                                }
                            }
                            Err(e) => self.set_err(e.to_string()),
                        }
                    }
                    if ui.small_button("Cancel").clicked() {
                        self.share_import_path = None;
                        self.share_password_input.zeroize();
                    }
                });
            });
            ui.add_space(6.0);
        }

        // In-App Preview Panel
        if let Some(preview) = &self.preview {
            let mut close_preview = false;
            ui.group(|ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    let title = match preview {
                        PreviewContent::Text { file_name, .. } => format!("Preview: {file_name}"),
                        PreviewContent::Image { file_name, size, .. } => {
                            format!("Preview: {file_name} ({}x{})", size[0], size[1])
                        }
                    };
                    ui.label(egui::RichText::new(title).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("Close Preview").clicked() {
                            close_preview = true;
                        }
                    });
                });
                ui.separator();
                match preview {
                    PreviewContent::Text { body, .. } => {
                        egui::ScrollArea::vertical()
                            .max_height(180.0)
                            .show(ui, |ui| {
                                ui.add(egui::Label::new(
                                    egui::RichText::new(body).monospace().small(),
                                ));
                            });
                    }
                    PreviewContent::Image { texture, .. } => {
                        ui.add(
                            egui::Image::new(texture)
                                .max_height(220.0)
                                .shrink_to_fit(),
                        );
                    }
                }
            });
            if close_preview {
                self.preview = None;
            }
            ui.add_space(6.0);
        }

        // File Versions Panel
        if let Some((ver_file_id, ver_file_name)) = self.versions_file.clone() {
            let mut close_ver = false;
            let mut restore_ver_id: Option<i64> = None;
            let versions = self
                .store
                .lock()
                .ok()
                .and_then(|st| st.list_file_versions(&ver_file_id).ok())
                .unwrap_or_default();
            ui.group(|ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(format!("Version History: {ver_file_name}")).strong(),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("Close").clicked() {
                            close_ver = true;
                        }
                    });
                });
                if versions.is_empty() {
                    ui.label(egui::RichText::new("No older revisions recorded yet.").weak());
                } else {
                    for v in versions {
                        ui.horizontal(|ui| {
                            ui.label(format!(
                                "v{} · {} · {}",
                                v.version_num,
                                format_bytes(v.size),
                                v.created_at.format("%Y-%m-%d %H:%M")
                            ));
                            if ui.small_button("Restore").clicked() {
                                restore_ver_id = Some(v.id);
                            }
                        });
                    }
                }
            });
            if let Some(vid) = restore_ver_id {
                let res = self.store.lock().ok().map(|st| st.restore_file_version(vid));
                match res {
                    Some(Ok(())) => self.set_ok("File version restored."),
                    Some(Err(e)) => self.set_err(e.to_string()),
                    None => {}
                }
            }
            if close_ver {
                self.versions_file = None;
            }
            ui.add_space(6.0);
        }

        if self.show_trash {
            let trashed = self
                .store
                .lock()
                .ok()
                .and_then(|st| st.list_trashed_files().ok())
                .unwrap_or_default();
            ui.label(format!("Trashed files ({}):", trashed.len()));
            ui.separator();
            let mut restore_id: Option<String> = None;
            let mut purge_id: Option<String> = None;
            egui::ScrollArea::vertical().show(ui, |ui| {
                if trashed.is_empty() {
                    ui.add_space(16.0);
                    ui.label(egui::RichText::new("Trash is empty.").weak());
                }
                for f in trashed {
                    ui.horizontal(|ui| {
                        ui.label(&f.name);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("Delete Forever").clicked() {
                                purge_id = Some(f.id.clone());
                            }
                            if ui.small_button("Restore").clicked() {
                                restore_id = Some(f.id.clone());
                            }
                            ui.label(egui::RichText::new(format_bytes(f.size)).weak());
                        });
                    });
                }
            });
            if let Some(id) = restore_id {
                let res = self.store.lock().ok().map(|st| st.restore_file(&id));
                match res {
                    Some(Ok(())) => self.set_ok("File restored from Trash."),
                    Some(Err(e)) => self.set_err(e.to_string()),
                    None => {}
                }
            }
            if let Some(id) = purge_id {
                let res = self.store.lock().ok().map(|st| st.purge_file(&id));
                match res {
                    Some(Ok(())) => self.set_ok("File permanently removed from index."),
                    Some(Err(e)) => self.set_err(e.to_string()),
                    None => {}
                }
            }
            return;
        }

        ui.horizontal(|ui| {
            ui.label("Search:");
            ui.add(
                egui::TextEdit::singleline(&mut self.search_query)
                    .hint_text(s.search_hint)
                    .desired_width(260.0),
            );
            if !self.search_query.is_empty() && ui.button("Clear").clicked() {
                self.search_query.clear();
            }
        });

        ui.add_space(8.0);

        if !self.search_query.trim().is_empty() {
            let results = self
                .store
                .lock()
                .ok()
                .and_then(|st| st.search_files(&self.search_query, 50).ok())
                .unwrap_or_default();

            ui.label(format!("Search results ({}):", results.len()));
            ui.separator();
            let mut search_download: Option<(String, String, u64, Option<String>)> = None;
            egui::ScrollArea::vertical().show(ui, |ui| {
                for f in results {
                    ui.horizontal(|ui| {
                        ui.label(&f.name);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("Download").clicked() {
                                search_download = Some((
                                    f.id.clone(),
                                    f.name.clone(),
                                    f.size,
                                    f.encryption_nonce_hex.clone(),
                                ));
                            }
                            ui.label(egui::RichText::new(format_bytes(f.size)).weak());
                            if f.encrypted {
                                ui.label(
                                    egui::RichText::new("[AES-256]")
                                        .small()
                                        .color(egui::Color32::from_rgb(42, 171, 238)),
                                );
                            }
                        });
                    });
                }
            });
            if let Some((file_id, file_name, file_size, nonce_hex)) = search_download
                && let Some(dest_path) = rfd::FileDialog::new().set_file_name(&file_name).save_file()
            {
                let key = self.unlocked_master_key.read().ok().and_then(|g| g.clone());
                self.worker.send(WorkerCommand::DownloadFile {
                    file_id,
                    file_name,
                    file_size,
                    nonce_hex,
                    dest_path,
                    channel_title: self.config.channel_title.clone(),
                    master_key: key,
                });
                self.set_ok("Download queued...");
            }
            return;
        }

        let mut clicked_crumb: Option<usize> = None;
        ui.horizontal(|ui| {
            for (idx, (_id, name)) in self.folder_breadcrumb.iter().enumerate() {
                if idx > 0 {
                    ui.label("/");
                }
                if ui.link(name).clicked() {
                    clicked_crumb = Some(idx);
                }
            }
        });
        if let Some(idx) = clicked_crumb {
            self.folder_breadcrumb.truncate(idx + 1);
            if let Some((id, _)) = self.folder_breadcrumb.last() {
                self.current_folder_id = id.clone();
            }
        }

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.new_folder_name)
                    .hint_text("New folder name...")
                    .desired_width(200.0),
            );
            if ui.button(s.create_folder).clicked() && !self.new_folder_name.trim().is_empty() {
                let res = self.store.lock().ok().map(|st| {
                    st.create_folder(&self.current_folder_id, &self.new_folder_name, None)
                });
                match res {
                    Some(Ok(folder)) => {
                        self.new_folder_name.clear();
                        self.set_ok(format!("Folder '{}' created.", folder.name));
                    }
                    Some(Err(e)) => self.set_err(e.to_string()),
                    None => self.set_err("Database lock failed"),
                }
            }
        });

        ui.separator();

        let entries = self
            .store
            .lock()
            .ok()
            .and_then(|st| st.list_folder(&self.current_folder_id).ok())
            .unwrap_or_default();

        let mut open_folder: Option<(String, String)> = None;
        let mut delete_folder_id: Option<String> = None;
        let mut delete_file_id: Option<String> = None;
        let mut download_req: Option<(String, String, u64, Option<String>)> = None;
        let mut preview_req: Option<(String, String)> = None;
        let mut toggle_pin: Option<(String, bool)> = None;
        let mut stream_req: Option<String> = None;
        let mut share_req: Option<(String, String)> = None;

        let ctx_clone = ui.ctx().clone();
        egui::ScrollArea::vertical().show(ui, |ui| {
            if entries.is_empty() {
                ui.add_space(16.0);
                ui.label(
                    egui::RichText::new("This folder is empty. Drag & drop files or folders here!")
                        .weak(),
                );
            } else if self.grid_view {
                const MAX_THUMBS_PER_FRAME: usize = 4;
                const MAX_THUMB_CACHE_ENTRIES: usize = 256;
                let mut thumbs_loaded_this_frame = 0usize;
                if self.thumb_cache.len() > MAX_THUMB_CACHE_ENTRIES {
                    self.thumb_cache.clear();
                }
                ui.horizontal_wrapped(|ui| {
                    for entry in entries {
                        match entry {
                            DirEntry::Folder(folder) => {
                                ui.group(|ui| {
                                    ui.set_width(148.0);
                                    ui.set_height(110.0);
                                    ui.vertical_centered(|ui| {
                                        ui.add_space(6.0);
                                        ui.label(
                                            egui::RichText::new("DIR")
                                                .size(20.0)
                                                .strong()
                                                .color(egui::Color32::from_rgb(241, 196, 15)),
                                        );
                                        if ui.button(&folder.name).clicked() {
                                            open_folder =
                                                Some((folder.id.clone(), folder.name.clone()));
                                        }
                                        if ui.small_button("Delete").clicked() {
                                            delete_folder_id = Some(folder.id.clone());
                                        }
                                    });
                                });
                            }
                            DirEntry::File(file) => {
                                let cat = tele2drive_core::classify_filename(&file.name);
                                let cache_dir = self.data_dir.join("cache");
                                let thumb_jpg = thumbnail_path(&cache_dir, &file.id);
                                // Only load tiny pre-generated 160x160 JPEG thumbnails (never huge .bin files
                                // on the UI thread), amortized to <= 4 per frame for smooth 60 FPS scrolling.
                                if cat == "Photos"
                                    && !self.thumb_cache.contains_key(&file.id)
                                    && thumbs_loaded_this_frame < MAX_THUMBS_PER_FRAME
                                    && thumb_jpg.exists()
                                    && let Ok(bytes) = std::fs::read(&thumb_jpg)
                                    && let Ok(img) = image::load_from_memory(&bytes)
                                {
                                    let thumb = img.to_rgba8();
                                    let sz = [thumb.width() as usize, thumb.height() as usize];
                                    let ci = egui::ColorImage::from_rgba_unmultiplied(
                                        sz,
                                        thumb.as_raw(),
                                    );
                                    let tex = ctx_clone.load_texture(
                                        format!("thumb_{}", file.id),
                                        ci,
                                        egui::TextureOptions::LINEAR,
                                    );
                                    self.thumb_cache.insert(file.id.clone(), tex);
                                    thumbs_loaded_this_frame += 1;
                                }
                                ui.group(|ui| {
                                    ui.set_width(156.0);
                                    ui.set_height(132.0);
                                    ui.vertical_centered(|ui| {
                                        if let Some(tex) = self.thumb_cache.get(&file.id) {
                                            ui.add(egui::Image::new(tex).max_height(60.0));
                                        } else {
                                            ui.add_space(10.0);
                                            ui.label(
                                                egui::RichText::new(cat)
                                                    .strong()
                                                    .color(category_color(cat)),
                                            );
                                            ui.add_space(6.0);
                                        }
                                        ui.add(
                                            egui::Label::new(
                                                egui::RichText::new(&file.name).small(),
                                            )
                                            .truncate(),
                                        );
                                        let mut meta = format_bytes(file.size);
                                        if file.pinned_offline {
                                            meta.push_str(" · PIN");
                                        }
                                        if file.compressed {
                                            meta.push_str(" · ZST");
                                        }
                                        ui.label(egui::RichText::new(meta).small().weak());
                                        ui.horizontal(|ui| {
                                            if ui.small_button("View").clicked() {
                                                preview_req =
                                                    Some((file.id.clone(), file.name.clone()));
                                            }
                                            if ui.small_button("DL").clicked() {
                                                download_req = Some((
                                                    file.id.clone(),
                                                    file.name.clone(),
                                                    file.size,
                                                    file.encryption_nonce_hex.clone(),
                                                ));
                                            }
                                            let pin_lbl = if file.pinned_offline { "Unpin" } else { "Pin" };
                                            if ui.small_button(pin_lbl).clicked() {
                                                toggle_pin = Some((file.id.clone(), !file.pinned_offline));
                                            }
                                        });
                                    });
                                });
                            }
                        }
                    }
                });
            } else {
                for entry in entries {
                    match entry {
                        DirEntry::Folder(folder) => {
                            ui.horizontal(|ui| {
                                if ui.button(format!("[DIR] {}", folder.name)).clicked() {
                                    open_folder = Some((folder.id.clone(), folder.name.clone()));
                                }
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button("Delete Folder").clicked() {
                                            delete_folder_id = Some(folder.id.clone());
                                        }
                                    },
                                );
                            });
                        }
                        DirEntry::File(file) => {
                            ui.horizontal(|ui| {
                                ui.label(&file.name);
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button("Trash").clicked() {
                                            delete_file_id = Some(file.id.clone());
                                        }
                                        if ui.small_button("Download").clicked() {
                                            download_req = Some((
                                                file.id.clone(),
                                                file.name.clone(),
                                                file.size,
                                                file.encryption_nonce_hex.clone(),
                                            ));
                                        }
                                        if ui.small_button("Versions").clicked() {
                                            self.versions_file =
                                                Some((file.id.clone(), file.name.clone()));
                                        }
                                        if ui.small_button("Share").clicked() {
                                            share_req = Some((file.id.clone(), file.name.clone()));
                                        }
                                        let file_cat = tele2drive_core::classify_filename(&file.name);
                                        if matches!(file_cat, "Videos" | "Music")
                                            && !file.compressed
                                            && ui.small_button("Play").clicked()
                                        {
                                            stream_req = Some(file.id.clone());
                                        }
                                        if ui.small_button("Preview").clicked() {
                                            preview_req =
                                                Some((file.id.clone(), file.name.clone()));
                                        }
                                        let pin_lbl = if file.pinned_offline {
                                            "Unpin"
                                        } else {
                                            "Pin Offline"
                                        };
                                        if ui.small_button(pin_lbl).clicked() {
                                            toggle_pin =
                                                Some((file.id.clone(), !file.pinned_offline));
                                        }
                                        ui.label(
                                            egui::RichText::new(format_bytes(file.size)).weak(),
                                        );
                                        if file.pinned_offline {
                                            ui.label(
                                                egui::RichText::new("[OFFLINE]")
                                                    .small()
                                                    .color(egui::Color32::from_rgb(46, 204, 113)),
                                            );
                                        }
                                        if file.compressed {
                                            ui.label(
                                                egui::RichText::new("[ZSTD]")
                                                    .small()
                                                    .color(egui::Color32::from_rgb(155, 89, 182)),
                                            );
                                        }
                                        if file.encrypted {
                                            ui.label(
                                                egui::RichText::new("[AES-256]")
                                                    .small()
                                                    .color(egui::Color32::from_rgb(42, 171, 238)),
                                            );
                                        }
                                    },
                                );
                            });
                        }
                    }
                }
            }
        });

        if let Some((id, name)) = open_folder {
            self.current_folder_id = id.clone();
            self.folder_breadcrumb.push((id, name));
        }
        if let Some(folder_id) = delete_folder_id {
            let res = self
                .store
                .lock()
                .ok()
                .map(|st| st.soft_delete_folder(&folder_id));
            match res {
                Some(Ok(())) => self.set_ok("Folder deleted."),
                Some(Err(e)) => self.set_err(e.to_string()),
                None => self.set_err("Database lock failed"),
            }
        }
        if let Some(fid) = delete_file_id {
            let res = self.store.lock().ok().map(|st| st.soft_delete_file(&fid));
            match res {
                Some(Ok(())) => self.set_ok("Moved file to Trash."),
                Some(Err(e)) => self.set_err(e.to_string()),
                None => self.set_err("Database lock failed"),
            }
        }
        if let Some(fid) = stream_req {
            if let Some(srv) = &self.stream_server {
                srv.update_channel(&self.config.channel_title);
                let url = srv.stream_url(&fid);
                match open_stream_url(&url) {
                    Ok(msg) => self.set_ok(msg),
                    Err(e) => self.set_err(e),
                }
            } else {
                self.set_err("Local streaming server is not running.");
            }
        }
        if let Some((fid, fname)) = share_req {
            self.share_export_file = Some((fid, fname));
            self.share_import_path = None;
            self.share_password_input.zeroize();
        }
        if let Some((fid, pin)) = toggle_pin {
            let res = self.store.lock().ok().map(|st| st.set_file_pinned(&fid, pin));
            match res {
                Some(Ok(())) => {
                    if pin {
                        let key = self.unlocked_master_key.read().ok().and_then(|g| g.clone());
                        self.worker.send(WorkerCommand::PinFileOffline {
                            file_id: fid,
                            cache_dir: self.data_dir.join("cache"),
                            channel_title: self.config.channel_title.clone(),
                            master_key: key,
                        });
                        self.set_ok("Pinning file for offline availability...");
                    } else {
                        self.set_ok("File unpinned from offline cache.");
                    }
                }
                Some(Err(e)) => self.set_err(e.to_string()),
                None => self.set_err("Database lock failed"),
            }
        }
        if let Some((file_id, file_name)) = preview_req {
            let cache_dir = self.data_dir.join("cache");
            let _ = std::fs::create_dir_all(&cache_dir);
            let cache_path = cache_dir.join(format!("{file_id}.bin"));
            let key = self.unlocked_master_key.read().ok().and_then(|g| g.clone());
            self.worker.send(WorkerCommand::LoadPreview {
                file_id,
                file_name,
                cache_path,
                channel_title: self.config.channel_title.clone(),
                master_key: key,
            });
            self.set_ok("Loading preview...");
        }
        if let Some((file_id, file_name, file_size, nonce_hex)) = download_req
            && let Some(dest_path) = rfd::FileDialog::new().set_file_name(&file_name).save_file()
        {
            let key = self.unlocked_master_key.read().ok().and_then(|g| g.clone());
            self.worker.send(WorkerCommand::DownloadFile {
                file_id,
                file_name,
                file_size,
                nonce_hex,
                dest_path,
                channel_title: self.config.channel_title.clone(),
                master_key: key,
            });
            self.set_ok("Download queued...");
        }
    }

    fn render_watch_tab(&mut self, ui: &mut egui::Ui, p: Palette) {
        let s = i18n::tr(self.config.language);
        let content_w = ui.available_width().max(320.0);
        ui.horizontal(|ui| {
            ui.heading(s.watch_title);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if theme::primary_button(ui, p, s.add_watch_folder).clicked()
                    && let Some(folder) = rfd::FileDialog::new().pick_folder()
                {
                    let remote_name = folder
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| "Backup".to_string());
                    self.config
                        .watch_folders
                        .push(WatchFolderConfig::new(folder, remote_name));
                    self.save_config();
                    self.restart_watchers();
                    self.set_ok("Watch folder added and active.");
                }
            });
        });
        ui.label(egui::RichText::new(s.watch_hint).small().color(p.fg_muted));
        ui.add_space(10.0);

        if self.config.watch_folders.is_empty() {
            theme::card_frame(p).show(ui, |ui| {
                ui.set_width((content_w - 30.0).max(260.0));
                ui.label(
                    egui::RichText::new("Belum ada folder lokal yang dipantau.")
                        .color(p.fg_muted),
                );
            });
            return;
        }

        let mut remove_idx: Option<usize> = None;
        let mut changed = false;

        for (idx, wf) in self.config.watch_folders.iter_mut().enumerate() {
            theme::card_frame(p).show(ui, |ui| {
                ui.set_width((content_w - 30.0).max(260.0));
                ui.horizontal(|ui| {
                    if ui.checkbox(&mut wf.enabled, "").changed() {
                        changed = true;
                    }
                    ui.vertical(|ui| {
                        ui.label(
                            egui::RichText::new(wf.local_path.display().to_string()).strong(),
                        );
                        ui.label(
                            egui::RichText::new(format!(
                                "Target folder di Drive: /{}",
                                wf.remote_folder_name
                            ))
                            .small()
                            .color(p.fg_muted),
                        );
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if theme::danger_button(ui, p, "Remove").clicked() {
                            remove_idx = Some(idx);
                        }
                    });
                });
            });
            ui.add_space(8.0);
        }

        if let Some(i) = remove_idx {
            self.config.watch_folders.remove(i);
            changed = true;
        }
        if changed {
            self.save_config();
            self.restart_watchers();
        }
    }

    fn render_transfers_tab(&mut self, ui: &mut egui::Ui, p: Palette) {
        let s = i18n::tr(self.config.language);
        let content_w = ui.available_width().max(320.0);
        ui.horizontal(|ui| {
            ui.heading(s.transfers_title);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button(s.clear_finished).clicked() {
                    self.transfers.clear_finished();
                }
            });
        });
        ui.add_space(8.0);

        theme::card_frame(p).show(ui, |ui| {
            ui.set_width((content_w - 30.0).max(260.0));
            if ui
                .add(
                    egui::Slider::new(&mut self.config.bandwidth_limit_kbps, 0..=20_480)
                        .text(s.bandwidth_limit),
                )
                .changed()
            {
                self.transfers
                    .set_bandwidth_limit_kbps(self.config.bandwidth_limit_kbps);
                self.save_config();
            }
        });

        ui.add_space(10.0);

        let tasks = self.transfers.snapshot();
        if tasks.is_empty() {
            theme::card_frame(p).show(ui, |ui| {
                ui.set_width((content_w - 30.0).max(260.0));
                ui.label(
                    egui::RichText::new("No active uploads or downloads.").color(p.fg_muted),
                );
            });
            return;
        }

        for task in tasks {
            theme::card_frame(p).show(ui, |ui| {
                ui.set_width((content_w - 30.0).max(260.0));
                ui.horizontal(|ui| {
                    let (dir, dir_col) = match task.direction {
                        TransferDirection::Upload => ("UP", p.primary_hover),
                        TransferDirection::Download => ("DOWN", p.success),
                    };
                    ui.label(egui::RichText::new(format!("[{dir}]")).strong().color(dir_col));
                    ui.label(egui::RichText::new(&task.file_name).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        match task.status {
                            TransferStatus::Active | TransferStatus::Queued
                                if ui.small_button("Pause").clicked() =>
                            {
                                self.transfers.pause(&task.id);
                            }
                            TransferStatus::Paused
                                if theme::primary_button(ui, p, "Resume").clicked() =>
                            {
                                self.transfers.resume(&task.id);
                            }
                            _ => {}
                        }
                        ui.label(egui::RichText::new(format!("{:?}", task.status)).small().color(p.fg_muted));
                    });
                });
                ui.add_space(4.0);
                ui.add(egui::ProgressBar::new(task.progress()).show_percentage());
                ui.label(
                    egui::RichText::new(format!(
                        "{} / {} ({}/s)",
                        format_bytes(task.bytes_done),
                        format_bytes(task.bytes_total),
                        format_bytes(task.speed_bps)
                    ))
                    .small()
                    .color(p.fg_muted),
                );
            });
            ui.add_space(8.0);
        }
    }

    fn render_account_tab(&mut self, ui: &mut egui::Ui) {
        let s = i18n::tr(self.config.language);
        ui.heading(s.account_title);
        ui.add_space(6.0);

        egui::ScrollArea::vertical().show(ui, |ui| {
            // Multi-Account Switcher
            ui.group(|ui| {
                ui.set_min_width(ui.available_width());
                ui.label(egui::RichText::new("Multi-Account Switcher").strong());
                let mut switch_to: Option<String> = None;
                ui.horizontal(|ui| {
                    ui.label("Active Profile:");
                    let current_label = self
                        .config
                        .accounts
                        .iter()
                        .find(|a| a.id == self.config.active_account_id)
                        .map(|a| a.label.clone())
                        .unwrap_or_else(|| "Primary Account".to_string());
                    egui::ComboBox::from_id_salt("account_switcher")
                        .selected_text(current_label)
                        .show_ui(ui, |ui| {
                            for acc in &self.config.accounts {
                                if ui
                                    .selectable_label(
                                        self.config.active_account_id == acc.id,
                                        &acc.label,
                                    )
                                    .clicked()
                                {
                                    switch_to = Some(acc.id.clone());
                                }
                            }
                        });

                    ui.add(
                        egui::TextEdit::singleline(&mut self.new_account_label)
                            .hint_text("New profile name...")
                            .desired_width(140.0),
                    );
                    if ui.button("+ Add Account").clicked()
                        && !self.new_account_label.trim().is_empty()
                    {
                        let id = Uuid::new_v4().to_string()[..8].to_string();
                        self.config.accounts.push(AccountProfile {
                            id: id.clone(),
                            label: self.new_account_label.trim().to_string(),
                            api_id: self.config.api_id,
                            channel_title: "GramDrive".to_string(),
                        });
                        self.new_account_label.clear();
                        self.save_config();
                        switch_to = Some(id);
                    }
                });

                if let Some(acc_id) = switch_to
                    && acc_id != self.config.active_account_id
                {
                    self.config.active_account_id = acc_id.clone();
                    self.save_config();
                    self.current_folder_id = IndexStore::ROOT_FOLDER_ID.to_string();
                    self.folder_breadcrumb = vec![(
                        IndexStore::ROOT_FOLDER_ID.to_string(),
                        "Drive Root".to_string(),
                    )];
                    self.duplicate_groups = None;
                    self.cloud_integrity_result = None;
                    self.share_export_file = None;
                    self.share_import_path = None;
                    self.zeroize_sensitive_inputs();
                    if let Some(srv) = &self.stream_server {
                        srv.update_channel(&self.config.channel_title);
                    }
                    let new_session =
                        AppConfig::session_path_for_account(&self.data_dir, &acc_id);
                    let new_db = AppConfig::db_path_for_account(&self.data_dir, &acc_id);
                    let (api_id, api_hash) = self.current_credentials();
                    self.worker.send(WorkerCommand::SwitchSession {
                        session_path: new_session,
                        db_path: new_db,
                        api_id,
                        api_hash,
                    });
                    self.set_ok("Switched Telegram account & SQLite database.");
                }
            });

            ui.add_space(8.0);
            ui.group(|ui| {
                ui.set_min_width(ui.available_width());
                ui.label(egui::RichText::new("1. API Credentials (my.telegram.org)").strong());
                ui.horizontal(|ui| {
                    ui.label("API ID:    ");
                    ui.text_edit_singleline(&mut self.api_id_input);
                });
                ui.horizontal(|ui| {
                    ui.label("API Hash:  ");
                    let hint = if self.saved_api_hash.is_some() {
                        "(stored in Windows Credential Manager — leave blank to keep)"
                    } else {
                        "32-char hex api_hash"
                    };
                    ui.add(
                        egui::TextEdit::singleline(&mut self.api_hash_input)
                            .password(true)
                            .hint_text(hint),
                    );
                });
                ui.horizontal(|ui| {
                    if ui.button("Save API Credentials").clicked() {
                        match self.api_id_input.trim().parse::<i32>() {
                            Ok(id) => {
                                self.config.api_id = Some(id);
                                self.save_config();
                                if !self.api_hash_input.trim().is_empty() {
                                    let trimmed = self.api_hash_input.trim().to_string();
                                    match AppConfig::store_api_hash(&trimmed) {
                                        Ok(()) => {
                                            self.saved_api_hash = Some(trimmed);
                                            self.api_hash_input.clear();
                                            self.set_ok(
                                                "API credentials saved securely to Windows Credential Manager.",
                                            );
                                        }
                                        Err(e) => self.set_err(e.to_string()),
                                    }
                                } else {
                                    self.set_ok("API ID updated.");
                                }
                            }
                            Err(_) => self.set_err("API ID must be a valid integer."),
                        }
                    }

                    if ui.button("Connect to Telegram").clicked() {
                        let (api_id, api_hash) = self.current_credentials();
                        match (api_id, api_hash) {
                            (Some(id), Some(hash)) => {
                                self.worker.send(WorkerCommand::Connect {
                                    api_id: id,
                                    api_hash: hash,
                                });
                                self.set_ok("Connecting to Telegram MTProto...");
                            }
                            _ => self.set_err("Enter and save both API ID and API Hash first."),
                        }
                    }
                });
            });

            ui.add_space(8.0);
            ui.group(|ui| {
                ui.set_min_width(ui.available_width());
                match &self.auth_state {
                    AuthState::Connected {
                        user_id,
                        display_name,
                        username,
                    } => {
                        let name = clean_display_name(display_name);
                        let handle = username
                            .as_deref()
                            .filter(|u| !u.is_empty())
                            .map(|u| format!(" (@{u})"))
                            .unwrap_or_default();
                        ui.label(
                            egui::RichText::new(format!("Connected as {name}{handle}"))
                                .color(egui::Color32::from_rgb(46, 204, 113))
                                .strong(),
                        );
                        ui.label(
                            egui::RichText::new(format!("Telegram User ID: {user_id}"))
                                .small()
                                .weak(),
                        );
                        ui.add_space(6.0);
                        if ui.button("Sign Out").clicked() {
                            self.worker.send(WorkerCommand::SignOut);
                        }
                    }
                    AuthState::AwaitingPhoneCode => {
                        ui.label(
                            egui::RichText::new("Status: Menunggu kode login dari Telegram")
                                .color(egui::Color32::from_rgb(241, 196, 15))
                                .strong(),
                        );
                    }
                    AuthState::AwaitingPassword { hint } => {
                        let hint_txt = hint
                            .as_deref()
                            .filter(|h| !h.is_empty())
                            .map(|h| format!(" (hint: {h})"))
                            .unwrap_or_default();
                        ui.label(
                            egui::RichText::new(format!("Status: Menunggu Password 2FA{hint_txt}"))
                                .color(egui::Color32::from_rgb(241, 196, 15))
                                .strong(),
                        );
                    }
                    AuthState::Disconnected => {
                        ui.label(egui::RichText::new("Status: Belum masuk akun").weak());
                    }
                }
            });

            if !matches!(self.auth_state, AuthState::Connected { .. }) {
                ui.add_space(8.0);
                ui.group(|ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        egui::RichText::new("2A. Quick Sign-In via QR Code (Recommended)").strong(),
                    );
                    ui.label(
                        egui::RichText::new(
                            "Buka Telegram di HP -> Settings -> Devices -> Link Desktop Device -> Scan QR Code ini.",
                        )
                        .small()
                        .weak(),
                    );
                    ui.add_space(6.0);

                    ui.horizontal(|ui| {
                        if ui.button("Show / Refresh QR Code").clicked() {
                            let (api_id, api_hash) = self.current_credentials();
                            match (api_id, api_hash) {
                                (Some(id), Some(hash)) => {
                                    self.worker.send(WorkerCommand::StartQrLogin {
                                        api_id: id,
                                        api_hash: hash,
                                    });
                                    self.set_ok("Generating Telegram QR login token...");
                                }
                                _ => self.set_err("Simpan API ID & API Hash dulu di langkah 1."),
                            }
                        }
                        if self.qr_login_url.is_some() && ui.button("Cancel QR").clicked() {
                            self.worker.send(WorkerCommand::CancelQrLogin);
                        }
                    });

                    if let Some(url) = &self.qr_login_url {
                        ui.add_space(8.0);
                        render_qr_code(ui, url);
                    }
                });

                ui.add_space(8.0);
                ui.group(|ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(egui::RichText::new("2B. Sign-In via Phone Number / 2FA").strong());
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.label("Phone:");
                        egui::ComboBox::from_id_salt("country_code_picker")
                            .width(72.0)
                            .selected_text(&self.country_code)
                            .show_ui(ui, |ui| {
                                for (code, label) in [
                                    ("+62", "+62 (ID)"),
                                    ("+60", "+60 (MY)"),
                                    ("+65", "+65 (SG)"),
                                    ("+1", "+1 (US)"),
                                    ("+44", "+44 (UK)"),
                                    ("+81", "+81 (JP)"),
                                    ("+91", "+91 (IN)"),
                                ] {
                                    ui.selectable_value(
                                        &mut self.country_code,
                                        code.to_string(),
                                        label,
                                    );
                                }
                            });
                        ui.add(
                            egui::TextEdit::singleline(&mut self.phone_input)
                                .hint_text("81274225636 atau 0812...")
                                .desired_width(180.0),
                        );
                        if ui.button("Send Code").clicked() && !self.phone_input.trim().is_empty() {
                            let (api_id, api_hash) = self.current_credentials();
                            self.worker.send(WorkerCommand::RequestCode {
                                api_id,
                                api_hash,
                                country_code: self.country_code.clone(),
                                phone: self.phone_input.trim().to_string(),
                            });
                            self.set_ok("Mengirim kode login ke Telegram...");
                        }
                    });
                    if !self.phone_input.trim().is_empty() {
                        let preview = normalize_phone_number(&self.phone_input, &self.country_code);
                        ui.label(
                            egui::RichText::new(format!("Format terkirim: {preview}"))
                                .small()
                                .color(egui::Color32::from_rgb(42, 171, 238)),
                        );
                    }
                    ui.horizontal(|ui| {
                        ui.label("Login Code:   ");
                        ui.text_edit_singleline(&mut self.code_input);
                        if ui.button("Verify Code").clicked() && !self.code_input.trim().is_empty()
                        {
                            self.worker.send(WorkerCommand::SubmitCode {
                                code: self.code_input.trim().to_string(),
                            });
                            self.code_input.clear();
                        }
                    });
                    ui.horizontal(|ui| {
                        ui.label("2FA Password: ");
                        ui.add(egui::TextEdit::singleline(&mut self.twofa_input).password(true));
                        if ui.button("Submit 2FA").clicked() && !self.twofa_input.is_empty() {
                            self.worker.send(WorkerCommand::SubmitPassword {
                                password: self.twofa_input.clone(),
                            });
                            self.twofa_input.clear();
                        }
                    });
                });
            }

            // Bot Pool Accelerator section
            ui.add_space(8.0);
            ui.group(|ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    egui::RichText::new(format!(
                        "Bot Pool Accelerator ({} configured · {} active)",
                        self.config.bot_pool_tokens.len(),
                        self.active_bots_count
                    ))
                    .strong(),
                );
                ui.label(
                    egui::RichText::new(
                        "Tambahkan Bot Token dari @BotFather (jadikan admin di channel GramDrive) untuk paralelisasi transfer & kurangi FloodWait.",
                    )
                    .small()
                    .weak(),
                );
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.new_bot_token)
                            .password(true)
                            .hint_text("123456:ABC-DEF..."),
                    );
                    if ui.button("+ Add Bot").clicked() && !self.new_bot_token.trim().is_empty() {
                        self.config
                            .bot_pool_tokens
                            .push(self.new_bot_token.trim().to_string());
                        self.new_bot_token.clear();
                        match AppConfig::store_bot_pool_tokens(&self.config.bot_pool_tokens) {
                            Ok(()) => self.set_ok("Bot token saved securely to Windows Credential Manager."),
                            Err(e) => self.set_err(e.to_string()),
                        }
                    }
                    if !self.config.bot_pool_tokens.is_empty()
                        && ui.button("Connect Bot Pool").clicked()
                    {
                        let (api_id, api_hash) = self.current_credentials();
                        if let (Some(id), Some(hash)) = (api_id, api_hash) {
                            self.worker.send(WorkerCommand::ConnectBotPool {
                                api_id: id,
                                api_hash: hash,
                                tokens: self.config.bot_pool_tokens.clone(),
                            });
                            self.set_ok("Connecting Bot Pool workers in parallel...");
                        } else {
                            self.set_err("Save API ID & API Hash first.");
                        }
                    }
                });
                let mut remove_bot: Option<usize> = None;
                for (i, tok) in self.config.bot_pool_tokens.iter().enumerate() {
                    let masked = if tok.len() > 10 {
                        format!("{}...{}", &tok[..6], &tok[tok.len() - 4..])
                    } else {
                        "***".to_string()
                    };
                    ui.horizontal(|ui| {
                        ui.label(format!("Bot #{}: {masked}", i + 1));
                        if ui.small_button("Remove").clicked() {
                            remove_bot = Some(i);
                        }
                    });
                }
                if let Some(i) = remove_bot {
                    self.config.bot_pool_tokens.remove(i);
                    let _ = AppConfig::store_bot_pool_tokens(&self.config.bot_pool_tokens);
                }
            });
        });
    }

    fn render_settings_tab(&mut self, ui: &mut egui::Ui) {
        let s = i18n::tr(self.config.language);
        ui.heading(s.settings_title);
        ui.add_space(8.0);

        ui.group(|ui| {
            ui.set_min_width(ui.available_width());
            ui.label(egui::RichText::new("Client-Side Encryption (AES-256-CTR)").strong());
            ui.label(
                egui::RichText::new(
                    "Encrypts every file locally before upload. CTR mode allows instant video seeking without downloading the full file.",
                )
                .small()
                .weak(),
            );
            ui.add_space(6.0);

            let is_unlocked = self
                .unlocked_master_key
                .read()
                .ok()
                .and_then(|g| g.as_ref().map(|_| ()))
                .is_some();

            if self.config.wrapped_master_key.is_none() {
                ui.horizontal(|ui| {
                    ui.label("Master Password:");
                    ui.add(egui::TextEdit::singleline(&mut self.enc_password_input).password(true));
                });
                ui.horizontal(|ui| {
                    ui.label("Confirm Password:");
                    ui.add(egui::TextEdit::singleline(&mut self.enc_confirm_input).password(true));
                });
                if ui.button("Initialize AES-256 Master Key").clicked() {
                    if self.enc_password_input.len() < 8 {
                        self.set_err("Password must be at least 8 characters.");
                    } else if self.enc_password_input != self.enc_confirm_input {
                        self.set_err("Passwords do not match.");
                    } else {
                        let key = MasterKey::generate();
                        match WrappedMasterKey::wrap(&key, &self.enc_password_input) {
                            Ok(wrapped) => {
                                self.config.wrapped_master_key = Some(wrapped);
                                self.config.encryption_enabled = true;
                                self.worker.send(WorkerCommand::SetMasterKey {
                                    master_key: Some(key.clone()),
                                    encryption_enabled: true,
                                });
                                self.recovery_key_display = Some(export_recovery_key(&key));
                                if let Ok(mut guard) = self.unlocked_master_key.write() {
                                    *guard = Some(key);
                                }
                                self.enc_password_input.zeroize();
                                self.enc_confirm_input.zeroize();
                                self.save_config();
                                self.set_ok("AES-256-CTR encryption initialized & unlocked. Save your Recovery Key below!");
                            }
                            Err(e) => self.set_err(e.to_string()),
                        }
                    }
                }
            } else if !is_unlocked {
                ui.horizontal(|ui| {
                    ui.label("Unlock Password:");
                    ui.add(egui::TextEdit::singleline(&mut self.enc_password_input).password(true));
                    if ui.button("Unlock").clicked()
                        && let Some(wrapped) = &self.config.wrapped_master_key
                    {
                        match wrapped.unwrap(&self.enc_password_input) {
                            Ok(key) => {
                                self.worker.send(WorkerCommand::SetMasterKey {
                                    master_key: Some(key.clone()),
                                    encryption_enabled: self.config.encryption_enabled,
                                });
                                if let Ok(mut guard) = self.unlocked_master_key.write() {
                                    *guard = Some(key);
                                }
                                self.enc_password_input.clear();
                                self.set_ok("Master key unlocked (background auto-sync encrypted).");
                            }
                            Err(e) => self.set_err(e.to_string()),
                        }
                    }
                });
                ui.add_space(6.0);
                ui.collapsing("Forgot Password? Recover with Recovery Key", |ui| {
                    ui.horizontal(|ui| {
                        ui.label("Recovery Key:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.recovery_key_input)
                                .hint_text("T2D-XXXX-XXXX-...")
                                .desired_width(320.0),
                        );
                    });
                    ui.horizontal(|ui| {
                        ui.label("New Password:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.recovery_new_pass_input)
                                .password(true),
                        );
                    });
                    if ui.button("Recover & Set New Password").clicked() {
                        if self.recovery_new_pass_input.len() < 8 {
                            self.set_err("New password must be at least 8 characters.");
                        } else {
                            match rewrap_with_recovery_key(
                                &self.recovery_key_input,
                                &self.recovery_new_pass_input,
                            ) {
                                Ok((mk, wrapped)) => {
                                    self.config.wrapped_master_key = Some(wrapped);
                                    self.config.encryption_enabled = true;
                                    self.worker.send(WorkerCommand::SetMasterKey {
                                        master_key: Some(mk.clone()),
                                        encryption_enabled: true,
                                    });
                                    if let Ok(mut guard) = self.unlocked_master_key.write() {
                                        *guard = Some(mk);
                                    }
                                    self.recovery_key_input.zeroize();
                                    self.recovery_new_pass_input.zeroize();
                                    self.save_config();
                                    self.set_ok("Master Key recovered and re-encrypted with your new password!");
                                }
                                Err(e) => self.set_err(e.to_string()),
                            }
                        }
                    }
                });
            } else {
                ui.label(
                    egui::RichText::new("Encryption is active and unlocked.")
                        .color(egui::Color32::from_rgb(46, 204, 113)),
                );
                ui.horizontal(|ui| {
                    if ui.button("Lock Master Key").clicked() {
                        if let Ok(mut guard) = self.unlocked_master_key.write() {
                            *guard = None;
                        }
                        self.zeroize_sensitive_inputs();
                        self.worker.send(WorkerCommand::SetMasterKey {
                            master_key: None,
                            encryption_enabled: self.config.encryption_enabled,
                        });
                        self.set_ok("Master key zeroized and locked.");
                    }
                    if ui.button("Export Recovery Key").clicked()
                        && let Ok(guard) = self.unlocked_master_key.read()
                        && let Some(mk) = guard.as_ref()
                    {
                        self.recovery_key_display = Some(export_recovery_key(mk));
                    }
                });
                if let Some(code) = self.recovery_key_display.clone() {
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new(
                            "Simpan Recovery Key ini di tempat aman (offline). Jika lupa password, gunakan kode ini untuk memulihkan akses file terenkripsi:",
                        )
                        .small()
                        .color(egui::Color32::from_rgb(241, 196, 15)),
                    );
                    let mut readonly_code = code.clone();
                    ui.add(
                        egui::TextEdit::singleline(&mut readonly_code)
                            .desired_width(ui.available_width())
                            .font(egui::TextStyle::Monospace),
                    );
                    ui.horizontal(|ui| {
                        if ui.small_button("Copy Recovery Key").clicked() {
                            ui.ctx().copy_text(code.clone());
                            self.set_ok("Recovery Key copied to clipboard.");
                        }
                        if ui.small_button("Save as .txt").clicked()
                            && let Some(path) = rfd::FileDialog::new()
                                .set_file_name("GramDrive-Recovery-Key.txt")
                                .save_file()
                        {
                            let body = format!(
                                "GramDrive AES-256 Recovery Key\nKeep this file offline and secret.\n\n{code}\n"
                            );
                            match std::fs::write(&path, body) {
                                Ok(()) => self.set_ok("Recovery Key saved to text file."),
                                Err(e) => self.set_err(e.to_string()),
                            }
                        }
                        if ui.small_button("Hide").clicked() {
                            if let Some(ref mut rk) = self.recovery_key_display {
                                rk.zeroize();
                            }
                            self.recovery_key_display = None;
                        }
                    });
                }
            }
        });

        ui.add_space(10.0);
        ui.group(|ui| {
            ui.set_min_width(ui.available_width());
            ui.label(egui::RichText::new("Performance & Sync").strong());
            let mut changed = false;
            changed |= ui
                .add(
                    egui::Slider::new(&mut self.config.parallel_workers, 1..=8)
                        .text("Parallel 512 KB chunk workers"),
                )
                .changed();
            changed |= ui
                .add(
                    egui::Slider::new(&mut self.config.cache_limit_mb, 0..=10240)
                        .text("Local cache limit (MB, 0 = pure streaming)"),
                )
                .changed();
            changed |= ui
                .add(
                    egui::Slider::new(&mut self.config.sync_interval_mins, 5..=1440)
                        .text("Background sync interval (minutes)"),
                )
                .changed();
            changed |= ui
                .checkbox(
                    &mut self.config.smart_compression,
                    "Smart Zstd Compression (kompresi otomatis teks/SQL/JSON/dokumen sebelum enkripsi & upload)",
                )
                .changed();
            if changed {
                self.save_config();
                self.worker.send(WorkerCommand::ConfigureMaintenance {
                    channel_title: self.config.channel_title.clone(),
                    sync_interval_mins: self.config.sync_interval_mins,
                    cache_dir: self.data_dir.join("cache"),
                    cache_limit_mb: self.config.cache_limit_mb,
                });
            }
        });
    }
}

impl eframe::App for Tele2DriveApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let p = theme::apply_theme(ctx, self.config.dark_mode);

        if ctx.input(|i| i.viewport().close_requested()) {
            if self.allow_exit.load(Ordering::SeqCst) {
                self.mounter.unmount();
            } else {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            }
        }

        self.process_background_events(ctx);
        ctx.request_repaint_after(std::time::Duration::from_millis(250));

        // Handle OS Drag-and-Drop of files and entire folders onto the app window!
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if !dropped.is_empty() {
            let target = self.current_folder_id.clone();
            let mut total = 0usize;
            for f in dropped {
                if let Some(path) = f.path {
                    total += self.queue_upload_path(&target, &path);
                }
            }
            if total > 0 {
                self.set_ok(format!("Dropped & queued {total} file(s) for upload..."));
            }
        }

        let hovering_files = ctx.input(|i| !i.raw.hovered_files.is_empty());

        let subtitle = match self.mounter.state() {
            MountState::Mounted { drive_letter } => format!("v0.8.1 · Mounted {drive_letter}"),
            _ => "v0.8.1 · Unlimited Cloud Drive".to_string(),
        };
        theme::render_custom_titlebar(ctx, p, &subtitle, self.brand_icon.as_ref());

        self.render_sidebar(ctx, p);

        let main_frame = egui::Frame::new()
            .fill(p.bg)
            .inner_margin(egui::Margin::symmetric(18, 14));

        egui::CentralPanel::default()
            .frame(main_frame)
            .show(ctx, |ui| {
                if hovering_files {
                    theme::card_frame(p).show(ui, |ui| {
                        ui.set_width((ui.available_width() - 30.0).max(200.0));
                        ui.centered_and_justified(|ui| {
                            ui.label(
                                egui::RichText::new(
                                    "Drop files or folders here to upload to GramDrive",
                                )
                                .size(15.0)
                                .strong()
                                .color(p.primary_hover),
                            );
                        });
                    });
                    ui.add_space(8.0);
                }

                let mut dismiss = false;
                if let Some((ok, msg)) = &self.status_banner {
                    dismiss = theme::status_banner(ui, p, *ok, msg);
                    ui.add_space(10.0);
                }
                if dismiss {
                    self.status_banner = None;
                }

                if let Some(upd) = self.available_update.clone() {
                    theme::card_frame(p).show(ui, |ui| {
                        ui.set_width((ui.available_width() - 30.0).max(200.0));
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                egui::RichText::new(format!(
                                    "Update tersedia: v{}",
                                    upd.latest_version
                                ))
                                .strong()
                                .color(p.primary_hover),
                            );
                            if let (Some(url), Some(name)) =
                                (upd.installer_url.clone(), upd.installer_name.clone())
                                && theme::primary_button(
                                    ui,
                                    p,
                                    &format!("Download & Install v{}", upd.latest_version),
                                )
                                .clicked()
                            {
                                self.worker.send(WorkerCommand::DownloadAndInstallUpdate {
                                    installer_url: url,
                                    installer_name: name,
                                });
                                self.set_ok("Downloading latest GramDrive installer...");
                            }
                            ui.hyperlink_to("Release Notes", upd.html_url);
                        });
                    });
                    ui.add_space(8.0);
                }

                egui::ScrollArea::vertical()
                    .id_salt("main_content_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| match self.tab {
                        NavTab::Drive => self.render_drive_tab(ui, p),
                        NavTab::Explorer => self.render_explorer_tab(ui),
                        NavTab::Watch => self.render_watch_tab(ui, p),
                        NavTab::Transfers => self.render_transfers_tab(ui, p),
                        NavTab::Account => self.render_account_tab(ui),
                        NavTab::Settings => self.render_settings_tab(ui),
                    });
            });
    }
}

fn main() -> eframe::Result<()> {
    tracing_subscriber::fmt::init();

    // Handle Windows Explorer right-click "--upload <path>" handoff via race-free atomic drop files
    let args: Vec<String> = std::env::args().collect();
    if let Some(pos) = args.iter().position(|a| a == "--upload")
        && let Some(target_path) = args.get(pos + 1)
    {
        let data_dir = AppConfig::default_data_dir().unwrap_or_else(|_| PathBuf::from("."));
        let inbox_dir = data_dir.join("inbox");
        let _ = std::fs::create_dir_all(&inbox_dir);
        let id = Uuid::new_v4();
        let tmp_file = inbox_dir.join(format!("{id}.tmp"));
        let final_file = inbox_dir.join(format!("{id}.path"));
        if std::fs::write(&tmp_file, target_path).is_ok() {
            let _ = std::fs::rename(&tmp_file, &final_file);
        }
        // If another Tele2Drive-rs instance is already alive (heartbeat within 5s), exit immediately
        let hb_path = data_dir.join("instance.alive");
        if let Ok(raw) = std::fs::read_to_string(&hb_path)
            && let Ok(ts) = raw.trim().parse::<u64>()
        {
            let now_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            if now_secs.saturating_sub(ts) <= 5 {
                return Ok(());
            }
        }
    }

    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1100.0, 740.0])
        .with_min_inner_size([820.0, 560.0])
        .with_decorations(false)
        .with_title("GramDrive");

    if let Ok(icon) = eframe::icon_data::from_png_bytes(include_bytes!("../../../assets/icon.png"))
    {
        viewport = viewport.with_icon(icon);
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "GramDrive",
        options,
        Box::new(|cc| Ok(Box::new(Tele2DriveApp::new(cc)))),
    )
}
