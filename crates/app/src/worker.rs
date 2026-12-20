use std::path::PathBuf;
use std::sync::{Arc, Mutex, mpsc as std_mpsc};

use sha2::{Digest, Sha256};
use tele2drive_core::crypto::MasterKey;
use tele2drive_core::telegram::TelegramClient;
use tele2drive_core::{
    AuthState, DialogSummary, IndexStore, MergeReport, QrLoginStatus, TelegramCredentials,
    TransferDirection, TransferQueue, TransferStatus, UpdateInfo, check_github_update,
    clean_orphan_cache, compress_file_zstd, decompress_file_zstd, download_installer_update,
    enforce_cache_limit, generate_thumbnail, is_thumbnail_image, normalize_phone_number,
    should_compress, thumbnail_path,
};
use tokio::sync::mpsc;

pub enum WorkerCommand {
    Connect {
        api_id: i32,
        api_hash: String,
    },
    StartQrLogin {
        api_id: i32,
        api_hash: String,
    },
    CancelQrLogin,
    RequestCode {
        api_id: Option<i32>,
        api_hash: Option<String>,
        country_code: String,
        phone: String,
    },
    SubmitCode {
        code: String,
    },
    SubmitPassword {
        password: String,
    },
    UploadFile {
        folder_id: String,
        local_path: PathBuf,
        override_name: Option<String>,
        channel_title: String,
        master_key: Option<MasterKey>,
        smart_compression: bool,
        parallel_workers: usize,
        cache_dir: PathBuf,
    },
    PinFileOffline {
        file_id: String,
        cache_dir: PathBuf,
        channel_title: String,
        master_key: Option<MasterKey>,
    },
    SetMasterKey {
        master_key: Option<MasterKey>,
        encryption_enabled: bool,
    },
    DownloadFile {
        file_id: String,
        file_name: String,
        file_size: u64,
        nonce_hex: Option<String>,
        dest_path: PathBuf,
        channel_title: String,
        master_key: Option<MasterKey>,
    },
    DownloadForVfs {
        file_id: String,
        dest_path: PathBuf,
        channel_title: String,
        master_key: Option<MasterKey>,
        reply: std_mpsc::Sender<tele2drive_core::Result<()>>,
    },
    ReadRangeForVfs {
        file_id: String,
        offset: u64,
        len: usize,
        channel_title: String,
        master_key: Option<MasterKey>,
        reply: std_mpsc::Sender<tele2drive_core::Result<Vec<u8>>>,
    },
    ImportSavedMessages {
        max_messages: usize,
    },
    ListDialogs,
    ImportDialog {
        dialog_id: i64,
        dialog_title: String,
        max_messages: usize,
    },
    ConnectBotPool {
        api_id: i32,
        api_hash: String,
        tokens: Vec<String>,
    },
    CheckUpdate {
        repo: String,
        current_version: String,
    },
    DownloadAndInstallUpdate {
        installer_url: String,
        installer_name: String,
    },
    CleanOrphanCache {
        cache_dir: PathBuf,
    },
    VerifyCloudIntegrity {
        channel_title: String,
    },
    ConfigureMaintenance {
        channel_title: String,
        sync_interval_mins: u32,
        cache_dir: PathBuf,
        cache_limit_mb: u64,
    },
    CleanCacheNow {
        cache_dir: PathBuf,
        cache_limit_mb: u64,
    },
    LoadPreview {
        file_id: String,
        file_name: String,
        cache_path: PathBuf,
        channel_title: String,
        master_key: Option<MasterKey>,
    },
    SwitchSession {
        session_path: PathBuf,
        db_path: PathBuf,
        api_id: Option<i32>,
        api_hash: Option<String>,
    },
    SignOut,
    PushSync {
        channel_title: String,
        master_key: Option<MasterKey>,
    },
    PullSync {
        channel_title: String,
        master_key: Option<MasterKey>,
    },
}

pub enum WorkerEvent {
    AuthUpdated(AuthState),
    QrCodeUpdated(Option<String>),
    DialogsLoaded(Vec<DialogSummary>),
    BotPoolConnected(usize),
    UpdateAvailable(UpdateInfo),
    PreviewReady {
        file_name: String,
        path: PathBuf,
    },
    StatusOk(String),
    StatusErr(String),
    SyncMerged(MergeReport),
    CloudIntegrityChecked {
        checked: usize,
        missing: Vec<(String, String)>,
    },
}

pub struct BackgroundWorker {
    cmd_tx: mpsc::UnboundedSender<WorkerCommand>,
    evt_rx: std_mpsc::Receiver<WorkerEvent>,
}

impl BackgroundWorker {
    pub fn spawn(
        mut session_path: PathBuf,
        store: Arc<Mutex<IndexStore>>,
        transfers: TransferQueue,
    ) -> Self {
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<WorkerCommand>();
        let (evt_tx, evt_rx) = std_mpsc::channel::<WorkerEvent>();

        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");

            rt.block_on(async move {
                let mut client: Option<TelegramClient> = None;
                let mut saved_bot_pool = Vec::new();
                let mut active_master_key: Option<MasterKey> = None;
                let mut encryption_enabled_flag = false;
                let mut qr_polling = false;
                let mut qr_tick = tokio::time::interval(std::time::Duration::from_secs(2));
                qr_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

                let mut maint_channel = "GramDrive".to_string();
                let mut maint_cache_dir: Option<PathBuf> = None;
                let mut maint_cache_limit_mb: u64 = 1024;
                let mut sync_tick = tokio::time::interval(std::time::Duration::from_secs(15 * 60));
                sync_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                // Consume initial immediate tick so auto-sync runs after the interval
                sync_tick.tick().await;

                loop {
                    tokio::select! {
                        _ = sync_tick.tick() => {
                            if let Some(dir) = &maint_cache_dir {
                                let pinned = store
                                    .lock()
                                    .ok()
                                    .and_then(|s| s.list_pinned_file_ids().ok())
                                    .unwrap_or_default();
                                let _ = enforce_cache_limit(dir, maint_cache_limit_mb, &pinned);
                            }
                            if let Some(c) = client.as_mut()
                                && matches!(c.auth_state().await, Ok(AuthState::Connected { .. }))
                            {
                                // Never push unencrypted snapshots if user enabled AES-256 and hasn't unlocked yet
                                if !encryption_enabled_flag || active_master_key.is_some() {
                                    if let Ok(Some(remote)) =
                                        c.pull_sync_snapshot(&maint_channel, active_master_key.as_ref()).await
                                        && let Ok(s) = store.lock()
                                    {
                                        let _ = s.merge_snapshot(&remote);
                                    }
                                    let snap = store.lock().ok().and_then(|s| s.export_snapshot().ok());
                                    if let Some(snap) = snap {
                                        let _ = c
                                            .push_sync_snapshot(&maint_channel, &snap, active_master_key.as_ref())
                                            .await;
                                    }
                                }
                            }
                        }
                        _ = qr_tick.tick(), if qr_polling => {
                            if let Some(c) = client.as_mut() {
                                match c.poll_qr_login().await {
                                    Ok(QrLoginStatus::Pending { qr_url, .. }) => {
                                        let _ = evt_tx.send(WorkerEvent::QrCodeUpdated(Some(qr_url)));
                                    }
                                    Ok(QrLoginStatus::Authorized(state)) => {
                                        qr_polling = false;
                                        let _ = evt_tx.send(WorkerEvent::QrCodeUpdated(None));
                                        let _ = evt_tx.send(WorkerEvent::AuthUpdated(state));
                                        let _ = evt_tx.send(WorkerEvent::StatusOk(
                                            "QR scanned — signed in to Telegram!".into(),
                                        ));
                                    }
                                    Ok(QrLoginStatus::PasswordRequired { hint }) => {
                                        qr_polling = false;
                                        let _ = evt_tx.send(WorkerEvent::QrCodeUpdated(None));
                                        let msg = match &hint {
                                            Some(h) if !h.is_empty() => format!(
                                                "QR berhasil di-scan! Masukkan Password 2FA (hint: {h}) lalu klik Submit 2FA."
                                            ),
                                            _ => "QR berhasil di-scan! Masukkan Password 2FA di kolom 2FA Password lalu klik Submit 2FA.".to_string(),
                                        };
                                        let _ = evt_tx.send(WorkerEvent::AuthUpdated(
                                            AuthState::AwaitingPassword { hint },
                                        ));
                                        let _ = evt_tx.send(WorkerEvent::StatusOk(msg));
                                    }
                                    Err(e) => {
                                        qr_polling = false;
                                        let _ = evt_tx.send(WorkerEvent::QrCodeUpdated(None));
                                        let _ = evt_tx.send(WorkerEvent::StatusErr(e.to_string()));
                                    }
                                }
                            } else {
                                qr_polling = false;
                            }
                        }
                        maybe_cmd = cmd_rx.recv() => {
                            let Some(cmd) = maybe_cmd else { break; };
                            match cmd {
                        WorkerCommand::Connect { api_id, api_hash } => {
                            let creds = TelegramCredentials { api_id, api_hash };
                            match TelegramClient::connect(&session_path, creds).await {
                                Ok(mut c) => match c.auth_state().await {
                                    Ok(state) => {
                                        let connected = matches!(state, AuthState::Connected { .. });
                                        if !saved_bot_pool.is_empty() {
                                            c.set_bot_pool(saved_bot_pool.clone());
                                        }
                                        client = Some(c);
                                        let _ = evt_tx.send(WorkerEvent::AuthUpdated(state));
                                        if connected {
                                            let _ = evt_tx.send(WorkerEvent::StatusOk(
                                                "Connected to Telegram MTProto.".into(),
                                            ));
                                        } else {
                                            let _ = evt_tx.send(WorkerEvent::StatusOk(
                                                "Connected. Scan QR Code atau masukkan nomor HP.".into(),
                                            ));
                                        }
                                    }
                                    Err(e) => {
                                        let _ = evt_tx.send(WorkerEvent::StatusErr(e.to_string()));
                                    }
                                },
                                Err(e) => {
                                    let _ = evt_tx.send(WorkerEvent::StatusErr(e.to_string()));
                                }
                            }
                        }

                        WorkerCommand::StartQrLogin { api_id, api_hash } => {
                            if client.is_none() {
                                let creds = TelegramCredentials { api_id, api_hash };
                                match TelegramClient::connect(&session_path, creds).await {
                                    Ok(c) => client = Some(c),
                                    Err(e) => {
                                        let _ = evt_tx.send(WorkerEvent::StatusErr(e.to_string()));
                                        continue;
                                    }
                                }
                            }
                            if let Some(c) = client.as_mut() {
                                match c.poll_qr_login().await {
                                    Ok(QrLoginStatus::Pending { qr_url, .. }) => {
                                        qr_polling = true;
                                        let _ = evt_tx.send(WorkerEvent::QrCodeUpdated(Some(qr_url)));
                                        let _ = evt_tx.send(WorkerEvent::StatusOk(
                                            "Scan QR Code di HP: Telegram -> Settings -> Devices -> Link Desktop Device.".into(),
                                        ));
                                    }
                                    Ok(QrLoginStatus::Authorized(state)) => {
                                        qr_polling = false;
                                        let _ = evt_tx.send(WorkerEvent::QrCodeUpdated(None));
                                        let _ = evt_tx.send(WorkerEvent::AuthUpdated(state));
                                        let _ = evt_tx.send(WorkerEvent::StatusOk(
                                            "Already signed in to Telegram!".into(),
                                        ));
                                    }
                                    Ok(QrLoginStatus::PasswordRequired { hint }) => {
                                        qr_polling = false;
                                        let _ = evt_tx.send(WorkerEvent::AuthUpdated(
                                            AuthState::AwaitingPassword { hint },
                                        ));
                                        let _ = evt_tx.send(WorkerEvent::StatusOk(
                                            "QR berhasil di-scan! Masukkan Password 2FA lalu klik Submit 2FA.".into(),
                                        ));
                                    }
                                    Err(e) => {
                                        qr_polling = false;
                                        let _ = evt_tx.send(WorkerEvent::StatusErr(e.to_string()));
                                    }
                                }
                            }
                        }

                        WorkerCommand::CancelQrLogin => {
                            qr_polling = false;
                            let _ = evt_tx.send(WorkerEvent::QrCodeUpdated(None));
                        }

                        WorkerCommand::RequestCode { api_id, api_hash, country_code, phone } => {
                            qr_polling = false;
                            let _ = evt_tx.send(WorkerEvent::QrCodeUpdated(None));
                            if client.is_none() {
                                if let (Some(id), Some(hash)) = (api_id, api_hash) {
                                    match TelegramClient::connect(&session_path, TelegramCredentials { api_id: id, api_hash: hash }).await {
                                        Ok(c) => client = Some(c),
                                        Err(e) => {
                                            let _ = evt_tx.send(WorkerEvent::StatusErr(e.to_string()));
                                            continue;
                                        }
                                    }
                                } else {
                                    let _ = evt_tx.send(WorkerEvent::StatusErr(
                                        "Simpan API ID & API Hash dulu.".into(),
                                    ));
                                    continue;
                                }
                            }
                            let normalized = normalize_phone_number(&phone, &country_code);
                            if let Some(c) = client.as_mut() {
                                match c.request_login_code(&normalized).await {
                                    Ok(state) => {
                                        let _ = evt_tx.send(WorkerEvent::AuthUpdated(state));
                                        let _ = evt_tx.send(WorkerEvent::StatusOk(format!(
                                            "Kode login terkirim ke Telegram untuk {normalized}."
                                        )));
                                    }
                                    Err(e) => {
                                        let _ = evt_tx.send(WorkerEvent::StatusErr(e.to_string()));
                                    }
                                }
                            }
                        }

                        WorkerCommand::SubmitCode { code } => {
                            if let Some(c) = client.as_mut() {
                                match c.submit_login_code(&code).await {
                                    Ok(state) => {
                                        let msg = match &state {
                                            AuthState::AwaitingPassword { .. } => {
                                                "2FA password required."
                                            }
                                            AuthState::Connected { .. } => "Signed in to Telegram!",
                                            _ => "Code submitted.",
                                        };
                                        let _ = evt_tx.send(WorkerEvent::AuthUpdated(state));
                                        let _ = evt_tx.send(WorkerEvent::StatusOk(msg.into()));
                                    }
                                    Err(e) => {
                                        let _ = evt_tx.send(WorkerEvent::StatusErr(e.to_string()));
                                    }
                                }
                            }
                        }

                        WorkerCommand::SubmitPassword { password } => {
                            if let Some(c) = client.as_mut() {
                                match c.submit_password(&password).await {
                                    Ok(state) => {
                                        let _ = evt_tx.send(WorkerEvent::AuthUpdated(state));
                                        let _ = evt_tx.send(WorkerEvent::StatusOk(
                                            "2FA verified — signed in!".into(),
                                        ));
                                    }
                                    Err(e) => {
                                        let _ = evt_tx.send(WorkerEvent::StatusErr(e.to_string()));
                                    }
                                }
                            }
                        }

                        WorkerCommand::SetMasterKey {
                            master_key,
                            encryption_enabled,
                        } => {
                            active_master_key = master_key;
                            encryption_enabled_flag = encryption_enabled;
                        }

                        WorkerCommand::UploadFile {
                            folder_id,
                            local_path,
                            override_name,
                            channel_title,
                            master_key,
                            smart_compression,
                            parallel_workers,
                            cache_dir,
                        } => {
                            let Some(c) = client.as_mut() else {
                                let _ = evt_tx.send(WorkerEvent::StatusErr(
                                    "Connect and sign in to Telegram before uploading.".into(),
                                ));
                                continue;
                            };

                            let file_name = override_name.unwrap_or_else(|| {
                                local_path
                                    .file_name()
                                    .map(|n| n.to_string_lossy().to_string())
                                    .unwrap_or_else(|| "unnamed.bin".to_string())
                            });

                            let file_size = tokio::fs::metadata(&local_path)
                                .await
                                .map(|m| m.len())
                                .unwrap_or(0);

                            // Check SHA-256 deduplication for files <= 64 MB before uploading
                            let dedup_hit = if file_size <= 64 * 1024 * 1024 {
                                if let Ok(bytes) = tokio::fs::read(&local_path).await {
                                    let sha = hex::encode(Sha256::digest(&bytes));
                                    store.lock().ok().and_then(|s| {
                                        let existing = s.find_by_sha256(&sha).ok().flatten()?;
                                        let parts = s.get_file_parts(&existing.id).ok()?;
                                        Some((sha, existing, parts))
                                    })
                                } else {
                                    None
                                }
                            } else {
                                None
                            };

                            if let Some((sha, existing, parts)) = dedup_hit {
                                let tuples: Vec<(u32, u64, u64, i64, i32)> = parts
                                    .iter()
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
                                let res = store.lock().ok().map(|s| {
                                    let rec = s.upsert_file(
                                        &folder_id,
                                        &file_name,
                                        existing.size,
                                        Some(&sha),
                                        existing.mime_type.as_deref(),
                                        existing.encrypted,
                                        existing.encryption_nonce_hex.as_deref(),
                                        &tuples,
                                    )?;
                                    if existing.compressed {
                                        let _ = s.set_file_compressed(&rec.id, true);
                                    }
                                    Ok::<_, tele2drive_core::CoreError>(rec)
                                });
                                match res {
                                    Some(Ok(rec)) => {
                                        if is_thumbnail_image(&file_name) {
                                            let _ = generate_thumbnail(&local_path, &cache_dir, &rec.id);
                                        }
                                        let _ = evt_tx.send(WorkerEvent::StatusOk(format!(
                                            "Deduplicated '{file_name}' instantly (0 bytes uploaded)."
                                        )));
                                    }
                                    Some(Err(e)) => {
                                        let _ = evt_tx.send(WorkerEvent::StatusErr(e.to_string()));
                                    }
                                    None => {}
                                }
                                continue;
                            }

                            // Optional Smart Zstd Compression before encryption & upload
                            let mut temp_zst_path: Option<PathBuf> = None;
                            let mut is_compressed = false;
                            let upload_source_path = if smart_compression
                                && should_compress(&file_name, file_size)
                            {
                                let zst_tmp = cache_dir
                                    .join("tmp")
                                    .join(format!("{}.zst", uuid::Uuid::new_v4()));
                                let src_clone = local_path.clone();
                                let dst_clone = zst_tmp.clone();
                                if let Ok(Ok(zst_size)) = tokio::task::spawn_blocking(move || {
                                    compress_file_zstd(&src_clone, &dst_clone)
                                })
                                .await
                                    && zst_size < file_size
                                {
                                    is_compressed = true;
                                    temp_zst_path = Some(zst_tmp.clone());
                                    zst_tmp
                                } else {
                                    let _ = tokio::fs::remove_file(&zst_tmp).await;
                                    local_path.clone()
                                }
                            } else {
                                local_path.clone()
                            };

                            let upload_size = tokio::fs::metadata(&upload_source_path)
                                .await
                                .map(|m| m.len())
                                .unwrap_or(file_size);
                            let file_mtime = tokio::fs::metadata(&local_path)
                                .await
                                .ok()
                                .and_then(|m| m.modified().ok())
                                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                                .map(|d| d.as_secs() as i64)
                                .unwrap_or(0);

                            let cp_key_path = local_path.to_string_lossy().to_string();
                            let existing_cps = store
                                .lock()
                                .ok()
                                .and_then(|s| {
                                    s.load_upload_checkpoints(
                                        &cp_key_path,
                                        &folder_id,
                                        upload_size,
                                        file_mtime,
                                    )
                                    .ok()
                                })
                                .unwrap_or_default();

                            let task_id = transfers.enqueue(
                                &file_name,
                                &file_name,
                                TransferDirection::Upload,
                                upload_size,
                            );

                            let cp_store = store.clone();
                            let cp_path_cb = cp_key_path.clone();
                            let cp_folder_cb = folder_id.clone();

                            match c
                                .upload_local_file_resumable(
                                    &channel_title,
                                    &upload_source_path,
                                    &file_name,
                                    master_key.as_ref(),
                                    &transfers,
                                    &task_id,
                                    &existing_cps,
                                    move |cp| {
                                        if let Ok(s) = cp_store.lock() {
                                            let _ = s.save_upload_checkpoint(
                                                &cp_path_cb,
                                                &cp_folder_cb,
                                                upload_size,
                                                file_mtime,
                                                cp.part_index,
                                                cp.offset,
                                                cp.size,
                                                cp.telegram_channel_id,
                                                cp.telegram_message_id,
                                            );
                                        }
                                    },
                                    parallel_workers,
                                )
                                .await
                            {
                                Ok(uploaded) => {
                                    // Always record the original plaintext file's SHA-256 so deduplication
                                    // works consistently even when Smart Zstd Compression is enabled!
                                    let final_sha256 = if is_compressed {
                                        let orig = local_path.clone();
                                        tokio::task::spawn_blocking(move || -> Option<String> {
                                            let mut f = std::fs::File::open(&orig).ok()?;
                                            let mut h = Sha256::new();
                                            let mut buf = vec![0u8; 256 * 1024];
                                            loop {
                                                let n = std::io::Read::read(&mut f, &mut buf).ok()?;
                                                if n == 0 {
                                                    break;
                                                }
                                                h.update(&buf[..n]);
                                            }
                                            Some(hex::encode(h.finalize()))
                                        })
                                        .await
                                        .ok()
                                        .flatten()
                                        .unwrap_or_else(|| uploaded.sha256.clone())
                                    } else {
                                        uploaded.sha256.clone()
                                    };

                                    let db_res = store.lock().ok().map(|s| {
                                        let rec = s.upsert_file(
                                            &folder_id,
                                            &file_name,
                                            file_size,
                                            Some(&final_sha256),
                                            None,
                                            uploaded.encrypted,
                                            uploaded.encryption_nonce_hex.as_deref(),
                                            &uploaded.parts,
                                        )?;
                                        if is_compressed {
                                            let _ = s.set_file_compressed(&rec.id, true);
                                        }
                                        let _ = s.clear_upload_checkpoints(&cp_key_path, &folder_id);
                                        Ok::<_, tele2drive_core::CoreError>(rec)
                                    });
                                    match db_res {
                                        Some(Ok(rec)) => {
                                            if is_thumbnail_image(&file_name) {
                                                let src_t = local_path.clone();
                                                let cdir_t = cache_dir.clone();
                                                let fid_t = rec.id.clone();
                                                let _ = tokio::task::spawn_blocking(move || {
                                                    let _ = generate_thumbnail(&src_t, &cdir_t, &fid_t);
                                                })
                                                .await;
                                            }
                                            let note = if is_compressed {
                                                format!(
                                                    "Uploaded '{file_name}' (Zstd compressed: {} KB -> {} KB).",
                                                    file_size / 1024,
                                                    upload_size / 1024
                                                )
                                            } else {
                                                format!("Uploaded '{file_name}' to Telegram.")
                                            };
                                            let _ = evt_tx.send(WorkerEvent::StatusOk(note));
                                        }
                                        Some(Err(e)) => {
                                            let _ =
                                                evt_tx.send(WorkerEvent::StatusErr(e.to_string()));
                                        }
                                        None => {}
                                    }
                                }
                                Err(e) => {
                                    transfers.set_status(
                                        &task_id,
                                        TransferStatus::Failed(e.to_string()),
                                    );
                                    let _ = evt_tx.send(WorkerEvent::StatusErr(e.to_string()));
                                }
                            }

                            if let Some(tmp) = temp_zst_path {
                                let _ = tokio::fs::remove_file(tmp).await;
                            }
                        }

                        WorkerCommand::PinFileOffline {
                            file_id,
                            cache_dir,
                            channel_title,
                            master_key,
                        } => {
                            let dest_path = cache_dir.join(format!("{file_id}.bin"));
                            if dest_path.exists() {
                                let _ = evt_tx.send(WorkerEvent::StatusOk(
                                    "File sudah tersedia di cache offline & di-pin.".into(),
                                ));
                                continue;
                            }
                            let Some(c) = client.as_mut() else {
                                let _ = evt_tx.send(WorkerEvent::StatusErr(
                                    "Connect ke Telegram untuk mengunduh file offline.".into(),
                                ));
                                continue;
                            };
                            let file_info = store.lock().ok().and_then(|s| {
                                let rec = s.get_file(&file_id).ok()?;
                                let parts = s.get_file_parts(&file_id).ok()?;
                                Some((rec, parts))
                            });
                            let Some((rec, parts)) = file_info else { continue; };
                            let task_id = transfers.enqueue(
                                &rec.name,
                                &rec.name,
                                TransferDirection::Download,
                                rec.size,
                            );
                            let dl_tmp = dest_path.with_extension("dl.tmp");
                            let dec_tmp = dest_path.with_extension("dec.tmp");
                            match c
                                .download_to_local_file(
                                    &channel_title,
                                    &parts,
                                    &dl_tmp,
                                    master_key.as_ref(),
                                    rec.encryption_nonce_hex.as_deref(),
                                    &transfers,
                                    &task_id,
                                )
                                .await
                            {
                                Ok(_) => {
                                    let finalize_ok = if rec.compressed {
                                        let src = dl_tmp.clone();
                                        let dst = dec_tmp.clone();
                                        let ok = matches!(
                                            tokio::task::spawn_blocking(move || {
                                                decompress_file_zstd(&src, &dst)
                                            })
                                            .await,
                                            Ok(Ok(_))
                                        );
                                        let _ = tokio::fs::remove_file(&dl_tmp).await;
                                        if ok {
                                            tokio::fs::rename(&dec_tmp, &dest_path).await.is_ok()
                                        } else {
                                            let _ = tokio::fs::remove_file(&dec_tmp).await;
                                            false
                                        }
                                    } else {
                                        tokio::fs::rename(&dl_tmp, &dest_path).await.is_ok()
                                    };
                                    if !finalize_ok {
                                        let _ = tokio::fs::remove_file(&dl_tmp).await;
                                        let _ = tokio::fs::remove_file(&dec_tmp).await;
                                        let _ = evt_tx.send(WorkerEvent::StatusErr(
                                            "Failed to finalize offline cache file.".into(),
                                        ));
                                        continue;
                                    }
                                    if is_thumbnail_image(&rec.name)
                                        && !thumbnail_path(&cache_dir, &file_id).exists()
                                    {
                                        let _ = generate_thumbnail(&dest_path, &cache_dir, &file_id);
                                    }
                                    let _ = evt_tx.send(WorkerEvent::StatusOk(format!(
                                        "'{}' berhasil di-pin & siap diakses offline!",
                                        rec.name
                                    )));
                                }
                                Err(e) => {
                                    let _ = tokio::fs::remove_file(&dl_tmp).await;
                                    transfers.set_status(
                                        &task_id,
                                        TransferStatus::Failed(e.to_string()),
                                    );
                                    let _ = evt_tx.send(WorkerEvent::StatusErr(e.to_string()));
                                }
                            }
                        }

                        WorkerCommand::DownloadFile {
                            file_id,
                            file_name,
                            file_size,
                            nonce_hex,
                            dest_path,
                            channel_title,
                            master_key,
                        } => {
                            let Some(c) = client.as_mut() else {
                                let _ = evt_tx.send(WorkerEvent::StatusErr(
                                    "Connect and sign in to Telegram before downloading.".into(),
                                ));
                                continue;
                            };

                            let file_info = match store.lock().ok().map(|s| {
                                let rec = s.get_file(&file_id)?;
                                let parts = s.get_file_parts(&file_id)?;
                                Ok::<_, tele2drive_core::CoreError>((rec, parts))
                            }) {
                                Some(Ok(v)) => v,
                                Some(Err(e)) => {
                                    let _ = evt_tx.send(WorkerEvent::StatusErr(e.to_string()));
                                    continue;
                                }
                                None => continue,
                            };
                            let (rec, parts) = file_info;

                            let task_id = transfers.enqueue(
                                &file_name,
                                &file_name,
                                TransferDirection::Download,
                                file_size,
                            );

                            let dl_target = if rec.compressed {
                                dest_path.with_extension("zst.tmp")
                            } else {
                                dest_path.clone()
                            };

                            match c
                                .download_to_local_file(
                                    &channel_title,
                                    &parts,
                                    &dl_target,
                                    master_key.as_ref(),
                                    nonce_hex.as_deref(),
                                    &transfers,
                                    &task_id,
                                )
                                .await
                            {
                                Ok(mut bytes) => {
                                    if rec.compressed {
                                        let src = dl_target.clone();
                                        let dst = dest_path.clone();
                                        match tokio::task::spawn_blocking(move || {
                                            decompress_file_zstd(&src, &dst)
                                        })
                                        .await
                                        {
                                            Ok(Ok(dec_bytes)) => bytes = dec_bytes,
                                            Ok(Err(e)) => {
                                                let _ = evt_tx.send(WorkerEvent::StatusErr(
                                                    format!("Zstd decompress failed: {e}"),
                                                ));
                                                let _ = tokio::fs::remove_file(&dl_target).await;
                                                continue;
                                            }
                                            Err(e) => {
                                                let _ = evt_tx.send(WorkerEvent::StatusErr(
                                                    format!("Zstd task failed: {e}"),
                                                ));
                                                let _ = tokio::fs::remove_file(&dl_target).await;
                                                continue;
                                            }
                                        }
                                        let _ = tokio::fs::remove_file(&dl_target).await;
                                    }
                                    let _ = evt_tx.send(WorkerEvent::StatusOk(format!(
                                        "Downloaded '{file_name}' ({bytes} bytes)."
                                    )));
                                }
                                Err(e) => {
                                    transfers.set_status(
                                        &task_id,
                                        TransferStatus::Failed(e.to_string()),
                                    );
                                    let _ = evt_tx.send(WorkerEvent::StatusErr(e.to_string()));
                                }
                            }
                        }

                        WorkerCommand::DownloadForVfs {
                            file_id,
                            dest_path,
                            channel_title,
                            master_key,
                            reply,
                        } => {
                            let Some(c) = client.as_mut() else {
                                let _ = reply.send(Err(tele2drive_core::CoreError::Telegram(
                                    "Telegram not connected".into(),
                                )));
                                continue;
                            };
                            let file_info = store.lock().ok().and_then(|s| {
                                let rec = s.get_file(&file_id).ok()?;
                                let parts = s.get_file_parts(&file_id).ok()?;
                                Some((rec, parts))
                            });
                            let Some((rec, parts)) = file_info else {
                                let _ = reply.send(Err(tele2drive_core::CoreError::NotFound(
                                    file_id,
                                )));
                                continue;
                            };
                            if parts.is_empty() {
                                let _ = reply.send(Err(tele2drive_core::CoreError::NotFound(
                                    "File has no Telegram parts yet".into(),
                                )));
                                continue;
                            }
                            let task_id = transfers.enqueue(
                                &rec.name,
                                &rec.name,
                                TransferDirection::Download,
                                rec.size,
                            );
                            let dl_tmp = dest_path.with_extension("dl.tmp");
                            let dec_tmp = dest_path.with_extension("dec.tmp");
                            let mut res = c
                                .download_to_local_file(
                                    &channel_title,
                                    &parts,
                                    &dl_tmp,
                                    master_key.as_ref(),
                                    rec.encryption_nonce_hex.as_deref(),
                                    &transfers,
                                    &task_id,
                                )
                                .await
                                .map(|_| ());
                            if res.is_ok() {
                                if rec.compressed {
                                    let src = dl_tmp.clone();
                                    let dst = dec_tmp.clone();
                                    res = match tokio::task::spawn_blocking(move || {
                                        decompress_file_zstd(&src, &dst)
                                    })
                                    .await
                                    {
                                        Ok(Ok(_)) => tokio::fs::rename(&dec_tmp, &dest_path)
                                            .await
                                            .map_err(tele2drive_core::CoreError::Io),
                                        Ok(Err(e)) => Err(e),
                                        Err(e) => {
                                            Err(tele2drive_core::CoreError::Config(e.to_string()))
                                        }
                                    };
                                    let _ = tokio::fs::remove_file(&dl_tmp).await;
                                    let _ = tokio::fs::remove_file(&dec_tmp).await;
                                } else {
                                    res = tokio::fs::rename(&dl_tmp, &dest_path)
                                        .await
                                        .map_err(tele2drive_core::CoreError::Io);
                                }
                            } else {
                                let _ = tokio::fs::remove_file(&dl_tmp).await;
                            }
                            if res.is_ok()
                                && is_thumbnail_image(&rec.name)
                                && let Some(cdir) = dest_path.parent()
                                && !thumbnail_path(cdir, &file_id).exists()
                            {
                                let _ = generate_thumbnail(&dest_path, cdir, &file_id);
                            }
                            if let Err(ref e) = res {
                                transfers.set_status(&task_id, TransferStatus::Failed(e.to_string()));
                            }
                            let _ = reply.send(res);
                        }

                        WorkerCommand::ReadRangeForVfs {
                            file_id,
                            offset,
                            len,
                            channel_title,
                            master_key,
                            reply,
                        } => {
                            let Some(c) = client.as_mut() else {
                                let _ = reply.send(Err(tele2drive_core::CoreError::Telegram(
                                    "Telegram not connected".into(),
                                )));
                                continue;
                            };
                            let file_info = store.lock().ok().and_then(|s| {
                                let rec = s.get_file(&file_id).ok()?;
                                let parts = s.get_file_parts(&file_id).ok()?;
                                Some((rec, parts))
                            });
                            let Some((rec, parts)) = file_info else {
                                let _ = reply.send(Err(tele2drive_core::CoreError::NotFound(
                                    file_id,
                                )));
                                continue;
                            };
                            let res = c
                                .download_range(
                                    &channel_title,
                                    &parts,
                                    offset,
                                    len,
                                    master_key.as_ref(),
                                    rec.encryption_nonce_hex.as_deref(),
                                )
                                .await;
                            let _ = reply.send(res);
                        }

                        WorkerCommand::ListDialogs => {
                            let Some(c) = client.as_mut() else {
                                let _ = evt_tx.send(WorkerEvent::StatusErr(
                                    "Connect and sign in to Telegram first.".into(),
                                ));
                                continue;
                            };
                            match c.list_dialogs(60).await {
                                Ok(dialogs) => {
                                    let _ = evt_tx.send(WorkerEvent::DialogsLoaded(dialogs));
                                }
                                Err(e) => {
                                    let _ = evt_tx.send(WorkerEvent::StatusErr(e.to_string()));
                                }
                            }
                        }

                        WorkerCommand::ImportDialog {
                            dialog_id,
                            dialog_title,
                            max_messages,
                        } => {
                            let Some(c) = client.as_mut() else {
                                let _ = evt_tx.send(WorkerEvent::StatusErr(
                                    "Connect and sign in to Telegram first.".into(),
                                ));
                                continue;
                            };
                            match c.import_from_dialog(dialog_id, max_messages).await {
                                Ok(items) => {
                                    let mut count = 0usize;
                                    if let Ok(s) = store.lock() {
                                        let root_name = format!("Import - {dialog_title}");
                                        let import_root_id = match s
                                            .find_child_folder(IndexStore::ROOT_FOLDER_ID, &root_name)
                                            .ok()
                                            .flatten()
                                        {
                                            Some(f) => f.id,
                                            None => s
                                                .create_folder(
                                                    IndexStore::ROOT_FOLDER_ID,
                                                    &root_name,
                                                    Some(dialog_id),
                                                )
                                                .map(|f| f.id)
                                                .unwrap_or_else(|_| {
                                                    IndexStore::ROOT_FOLDER_ID.to_string()
                                                }),
                                        };
                                        for item in items {
                                            let cat_id = match s
                                                .find_child_folder(&import_root_id, &item.category)
                                                .ok()
                                                .flatten()
                                            {
                                                Some(f) => f.id,
                                                None => s
                                                    .create_folder(&import_root_id, &item.category, None)
                                                    .map(|f| f.id)
                                                    .unwrap_or_else(|_| import_root_id.clone()),
                                            };
                                            if s.upsert_file(
                                                &cat_id,
                                                &item.name,
                                                item.size,
                                                None,
                                                item.mime_type.as_deref(),
                                                false,
                                                None,
                                                &[(
                                                    0,
                                                    0,
                                                    item.size,
                                                    item.telegram_channel_id,
                                                    item.telegram_message_id,
                                                )],
                                            )
                                            .is_ok()
                                            {
                                                count += 1;
                                            }
                                        }
                                    }
                                    let _ = evt_tx.send(WorkerEvent::StatusOk(format!(
                                        "Imported {count} files from '{dialog_title}' (0 bytes uploaded)!"
                                    )));
                                }
                                Err(e) => {
                                    let _ = evt_tx.send(WorkerEvent::StatusErr(e.to_string()));
                                }
                            }
                        }

                        WorkerCommand::ConnectBotPool {
                            api_id,
                            api_hash,
                            tokens,
                        } => {
                            let active =
                                TelegramClient::connect_bot_pool(api_id, &api_hash, &tokens).await;
                            let n = active.len();
                            if let Some(c) = client.as_mut() {
                                c.set_bot_pool(active.clone());
                            }
                            saved_bot_pool = active;
                            let _ = evt_tx.send(WorkerEvent::BotPoolConnected(n));
                            let _ = evt_tx.send(WorkerEvent::StatusOk(format!(
                                "Bot Pool active: {n}/{} bots connected for parallel transfers.",
                                tokens.len()
                            )));
                        }

                        WorkerCommand::CheckUpdate {
                            repo,
                            current_version,
                        } => {
                            if let Ok(Some(info)) =
                                check_github_update(&repo, &current_version).await
                                && info.is_newer
                            {
                                let _ = evt_tx.send(WorkerEvent::UpdateAvailable(info));
                            }
                        }

                        WorkerCommand::DownloadAndInstallUpdate {
                            installer_url,
                            installer_name,
                        } => {
                            let dest_dir = std::env::temp_dir().join("gramdrive_updates");
                            match download_installer_update(
                                &installer_url,
                                &installer_name,
                                &dest_dir,
                            )
                            .await
                            {
                                Ok(exe_path) => {
                                    #[cfg(target_os = "windows")]
                                    {
                                        let _ = std::process::Command::new(&exe_path).spawn();
                                    }
                                    let _ = evt_tx.send(WorkerEvent::StatusOk(format!(
                                        "Update downloaded ({}) — installer launched!",
                                        exe_path.display()
                                    )));
                                }
                                Err(e) => {
                                    let _ = evt_tx.send(WorkerEvent::StatusErr(format!(
                                        "Update download failed: {e}"
                                    )));
                                }
                            }
                        }

                        WorkerCommand::CleanOrphanCache { cache_dir } => {
                            let active = store
                                .lock()
                                .ok()
                                .and_then(|s| s.list_active_file_ids().ok())
                                .unwrap_or_default();
                            match clean_orphan_cache(&cache_dir, &active) {
                                Ok(rep) => {
                                    let _ = evt_tx.send(WorkerEvent::StatusOk(format!(
                                        "Orphan cache cleaned: {} files removed, {} KB freed.",
                                        rep.files_removed,
                                        rep.bytes_freed / 1024
                                    )));
                                }
                                Err(e) => {
                                    let _ = evt_tx.send(WorkerEvent::StatusErr(e.to_string()));
                                }
                            }
                        }

                        WorkerCommand::VerifyCloudIntegrity { channel_title } => {
                            let Some(c) = client.as_mut() else {
                                let _ = evt_tx.send(WorkerEvent::StatusErr(
                                    "Connect to Telegram before verifying cloud integrity.".into(),
                                ));
                                continue;
                            };
                            let sample = store
                                .lock()
                                .ok()
                                .and_then(|s| s.list_file_parts_sample(200).ok())
                                .unwrap_or_default();
                            let checked = sample.len();
                            match c.verify_cloud_integrity(&channel_title, &sample).await {
                                Ok(missing) => {
                                    let _ = evt_tx.send(WorkerEvent::CloudIntegrityChecked {
                                        checked,
                                        missing,
                                    });
                                }
                                Err(e) => {
                                    let _ = evt_tx.send(WorkerEvent::StatusErr(e.to_string()));
                                }
                            }
                        }

                        WorkerCommand::ImportSavedMessages { max_messages } => {
                            let Some(c) = client.as_mut() else {
                                let _ = evt_tx.send(WorkerEvent::StatusErr(
                                    "Connect and sign in to Telegram first.".into(),
                                ));
                                continue;
                            };
                            match c.import_from_saved_messages(max_messages).await {
                                Ok(items) => {
                                    let mut count = 0usize;
                                    if let Ok(s) = store.lock() {
                                        let import_root_id = match s
                                            .find_child_folder(IndexStore::ROOT_FOLDER_ID, "Telegram Imports")
                                            .ok()
                                            .flatten()
                                        {
                                            Some(f) => f.id,
                                            None => s
                                                .create_folder(
                                                    IndexStore::ROOT_FOLDER_ID,
                                                    "Telegram Imports",
                                                    None,
                                                )
                                                .map(|f| f.id)
                                                .unwrap_or_else(|_| {
                                                    IndexStore::ROOT_FOLDER_ID.to_string()
                                                }),
                                        };

                                        for item in items {
                                            let cat_folder_id = match s
                                                .find_child_folder(&import_root_id, &item.category)
                                                .ok()
                                                .flatten()
                                            {
                                                Some(f) => f.id,
                                                None => s
                                                    .create_folder(
                                                        &import_root_id,
                                                        &item.category,
                                                        None,
                                                    )
                                                    .map(|f| f.id)
                                                    .unwrap_or_else(|_| import_root_id.clone()),
                                            };

                                            if s.upsert_file(
                                                &cat_folder_id,
                                                &item.name,
                                                item.size,
                                                None,
                                                item.mime_type.as_deref(),
                                                false,
                                                None,
                                                &[(
                                                    0,
                                                    0,
                                                    item.size,
                                                    item.telegram_channel_id,
                                                    item.telegram_message_id,
                                                )],
                                            )
                                            .is_ok()
                                            {
                                                count += 1;
                                            }
                                        }
                                    }
                                    let _ = evt_tx.send(WorkerEvent::StatusOk(format!(
                                        "Imported {count} files from Telegram Saved Messages (0 bytes uploaded)!"
                                    )));
                                }
                                Err(e) => {
                                    let _ = evt_tx.send(WorkerEvent::StatusErr(e.to_string()));
                                }
                            }
                        }

                        WorkerCommand::ConfigureMaintenance {
                            channel_title,
                            sync_interval_mins,
                            cache_dir,
                            cache_limit_mb,
                        } => {
                            maint_channel = channel_title;
                            maint_cache_dir = Some(cache_dir);
                            maint_cache_limit_mb = cache_limit_mb;
                            let secs = (sync_interval_mins.max(5) as u64) * 60;
                            sync_tick = tokio::time::interval(std::time::Duration::from_secs(secs));
                            sync_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                            sync_tick.tick().await;
                        }

                        WorkerCommand::CleanCacheNow {
                            cache_dir,
                            cache_limit_mb,
                        } => {
                            let pinned = store
                                .lock()
                                .ok()
                                .and_then(|s| s.list_pinned_file_ids().ok())
                                .unwrap_or_default();
                            match enforce_cache_limit(&cache_dir, cache_limit_mb, &pinned) {
                                Ok(rep) => {
                                    let _ = evt_tx.send(WorkerEvent::StatusOk(format!(
                                        "Cache cleaned: {} files removed, {} KB freed ({} pinned kept).",
                                        rep.files_removed,
                                        rep.bytes_freed / 1024,
                                        pinned.len()
                                    )));
                                }
                                Err(e) => {
                                    let _ = evt_tx.send(WorkerEvent::StatusErr(e.to_string()));
                                }
                            }
                        }

                        WorkerCommand::LoadPreview {
                            file_id,
                            file_name,
                            cache_path,
                            channel_title,
                            master_key,
                        } => {
                            if cache_path.exists() {
                                let _ = evt_tx.send(WorkerEvent::PreviewReady {
                                    file_name,
                                    path: cache_path,
                                });
                                continue;
                            }
                            let Some(c) = client.as_mut() else {
                                let _ = evt_tx.send(WorkerEvent::StatusErr(
                                    "Connect to Telegram to preview remote files.".into(),
                                ));
                                continue;
                            };
                            let file_info = store.lock().ok().and_then(|s| {
                                let rec = s.get_file(&file_id).ok()?;
                                let parts = s.get_file_parts(&file_id).ok()?;
                                Some((rec, parts))
                            });
                            let Some((rec, parts)) = file_info else {
                                let _ = evt_tx.send(WorkerEvent::StatusErr(
                                    "File metadata not found for preview.".into(),
                                ));
                                continue;
                            };
                            let task_id = transfers.enqueue(
                                &rec.name,
                                &rec.name,
                                TransferDirection::Download,
                                rec.size,
                            );
                            let dl_tmp = cache_path.with_extension("dl.tmp");
                            let dec_tmp = cache_path.with_extension("dec.tmp");
                            match c
                                .download_to_local_file(
                                    &channel_title,
                                    &parts,
                                    &dl_tmp,
                                    master_key.as_ref(),
                                    rec.encryption_nonce_hex.as_deref(),
                                    &transfers,
                                    &task_id,
                                )
                                .await
                            {
                                Ok(_) => {
                                    let ok = if rec.compressed {
                                        let src = dl_tmp.clone();
                                        let dst = dec_tmp.clone();
                                        let decomp = matches!(
                                            tokio::task::spawn_blocking(move || {
                                                decompress_file_zstd(&src, &dst)
                                            })
                                            .await,
                                            Ok(Ok(_))
                                        );
                                        let _ = tokio::fs::remove_file(&dl_tmp).await;
                                        if decomp {
                                            tokio::fs::rename(&dec_tmp, &cache_path).await.is_ok()
                                        } else {
                                            let _ = tokio::fs::remove_file(&dec_tmp).await;
                                            false
                                        }
                                    } else {
                                        tokio::fs::rename(&dl_tmp, &cache_path).await.is_ok()
                                    };
                                    if !ok {
                                        let _ = tokio::fs::remove_file(&dl_tmp).await;
                                        let _ = tokio::fs::remove_file(&dec_tmp).await;
                                        let _ = evt_tx.send(WorkerEvent::StatusErr(
                                            "Failed to finalize preview cache file.".into(),
                                        ));
                                        continue;
                                    }
                                    if is_thumbnail_image(&rec.name)
                                        && let Some(cdir) = cache_path.parent()
                                        && !thumbnail_path(cdir, &file_id).exists()
                                    {
                                        let _ = generate_thumbnail(&cache_path, cdir, &file_id);
                                    }
                                    let _ = evt_tx.send(WorkerEvent::PreviewReady {
                                        file_name,
                                        path: cache_path,
                                    });
                                }
                                Err(e) => {
                                    let _ = tokio::fs::remove_file(&dl_tmp).await;
                                    transfers.set_status(
                                        &task_id,
                                        TransferStatus::Failed(e.to_string()),
                                    );
                                    let _ = evt_tx.send(WorkerEvent::StatusErr(e.to_string()));
                                }
                            }
                        }

                        WorkerCommand::SwitchSession {
                            session_path: new_path,
                            db_path: new_db_path,
                            api_id,
                            api_hash,
                        } => {
                            qr_polling = false;
                            client = None;
                            saved_bot_pool.clear();
                            session_path = new_path;
                            if let Ok(mut s) = store.lock()
                                && let Err(e) = s.switch_database(&new_db_path)
                            {
                                let _ = evt_tx.send(WorkerEvent::StatusErr(format!(
                                    "Failed to switch account database: {e}"
                                )));
                            }
                            let _ = evt_tx.send(WorkerEvent::QrCodeUpdated(None));
                            let _ = evt_tx.send(WorkerEvent::AuthUpdated(AuthState::Disconnected));
                            if let (Some(id), Some(hash)) = (api_id, api_hash) {
                                match TelegramClient::connect(
                                    &session_path,
                                    TelegramCredentials {
                                        api_id: id,
                                        api_hash: hash,
                                    },
                                )
                                .await
                                {
                                    Ok(c) => {
                                        if let Ok(state) = c.auth_state().await {
                                            client = Some(c);
                                            let _ = evt_tx.send(WorkerEvent::AuthUpdated(state));
                                        }
                                    }
                                    Err(e) => {
                                        let _ = evt_tx.send(WorkerEvent::StatusErr(e.to_string()));
                                    }
                                }
                            }
                        }

                        WorkerCommand::SignOut => {
                            qr_polling = false;
                            client = None;
                            saved_bot_pool.clear();
                            let _ = tokio::fs::remove_file(&session_path).await;
                            let _ = evt_tx.send(WorkerEvent::QrCodeUpdated(None));
                            let _ = evt_tx.send(WorkerEvent::AuthUpdated(AuthState::Disconnected));
                            let _ = evt_tx.send(WorkerEvent::StatusOk(
                                "Signed out and local session cleared.".into(),
                            ));
                        }

                        WorkerCommand::PushSync {
                            channel_title,
                            master_key,
                        } => {
                            let Some(c) = client.as_mut() else {
                                let _ = evt_tx.send(WorkerEvent::StatusErr(
                                    "Connect to Telegram before syncing.".into(),
                                ));
                                continue;
                            };
                            let snap = match store.lock().ok().map(|s| s.export_snapshot()) {
                                Some(Ok(s)) => s,
                                Some(Err(e)) => {
                                    let _ = evt_tx.send(WorkerEvent::StatusErr(e.to_string()));
                                    continue;
                                }
                                None => continue,
                            };
                            match c
                                .push_sync_snapshot(&channel_title, &snap, master_key.as_ref())
                                .await
                            {
                                Ok(msg_id) => {
                                    let mode = if master_key.is_some() {
                                        "encrypted AES-256-GCM"
                                    } else {
                                        "JSON"
                                    };
                                    let _ = evt_tx.send(WorkerEvent::StatusOk(format!(
                                        "SQLite index snapshot ({mode}) pinned to Telegram (msg #{msg_id})."
                                    )));
                                }
                                Err(e) => {
                                    let _ = evt_tx.send(WorkerEvent::StatusErr(e.to_string()));
                                }
                            }
                        }

                        WorkerCommand::PullSync {
                            channel_title,
                            master_key,
                        } => {
                            let Some(c) = client.as_mut() else {
                                let _ = evt_tx.send(WorkerEvent::StatusErr(
                                    "Connect to Telegram before syncing.".into(),
                                ));
                                continue;
                            };
                            match c
                                .pull_sync_snapshot(&channel_title, master_key.as_ref())
                                .await
                            {
                                Ok(Some(remote)) => {
                                    let merge_res =
                                        store.lock().ok().map(|s| s.merge_snapshot(&remote));
                                    match merge_res {
                                        Some(Ok(report)) => {
                                            let _ = evt_tx.send(WorkerEvent::SyncMerged(report));
                                        }
                                        Some(Err(e)) => {
                                            let _ =
                                                evt_tx.send(WorkerEvent::StatusErr(e.to_string()));
                                        }
                                        None => {}
                                    }
                                }
                                Ok(None) => {
                                    let _ = evt_tx.send(WorkerEvent::StatusOk(
                                        "No remote index snapshot found in channel yet.".into(),
                                    ));
                                }
                                Err(e) => {
                                    let _ = evt_tx.send(WorkerEvent::StatusErr(e.to_string()));
                                }
                            }
                        }
                            }
                        }
                    }
                }
            });
        });

        Self { cmd_tx, evt_rx }
    }

    pub fn send(&self, cmd: WorkerCommand) {
        let _ = self.cmd_tx.send(cmd);
    }

    pub fn sender_clone(&self) -> mpsc::UnboundedSender<WorkerCommand> {
        self.cmd_tx.clone()
    }

    pub fn poll_events(&self) -> Vec<WorkerEvent> {
        let mut events = Vec::new();
        while let Ok(evt) = self.evt_rx.try_recv() {
            events.push(evt);
        }
        events
    }
}
