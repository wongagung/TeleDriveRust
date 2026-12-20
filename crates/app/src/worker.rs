use std::path::PathBuf;
use std::sync::{Arc, Mutex, mpsc as std_mpsc};

use sha2::{Digest, Sha256};
use tele2drive_core::crypto::MasterKey;
use tele2drive_core::telegram::TelegramClient;
use tele2drive_core::{
    AuthState, DialogSummary, IndexStore, MergeReport, QrLoginStatus, TelegramCredentials,
    TransferDirection, TransferQueue, TransferStatus, UpdateInfo, check_github_update,
    enforce_cache_limit, normalize_phone_number,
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
                let mut _bot_pool = Vec::new();
                let mut qr_polling = false;
                let mut qr_tick = tokio::time::interval(std::time::Duration::from_secs(2));
                qr_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

                let mut maint_channel = "Tele2Drive".to_string();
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
                                let _ = enforce_cache_limit(dir, maint_cache_limit_mb);
                            }
                            if let Some(c) = client.as_mut()
                                && matches!(c.auth_state().await, Ok(AuthState::Connected { .. }))
                            {
                                if let Ok(Some(remote)) = c.pull_sync_snapshot(&maint_channel, None).await
                                    && let Ok(s) = store.lock()
                                {
                                    let _ = s.merge_snapshot(&remote);
                                }
                                let snap = store.lock().ok().and_then(|s| s.export_snapshot().ok());
                                if let Some(snap) = snap {
                                    let _ = c.push_sync_snapshot(&maint_channel, &snap, None).await;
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
                                Ok(c) => match c.auth_state().await {
                                    Ok(state) => {
                                        let connected = matches!(state, AuthState::Connected { .. });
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

                        WorkerCommand::UploadFile {
                            folder_id,
                            local_path,
                            override_name,
                            channel_title,
                            master_key,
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
                                    s.upsert_file(
                                        &folder_id,
                                        &file_name,
                                        existing.size,
                                        Some(&sha),
                                        existing.mime_type.as_deref(),
                                        existing.encrypted,
                                        existing.encryption_nonce_hex.as_deref(),
                                        &tuples,
                                    )
                                });
                                match res {
                                    Some(Ok(_)) => {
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

                            let task_id = transfers.enqueue(
                                &file_name,
                                &file_name,
                                TransferDirection::Upload,
                                file_size,
                            );

                            match c
                                .upload_local_file(
                                    &channel_title,
                                    &local_path,
                                    &file_name,
                                    master_key.as_ref(),
                                    &transfers,
                                    &task_id,
                                )
                                .await
                            {
                                Ok(uploaded) => {
                                    let db_res = store.lock().ok().map(|s| {
                                        s.upsert_file(
                                            &folder_id,
                                            &file_name,
                                            uploaded.size,
                                            Some(&uploaded.sha256),
                                            None,
                                            uploaded.encrypted,
                                            uploaded.encryption_nonce_hex.as_deref(),
                                            &uploaded.parts,
                                        )
                                    });
                                    match db_res {
                                        Some(Ok(_)) => {
                                            let _ = evt_tx.send(WorkerEvent::StatusOk(format!(
                                                "Uploaded '{file_name}' to Telegram."
                                            )));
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

                            let parts = match store.lock().ok().map(|s| s.get_file_parts(&file_id))
                            {
                                Some(Ok(p)) => p,
                                Some(Err(e)) => {
                                    let _ = evt_tx.send(WorkerEvent::StatusErr(e.to_string()));
                                    continue;
                                }
                                None => continue,
                            };

                            let task_id = transfers.enqueue(
                                &file_name,
                                &file_name,
                                TransferDirection::Download,
                                file_size,
                            );

                            match c
                                .download_to_local_file(
                                    &channel_title,
                                    &parts,
                                    &dest_path,
                                    master_key.as_ref(),
                                    nonce_hex.as_deref(),
                                    &transfers,
                                    &task_id,
                                )
                                .await
                            {
                                Ok(bytes) => {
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
                            let res = c
                                .download_to_local_file(
                                    &channel_title,
                                    &parts,
                                    &dest_path,
                                    master_key.as_ref(),
                                    rec.encryption_nonce_hex.as_deref(),
                                    &transfers,
                                    &task_id,
                                )
                                .await
                                .map(|_| ());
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
                            _bot_pool = active;
                            let _ = evt_tx.send(WorkerEvent::BotPoolConnected(n));
                            let _ = evt_tx.send(WorkerEvent::StatusOk(format!(
                                "Bot Pool active: {n}/{} bots connected in parallel.",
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
                        } => match enforce_cache_limit(&cache_dir, cache_limit_mb) {
                            Ok(rep) => {
                                let _ = evt_tx.send(WorkerEvent::StatusOk(format!(
                                    "Cache cleaned: {} files removed, {} KB freed.",
                                    rep.files_removed,
                                    rep.bytes_freed / 1024
                                )));
                            }
                            Err(e) => {
                                let _ = evt_tx.send(WorkerEvent::StatusErr(e.to_string()));
                            }
                        },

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
                            match c
                                .download_to_local_file(
                                    &channel_title,
                                    &parts,
                                    &cache_path,
                                    master_key.as_ref(),
                                    rec.encryption_nonce_hex.as_deref(),
                                    &transfers,
                                    &task_id,
                                )
                                .await
                            {
                                Ok(_) => {
                                    let _ = evt_tx.send(WorkerEvent::PreviewReady {
                                        file_name,
                                        path: cache_path,
                                    });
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

                        WorkerCommand::SwitchSession {
                            session_path: new_path,
                            db_path: new_db_path,
                            api_id,
                            api_hash,
                        } => {
                            qr_polling = false;
                            client = None;
                            _bot_pool.clear();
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
                            _bot_pool.clear();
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
