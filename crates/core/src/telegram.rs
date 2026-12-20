use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::crypto::{
    MasterKey, apply_ctr_at_offset, decrypt_blob_gcm, encrypt_blob_gcm, generate_file_nonce,
    is_encrypted_blob,
};
use crate::error::{CoreError, Result};
use crate::index::{FilePartRecord, UploadCheckpoint};
use crate::sync::{DriveSnapshot, SNAPSHOT_MARKER};
use crate::transfer::{
    MTPROTO_CHUNK_SIZE, TransferQueue, TransferStatus, parse_flood_wait_seconds, plan_file_parts,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthState {
    Disconnected,
    AwaitingPhoneCode,
    AwaitingPassword { hint: Option<String> },
    Connected {
        user_id: i64,
        display_name: String,
        username: Option<String>,
    },
}

/// Detect transient socket/network errors (e.g. Windows WSAECONNRESET 10054) that should auto-reconnect & retry.
pub fn is_transient_network_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("10054")
        || lower.contains("forcibly closed")
        || lower.contains("connection reset")
        || lower.contains("broken pipe")
        || lower.contains("unexpected eof")
        || lower.contains("timed out")
        || lower.contains("io failed")
        || lower.contains("read error")
        || lower.contains("write error")
        || lower.contains("not connected")
        || lower.contains("connection aborted")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QrLoginStatus {
    Pending { qr_url: String, expires: i32 },
    Authorized(AuthState),
    PasswordRequired { hint: Option<String> },
}

/// Normalize phone numbers into Telegram E.164 format (e.g. `812...` or `0812...` -> `+62812...`).
pub fn normalize_phone_number(raw: &str, default_country_code: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == '+')
        .collect();
    let cc = default_country_code.trim_start_matches('+');

    if cleaned.is_empty() {
        return cleaned;
    }
    if cleaned.starts_with('+') {
        cleaned
    } else if let Some(rest) = cleaned.strip_prefix("00") {
        format!("+{rest}")
    } else if let Some(rest) = cleaned.strip_prefix('0') {
        format!("+{cc}{rest}")
    } else if !cc.is_empty() && cleaned.starts_with(cc) && cleaned.len() > cc.len() + 6 {
        format!("+{cleaned}")
    } else if !cc.is_empty() {
        format!("+{cc}{cleaned}")
    } else {
        format!("+{cleaned}")
    }
}

fn base64url_encode_no_pad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };

        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        }
        if i + 2 < input.len() {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        }
        i += 3;
    }
    out
}

#[derive(Debug, Clone)]
pub struct TelegramCredentials {
    pub api_id: i32,
    pub api_hash: String,
}

#[derive(Debug, Clone)]
pub struct DialogSummary {
    pub id: i64,
    pub title: String,
    pub kind: String,
}

#[derive(Debug, Clone)]
pub struct ImportedMediaItem {
    pub name: String,
    pub category: String,
    pub size: u64,
    pub mime_type: Option<String>,
    pub telegram_channel_id: i64,
    pub telegram_message_id: i32,
}

#[derive(Debug, Clone)]
pub struct UploadedFileResult {
    pub size: u64,
    pub sha256: String,
    pub encrypted: bool,
    pub encryption_nonce_hex: Option<String>,
    pub parts: Vec<(u32, u64, u64, i64, i32)>,
}

#[cfg(feature = "telegram-mtproto")]
mod live {
    use std::collections::HashMap;
    use std::io::Cursor;
    use std::pin::Pin;
    use std::task::{Context as TaskContext, Poll};
    use std::time::Instant;

    use grammers_client::types::{Chat, Downloadable, InputMessage};
    use grammers_client::{Client, Config, SignInError, grammers_tl_types as tl};
    use grammers_session::{PackedChat, Session};
    use sha2::{Digest, Sha256};
    use tokio::fs::File;
    use tokio::io::{AsyncRead, AsyncSeekExt, AsyncWriteExt, ReadBuf, SeekFrom};

    use super::*;

    /// Streaming slice reader that computes SHA-256 and applies AES-256-CTR on the fly
    /// with constant O(1) RAM usage (never loads a 1.9 GiB part into memory!).
    struct CryptoSliceReader {
        file: File,
        remaining: u64,
        file_offset: u64,
        master_key: Option<MasterKey>,
        file_nonce: Option<[u8; 16]>,
        hasher: Option<Sha256>,
    }

    impl CryptoSliceReader {
        fn new(
            file: File,
            start_offset: u64,
            length: u64,
            master_key: Option<MasterKey>,
            file_nonce: Option<[u8; 16]>,
            hasher: Option<Sha256>,
        ) -> Self {
            Self {
                file,
                remaining: length,
                file_offset: start_offset,
                master_key,
                file_nonce,
                hasher,
            }
        }

        fn into_hasher(self) -> Option<Sha256> {
            self.hasher
        }
    }

    impl AsyncRead for CryptoSliceReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.remaining == 0 {
                return Poll::Ready(Ok(()));
            }
            let max_len = (self.remaining as usize).min(buf.remaining());
            let mut sub = buf.take(max_len);
            let before = sub.filled().len();
            match Pin::new(&mut self.file).poll_read(cx, &mut sub) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let read_now = sub.filled().len() - before;
                    if read_now > 0 {
                        let data = &mut sub.filled_mut()[before..before + read_now];
                        if let Some(h) = self.hasher.as_mut() {
                            h.update(&*data);
                        }
                        if let (Some(mk), Some(nonce)) =
                            (self.master_key.as_ref(), self.file_nonce.as_ref())
                            && let Err(e) = apply_ctr_at_offset(mk, nonce, self.file_offset, data)
                        {
                            return Poll::Ready(Err(std::io::Error::other(e.to_string())));
                        }
                        self.file_offset += read_now as u64;
                        self.remaining -= read_now as u64;
                        buf.advance(read_now);
                    }
                    Poll::Ready(Ok(()))
                }
            }
        }
    }

    pub struct TelegramClient {
        client: Client,
        session_path: PathBuf,
        api_id: i32,
        api_hash: String,
        login_token: Option<grammers_client::types::LoginToken>,
        password_token: Option<grammers_client::types::PasswordToken>,
        qr_2fa_password: Option<(tl::types::account::Password, Option<i32>)>,
        storage_chat: Option<PackedChat>,
        dialog_cache: HashMap<i64, PackedChat>,
        bot_pool: Vec<Client>,
        bot_chat_cache: HashMap<(usize, i64), Option<PackedChat>>,
    }

    impl TelegramClient {
        pub async fn connect(session_path: &Path, creds: TelegramCredentials) -> Result<Self> {
            let session = Session::load_file_or_create(session_path)
                .map_err(|e| CoreError::Telegram(format!("session load failed: {e}")))?;

            let client = Client::connect(Config {
                session,
                api_id: creds.api_id,
                api_hash: creds.api_hash.clone(),
                params: Default::default(),
            })
            .await
            .map_err(|e| CoreError::Telegram(format!("MTProto connect failed: {e}")))?;

            Ok(Self {
                client,
                session_path: session_path.to_path_buf(),
                api_id: creds.api_id,
                api_hash: creds.api_hash,
                login_token: None,
                password_token: None,
                qr_2fa_password: None,
                storage_chat: None,
                dialog_cache: HashMap::new(),
                bot_pool: Vec::new(),
                bot_chat_cache: HashMap::new(),
            })
        }

        /// Attach connected Bot Pool clients to accelerate parallel multi-part transfers.
        pub fn set_bot_pool(&mut self, bots: Vec<Client>) {
            self.bot_pool = bots;
            self.bot_chat_cache.clear();
        }

        pub fn bot_pool_len(&self) -> usize {
            self.bot_pool.len()
        }

        /// Resolve a target channel using a specific bot's own MTProto session so the
        /// `PackedChat.access_hash` belongs to that bot (avoiding `CHANNEL_INVALID`).
        async fn resolve_bot_chat(&mut self, bot_idx: usize, channel_id: i64) -> Option<PackedChat> {
            if let Some(cached) = self.bot_chat_cache.get(&(bot_idx, channel_id)) {
                return *cached;
            }
            let bot = self.bot_pool.get(bot_idx)?.clone();
            let mut found = None;
            let mut iter = bot.iter_dialogs();
            while let Ok(Some(d)) = iter.next().await {
                let packed = d.chat().pack();
                self.bot_chat_cache.insert((bot_idx, d.chat().id()), Some(packed));
                if d.chat().id() == channel_id {
                    found = Some(packed);
                    break;
                }
            }
            self.bot_chat_cache.entry((bot_idx, channel_id)).or_insert(found);
            found
        }

        /// Request or poll a QR login token (`tg://login?token=...`).
        pub async fn poll_qr_login(&mut self) -> Result<QrLoginStatus> {
            let req = tl::functions::auth::ExportLoginToken {
                api_id: self.api_id,
                api_hash: self.api_hash.clone(),
                except_ids: Vec::new(),
            };
            match self.client.invoke(&req).await {
                Ok(tl::enums::auth::LoginToken::Token(tok)) => {
                    let encoded = base64url_encode_no_pad(&tok.token);
                    Ok(QrLoginStatus::Pending {
                        qr_url: format!("tg://login?token={encoded}"),
                        expires: tok.expires,
                    })
                }
                Ok(tl::enums::auth::LoginToken::Success(_)) => {
                    self.save_session()?;
                    let state = self.auth_state().await?;
                    Ok(QrLoginStatus::Authorized(state))
                }
                Ok(tl::enums::auth::LoginToken::MigrateTo(mig)) => {
                    // Reconnect directly to the user's home DC (e.g. DC 5 for Indonesia)
                    // without calling auth.exportAuthorization (since we are not authorized yet).
                    let migrated_session = Session::new();
                    migrated_session.set_user(0, mig.dc_id, false);

                    let migrated_client = Client::connect(Config {
                        session: migrated_session,
                        api_id: self.api_id,
                        api_hash: self.api_hash.clone(),
                        params: Default::default(),
                    })
                    .await
                    .map_err(|e| {
                        CoreError::Telegram(format!(
                            "QR login connect to DC {} failed: {e}",
                            mig.dc_id
                        ))
                    })?;

                    let import_req = tl::functions::auth::ImportLoginToken { token: mig.token };
                    match migrated_client.invoke(&import_req).await {
                        Ok(tl::enums::auth::LoginToken::Success(_)) => {
                            self.client = migrated_client;
                            if let Ok(me) = self.client.get_me().await {
                                self.client.session().set_user(me.id(), mig.dc_id, false);
                            }
                            self.save_session()?;
                            let state = self.auth_state().await?;
                            Ok(QrLoginStatus::Authorized(state))
                        }
                        Ok(_) => Err(CoreError::Telegram(
                            "Unexpected response during QR DC migration".into(),
                        )),
                        Err(e) => {
                            let msg = e.to_string();
                            if msg.contains("SESSION_PASSWORD_NEEDED") {
                                self.client = migrated_client;
                                let pw: tl::types::account::Password = self
                                    .client
                                    .invoke(&tl::functions::account::GetPassword {})
                                    .await
                                    .map_err(|e2| {
                                        CoreError::Telegram(format!("account.getPassword failed: {e2}"))
                                    })?
                                    .into();
                                let hint = pw.hint.clone();
                                self.qr_2fa_password = Some((pw, Some(mig.dc_id)));
                                Ok(QrLoginStatus::PasswordRequired { hint })
                            } else {
                                Err(CoreError::Telegram(format!(
                                    "QR login import on DC {} failed: {msg}",
                                    mig.dc_id
                                )))
                            }
                        }
                    }
                }
                Err(e) => {
                    let msg = e.to_string();
                    if msg.contains("SESSION_PASSWORD_NEEDED") {
                        let pw: tl::types::account::Password = self
                            .client
                            .invoke(&tl::functions::account::GetPassword {})
                            .await
                            .map_err(|e2| {
                                CoreError::Telegram(format!("account.getPassword failed: {e2}"))
                            })?
                            .into();
                        let hint = pw.hint.clone();
                        self.qr_2fa_password = Some((pw, None));
                        Ok(QrLoginStatus::PasswordRequired { hint })
                    } else {
                        Err(CoreError::Telegram(format!("QR login failed: {msg}")))
                    }
                }
            }
        }

        pub async fn auth_state(&self) -> Result<AuthState> {
            let authorized = self
                .client
                .is_authorized()
                .await
                .map_err(|e| CoreError::Telegram(e.to_string()))?;

            if !authorized {
                return Ok(AuthState::Disconnected);
            }

            let me = self
                .client
                .get_me()
                .await
                .map_err(|e| CoreError::Telegram(e.to_string()))?;

            let display_name = match me.last_name() {
                Some(last) if !last.is_empty() => format!("{} {}", me.first_name(), last),
                _ => me.first_name().to_string(),
            };

            Ok(AuthState::Connected {
                user_id: me.id(),
                display_name,
                username: me.username().map(|u| u.to_string()),
            })
        }

        pub async fn request_login_code(&mut self, phone: &str) -> Result<AuthState> {
            let token = self
                .client
                .request_login_code(phone)
                .await
                .map_err(|e| CoreError::Telegram(format!("request_login_code failed: {e}")))?;
            self.login_token = Some(token);
            Ok(AuthState::AwaitingPhoneCode)
        }

        pub async fn submit_login_code(&mut self, code: &str) -> Result<AuthState> {
            let token = self
                .login_token
                .take()
                .ok_or_else(|| CoreError::Telegram("no pending login code request".into()))?;

            match self.client.sign_in(&token, code).await {
                Ok(_user) => {
                    self.save_session()?;
                    self.auth_state().await
                }
                Err(SignInError::PasswordRequired(pw_token)) => {
                    let hint = pw_token.hint().map(|h| h.to_string());
                    self.password_token = Some(pw_token);
                    Ok(AuthState::AwaitingPassword { hint })
                }
                Err(e) => Err(CoreError::Telegram(format!("sign_in failed: {e}"))),
            }
        }

        pub async fn submit_password(&mut self, password: &str) -> Result<AuthState> {
            if let Some((pw, dc_opt)) = self.qr_2fa_password.clone() {
                let algo = pw.current_algo.ok_or_else(|| {
                    CoreError::Telegram("Telegram returned no 2FA SRP algorithm".into())
                })?;
                let tl::enums::PasswordKdfAlgo::Sha256Sha256Pbkdf2Hmacsha512iter100000Sha256ModPow(
                    kdf,
                ) = algo
                else {
                    return Err(CoreError::Telegram("Unsupported Telegram 2FA KDF algo".into()));
                };

                let srp_id = pw
                    .srp_id
                    .ok_or_else(|| CoreError::Telegram("Missing srp_id".into()))?;
                let g_b = pw
                    .srp_b
                    .ok_or_else(|| CoreError::Telegram("Missing srp_b".into()))?;

                let mut a = vec![0u8; 256];
                rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut a);

                let (m1, g_a) = grammers_crypto::two_factor_auth::calculate_2fa(
                    &kdf.salt1,
                    &kdf.salt2,
                    &kdf.p,
                    &kdf.g,
                    g_b,
                    a,
                    password.as_bytes(),
                );

                let req = tl::functions::auth::CheckPassword {
                    password: tl::enums::InputCheckPasswordSrp::Srp(
                        tl::types::InputCheckPasswordSrp {
                            srp_id,
                            a: g_a.to_vec(),
                            m1: m1.to_vec(),
                        },
                    ),
                };

                self.client
                    .invoke(&req)
                    .await
                    .map_err(|e| CoreError::Telegram(format!("2FA check failed: {e}")))?;

                self.qr_2fa_password = None;
                if let (Some(dc_id), Ok(me)) = (dc_opt, self.client.get_me().await) {
                    self.client.session().set_user(me.id(), dc_id, false);
                }
                self.save_session()?;
                return self.auth_state().await;
            }

            let token = self
                .password_token
                .take()
                .ok_or_else(|| CoreError::Telegram("no pending 2FA password request".into()))?;

            self.client
                .check_password(token, password)
                .await
                .map_err(|e| CoreError::Telegram(format!("2FA check failed: {e}")))?;
            self.save_session()?;
            self.auth_state().await
        }

        pub fn save_session(&self) -> Result<()> {
            self.client
                .session()
                .save_to_file(&self.session_path)
                .map_err(|e| CoreError::Telegram(format!("save_session failed: {e}")))
        }

        /// Re-establish a clean MTProto TCP connection from the saved session file
        /// after a socket reset (e.g. Windows os error 10054).
        pub async fn reconnect(&mut self) -> Result<()> {
            let session = Session::load_file_or_create(&self.session_path)
                .map_err(|e| CoreError::Telegram(format!("reconnect session load failed: {e}")))?;
            let new_client = Client::connect(Config {
                session,
                api_id: self.api_id,
                api_hash: self.api_hash.clone(),
                params: Default::default(),
            })
            .await
            .map_err(|e| CoreError::Telegram(format!("MTProto reconnect failed: {e}")))?;
            self.client = new_client;
            self.storage_chat = None;
            self.dialog_cache.clear();
            Ok(())
        }

        /// Find existing private storage channel by title, or create a new private broadcast channel.
        pub async fn ensure_storage_channel(&mut self, title: &str) -> Result<PackedChat> {
            if let Some(chat) = self.storage_chat {
                return Ok(chat);
            }

            let mut dialogs = self.client.iter_dialogs();
            while let Some(dialog) = dialogs
                .next()
                .await
                .map_err(|e| CoreError::Telegram(format!("iter_dialogs failed: {e}")))?
            {
                let chat = dialog.chat();
                if let Chat::Channel(ch) = chat
                    && ch.title() == title
                {
                    let packed = chat.pack();
                    self.storage_chat = Some(packed);
                    return Ok(packed);
                }
            }

            // Create a new private broadcast channel
            let req = tl::functions::channels::CreateChannel {
                broadcast: true,
                megagroup: false,
                for_import: false,
                forum: false,
                title: title.to_string(),
                about: format!("GramDrive encrypted cloud storage ({SNAPSHOT_MARKER})"),
                geo_point: None,
                address: None,
                ttl_period: None,
            };
            let updates = self
                .client
                .invoke(&req)
                .await
                .map_err(|e| CoreError::Telegram(format!("CreateChannel failed: {e}")))?;

            let chats = match updates {
                tl::enums::Updates::Updates(u) => u.chats,
                tl::enums::Updates::Combined(u) => u.chats,
                _ => Vec::new(),
            };

            for c in chats {
                if let tl::enums::Chat::Channel(ch) = c {
                    let packed = PackedChat {
                        ty: grammers_session::PackedType::Broadcast,
                        id: ch.id,
                        access_hash: ch.access_hash,
                    };
                    self.storage_chat = Some(packed);
                    self.save_session()?;
                    return Ok(packed);
                }
            }

            Err(CoreError::Telegram(
                "CreateChannel succeeded but no channel object returned".into(),
            ))
        }

        /// Upload a local file to the Telegram storage channel, splitting at 1.9 GiB
        /// and optionally encrypting with AES-256-CTR on the fly.
        pub async fn upload_local_file(
            &mut self,
            channel_title: &str,
            local_path: &Path,
            virtual_name: &str,
            master_key: Option<&MasterKey>,
            queue: &TransferQueue,
            task_id: &str,
        ) -> Result<UploadedFileResult> {
            self.upload_local_file_resumable(
                channel_title,
                local_path,
                virtual_name,
                master_key,
                queue,
                task_id,
                &[],
                |_| {},
                3,
            )
            .await
        }

        /// Upload a local file with **true resumable checkpoints** and **parallel multi-part / bot-pool**
        /// acceleration when the file spans multiple parts.
        #[allow(clippy::too_many_arguments)]
        pub async fn upload_local_file_resumable<F>(
            &mut self,
            channel_title: &str,
            local_path: &Path,
            virtual_name: &str,
            master_key: Option<&MasterKey>,
            queue: &TransferQueue,
            task_id: &str,
            existing_checkpoints: &[UploadCheckpoint],
            on_part_done: F,
            parallel_workers: usize,
        ) -> Result<UploadedFileResult>
        where
            F: Fn(UploadCheckpoint) + Send + Sync + 'static,
        {
            let active_chat = self.ensure_storage_channel(channel_title).await?;
            let meta = tokio::fs::metadata(local_path).await?;
            let total_size = meta.len();
            let part_slices = plan_file_parts(total_size);

            let (encrypted, file_nonce, nonce_hex) = if master_key.is_some() {
                let n = generate_file_nonce();
                (true, Some(n), Some(hex::encode(n)))
            } else {
                (false, None, None)
            };

            // Map reusable checkpoints (unencrypted multi-part uploads can safely reuse prior parts)
            let cp_map: HashMap<u32, UploadCheckpoint> = if !encrypted {
                existing_checkpoints
                    .iter()
                    .map(|c| (c.part_index, c.clone()))
                    .collect()
            } else {
                HashMap::new()
            };

            let start = Instant::now();
            let on_part_done = std::sync::Arc::new(on_part_done);
            let total_parts = part_slices.len();

            // Fast parallel path when a large file spans multiple parts and parallel_workers > 1
            if total_parts > 1 && parallel_workers > 1 {
                // Pre-resolve bot-specific PackedChats so bots only participate when they have valid access_hash
                let mut verified_bots: Vec<(Client, PackedChat)> = Vec::new();
                for bot_idx in 0..self.bot_pool.len() {
                    if let Some(bot_chat) = self.resolve_bot_chat(bot_idx, active_chat.id).await {
                        verified_bots.push((self.bot_pool[bot_idx].clone(), bot_chat));
                    }
                }

                let concurrency = parallel_workers.clamp(2, 4);
                let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(concurrency));
                let bytes_sent_atomic = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
                type UploadedPartTuple = (u32, u64, u64, i64, i32);
                let mut join_set: tokio::task::JoinSet<Result<UploadedPartTuple>> =
                    tokio::task::JoinSet::new();

                // Compute whole-file SHA-256 in parallel with part uploads
                let hash_path = local_path.to_path_buf();
                let hash_handle = tokio::task::spawn_blocking(move || -> Result<String> {
                    let mut f = std::fs::File::open(&hash_path)?;
                    let mut hasher = Sha256::new();
                    let mut buf = vec![0u8; 256 * 1024];
                    loop {
                        let n = std::io::Read::read(&mut f, &mut buf)?;
                        if n == 0 {
                            break;
                        }
                        hasher.update(&buf[..n]);
                    }
                    Ok(hex::encode(hasher.finalize()))
                });

                for slice in part_slices {
                    // Resume hit: skip already-uploaded part!
                    if let Some(cp) = cp_map.get(&slice.part_index)
                        && cp.offset == slice.offset
                        && cp.size == slice.size
                    {
                        let sent = bytes_sent_atomic
                            .fetch_add(slice.size, std::sync::atomic::Ordering::Relaxed)
                            + slice.size;
                        let elapsed = start.elapsed().as_secs_f64().max(0.001);
                        queue.update_progress(task_id, sent, (sent as f64 / elapsed) as u64);
                        let res = (
                            cp.part_index,
                            cp.offset,
                            cp.size,
                            cp.telegram_channel_id,
                            cp.telegram_message_id,
                        );
                        join_set.spawn(async move { Ok(res) });
                        continue;
                    }

                    let permit = sem
                        .clone()
                        .acquire_owned()
                        .await
                        .map_err(|e| CoreError::Telegram(format!("semaphore error: {e}")))?;

                    // Round-robin across verified Bot Pool clients (with bot's own PackedChat) + user client
                    let user_client = self.client.clone();
                    let (worker_client, worker_chat) = if !verified_bots.is_empty()
                        && !(slice.part_index as usize).is_multiple_of(verified_bots.len() + 1)
                    {
                        let bot_idx = (slice.part_index as usize) % verified_bots.len();
                        verified_bots[bot_idx].clone()
                    } else {
                        (user_client.clone(), active_chat)
                    };

                    let path_clone = local_path.to_path_buf();
                    let vname = virtual_name.to_string();
                    let mk = master_key.cloned();
                    let q = queue.clone();
                    let tid = task_id.to_string();
                    let sent_counter = bytes_sent_atomic.clone();
                    let cb = on_part_done.clone();

                    join_set.spawn(async move {
                        let _permit = permit;
                        q.wait_if_paused(&tid).await;

                        let upload_name = if encrypted {
                            format!("{}.t2d.part{}", uuid::Uuid::new_v4(), slice.part_index)
                        } else {
                            format!("{vname}.part{}", slice.part_index)
                        };

                        let caption = format!(
                            "t2d:{}:part{}:{}",
                            if encrypted { "enc" } else { "raw" },
                            slice.part_index,
                            slice.size
                        );

                        // Try assigned worker_client + worker_chat first; fall back to (user_client, active_chat)
                        let mut cur_client = worker_client;
                        let mut cur_chat = worker_chat;
                        let mut attempts = 0u8;
                        let msg = loop {
                            let mut file = File::open(&path_clone).await?;
                            file.seek(SeekFrom::Start(slice.offset)).await?;
                            let mut reader = CryptoSliceReader::new(
                                file,
                                slice.offset,
                                slice.size,
                                mk.clone(),
                                file_nonce,
                                None,
                            );
                            match cur_client
                                .upload_stream(&mut reader, slice.size as usize, upload_name.clone())
                                .await
                            {
                                Ok(uploaded) => {
                                    match cur_client
                                        .send_message(
                                            cur_chat,
                                            InputMessage::text(caption.clone()).file(uploaded),
                                        )
                                        .await
                                    {
                                        Ok(m) => break m,
                                        Err(e) => {
                                            let err_str = e.to_string();
                                            attempts += 1;
                                            cur_client = user_client.clone();
                                            cur_chat = active_chat;
                                            if attempts <= 5 {
                                                let wait_s = parse_flood_wait_seconds(&err_str)
                                                    .map(|w| w + 1)
                                                    .unwrap_or_else(|| (1u64 << attempts.min(4)).min(30));
                                                tokio::time::sleep(std::time::Duration::from_secs(wait_s)).await;
                                                continue;
                                            }
                                            return Err(CoreError::Telegram(format!(
                                                "parallel send_message failed: {err_str}"
                                            )));
                                        }
                                    }
                                }
                                Err(e) => {
                                    let err_str = e.to_string();
                                    attempts += 1;
                                    cur_client = user_client.clone();
                                    cur_chat = active_chat;
                                    if attempts <= 5 {
                                        let wait_s = parse_flood_wait_seconds(&err_str)
                                            .map(|w| w + 1)
                                            .unwrap_or_else(|| (1u64 << attempts.min(4)).min(30));
                                        tokio::time::sleep(std::time::Duration::from_secs(wait_s)).await;
                                        continue;
                                    }
                                    return Err(CoreError::Telegram(format!(
                                        "parallel upload_stream failed: {err_str}"
                                    )));
                                }
                            }
                        };

                        if !encrypted {
                            cb(UploadCheckpoint {
                                part_index: slice.part_index,
                                offset: slice.offset,
                                size: slice.size,
                                telegram_channel_id: active_chat.id,
                                telegram_message_id: msg.id(),
                            });
                        }

                        let sent = sent_counter
                            .fetch_add(slice.size, std::sync::atomic::Ordering::Relaxed)
                            + slice.size;
                        let elapsed = start.elapsed().as_secs_f64().max(0.001);
                        q.update_progress(&tid, sent, (sent as f64 / elapsed) as u64);
                        if let Some(delay) = q.throttle_delay(slice.size as usize) {
                            tokio::time::sleep(delay).await;
                        }

                        Ok((
                            slice.part_index,
                            slice.offset,
                            slice.size,
                            active_chat.id,
                            msg.id(),
                        ))
                    });
                }

                let mut uploaded_parts = Vec::new();
                while let Some(joined) = join_set.join_next().await {
                    let part = joined
                        .map_err(|e| CoreError::Telegram(format!("upload task join error: {e}")))??;
                    uploaded_parts.push(part);
                }
                uploaded_parts.sort_by_key(|p| p.0);

                let sha256 = hash_handle
                    .await
                    .map_err(|e| CoreError::Telegram(format!("hash task failed: {e}")))??;

                queue.set_status(task_id, TransferStatus::Completed);
                return Ok(UploadedFileResult {
                    size: total_size,
                    sha256,
                    encrypted,
                    encryption_nonce_hex: nonce_hex,
                    parts: uploaded_parts,
                });
            }

            // Standard single-part / sequential streaming path (with resume + auto-reconnect)
            let mut hasher = Some(Sha256::new());
            let mut uploaded_parts = Vec::with_capacity(part_slices.len());
            let mut bytes_sent = 0u64;

            for slice in part_slices {
                queue.wait_if_paused(task_id).await;

                if let Some(cp) = cp_map.get(&slice.part_index)
                    && cp.offset == slice.offset
                    && cp.size == slice.size
                {
                    // Hash skipped slice so whole-file SHA-256 stays accurate
                    let mut hf = File::open(local_path).await?;
                    hf.seek(SeekFrom::Start(slice.offset)).await?;
                    let mut rem = slice.size;
                    let mut tmp = vec![0u8; 64 * 1024];
                    while rem > 0 {
                        let n = tokio::io::AsyncReadExt::read(
                            &mut hf,
                            &mut tmp[..(rem as usize).min(65536)],
                        )
                        .await?;
                        if n == 0 {
                            break;
                        }
                        if let Some(h) = hasher.as_mut() {
                            h.update(&tmp[..n]);
                        }
                        rem -= n as u64;
                    }
                    uploaded_parts.push((
                        cp.part_index,
                        cp.offset,
                        cp.size,
                        cp.telegram_channel_id,
                        cp.telegram_message_id,
                    ));
                    bytes_sent += slice.size;
                    let elapsed = start.elapsed().as_secs_f64().max(0.001);
                    queue.update_progress(task_id, bytes_sent, (bytes_sent as f64 / elapsed) as u64);
                    continue;
                }

                let upload_name = if encrypted {
                    format!("{}.t2d.part{}", uuid::Uuid::new_v4(), slice.part_index)
                } else if slice.part_index == 0 && slice.size == total_size {
                    virtual_name.to_string()
                } else {
                    format!("{virtual_name}.part{}", slice.part_index)
                };

                // Stream directly from disk with constant RAM (~512 KB) + auto-retry on socket drop (os error 10054)
                let mut upload_attempts = 0u8;
                let uploaded = loop {
                    let mut file = File::open(local_path).await?;
                    file.seek(SeekFrom::Start(slice.offset)).await?;
                    let pass_hasher = if upload_attempts == 0 {
                        hasher.take()
                    } else {
                        None
                    };
                    let mut reader = CryptoSliceReader::new(
                        file,
                        slice.offset,
                        slice.size,
                        master_key.cloned(),
                        file_nonce,
                        pass_hasher,
                    );
                    match self
                        .client
                        .upload_stream(&mut reader, slice.size as usize, upload_name.clone())
                        .await
                    {
                        Ok(u) => {
                            if let Some(h) = reader.into_hasher() {
                                hasher = Some(h);
                            } else if upload_attempts > 0 {
                                // Re-hash this slice cleanly after a retry
                                let mut hf = File::open(local_path).await?;
                                hf.seek(SeekFrom::Start(slice.offset)).await?;
                                let mut rem = slice.size;
                                let mut tmp = vec![0u8; 64 * 1024];
                                while rem > 0 {
                                    let n = tokio::io::AsyncReadExt::read(
                                        &mut hf,
                                        &mut tmp[..(rem as usize).min(65536)],
                                    )
                                    .await?;
                                    if n == 0 {
                                        break;
                                    }
                                    if let Some(h) = hasher.as_mut() {
                                        h.update(&tmp[..n]);
                                    }
                                    rem -= n as u64;
                                }
                            }
                            break u;
                        }
                        Err(e) => {
                            let err_str = e.to_string();
                            upload_attempts += 1;
                            if upload_attempts <= 5
                                && (is_transient_network_error(&err_str)
                                    || parse_flood_wait_seconds(&err_str).is_some())
                            {
                                let wait_s = parse_flood_wait_seconds(&err_str)
                                    .map(|w| w + 1)
                                    .unwrap_or_else(|| (1u64 << upload_attempts.min(4)).min(30));
                                tracing::warn!(
                                    "upload_stream transient error (attempt {upload_attempts}/5): {err_str}; reconnecting in {wait_s}s"
                                );
                                tokio::time::sleep(std::time::Duration::from_secs(wait_s)).await;
                                let _ = self.reconnect().await;
                                continue;
                            }
                            return Err(CoreError::Telegram(format!(
                                "upload_stream failed after {upload_attempts} attempt(s): {err_str}"
                            )));
                        }
                    }
                };

                let caption = format!(
                    "t2d:{}:part{}:{}",
                    if encrypted { "enc" } else { "raw" },
                    slice.part_index,
                    slice.size
                );

                // Re-resolve chat in case reconnect() cleared cached storage_chat
                let active_chat = self.ensure_storage_channel(channel_title).await?;

                // Auto-retry on Telegram FLOOD_WAIT_X or transient socket reset up to 5 times
                let mut attempts = 0u8;
                let msg = loop {
                    match self
                        .client
                        .send_message(
                            active_chat,
                            InputMessage::text(caption.clone()).file(uploaded.clone()),
                        )
                        .await
                    {
                        Ok(m) => break m,
                        Err(e) => {
                            let err_str = e.to_string();
                            attempts += 1;
                            if attempts <= 5
                                && (parse_flood_wait_seconds(&err_str).is_some()
                                    || is_transient_network_error(&err_str))
                            {
                                let wait_s = parse_flood_wait_seconds(&err_str)
                                    .map(|w| w + 1)
                                    .unwrap_or_else(|| (1u64 << attempts.min(4)).min(30));
                                tokio::time::sleep(std::time::Duration::from_secs(wait_s)).await;
                                if is_transient_network_error(&err_str) {
                                    let _ = self.reconnect().await;
                                }
                                continue;
                            }
                            return Err(CoreError::Telegram(format!("send_message failed: {err_str}")));
                        }
                    }
                };

                uploaded_parts.push((
                    slice.part_index,
                    slice.offset,
                    slice.size,
                    active_chat.id,
                    msg.id(),
                ));
                if !encrypted && total_parts > 1 {
                    on_part_done(UploadCheckpoint {
                        part_index: slice.part_index,
                        offset: slice.offset,
                        size: slice.size,
                        telegram_channel_id: active_chat.id,
                        telegram_message_id: msg.id(),
                    });
                }

                bytes_sent += slice.size;
                let elapsed = start.elapsed().as_secs_f64().max(0.001);
                queue.update_progress(task_id, bytes_sent, (bytes_sent as f64 / elapsed) as u64);
                if let Some(delay) = queue.throttle_delay(slice.size as usize) {
                    tokio::time::sleep(delay).await;
                }
            }

            queue.set_status(task_id, TransferStatus::Completed);
            let sha256 = hasher
                .map(|h| hex::encode(h.finalize()))
                .unwrap_or_default();

            Ok(UploadedFileResult {
                size: total_size,
                sha256,
                encrypted,
                encryption_nonce_hex: nonce_hex,
                parts: uploaded_parts,
            })
        }

        /// Download a multi-part file from Telegram to a local destination path,
        /// resolving each part's originating chat (storage channel, Saved Messages, or imported Group/Channel),
        /// decrypting AES-256-CTR on the fly, and retrying transient socket drops.
        #[allow(clippy::too_many_arguments)]
        pub async fn download_to_local_file(
            &mut self,
            channel_title: &str,
            parts: &[FilePartRecord],
            dest_path: &Path,
            master_key: Option<&MasterKey>,
            nonce_hex: Option<&str>,
            queue: &TransferQueue,
            task_id: &str,
        ) -> Result<u64> {
            let nonce = decode_optional_nonce(nonce_hex)?;
            let start = Instant::now();

            // Parallel multi-part download path when file has >1 part
            if parts.len() > 1 {
                let total_len: u64 = parts
                    .iter()
                    .map(|p| p.offset.saturating_add(p.size))
                    .max()
                    .unwrap_or(0);
                // Pre-create destination file so parallel workers can write disjoint byte ranges safely
                {
                    let f = File::create(dest_path).await?;
                    f.set_len(total_len).await?;
                }

                // Resolve user chats and verified per-bot chats up front
                let mut resolved_parts = Vec::with_capacity(parts.len());
                for (idx, p) in parts.iter().enumerate() {
                    let user_chat = self
                        .resolve_chat_for_part(p.telegram_channel_id, channel_title)
                        .await?;
                    let mut bot_assignment: Option<(Client, PackedChat)> = None;
                    if !self.bot_pool.is_empty() && !idx.is_multiple_of(self.bot_pool.len() + 1) {
                        let bot_idx = idx % self.bot_pool.len();
                        if let Some(bot_chat) =
                            self.resolve_bot_chat(bot_idx, p.telegram_channel_id).await
                        {
                            bot_assignment = Some((self.bot_pool[bot_idx].clone(), bot_chat));
                        }
                    }
                    resolved_parts.push((p.clone(), user_chat, bot_assignment));
                }

                let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(3));
                let written_atomic = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
                let mut join_set: tokio::task::JoinSet<Result<()>> = tokio::task::JoinSet::new();

                for (part, user_chat, bot_assignment) in resolved_parts {
                    let permit = sem
                        .clone()
                        .acquire_owned()
                        .await
                        .map_err(|e| CoreError::Telegram(format!("semaphore error: {e}")))?;

                    let user_client = self.client.clone();
                    let (worker_client, worker_chat, started_with_bot) = match bot_assignment {
                        Some((bc, bchat)) => (bc, bchat, true),
                        None => (user_client.clone(), user_chat, false),
                    };

                    let dest = dest_path.to_path_buf();
                    let mk = master_key.cloned();
                    let q = queue.clone();
                    let tid = task_id.to_string();
                    let counter = written_atomic.clone();

                    join_set.spawn(async move {
                        let _permit = permit;
                        let mut active_client = worker_client;
                        let mut active_chat = worker_chat;
                        let mut using_bot = started_with_bot;
                        let mut attempts = 0u8;
                        loop {
                            let msgs = match active_client
                                .get_messages_by_id(active_chat, &[part.telegram_message_id])
                                .await
                            {
                                Ok(m) => m,
                                Err(e) => {
                                    attempts += 1;
                                    active_client = user_client.clone();
                                    active_chat = user_chat;
                                    using_bot = false;
                                    if attempts <= 4 {
                                        tokio::time::sleep(std::time::Duration::from_secs(
                                            1u64 << attempts.min(4),
                                        ))
                                        .await;
                                        continue;
                                    }
                                    return Err(CoreError::Telegram(format!(
                                        "parallel get_messages_by_id failed: {e}"
                                    )));
                                }
                            };
                            let Some(msg) = msgs.into_iter().flatten().next() else {
                                if using_bot {
                                    // Bot cannot see this message -> cleanly fall back to user client
                                    active_client = user_client.clone();
                                    active_chat = user_chat;
                                    using_bot = false;
                                    continue;
                                }
                                return Err(CoreError::NotFound(format!(
                                    "telegram message {}",
                                    part.telegram_message_id
                                )));
                            };
                            let media = msg.media().ok_or_else(|| {
                                CoreError::NotFound("message has no media".into())
                            })?;

                            let mut out = tokio::fs::OpenOptions::new()
                                .write(true)
                                .open(&dest)
                                .await?;
                            out.seek(SeekFrom::Start(part.offset)).await?;

                            let mut stream = active_client
                                .iter_download(&Downloadable::Media(media))
                                .chunk_size(MTPROTO_CHUNK_SIZE as i32);
                            let mut part_offset = part.offset;
                            let mut retry = false;

                            loop {
                                match stream.next().await {
                                    Ok(Some(mut chunk)) => {
                                        q.wait_if_paused(&tid).await;
                                        if let (Some(k), Some(n)) = (mk.as_ref(), nonce.as_ref()) {
                                            apply_ctr_at_offset(k, n, part_offset, &mut chunk)?;
                                        }
                                        out.write_all(&chunk).await?;
                                        part_offset += chunk.len() as u64;
                                        let tot = counter.fetch_add(
                                            chunk.len() as u64,
                                            std::sync::atomic::Ordering::Relaxed,
                                        ) + chunk.len() as u64;
                                        let elapsed = start.elapsed().as_secs_f64().max(0.001);
                                        q.update_progress(&tid, tot, (tot as f64 / elapsed) as u64);
                                        if let Some(delay) = q.throttle_delay(chunk.len()) {
                                            tokio::time::sleep(delay).await;
                                        }
                                    }
                                    Ok(None) => break,
                                    Err(e) => {
                                        attempts += 1;
                                        active_client = user_client.clone();
                                        active_chat = user_chat;
                                        using_bot = false;
                                        if attempts <= 4 {
                                            let err_str = e.to_string();
                                            let wait_s = parse_flood_wait_seconds(&err_str)
                                                .map(|w| w + 1)
                                                .unwrap_or_else(|| 1u64 << attempts.min(4));
                                            tokio::time::sleep(std::time::Duration::from_secs(
                                                wait_s,
                                            ))
                                            .await;
                                            retry = true;
                                            break;
                                        }
                                        return Err(CoreError::Telegram(format!(
                                            "parallel download chunk failed: {e}"
                                        )));
                                    }
                                }
                            }
                            out.flush().await?;
                            if !retry {
                                break;
                            }
                        }
                        Ok(())
                    });
                }

                while let Some(res) = join_set.join_next().await {
                    res.map_err(|e| CoreError::Telegram(format!("download join error: {e}")))??;
                }
                queue.set_status(task_id, TransferStatus::Completed);
                return Ok(total_len);
            }

            let mut out = File::create(dest_path).await?;
            let mut total_written = 0u64;

            for part in parts {
                let mut part_attempts = 0u8;
                loop {
                    let chat = self
                        .resolve_chat_for_part(part.telegram_channel_id, channel_title)
                        .await?;
                    let msgs_res = self
                        .client
                        .get_messages_by_id(chat, &[part.telegram_message_id])
                        .await;
                    let msgs = match msgs_res {
                        Ok(m) => m,
                        Err(e) => {
                            let err_str = e.to_string();
                            part_attempts += 1;
                            if part_attempts <= 4 && is_transient_network_error(&err_str) {
                                tokio::time::sleep(std::time::Duration::from_secs(
                                    1u64 << part_attempts.min(4),
                                ))
                                .await;
                                let _ = self.reconnect().await;
                                continue;
                            }
                            return Err(CoreError::Telegram(format!(
                                "get_messages_by_id failed: {err_str}"
                            )));
                        }
                    };
                    let msg = msgs.into_iter().flatten().next().ok_or_else(|| {
                        CoreError::NotFound(format!("telegram message {}", part.telegram_message_id))
                    })?;
                    let media = msg
                        .media()
                        .ok_or_else(|| CoreError::NotFound("message has no media".into()))?;

                    let mut stream = self
                        .client
                        .iter_download(&Downloadable::Media(media))
                        .chunk_size(MTPROTO_CHUNK_SIZE as i32);

                    let mut part_offset = part.offset;
                    out.seek(SeekFrom::Start(part.offset)).await?;
                    let mut retry_part = false;

                    loop {
                        match stream.next().await {
                            Ok(Some(mut chunk)) => {
                                queue.wait_if_paused(task_id).await;
                                if let (Some(mk), Some(n)) = (master_key, nonce.as_ref()) {
                                    apply_ctr_at_offset(mk, n, part_offset, &mut chunk)?;
                                }
                                out.write_all(&chunk).await?;
                                part_offset += chunk.len() as u64;
                                total_written = total_written.max(part_offset);

                                let elapsed = start.elapsed().as_secs_f64().max(0.001);
                                queue.update_progress(
                                    task_id,
                                    total_written,
                                    (total_written as f64 / elapsed) as u64,
                                );
                                if let Some(delay) = queue.throttle_delay(chunk.len()) {
                                    tokio::time::sleep(delay).await;
                                }
                            }
                            Ok(None) => break,
                            Err(e) => {
                                let err_str = e.to_string();
                                part_attempts += 1;
                                if part_attempts <= 4
                                    && (is_transient_network_error(&err_str)
                                        || parse_flood_wait_seconds(&err_str).is_some())
                                {
                                    let wait_s = parse_flood_wait_seconds(&err_str)
                                        .map(|w| w + 1)
                                        .unwrap_or_else(|| 1u64 << part_attempts.min(4));
                                    tokio::time::sleep(std::time::Duration::from_secs(wait_s)).await;
                                    let _ = self.reconnect().await;
                                    retry_part = true;
                                    break;
                                }
                                return Err(CoreError::Telegram(format!(
                                    "download chunk failed: {err_str}"
                                )));
                            }
                        }
                    }

                    if !retry_part {
                        break;
                    }
                }
            }

            out.flush().await?;
            queue.set_status(task_id, TransferStatus::Completed);
            Ok(total_written)
        }

        /// Stream ONLY the requested byte range `[offset..offset+len)` from Telegram
        /// using `skip_chunks` + AES-256-CTR seek (enables instant video playback & seeking
        /// without downloading the entire file!).
        pub async fn download_range(
            &mut self,
            channel_title: &str,
            parts: &[FilePartRecord],
            offset: u64,
            len: usize,
            master_key: Option<&MasterKey>,
            nonce_hex: Option<&str>,
        ) -> Result<Vec<u8>> {
            if len == 0 || parts.is_empty() {
                return Ok(Vec::new());
            }
            let nonce = decode_optional_nonce(nonce_hex)?;
            let mut result = Vec::with_capacity(len);
            let mut cursor = offset;
            let end = offset.saturating_add(len as u64);

            for part in parts {
                let part_end = part.offset.saturating_add(part.size);
                if cursor >= part_end || end <= part.offset {
                    continue;
                }

                let chat = self.resolve_chat_for_part(part.telegram_channel_id, channel_title).await?;
                let msgs = self
                    .client
                    .get_messages_by_id(chat, &[part.telegram_message_id])
                    .await
                    .map_err(|e| CoreError::Telegram(format!("get_messages_by_id failed: {e}")))?;
                let msg = msgs.into_iter().flatten().next().ok_or_else(|| {
                    CoreError::NotFound(format!("telegram message {}", part.telegram_message_id))
                })?;
                let media = msg
                    .media()
                    .ok_or_else(|| CoreError::NotFound("message has no media".into()))?;

                let rel_offset = cursor - part.offset;
                let chunk_sz = MTPROTO_CHUNK_SIZE as u64;
                let skip_chunks = (rel_offset / chunk_sz) as i32;
                let mut skip_in_first = (rel_offset % chunk_sz) as usize;

                let mut stream = self
                    .client
                    .iter_download(&Downloadable::Media(media))
                    .chunk_size(MTPROTO_CHUNK_SIZE as i32)
                    .skip_chunks(skip_chunks);

                let mut chunk_file_offset = part.offset + (skip_chunks as u64) * chunk_sz;
                while cursor < end && cursor < part_end {
                    let Some(mut chunk) = stream
                        .next()
                        .await
                        .map_err(|e| CoreError::Telegram(format!("range chunk failed: {e}")))?
                    else {
                        break;
                    };

                    if let (Some(mk), Some(n)) = (master_key, nonce.as_ref()) {
                        apply_ctr_at_offset(mk, n, chunk_file_offset, &mut chunk)?;
                    }
                    chunk_file_offset += chunk.len() as u64;

                    if skip_in_first < chunk.len() {
                        let need = (end - cursor).min((chunk.len() - skip_in_first) as u64) as usize;
                        result.extend_from_slice(&chunk[skip_in_first..skip_in_first + need]);
                        cursor += need as u64;
                    }
                    skip_in_first = 0;
                }
            }

            Ok(result)
        }

        async fn resolve_chat_for_part(
            &mut self,
            channel_id: i64,
            fallback_title: &str,
        ) -> Result<PackedChat> {
            if let Some(&cached) = self.dialog_cache.get(&channel_id) {
                return Ok(cached);
            }
            if let Some(storage) = self.storage_chat
                && storage.id == channel_id
            {
                return Ok(storage);
            }
            let me = self
                .client
                .get_me()
                .await
                .map_err(|e| CoreError::Telegram(e.to_string()))?;
            if channel_id == me.id() {
                let packed = me.pack();
                self.dialog_cache.insert(channel_id, packed);
                return Ok(packed);
            }

            // Scan dialogs once to resolve imported groups/channels and populate cache
            let mut iter = self.client.iter_dialogs();
            while let Some(d) = iter
                .next()
                .await
                .map_err(|e| CoreError::Telegram(e.to_string()))?
            {
                let packed = d.chat().pack();
                self.dialog_cache.insert(d.chat().id(), packed);
                if d.chat().id() == channel_id {
                    return Ok(packed);
                }
            }

            self.ensure_storage_channel(fallback_title).await
        }

        /// List user's Telegram groups, channels, and Saved Messages for selective 0-byte import.
        pub async fn list_dialogs(&mut self, max_dialogs: usize) -> Result<Vec<DialogSummary>> {
            let mut out = Vec::new();
            let me = self
                .client
                .get_me()
                .await
                .map_err(|e| CoreError::Telegram(e.to_string()))?;
            out.push(DialogSummary {
                id: me.id(),
                title: "Saved Messages".to_string(),
                kind: "Saved".to_string(),
            });

            let mut iter = self.client.iter_dialogs();
            while out.len() < max_dialogs {
                let Some(dialog) = iter
                    .next()
                    .await
                    .map_err(|e| CoreError::Telegram(format!("iter_dialogs failed: {e}")))?
                else {
                    break;
                };
                let chat = dialog.chat();
                match chat {
                    Chat::Channel(ch) => {
                        out.push(DialogSummary {
                            id: chat.id(),
                            title: ch.title().to_string(),
                            kind: "Channel".to_string(),
                        });
                    }
                    Chat::Group(gr) => {
                        out.push(DialogSummary {
                            id: chat.id(),
                            title: gr.title().to_string(),
                            kind: "Group".to_string(),
                        });
                    }
                    _ => {}
                }
            }
            Ok(out)
        }

        /// Import documents & photos from ANY Telegram dialog (Saved Messages, Group, or Channel).
        pub async fn import_from_dialog(
            &mut self,
            dialog_id: i64,
            max_messages: usize,
        ) -> Result<Vec<ImportedMediaItem>> {
            let me = self
                .client
                .get_me()
                .await
                .map_err(|e| CoreError::Telegram(e.to_string()))?;

            let target_chat = if dialog_id == me.id() {
                me.pack()
            } else {
                let mut found = None;
                let mut iter = self.client.iter_dialogs();
                while let Some(d) = iter
                    .next()
                    .await
                    .map_err(|e| CoreError::Telegram(e.to_string()))?
                {
                    if d.chat().id() == dialog_id {
                        found = Some(d.chat().pack());
                        break;
                    }
                }
                found.ok_or_else(|| CoreError::NotFound(format!("dialog {dialog_id}")))?
            };

            let mut iter = self.client.iter_messages(target_chat).limit(max_messages);
            let mut imported = Vec::new();
            while let Some(msg) = iter
                .next()
                .await
                .map_err(|e| CoreError::Telegram(format!("iter_messages failed: {e}")))?
            {
                let Some(media) = msg.media() else {
                    continue;
                };
                match media {
                    grammers_client::types::Media::Document(doc) => {
                        let raw_name = doc.name();
                        let name = if raw_name.is_empty() {
                            format!("telegram_doc_{}.bin", msg.id())
                        } else {
                            raw_name.to_string()
                        };
                        let size = doc.size() as u64;
                        let mime_type = doc.mime_type().map(|m| m.to_string());
                        let category = crate::cache::classify_filename(&name).to_string();
                        imported.push(ImportedMediaItem {
                            name,
                            category,
                            size,
                            mime_type,
                            telegram_channel_id: target_chat.id,
                            telegram_message_id: msg.id(),
                        });
                    }
                    grammers_client::types::Media::Photo(photo) => {
                        let name = format!("telegram_photo_{}.jpg", msg.id());
                        let size = photo.size() as u64;
                        imported.push(ImportedMediaItem {
                            name,
                            category: "Photos".to_string(),
                            size,
                            mime_type: Some("image/jpeg".to_string()),
                            telegram_channel_id: target_chat.id,
                            telegram_message_id: msg.id(),
                        });
                    }
                    _ => {}
                }
            }
            Ok(imported)
        }

        /// Verify and connect Bot Pool tokens in parallel using `grammers-client::Client::bot_sign_in`.
        pub async fn connect_bot_pool(
            api_id: i32,
            api_hash: &str,
            tokens: &[String],
        ) -> Vec<Client> {
            let mut handles = Vec::new();
            for token in tokens {
                let tok = token.clone();
                let hash = api_hash.to_string();
                handles.push(tokio::spawn(async move {
                    let client = Client::connect(Config {
                        session: Session::new(),
                        api_id,
                        api_hash: hash,
                        params: Default::default(),
                    })
                    .await
                    .ok()?;
                    client.bot_sign_in(&tok).await.ok()?;
                    Some(client)
                }));
            }
            let mut active = Vec::new();
            for h in handles {
                if let Ok(Some(c)) = h.await {
                    active.push(c);
                }
            }
            active
        }

        /// Import existing documents & photos from Telegram Saved Messages (0 bytes re-uploaded!).
        pub async fn import_from_saved_messages(
            &mut self,
            max_messages: usize,
        ) -> Result<Vec<ImportedMediaItem>> {
            let me = self
                .client
                .get_me()
                .await
                .map_err(|e| CoreError::Telegram(format!("get_me failed: {e}")))?;
            let chat = me.pack();
            let mut iter = self.client.iter_messages(chat).limit(max_messages);
            let mut imported = Vec::new();

            while let Some(msg) = iter
                .next()
                .await
                .map_err(|e| CoreError::Telegram(format!("iter_messages failed: {e}")))?
            {
                let Some(media) = msg.media() else {
                    continue;
                };
                match media {
                    grammers_client::types::Media::Document(doc) => {
                        let raw_name = doc.name();
                        let name = if raw_name.is_empty() {
                            format!("telegram_doc_{}.bin", msg.id())
                        } else {
                            raw_name.to_string()
                        };
                        let size = doc.size() as u64;
                        let mime_type = doc.mime_type().map(|m| m.to_string());
                        let category = crate::cache::classify_filename(&name).to_string();
                        imported.push(ImportedMediaItem {
                            name,
                            category,
                            size,
                            mime_type,
                            telegram_channel_id: chat.id,
                            telegram_message_id: msg.id(),
                        });
                    }
                    grammers_client::types::Media::Photo(photo) => {
                        let name = format!("telegram_photo_{}.jpg", msg.id());
                        let size = photo.size() as u64;
                        imported.push(ImportedMediaItem {
                            name,
                            category: "Photos".to_string(),
                            size,
                            mime_type: Some("image/jpeg".to_string()),
                            telegram_channel_id: chat.id,
                            telegram_message_id: msg.id(),
                        });
                    }
                    _ => {}
                }
            }

            Ok(imported)
        }

        /// Upload a JSON snapshot of the SQLite index (encrypted with AES-256-GCM when
        /// `master_key` is provided) and pin it in the storage channel.
        pub async fn push_sync_snapshot(
            &mut self,
            channel_title: &str,
            snapshot: &DriveSnapshot,
            master_key: Option<&MasterKey>,
        ) -> Result<i32> {
            let chat = self.ensure_storage_channel(channel_title).await?;
            let plain_bytes = serde_json::to_vec(snapshot)?;
            let (payload, file_name) = if let Some(mk) = master_key {
                (encrypt_blob_gcm(mk, &plain_bytes)?, "tele2drive-index.enc".to_string())
            } else {
                (plain_bytes, "tele2drive-index.json".to_string())
            };
            let mut cursor = Cursor::new(payload);
            let len = cursor.get_ref().len();

            let uploaded = self
                .client
                .upload_stream(&mut cursor, len, file_name)
                .await
                .map_err(|e| CoreError::Telegram(format!("snapshot upload failed: {e}")))?;

            let msg = self
                .client
                .send_message(
                    chat,
                    InputMessage::text(format!("{SNAPSHOT_MARKER} {}", snapshot.exported_at))
                        .file(uploaded),
                )
                .await
                .map_err(|e| CoreError::Telegram(format!("snapshot send failed: {e}")))?;

            self.client
                .pin_message(chat, msg.id())
                .await
                .map_err(|e| CoreError::Telegram(format!("pin_message failed: {e}")))?;

            Ok(msg.id())
        }

        /// Pull the pinned SQLite index snapshot from the storage channel (decrypting AES-256-GCM if encrypted).
        pub async fn pull_sync_snapshot(
            &mut self,
            channel_title: &str,
            master_key: Option<&MasterKey>,
        ) -> Result<Option<DriveSnapshot>> {
            let chat = self.ensure_storage_channel(channel_title).await?;
            let Some(pinned) = self
                .client
                .get_pinned_message(chat)
                .await
                .map_err(|e| CoreError::Telegram(format!("get_pinned_message failed: {e}")))?
            else {
                return Ok(None);
            };

            let Some(media) = pinned.media() else {
                return Ok(None);
            };

            let mut bytes = Vec::new();
            let mut stream = self.client.iter_download(&Downloadable::Media(media));
            while let Some(chunk) = stream
                .next()
                .await
                .map_err(|e| CoreError::Telegram(format!("snapshot download failed: {e}")))?
            {
                bytes.extend_from_slice(&chunk);
            }

            let json_bytes = if is_encrypted_blob(&bytes) {
                let mk = master_key.ok_or_else(|| {
                    CoreError::Crypto(
                        "Remote sync snapshot is encrypted — unlock Master Key first.".into(),
                    )
                })?;
                decrypt_blob_gcm(mk, &bytes)?
            } else {
                bytes
            };

            let snap: DriveSnapshot = serde_json::from_slice(&json_bytes)?;
            Ok(Some(snap))
        }

        /// Verify that a batch of `(file_id, file_name, channel_id, message_id)` records still
        /// exist in Telegram. Returns the list of `(file_id, file_name)` entries whose Telegram
        /// messages are missing/deleted.
        pub async fn verify_cloud_integrity(
            &mut self,
            channel_title: &str,
            items: &[(String, String, i64, i32)],
        ) -> Result<Vec<(String, String)>> {
            let mut by_channel: HashMap<i64, Vec<(String, String, i32)>> = HashMap::new();
            for (fid, fname, cid, mid) in items {
                by_channel
                    .entry(*cid)
                    .or_default()
                    .push((fid.clone(), fname.clone(), *mid));
            }

            let mut missing = Vec::new();
            for (cid, entries) in by_channel {
                let chat = match self.resolve_chat_for_part(cid, channel_title).await {
                    Ok(c) => c,
                    Err(_) => {
                        for (fid, fname, _) in entries {
                            missing.push((fid, fname));
                        }
                        continue;
                    }
                };
                for chunk in entries.chunks(100) {
                    let ids: Vec<i32> = chunk.iter().map(|(_, _, mid)| *mid).collect();
                    let msgs = self
                        .client
                        .get_messages_by_id(chat, &ids)
                        .await
                        .map_err(|e| CoreError::Telegram(format!("verify_cloud_integrity: {e}")))?;
                    for (idx, msg_opt) in msgs.into_iter().enumerate() {
                        if msg_opt.is_none()
                            && let Some((fid, fname, _)) = chunk.get(idx)
                        {
                            missing.push((fid.clone(), fname.clone()));
                        }
                    }
                }
            }
            Ok(missing)
        }

        pub fn raw_client(&self) -> &Client {
            &self.client
        }
    }

    fn decode_optional_nonce(nonce_hex: Option<&str>) -> Result<Option<[u8; 16]>> {
        let Some(hex_str) = nonce_hex else {
            return Ok(None);
        };
        let bytes = hex::decode(hex_str)
            .map_err(|e| CoreError::Crypto(format!("invalid nonce hex: {e}")))?;
        if bytes.len() != 16 {
            return Err(CoreError::Crypto("invalid AES-CTR nonce length".into()));
        }
        let mut arr = [0u8; 16];
        arr.copy_from_slice(&bytes);
        Ok(Some(arr))
    }
}

#[cfg(feature = "telegram-mtproto")]
pub use live::TelegramClient;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phone_normalization_handles_indonesian_and_e164() {
        assert_eq!(normalize_phone_number("81274225636", "+62"), "+6281274225636");
        assert_eq!(normalize_phone_number("081274225636", "+62"), "+6281274225636");
        assert_eq!(normalize_phone_number("6281274225636", "+62"), "+6281274225636");
        assert_eq!(normalize_phone_number("+62 812-7422-5636", "+62"), "+6281274225636");
        assert_eq!(normalize_phone_number("+1 (415) 555-0100", "+62"), "+14155550100");
    }

    #[test]
    fn base64url_no_pad_works() {
        assert_eq!(base64url_encode_no_pad(b"hello"), "aGVsbG8");
        assert_eq!(base64url_encode_no_pad(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn transient_network_error_detection() {
        assert!(is_transient_network_error(
            "IO failed: An existing connection was forcibly closed by the remote host. (os error 10054)"
        ));
        assert!(is_transient_network_error("connection reset by peer"));
        assert!(!is_transient_network_error("PHONE_NUMBER_INVALID"));
    }
}
