use std::path::Path;

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{CoreError, Result};

/// Maximum single Telegram document size before splitting (1.9 GiB).
pub const MAX_PART_SIZE: u64 = 1_900 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FolderRecord {
    pub id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub telegram_channel_id: Option<i64>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileRecord {
    pub id: String,
    pub folder_id: String,
    pub name: String,
    pub size: u64,
    pub sha256: Option<String>,
    pub mime_type: Option<String>,
    pub encrypted: bool,
    pub encryption_nonce_hex: Option<String>,
    #[serde(default)]
    pub pinned_offline: bool,
    #[serde(default)]
    pub compressed: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadCheckpoint {
    pub part_index: u32,
    pub offset: u64,
    pub size: u64,
    pub telegram_channel_id: i64,
    pub telegram_message_id: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilePartRecord {
    pub id: i64,
    pub file_id: String,
    pub part_index: u32,
    pub offset: u64,
    pub size: u64,
    pub telegram_channel_id: i64,
    pub telegram_message_id: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileVersionRecord {
    pub id: i64,
    pub file_id: String,
    pub version_num: u32,
    pub size: u64,
    pub sha256: Option<String>,
    pub encrypted: bool,
    pub encryption_nonce_hex: Option<String>,
    pub parts_json: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DriveStats {
    pub total_files: u64,
    pub total_folders: u64,
    pub total_bytes: u64,
    pub trashed_files: u64,
}

#[derive(Debug, Clone)]
pub enum DirEntry {
    Folder(FolderRecord),
    File(FileRecord),
}

pub struct IndexStore {
    conn: Connection,
}

impl IndexStore {
    pub const ROOT_FOLDER_ID: &'static str = "root";

    pub(crate) fn conn(&self) -> &Connection {
        &self.conn
    }

    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    /// Switch the underlying SQLite database to another account's DB file in-place.
    pub fn switch_database(&mut self, new_path: &Path) -> Result<()> {
        let new_conn = Connection::open(new_path)?;
        self.conn = new_conn;
        self.init_schema()?;
        Ok(())
    }

    fn init_schema(&self) -> Result<()> {
        self.conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;
            PRAGMA synchronous = NORMAL;

            CREATE TABLE IF NOT EXISTS folders (
                id TEXT PRIMARY KEY,
                parent_id TEXT REFERENCES folders(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                telegram_channel_id INTEGER,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                deleted_at TEXT
            );

            CREATE UNIQUE INDEX IF NOT EXISTS idx_folders_parent_name
                ON folders(COALESCE(parent_id, ''), name)
                WHERE deleted_at IS NULL;

            CREATE TABLE IF NOT EXISTS files (
                id TEXT PRIMARY KEY,
                folder_id TEXT NOT NULL REFERENCES folders(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                size INTEGER NOT NULL DEFAULT 0,
                sha256 TEXT,
                mime_type TEXT,
                encrypted INTEGER NOT NULL DEFAULT 0,
                encryption_nonce_hex TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                deleted_at TEXT
            );

            CREATE UNIQUE INDEX IF NOT EXISTS idx_files_folder_name
                ON files(folder_id, name)
                WHERE deleted_at IS NULL;

            CREATE INDEX IF NOT EXISTS idx_files_sha256
                ON files(sha256)
                WHERE sha256 IS NOT NULL AND deleted_at IS NULL;

            CREATE TABLE IF NOT EXISTS file_parts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
                part_index INTEGER NOT NULL,
                offset INTEGER NOT NULL,
                size INTEGER NOT NULL,
                telegram_channel_id INTEGER NOT NULL,
                telegram_message_id INTEGER NOT NULL,
                UNIQUE(file_id, part_index)
            );

            CREATE TABLE IF NOT EXISTS sync_state (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS file_versions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
                version_num INTEGER NOT NULL,
                size INTEGER NOT NULL,
                sha256 TEXT,
                encrypted INTEGER NOT NULL DEFAULT 0,
                encryption_nonce_hex TEXT,
                parts_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_file_versions_file_id
                ON file_versions(file_id, version_num DESC);

            CREATE TABLE IF NOT EXISTS upload_checkpoints (
                file_path TEXT NOT NULL,
                folder_id TEXT NOT NULL,
                total_size INTEGER NOT NULL,
                file_mtime INTEGER NOT NULL DEFAULT 0,
                part_index INTEGER NOT NULL,
                offset INTEGER NOT NULL,
                size INTEGER NOT NULL,
                telegram_channel_id INTEGER NOT NULL,
                telegram_message_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (file_path, folder_id, part_index)
            );

            CREATE VIRTUAL TABLE IF NOT EXISTS files_fts USING fts5(
                file_id UNINDEXED,
                name,
                mime_type
            );
            "#,
        )?;

        // Idempotent schema migrations for existing databases
        let _ = self.conn.execute(
            "ALTER TABLE files ADD COLUMN pinned_offline INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let _ = self.conn.execute(
            "ALTER TABLE files ADD COLUMN compressed INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let _ = self.conn.execute(
            "ALTER TABLE upload_checkpoints ADD COLUMN file_mtime INTEGER NOT NULL DEFAULT 0",
            [],
        );

        // Ensure root folder exists
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT OR IGNORE INTO folders (id, parent_id, name, created_at, updated_at)
             VALUES (?1, NULL, '/', ?2, ?2)",
            params![Self::ROOT_FOLDER_ID, now],
        )?;
        Ok(())
    }

    pub fn create_folder(
        &self,
        parent_id: &str,
        name: &str,
        telegram_channel_id: Option<i64>,
    ) -> Result<FolderRecord> {
        let name = validate_name(name)?;
        let now = Utc::now();
        let id = Uuid::new_v4().to_string();
        let ts = now.to_rfc3339();

        self.conn
            .execute(
                "INSERT INTO folders (id, parent_id, name, telegram_channel_id, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
                params![id, parent_id, name, telegram_channel_id, ts],
            )
            .map_err(map_unique_err(name))?;

        Ok(FolderRecord {
            id,
            parent_id: Some(parent_id.to_string()),
            name: name.to_string(),
            telegram_channel_id,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
    }

    pub fn get_folder(&self, id: &str) -> Result<FolderRecord> {
        self.conn
            .query_row(
                "SELECT id, parent_id, name, telegram_channel_id, created_at, updated_at, deleted_at
                 FROM folders WHERE id = ?1",
                params![id],
                row_to_folder,
            )
            .optional()?
            .ok_or_else(|| CoreError::NotFound(format!("folder {id}")))
    }

    /// Fast O(1) indexed primary-key lookup for a single file record.
    pub fn get_file(&self, id: &str) -> Result<FileRecord> {
        self.conn
            .query_row(
                "SELECT id, folder_id, name, size, sha256, mime_type, encrypted, encryption_nonce_hex,
                        created_at, updated_at, deleted_at, pinned_offline, compressed
                 FROM files WHERE id = ?1",
                params![id],
                row_to_file,
            )
            .optional()?
            .ok_or_else(|| CoreError::NotFound(format!("file {id}")))
    }

    pub fn find_child_folder(&self, parent_id: &str, name: &str) -> Result<Option<FolderRecord>> {
        self.conn
            .query_row(
                "SELECT id, parent_id, name, telegram_channel_id, created_at, updated_at, deleted_at
                 FROM folders
                 WHERE parent_id = ?1 AND name = ?2 COLLATE NOCASE AND deleted_at IS NULL",
                params![parent_id, name],
                row_to_folder,
            )
            .optional()
            .map_err(CoreError::from)
    }

    pub fn find_child_file(&self, folder_id: &str, name: &str) -> Result<Option<FileRecord>> {
        self.conn
            .query_row(
                "SELECT id, folder_id, name, size, sha256, mime_type, encrypted, encryption_nonce_hex,
                        created_at, updated_at, deleted_at, pinned_offline, compressed
                 FROM files
                 WHERE folder_id = ?1 AND name = ?2 COLLATE NOCASE AND deleted_at IS NULL",
                params![folder_id, name],
                row_to_file,
            )
            .optional()
            .map_err(CoreError::from)
    }

    /// Resolve a virtual path like `/Photos/2026/holiday.jpg` or `\Photos\2026`.
    pub fn resolve_path(&self, virtual_path: &str) -> Result<DirEntry> {
        let segments = split_virtual_path(virtual_path);
        if segments.is_empty() {
            return Ok(DirEntry::Folder(self.get_folder(Self::ROOT_FOLDER_ID)?));
        }

        let mut current_folder_id = Self::ROOT_FOLDER_ID.to_string();
        for (idx, seg) in segments.iter().enumerate() {
            let is_last = idx + 1 == segments.len();
            if let Some(folder) = self.find_child_folder(&current_folder_id, seg)? {
                if is_last {
                    return Ok(DirEntry::Folder(folder));
                }
                current_folder_id = folder.id;
            } else if is_last {
                if let Some(file) = self.find_child_file(&current_folder_id, seg)? {
                    return Ok(DirEntry::File(file));
                }
                return Err(CoreError::NotFound(virtual_path.to_string()));
            } else {
                return Err(CoreError::NotFound(virtual_path.to_string()));
            }
        }

        Err(CoreError::NotFound(virtual_path.to_string()))
    }

    pub fn list_folder(&self, folder_id: &str) -> Result<Vec<DirEntry>> {
        let mut entries = Vec::new();

        {
            let mut stmt = self.conn.prepare(
                "SELECT id, parent_id, name, telegram_channel_id, created_at, updated_at, deleted_at
                 FROM folders
                 WHERE parent_id = ?1 AND deleted_at IS NULL
                 ORDER BY name COLLATE NOCASE ASC",
            )?;
            let rows = stmt.query_map(params![folder_id], row_to_folder)?;
            for row in rows {
                entries.push(DirEntry::Folder(row?));
            }
        }

        {
            let mut stmt = self.conn.prepare(
                "SELECT id, folder_id, name, size, sha256, mime_type, encrypted, encryption_nonce_hex,
                        created_at, updated_at, deleted_at, pinned_offline, compressed
                 FROM files
                 WHERE folder_id = ?1 AND deleted_at IS NULL
                 ORDER BY name COLLATE NOCASE ASC",
            )?;
            let rows = stmt.query_map(params![folder_id], row_to_file)?;
            for row in rows {
                entries.push(DirEntry::File(row?));
            }
        }

        Ok(entries)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_file(
        &self,
        folder_id: &str,
        name: &str,
        size: u64,
        sha256: Option<&str>,
        mime_type: Option<&str>,
        encrypted: bool,
        encryption_nonce_hex: Option<&str>,
        parts: &[(u32, u64, u64, i64, i32)],
    ) -> Result<FileRecord> {
        let name = validate_name(name)?;
        let now = Utc::now();
        let ts = now.to_rfc3339();

        let existing = self.find_child_file(folder_id, name)?;
        let file_id = existing
            .as_ref()
            .map(|f| f.id.clone())
            .unwrap_or_else(|| Uuid::new_v4().to_string());

        let existing_parts = if let Some(ref prev) = existing {
            self.get_file_parts(&prev.id)?
        } else {
            Vec::new()
        };

        let tx = self.conn.unchecked_transaction()?;
        if let Some(prev) = existing.as_ref() {
            // Preserve previous revision in file_versions when size/hash changes
            if !existing_parts.is_empty() && (prev.size != size || prev.sha256.as_deref() != sha256) {
                let next_ver: i64 = tx
                    .query_row(
                        "SELECT COALESCE(MAX(version_num), 0) + 1 FROM file_versions WHERE file_id = ?1",
                        params![prev.id],
                        |r| r.get(0),
                    )
                    .unwrap_or(1);
                let parts_json = serde_json::to_string(&existing_parts).unwrap_or_else(|_| "[]".into());
                tx.execute(
                    "INSERT INTO file_versions (
                        file_id, version_num, size, sha256, encrypted, encryption_nonce_hex,
                        parts_json, created_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        prev.id,
                        next_ver,
                        prev.size as i64,
                        prev.sha256,
                        prev.encrypted as i32,
                        prev.encryption_nonce_hex,
                        parts_json,
                        prev.updated_at.to_rfc3339(),
                    ],
                )?;
            }

            tx.execute(
                "UPDATE files
                 SET size = ?1, sha256 = ?2, mime_type = ?3, encrypted = ?4,
                     encryption_nonce_hex = ?5, updated_at = ?6
                 WHERE id = ?7",
                params![
                    size as i64,
                    sha256,
                    mime_type,
                    encrypted as i32,
                    encryption_nonce_hex,
                    ts,
                    file_id
                ],
            )?;
            tx.execute("DELETE FROM file_parts WHERE file_id = ?1", params![file_id])?;
            tx.execute("DELETE FROM files_fts WHERE file_id = ?1", params![file_id])?;
        } else {
            tx.execute(
                "INSERT INTO files (
                    id, folder_id, name, size, sha256, mime_type, encrypted,
                    encryption_nonce_hex, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
                params![
                    file_id,
                    folder_id,
                    name,
                    size as i64,
                    sha256,
                    mime_type,
                    encrypted as i32,
                    encryption_nonce_hex,
                    ts
                ],
            )?;
        }

        for &(part_index, offset, part_size, channel_id, message_id) in parts {
            tx.execute(
                "INSERT INTO file_parts (
                    file_id, part_index, offset, size, telegram_channel_id, telegram_message_id
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    file_id,
                    part_index as i64,
                    offset as i64,
                    part_size as i64,
                    channel_id,
                    message_id
                ],
            )?;
        }

        tx.execute(
            "INSERT INTO files_fts (file_id, name, mime_type) VALUES (?1, ?2, ?3)",
            params![file_id, name, mime_type.unwrap_or("")],
        )?;
        tx.commit()?;

        self.find_child_file(folder_id, name)?
            .ok_or_else(|| CoreError::NotFound(file_id))
    }

    pub fn get_file_parts(&self, file_id: &str) -> Result<Vec<FilePartRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, file_id, part_index, offset, size, telegram_channel_id, telegram_message_id
             FROM file_parts
             WHERE file_id = ?1
             ORDER BY part_index ASC",
        )?;
        let rows = stmt.query_map(params![file_id], |r| {
            Ok(FilePartRecord {
                id: r.get(0)?,
                file_id: r.get(1)?,
                part_index: r.get::<_, i64>(2)? as u32,
                offset: r.get::<_, i64>(3)? as u64,
                size: r.get::<_, i64>(4)? as u64,
                telegram_channel_id: r.get(5)?,
                telegram_message_id: r.get(6)?,
            })
        })?;
        let mut parts = Vec::new();
        for r in rows {
            parts.push(r?);
        }
        Ok(parts)
    }

    /// Deduplication lookup: find an existing active file with matching SHA-256.
    pub fn find_by_sha256(&self, sha256: &str) -> Result<Option<FileRecord>> {
        self.conn
            .query_row(
                "SELECT id, folder_id, name, size, sha256, mime_type, encrypted, encryption_nonce_hex,
                        created_at, updated_at, deleted_at, pinned_offline, compressed
                 FROM files
                 WHERE sha256 = ?1 AND deleted_at IS NULL
                 LIMIT 1",
                params![sha256],
                row_to_file,
            )
            .optional()
            .map_err(CoreError::from)
    }

    pub fn rename_file(&self, file_id: &str, new_name: &str) -> Result<()> {
        let new_name = validate_name(new_name)?;
        let ts = Utc::now().to_rfc3339();
        let tx = self.conn.unchecked_transaction()?;
        let affected = tx
            .execute(
                "UPDATE files SET name = ?1, updated_at = ?2 WHERE id = ?3 AND deleted_at IS NULL",
                params![new_name, ts, file_id],
            )
            .map_err(map_unique_err(new_name))?;
        if affected == 0 {
            return Err(CoreError::NotFound(file_id.to_string()));
        }
        tx.execute(
            "UPDATE files_fts SET name = ?1 WHERE file_id = ?2",
            params![new_name, file_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn move_file(&self, file_id: &str, target_folder_id: &str) -> Result<()> {
        let ts = Utc::now().to_rfc3339();
        let affected = self.conn.execute(
            "UPDATE files SET folder_id = ?1, updated_at = ?2 WHERE id = ?3 AND deleted_at IS NULL",
            params![target_folder_id, ts, file_id],
        )?;
        if affected == 0 {
            return Err(CoreError::NotFound(file_id.to_string()));
        }
        Ok(())
    }

    pub fn rename_folder(&self, folder_id: &str, new_name: &str) -> Result<()> {
        if folder_id == Self::ROOT_FOLDER_ID {
            return Err(CoreError::InvalidPath("cannot rename root folder".into()));
        }
        let new_name = validate_name(new_name)?;
        let ts = Utc::now().to_rfc3339();
        let affected = self
            .conn
            .execute(
                "UPDATE folders SET name = ?1, updated_at = ?2 WHERE id = ?3 AND deleted_at IS NULL",
                params![new_name, ts, folder_id],
            )
            .map_err(map_unique_err(new_name))?;
        if affected == 0 {
            return Err(CoreError::NotFound(folder_id.to_string()));
        }
        Ok(())
    }

    pub fn soft_delete_folder(&self, folder_id: &str) -> Result<()> {
        if folder_id == Self::ROOT_FOLDER_ID {
            return Err(CoreError::InvalidPath("cannot delete root folder".into()));
        }
        let ts = Utc::now().to_rfc3339();
        let affected = self.conn.execute(
            "UPDATE folders SET deleted_at = ?1, updated_at = ?1 WHERE id = ?2 AND deleted_at IS NULL",
            params![ts, folder_id],
        )?;
        if affected == 0 {
            return Err(CoreError::NotFound(folder_id.to_string()));
        }
        Ok(())
    }

    pub fn soft_delete_file(&self, file_id: &str) -> Result<()> {
        let ts = Utc::now().to_rfc3339();
        let tx = self.conn.unchecked_transaction()?;
        let affected = tx.execute(
            "UPDATE files SET deleted_at = ?1, updated_at = ?1 WHERE id = ?2 AND deleted_at IS NULL",
            params![ts, file_id],
        )?;
        if affected == 0 {
            return Err(CoreError::NotFound(file_id.to_string()));
        }
        tx.execute("DELETE FROM files_fts WHERE file_id = ?1", params![file_id])?;
        tx.commit()?;
        Ok(())
    }

    pub fn restore_file(&self, file_id: &str) -> Result<()> {
        let ts = Utc::now().to_rfc3339();
        let tx = self.conn.unchecked_transaction()?;
        let affected = tx.execute(
            "UPDATE files SET deleted_at = NULL, updated_at = ?1 WHERE id = ?2 AND deleted_at IS NOT NULL",
            params![ts, file_id],
        )?;
        if affected == 0 {
            return Err(CoreError::NotFound(file_id.to_string()));
        }
        tx.execute(
            "INSERT INTO files_fts (file_id, name, mime_type)
             SELECT id, name, COALESCE(mime_type, '') FROM files WHERE id = ?1",
            params![file_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn list_trashed_files(&self) -> Result<Vec<FileRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, folder_id, name, size, sha256, mime_type, encrypted, encryption_nonce_hex,
                    created_at, updated_at, deleted_at, pinned_offline, compressed
             FROM files
             WHERE deleted_at IS NOT NULL
             ORDER BY deleted_at DESC",
        )?;
        let rows = stmt.query_map([], row_to_file)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn purge_file(&self, file_id: &str) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute("DELETE FROM files_fts WHERE file_id = ?1", params![file_id])?;
        let affected = tx.execute("DELETE FROM files WHERE id = ?1", params![file_id])?;
        if affected == 0 {
            return Err(CoreError::NotFound(file_id.to_string()));
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_file_versions(&self, file_id: &str) -> Result<Vec<FileVersionRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, file_id, version_num, size, sha256, encrypted, encryption_nonce_hex,
                    parts_json, created_at
             FROM file_versions
             WHERE file_id = ?1
             ORDER BY version_num DESC",
        )?;
        let rows = stmt.query_map(params![file_id], |r| {
            let created: String = r.get(8)?;
            Ok(FileVersionRecord {
                id: r.get(0)?,
                file_id: r.get(1)?,
                version_num: r.get::<_, i64>(2)? as u32,
                size: r.get::<_, i64>(3)? as u64,
                sha256: r.get(4)?,
                encrypted: r.get::<_, i32>(5)? != 0,
                encryption_nonce_hex: r.get(6)?,
                parts_json: r.get(7)?,
                created_at: parse_dt(created)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn restore_file_version(&self, version_id: i64) -> Result<()> {
        let ver: FileVersionRecord = self
            .conn
            .query_row(
                "SELECT id, file_id, version_num, size, sha256, encrypted, encryption_nonce_hex,
                        parts_json, created_at
                 FROM file_versions WHERE id = ?1",
                params![version_id],
                |r| {
                    let created: String = r.get(8)?;
                    Ok(FileVersionRecord {
                        id: r.get(0)?,
                        file_id: r.get(1)?,
                        version_num: r.get::<_, i64>(2)? as u32,
                        size: r.get::<_, i64>(3)? as u64,
                        sha256: r.get(4)?,
                        encrypted: r.get::<_, i32>(5)? != 0,
                        encryption_nonce_hex: r.get(6)?,
                        parts_json: r.get(7)?,
                        created_at: parse_dt(created)?,
                    })
                },
            )
            .optional()?
            .ok_or_else(|| CoreError::NotFound(format!("version {version_id}")))?;

        let parts: Vec<FilePartRecord> = serde_json::from_str(&ver.parts_json)?;
        let ts = Utc::now().to_rfc3339();
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "UPDATE files
             SET size = ?1, sha256 = ?2, encrypted = ?3, encryption_nonce_hex = ?4, updated_at = ?5
             WHERE id = ?6",
            params![
                ver.size as i64,
                ver.sha256,
                ver.encrypted as i32,
                ver.encryption_nonce_hex,
                ts,
                ver.file_id,
            ],
        )?;
        tx.execute("DELETE FROM file_parts WHERE file_id = ?1", params![ver.file_id])?;
        for p in &parts {
            tx.execute(
                "INSERT INTO file_parts (
                    file_id, part_index, offset, size, telegram_channel_id, telegram_message_id
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    ver.file_id,
                    p.part_index as i64,
                    p.offset as i64,
                    p.size as i64,
                    p.telegram_channel_id,
                    p.telegram_message_id,
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Instant full-text search powered by SQLite FTS5.
    pub fn search_files(&self, query: &str, limit: usize) -> Result<Vec<FileRecord>> {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        // Escape quotes and add prefix wildcard for responsive live search
        let fts_query = format!("\"{}\"*", trimmed.replace('"', "\"\""));
        let mut stmt = self.conn.prepare(
            "SELECT f.id, f.folder_id, f.name, f.size, f.sha256, f.mime_type, f.encrypted,
                    f.encryption_nonce_hex, f.created_at, f.updated_at, f.deleted_at,
                    f.pinned_offline, f.compressed
             FROM files_fts fts
             JOIN files f ON f.id = fts.file_id
             WHERE files_fts MATCH ?1 AND f.deleted_at IS NULL
             ORDER BY bm25(files_fts)
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![fts_query, limit as i64], row_to_file)?;
        let mut results = Vec::new();
        for row in rows {
            results.push(row?);
        }
        Ok(results)
    }

    pub fn stats(&self) -> Result<DriveStats> {
        let (total_files, total_bytes): (i64, i64) = self.conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM files WHERE deleted_at IS NULL",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let total_folders: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM folders WHERE deleted_at IS NULL AND id != ?1",
            params![Self::ROOT_FOLDER_ID],
            |r| r.get(0),
        )?;
        let trashed_files: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM files WHERE deleted_at IS NOT NULL",
            [],
            |r| r.get(0),
        )?;

        Ok(DriveStats {
            total_files: total_files as u64,
            total_folders: total_folders as u64,
            total_bytes: total_bytes as u64,
            trashed_files: trashed_files as u64,
        })
    }

    /// Aggregate active files by category (Videos, Photos, Documents, Music, Archives, Programs, Other).
    pub fn category_stats(&self) -> Result<Vec<(String, u64, u64)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT name, size FROM files WHERE deleted_at IS NULL")?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64))
        })?;

        let mut map: std::collections::BTreeMap<&'static str, (u64, u64)> =
            std::collections::BTreeMap::new();
        for row in rows {
            let (name, size) = row?;
            let cat = crate::cache::classify_filename(&name);
            let entry = map.entry(cat).or_insert((0, 0));
            entry.0 += 1;
            entry.1 += size;
        }

        let mut out: Vec<(String, u64, u64)> = map
            .into_iter()
            .map(|(k, (cnt, bytes))| (k.to_string(), cnt, bytes))
            .collect();
        out.sort_by_key(|a| std::cmp::Reverse(a.2));
        Ok(out)
    }

    pub fn get_sync_value(&self, key: &str) -> Result<Option<String>> {
        self.conn
            .query_row(
                "SELECT value FROM sync_state WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()
            .map_err(CoreError::from)
    }

    pub fn set_sync_value(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO sync_state (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// Pin or unpin a file so it is protected from LRU cache eviction ("Always Available Offline").
    pub fn set_file_pinned(&self, file_id: &str, pinned: bool) -> Result<()> {
        let affected = self.conn.execute(
            "UPDATE files SET pinned_offline = ?1 WHERE id = ?2",
            params![pinned as i32, file_id],
        )?;
        if affected == 0 {
            return Err(CoreError::NotFound(file_id.to_string()));
        }
        Ok(())
    }

    /// Mark whether a file's stored Telegram payload is Zstd-compressed.
    pub fn set_file_compressed(&self, file_id: &str, compressed: bool) -> Result<()> {
        self.conn.execute(
            "UPDATE files SET compressed = ?1 WHERE id = ?2",
            params![compressed as i32, file_id],
        )?;
        Ok(())
    }

    /// Return the set of all file IDs pinned for offline availability.
    pub fn list_pinned_file_ids(&self) -> Result<std::collections::HashSet<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id FROM files WHERE pinned_offline != 0 AND deleted_at IS NULL")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = std::collections::HashSet::new();
        for r in rows {
            out.insert(r?);
        }
        Ok(out)
    }

    /// Save a completed multi-part upload checkpoint so interrupted uploads can resume.
    #[allow(clippy::too_many_arguments)]
    pub fn save_upload_checkpoint(
        &self,
        file_path: &str,
        folder_id: &str,
        total_size: u64,
        file_mtime: i64,
        part_index: u32,
        offset: u64,
        size: u64,
        telegram_channel_id: i64,
        telegram_message_id: i32,
    ) -> Result<()> {
        let ts = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO upload_checkpoints (
                file_path, folder_id, total_size, file_mtime, part_index, offset, size,
                telegram_channel_id, telegram_message_id, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(file_path, folder_id, part_index) DO UPDATE SET
               total_size = excluded.total_size,
               file_mtime = excluded.file_mtime,
               offset = excluded.offset,
               size = excluded.size,
               telegram_channel_id = excluded.telegram_channel_id,
               telegram_message_id = excluded.telegram_message_id,
               created_at = excluded.created_at",
            params![
                file_path,
                folder_id,
                total_size as i64,
                file_mtime,
                part_index as i64,
                offset as i64,
                size as i64,
                telegram_channel_id,
                telegram_message_id,
                ts,
            ],
        )?;
        Ok(())
    }

    /// Load previously completed part checkpoints for an interrupted upload of matching size AND mtime.
    pub fn load_upload_checkpoints(
        &self,
        file_path: &str,
        folder_id: &str,
        total_size: u64,
        file_mtime: i64,
    ) -> Result<Vec<UploadCheckpoint>> {
        let mut stmt = self.conn.prepare(
            "SELECT part_index, offset, size, telegram_channel_id, telegram_message_id
             FROM upload_checkpoints
             WHERE file_path = ?1 AND folder_id = ?2 AND total_size = ?3 AND file_mtime = ?4
             ORDER BY part_index ASC",
        )?;
        let rows = stmt.query_map(
            params![file_path, folder_id, total_size as i64, file_mtime],
            |r| {
                Ok(UploadCheckpoint {
                    part_index: r.get::<_, i64>(0)? as u32,
                    offset: r.get::<_, i64>(1)? as u64,
                    size: r.get::<_, i64>(2)? as u64,
                    telegram_channel_id: r.get(3)?,
                    telegram_message_id: r.get(4)?,
                })
            },
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Clear all checkpoints for a file once the upload commits or is abandoned.
    pub fn clear_upload_checkpoints(&self, file_path: &str, folder_id: &str) -> Result<()> {
        self.conn.execute(
            "DELETE FROM upload_checkpoints WHERE file_path = ?1 AND folder_id = ?2",
            params![file_path, folder_id],
        )?;
        Ok(())
    }

    /// Return the set of all active (non-deleted) file IDs in the database (for orphan cache cleanup).
    pub fn list_active_file_ids(&self) -> Result<std::collections::HashSet<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id FROM files WHERE deleted_at IS NULL")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = std::collections::HashSet::new();
        for r in rows {
            out.insert(r?);
        }
        Ok(out)
    }

    /// Find groups of active files sharing an identical non-empty SHA-256 hash (`COUNT > 1`).
    pub fn find_duplicate_groups(&self) -> Result<Vec<(String, Vec<FileRecord>)>> {
        let mut dup_hashes = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT sha256 FROM files
                 WHERE deleted_at IS NULL AND sha256 IS NOT NULL AND sha256 != ''
                 GROUP BY sha256
                 HAVING COUNT(*) > 1
                 ORDER BY SUM(size) DESC
                 LIMIT 50",
            )?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            for r in rows {
                dup_hashes.push(r?);
            }
        }

        let mut groups = Vec::new();
        for sha in dup_hashes {
            let mut stmt = self.conn.prepare(
                "SELECT id, folder_id, name, size, sha256, mime_type, encrypted, encryption_nonce_hex,
                        created_at, updated_at, deleted_at, pinned_offline, compressed
                 FROM files
                 WHERE deleted_at IS NULL AND sha256 = ?1
                 ORDER BY created_at ASC",
            )?;
            let rows = stmt.query_map(params![&sha], row_to_file)?;
            let mut files = Vec::new();
            for r in rows {
                files.push(r?);
            }
            if files.len() > 1 {
                groups.push((sha, files));
            }
        }
        Ok(groups)
    }

    /// Sample up to `limit` active file parts for Cloud Integrity verification against Telegram.
    pub fn list_file_parts_sample(&self, limit: usize) -> Result<Vec<(String, String, i64, i32)>> {
        let mut stmt = self.conn.prepare(
            "SELECT f.id, f.name, p.telegram_channel_id, p.telegram_message_id
             FROM files f
             JOIN file_parts p ON p.file_id = f.id
             WHERE f.deleted_at IS NULL AND p.part_index = 0
             ORDER BY f.updated_at DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i32>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}

pub fn split_virtual_path(path: &str) -> Vec<&str> {
    path.split(['/', '\\'])
        .filter(|s| !s.is_empty() && *s != ".")
        .collect()
}

fn validate_name(name: &str) -> Result<&str> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(CoreError::InvalidPath(name.to_string()));
    }
    Ok(trimmed)
}

fn parse_dt(s: String) -> rusqlite::Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(&s)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| rusqlite::Error::InvalidQuery)
}

fn row_to_folder(r: &rusqlite::Row<'_>) -> rusqlite::Result<FolderRecord> {
    let created: String = r.get(4)?;
    let updated: String = r.get(5)?;
    let deleted: Option<String> = r.get(6)?;
    Ok(FolderRecord {
        id: r.get(0)?,
        parent_id: r.get(1)?,
        name: r.get(2)?,
        telegram_channel_id: r.get(3)?,
        created_at: parse_dt(created)?,
        updated_at: parse_dt(updated)?,
        deleted_at: deleted.map(parse_dt).transpose()?,
    })
}

fn row_to_file(r: &rusqlite::Row<'_>) -> rusqlite::Result<FileRecord> {
    let created: String = r.get(8)?;
    let updated: String = r.get(9)?;
    let deleted: Option<String> = r.get(10)?;
    let pinned_offline: i32 = r.get(11).unwrap_or(0);
    let compressed: i32 = r.get(12).unwrap_or(0);
    Ok(FileRecord {
        id: r.get(0)?,
        folder_id: r.get(1)?,
        name: r.get(2)?,
        size: r.get::<_, i64>(3)? as u64,
        sha256: r.get(4)?,
        mime_type: r.get(5)?,
        encrypted: r.get::<_, i32>(6)? != 0,
        encryption_nonce_hex: r.get(7)?,
        pinned_offline: pinned_offline != 0,
        compressed: compressed != 0,
        created_at: parse_dt(created)?,
        updated_at: parse_dt(updated)?,
        deleted_at: deleted.map(parse_dt).transpose()?,
    })
}

fn map_unique_err(name: &str) -> impl FnOnce(rusqlite::Error) -> CoreError + '_ {
    move |e| match e {
        rusqlite::Error::SqliteFailure(err, _)
            if err.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            CoreError::AlreadyExists(name.to_string())
        }
        other => CoreError::Database(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_file_crud_and_fts_search() {
        let store = IndexStore::open_in_memory().unwrap();
        let docs = store
            .create_folder(IndexStore::ROOT_FOLDER_ID, "Documents", Some(-10012345))
            .unwrap();

        let file = store
            .upsert_file(
                &docs.id,
                "laporan-keuangan-2026.pdf",
                12_345,
                Some("deadbeef"),
                Some("application/pdf"),
                true,
                Some("00112233445566778899aabbccddeeff"),
                &[(0, 0, 12_345, -10012345, 42)],
            )
            .unwrap();

        // Path resolution
        match store.resolve_path("/Documents/laporan-keuangan-2026.pdf").unwrap() {
            DirEntry::File(f) => assert_eq!(f.id, file.id),
            _ => panic!("expected file"),
        }

        // Deduplication lookup
        assert_eq!(store.find_by_sha256("deadbeef").unwrap().unwrap().id, file.id);

        // Instant FTS5 search
        let hits = store.search_files("laporan", 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].name, "laporan-keuangan-2026.pdf");

        // Soft delete & restore
        store.soft_delete_file(&file.id).unwrap();
        assert!(store.search_files("laporan", 10).unwrap().is_empty());
        assert_eq!(store.stats().unwrap().trashed_files, 1);

        store.restore_file(&file.id).unwrap();
        assert_eq!(store.search_files("laporan", 10).unwrap().len(), 1);
        assert_eq!(store.stats().unwrap().total_files, 1);

        // Upload checkpoints must invalidate when mtime changes even if size matches
        store
            .save_upload_checkpoint("C:\\big.bin", &docs.id, 4_000_000_000, 1700000001, 0, 0, 1_900_000_000, -10012345, 99)
            .unwrap();
        assert_eq!(
            store
                .load_upload_checkpoints("C:\\big.bin", &docs.id, 4_000_000_000, 1700000001)
                .unwrap()
                .len(),
            1
        );
        assert!(
            store
                .load_upload_checkpoints("C:\\big.bin", &docs.id, 4_000_000_000, 1700000002)
                .unwrap()
                .is_empty()
        );
        store.clear_upload_checkpoints("C:\\big.bin", &docs.id).unwrap();
    }
}
