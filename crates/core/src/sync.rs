use chrono::{DateTime, Utc};
use rusqlite::params;
use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::index::{FilePartRecord, FileRecord, FolderRecord, IndexStore};

pub const SNAPSHOT_FORMAT_VERSION: u32 = 1;
pub const SNAPSHOT_MARKER: &str = "#tele2drive-rs-index-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveSnapshot {
    pub version: u32,
    pub exported_at: DateTime<Utc>,
    pub folders: Vec<FolderRecord>,
    pub files: Vec<FileRecord>,
    pub parts: Vec<FilePartRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct MergeReport {
    pub folders_merged: usize,
    pub files_merged: usize,
    pub parts_merged: usize,
}

impl IndexStore {
    /// Export the entire SQLite index into a portable JSON snapshot for multi-PC sync.
    pub fn export_snapshot(&self) -> Result<DriveSnapshot> {
        let folders = self.list_all_folders()?;
        let files = self.list_all_files()?;
        let parts = self.list_all_parts()?;

        Ok(DriveSnapshot {
            version: SNAPSHOT_FORMAT_VERSION,
            exported_at: Utc::now(),
            folders,
            files,
            parts,
        })
    }

    /// Timestamp-based merge of a remote snapshot into the local SQLite database.
    /// Newer `updated_at` wins per folder/file; missing records are inserted.
    pub fn merge_snapshot(&self, remote: &DriveSnapshot) -> Result<MergeReport> {
        let mut report = MergeReport::default();

        // Sort folders so parents are inserted before children (root first, then by created_at).
        let mut folders = remote.folders.clone();
        folders.sort_by_key(|f| (f.parent_id.is_some(), f.created_at));

        for folder in &folders {
            if folder.id == Self::ROOT_FOLDER_ID {
                continue;
            }
            if self.merge_folder_record(folder)? {
                report.folders_merged += 1;
            }
        }

        for file in &remote.files {
            if self.merge_file_record(file)? {
                report.files_merged += 1;
                let file_parts: Vec<&FilePartRecord> = remote
                    .parts
                    .iter()
                    .filter(|p| p.file_id == file.id)
                    .collect();
                report.parts_merged += self.replace_file_parts(&file.id, &file_parts)?;
            }
        }

        self.set_sync_value("last_merged_at", &Utc::now().to_rfc3339())?;
        Ok(report)
    }

    fn list_all_folders(&self) -> Result<Vec<FolderRecord>> {
        let mut stmt = self.conn().prepare(
            "SELECT id, parent_id, name, telegram_channel_id, created_at, updated_at, deleted_at
             FROM folders ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let created: String = r.get(4)?;
            let updated: String = r.get(5)?;
            let deleted: Option<String> = r.get(6)?;
            Ok(FolderRecord {
                id: r.get(0)?,
                parent_id: r.get(1)?,
                name: r.get(2)?,
                telegram_channel_id: r.get(3)?,
                created_at: DateTime::parse_from_rfc3339(&created)
                    .map(|d| d.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now()),
                updated_at: DateTime::parse_from_rfc3339(&updated)
                    .map(|d| d.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now()),
                deleted_at: deleted.and_then(|s| {
                    DateTime::parse_from_rfc3339(&s)
                        .ok()
                        .map(|d| d.with_timezone(&Utc))
                }),
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    fn list_all_files(&self) -> Result<Vec<FileRecord>> {
        let mut stmt = self.conn().prepare(
            "SELECT id, folder_id, name, size, sha256, mime_type, encrypted, encryption_nonce_hex,
                    created_at, updated_at, deleted_at, pinned_offline, compressed
             FROM files ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map([], |r| {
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
                created_at: DateTime::parse_from_rfc3339(&created)
                    .map(|d| d.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now()),
                updated_at: DateTime::parse_from_rfc3339(&updated)
                    .map(|d| d.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now()),
                deleted_at: deleted.and_then(|s| {
                    DateTime::parse_from_rfc3339(&s)
                        .ok()
                        .map(|d| d.with_timezone(&Utc))
                }),
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    fn list_all_parts(&self) -> Result<Vec<FilePartRecord>> {
        let mut stmt = self.conn().prepare(
            "SELECT id, file_id, part_index, offset, size, telegram_channel_id, telegram_message_id
             FROM file_parts ORDER BY file_id, part_index ASC",
        )?;
        let rows = stmt.query_map([], |r| {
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
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    fn merge_folder_record(&self, remote: &FolderRecord) -> Result<bool> {
        let local_updated: Option<String> = self
            .conn()
            .query_row(
                "SELECT updated_at FROM folders WHERE id = ?1",
                params![remote.id],
                |r| r.get(0),
            )
            .ok();

        if let Some(local_ts) = local_updated
            && let Ok(dt) = DateTime::parse_from_rfc3339(&local_ts)
            && dt.with_timezone(&Utc) >= remote.updated_at
        {
            return Ok(false);
        }

        self.conn().execute(
            "INSERT INTO folders (id, parent_id, name, telegram_channel_id, created_at, updated_at, deleted_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
               parent_id = excluded.parent_id,
               name = excluded.name,
               telegram_channel_id = excluded.telegram_channel_id,
               updated_at = excluded.updated_at,
               deleted_at = excluded.deleted_at",
            params![
                remote.id,
                remote.parent_id,
                remote.name,
                remote.telegram_channel_id,
                remote.created_at.to_rfc3339(),
                remote.updated_at.to_rfc3339(),
                remote.deleted_at.map(|d| d.to_rfc3339()),
            ],
        )?;
        Ok(true)
    }

    fn merge_file_record(&self, remote: &FileRecord) -> Result<bool> {
        let local_updated: Option<String> = self
            .conn()
            .query_row(
                "SELECT updated_at FROM files WHERE id = ?1",
                params![remote.id],
                |r| r.get(0),
            )
            .ok();

        if let Some(local_ts) = local_updated
            && let Ok(dt) = DateTime::parse_from_rfc3339(&local_ts)
            && dt.with_timezone(&Utc) >= remote.updated_at
        {
            return Ok(false);
        }

        let tx = self.conn().unchecked_transaction()?;
        tx.execute(
            "INSERT INTO files (
                id, folder_id, name, size, sha256, mime_type, encrypted,
                encryption_nonce_hex, created_at, updated_at, deleted_at,
                pinned_offline, compressed
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(id) DO UPDATE SET
               folder_id = excluded.folder_id,
               name = excluded.name,
               size = excluded.size,
               sha256 = excluded.sha256,
               mime_type = excluded.mime_type,
               encrypted = excluded.encrypted,
               encryption_nonce_hex = excluded.encryption_nonce_hex,
               updated_at = excluded.updated_at,
               deleted_at = excluded.deleted_at,
               compressed = excluded.compressed",
            params![
                remote.id,
                remote.folder_id,
                remote.name,
                remote.size as i64,
                remote.sha256,
                remote.mime_type,
                remote.encrypted as i32,
                remote.encryption_nonce_hex,
                remote.created_at.to_rfc3339(),
                remote.updated_at.to_rfc3339(),
                remote.deleted_at.map(|d| d.to_rfc3339()),
                remote.pinned_offline as i32,
                remote.compressed as i32,
            ],
        )?;
        tx.execute("DELETE FROM files_fts WHERE file_id = ?1", params![remote.id])?;
        if remote.deleted_at.is_none() {
            tx.execute(
                "INSERT INTO files_fts (file_id, name, mime_type) VALUES (?1, ?2, ?3)",
                params![remote.id, remote.name, remote.mime_type.as_deref().unwrap_or("")],
            )?;
        }
        tx.commit()?;
        Ok(true)
    }

    fn replace_file_parts(&self, file_id: &str, parts: &[&FilePartRecord]) -> Result<usize> {
        let tx = self.conn().unchecked_transaction()?;
        tx.execute("DELETE FROM file_parts WHERE file_id = ?1", params![file_id])?;
        for p in parts {
            tx.execute(
                "INSERT INTO file_parts (
                    file_id, part_index, offset, size, telegram_channel_id, telegram_message_id
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    file_id,
                    p.part_index as i64,
                    p.offset as i64,
                    p.size as i64,
                    p.telegram_channel_id,
                    p.telegram_message_id,
                ],
            )?;
        }
        tx.commit()?;
        Ok(parts.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_pcs_merge_without_overwriting_each_other() {
        let pc_a = IndexStore::open_in_memory().unwrap();
        let pc_b = IndexStore::open_in_memory().unwrap();

        let fa = pc_a
            .create_folder(IndexStore::ROOT_FOLDER_ID, "Work", None)
            .unwrap();
        pc_a.upsert_file(
            &fa.id,
            "budget.xlsx",
            4096,
            Some("aaa"),
            None,
            false,
            None,
            &[(0, 0, 4096, -1001, 10)],
        )
        .unwrap();

        let fb = pc_b
            .create_folder(IndexStore::ROOT_FOLDER_ID, "Photos", None)
            .unwrap();
        pc_b.upsert_file(
            &fb.id,
            "beach.jpg",
            8192,
            Some("bbb"),
            None,
            false,
            None,
            &[(0, 0, 8192, -1001, 11)],
        )
        .unwrap();

        let snap_a = pc_a.export_snapshot().unwrap();
        let report = pc_b.merge_snapshot(&snap_a).unwrap();
        assert_eq!(report.folders_merged, 1);
        assert_eq!(report.files_merged, 1);
        assert_eq!(report.parts_merged, 1);

        // PC B now has both its own file and PC A's file searchable via FTS5
        assert_eq!(pc_b.stats().unwrap().total_files, 2);
        assert_eq!(pc_b.search_files("budget", 10).unwrap().len(), 1);
        assert_eq!(pc_b.search_files("beach", 10).unwrap().len(), 1);
    }
}
