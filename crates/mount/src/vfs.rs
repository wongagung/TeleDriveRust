use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use tele2drive_core::index::{DirEntry, IndexStore, split_virtual_path};
use tele2drive_core::{CoreError, Result};

#[derive(Debug, Clone)]
pub struct VfsMetadata {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Files larger than 8 MiB use on-demand 512 KiB chunk streaming (instant video seeking!).
const STREAMING_THRESHOLD_BYTES: u64 = 8 * 1024 * 1024;
const STREAM_CHUNK_SIZE: u64 = 512 * 1024;
const MAX_CACHED_STREAM_CHUNKS: usize = 64; // 32 MiB in-memory LRU ring

/// Optional cloud bridge hooks invoked by the virtual filesystem when a file
/// is read (cache miss) or written/closed in Windows Explorer.
pub trait CloudVfsHooks: Send + Sync {
    /// Ensure the file `file_id` is downloaded (and decrypted) into `cache_path`.
    fn ensure_cached(&self, file_id: &str, cache_path: &Path) -> Result<()>;
    /// Stream ONLY `[offset..offset+len)` on-demand from Telegram (with AES-CTR seek).
    fn read_remote_range(&self, file_id: &str, offset: u64, len: usize) -> Result<Vec<u8>>;
    /// Called when a file written through Windows Explorer is closed; uploads to Telegram.
    fn on_file_written(&self, folder_id: &str, file_name: &str, local_cache_path: &Path);
}

/// Abstract virtual filesystem operations consumed by the WinFsp driver.
pub trait VirtualFsBackend: Send + Sync {
    fn metadata(&self, virtual_path: &str) -> Result<VfsMetadata>;
    fn read_dir(&self, virtual_path: &str) -> Result<Vec<VfsMetadata>>;
    fn create_dir(&self, virtual_path: &str) -> Result<VfsMetadata>;
    fn create_empty_file(&self, virtual_path: &str) -> Result<VfsMetadata>;
    fn remove_file(&self, virtual_path: &str) -> Result<()>;
    fn rename(&self, from_path: &str, to_path: &str) -> Result<()>;
    fn read_file(&self, virtual_path: &str, offset: u64, buf: &mut [u8]) -> Result<usize>;
    fn staging_dir(&self) -> PathBuf;
    fn commit_written_file(&self, virtual_path: &str, staged_path: &Path) -> Result<VfsMetadata>;
}

type StreamChunkKey = (String, u64);
type StreamCache = Arc<Mutex<Vec<(StreamChunkKey, Vec<u8>)>>>;

/// SQLite + local cache + on-demand 512 KB range-streaming virtual filesystem engine.
#[derive(Clone)]
pub struct SqliteVfsBackend {
    store: Arc<Mutex<IndexStore>>,
    cache_dir: PathBuf,
    hooks: Option<Arc<dyn CloudVfsHooks>>,
    stream_cache: StreamCache,
}

impl SqliteVfsBackend {
    pub fn new(store: Arc<Mutex<IndexStore>>) -> Self {
        let cache_dir = std::env::temp_dir().join("tele2drive-rs-cache");
        let _ = fs::create_dir_all(&cache_dir);
        Self {
            store,
            cache_dir,
            hooks: None,
            stream_cache: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn with_cache_and_hooks(
        store: Arc<Mutex<IndexStore>>,
        cache_dir: PathBuf,
        hooks: Arc<dyn CloudVfsHooks>,
    ) -> Self {
        let _ = fs::create_dir_all(&cache_dir);
        let _ = fs::create_dir_all(cache_dir.join("staging"));
        Self {
            store,
            cache_dir,
            hooks: Some(hooks),
            stream_cache: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn cache_file_path(&self, file_id: &str) -> PathBuf {
        self.cache_dir.join(format!("{file_id}.bin"))
    }
}

impl VirtualFsBackend for SqliteVfsBackend {
    fn metadata(&self, virtual_path: &str) -> Result<VfsMetadata> {
        let store = self
            .store
            .lock()
            .map_err(|_| CoreError::Config("index lock poisoned".into()))?;
        match store.resolve_path(virtual_path)? {
            DirEntry::Folder(f) => Ok(VfsMetadata {
                name: f.name,
                is_dir: true,
                size: 0,
                created_at: f.created_at,
                updated_at: f.updated_at,
            }),
            DirEntry::File(f) => Ok(VfsMetadata {
                name: f.name,
                is_dir: false,
                size: f.size,
                created_at: f.created_at,
                updated_at: f.updated_at,
            }),
        }
    }

    fn read_dir(&self, virtual_path: &str) -> Result<Vec<VfsMetadata>> {
        let store = self
            .store
            .lock()
            .map_err(|_| CoreError::Config("index lock poisoned".into()))?;
        let folder = match store.resolve_path(virtual_path)? {
            DirEntry::Folder(f) => f,
            DirEntry::File(_) => {
                return Err(CoreError::InvalidPath(format!(
                    "{virtual_path} is not a directory"
                )));
            }
        };

        let entries = store.list_folder(&folder.id)?;
        Ok(entries
            .into_iter()
            .map(|e| match e {
                DirEntry::Folder(f) => VfsMetadata {
                    name: f.name,
                    is_dir: true,
                    size: 0,
                    created_at: f.created_at,
                    updated_at: f.updated_at,
                },
                DirEntry::File(f) => VfsMetadata {
                    name: f.name,
                    is_dir: false,
                    size: f.size,
                    created_at: f.created_at,
                    updated_at: f.updated_at,
                },
            })
            .collect())
    }

    fn create_dir(&self, virtual_path: &str) -> Result<VfsMetadata> {
        let (parent_path, name) = split_parent_and_name(virtual_path)?;
        let store = self
            .store
            .lock()
            .map_err(|_| CoreError::Config("index lock poisoned".into()))?;
        let parent_id = match store.resolve_path(&parent_path)? {
            DirEntry::Folder(f) => f.id,
            DirEntry::File(_) => {
                return Err(CoreError::InvalidPath(format!(
                    "parent {parent_path} is not a directory"
                )));
            }
        };

        let created = store.create_folder(&parent_id, &name, None)?;
        Ok(VfsMetadata {
            name: created.name,
            is_dir: true,
            size: 0,
            created_at: created.created_at,
            updated_at: created.updated_at,
        })
    }

    fn create_empty_file(&self, virtual_path: &str) -> Result<VfsMetadata> {
        let (parent_path, name) = split_parent_and_name(virtual_path)?;
        let store = self
            .store
            .lock()
            .map_err(|_| CoreError::Config("index lock poisoned".into()))?;
        let parent_id = match store.resolve_path(&parent_path)? {
            DirEntry::Folder(f) => f.id,
            DirEntry::File(_) => {
                return Err(CoreError::InvalidPath(format!(
                    "parent {parent_path} is not a directory"
                )));
            }
        };

        let created = store.upsert_file(&parent_id, &name, 0, None, None, false, None, &[])?;
        Ok(VfsMetadata {
            name: created.name,
            is_dir: false,
            size: created.size,
            created_at: created.created_at,
            updated_at: created.updated_at,
        })
    }

    fn remove_file(&self, virtual_path: &str) -> Result<()> {
        let store = self
            .store
            .lock()
            .map_err(|_| CoreError::Config("index lock poisoned".into()))?;
        match store.resolve_path(virtual_path)? {
            DirEntry::File(f) => store.soft_delete_file(&f.id),
            DirEntry::Folder(f) => store.soft_delete_folder(&f.id),
        }
    }

    fn rename(&self, from_path: &str, to_path: &str) -> Result<()> {
        let (target_parent_path, new_name) = split_parent_and_name(to_path)?;
        let store = self
            .store
            .lock()
            .map_err(|_| CoreError::Config("index lock poisoned".into()))?;
        match store.resolve_path(from_path)? {
            DirEntry::File(file) => {
                let target_folder = match store.resolve_path(&target_parent_path)? {
                    DirEntry::Folder(f) => f,
                    DirEntry::File(_) => {
                        return Err(CoreError::InvalidPath(format!(
                            "target parent {target_parent_path} is not a directory"
                        )));
                    }
                };
                if file.folder_id != target_folder.id {
                    store.move_file(&file.id, &target_folder.id)?;
                }
                if file.name != new_name {
                    store.rename_file(&file.id, &new_name)?;
                }
                Ok(())
            }
            DirEntry::Folder(folder) => store.rename_folder(&folder.id, &new_name),
        }
    }

    fn read_file(&self, virtual_path: &str, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let file_record = {
            let store = self
                .store
                .lock()
                .map_err(|_| CoreError::Config("index lock poisoned".into()))?;
            match store.resolve_path(virtual_path)? {
                DirEntry::File(f) => f,
                DirEntry::Folder(_) => {
                    return Err(CoreError::InvalidPath(format!(
                        "{virtual_path} is a directory"
                    )));
                }
            }
        };

        if offset >= file_record.size || buf.is_empty() {
            return Ok(0);
        }

        let cache_path = self.cache_file_path(&file_record.id);
        if cache_path.exists() {
            let mut f = File::open(&cache_path)?;
            f.seek(SeekFrom::Start(offset))?;
            return Ok(f.read(buf)?);
        }

        // Large uncompressed files (> 8 MiB): stream 512 KiB chunks on demand with in-memory LRU cache!
        if file_record.size > STREAMING_THRESHOLD_BYTES
            && !file_record.compressed
            && let Some(hooks) = &self.hooks
        {
            let mut copied = 0usize;
            while copied < buf.len() {
                let cur_offset = offset + copied as u64;
                if cur_offset >= file_record.size {
                    break;
                }
                let chunk_start = (cur_offset / STREAM_CHUNK_SIZE) * STREAM_CHUNK_SIZE;
                let inner = (cur_offset - chunk_start) as usize;

                let chunk_data = {
                    let cached = self.stream_cache.lock().ok().and_then(|mut cache| {
                        if let Some(pos) = cache
                            .iter()
                            .position(|((fid, off), _)| fid == &file_record.id && *off == chunk_start)
                        {
                            let entry = cache.remove(pos);
                            let data = entry.1.clone();
                            cache.push(entry);
                            Some(data)
                        } else {
                            None
                        }
                    });
                    if let Some(data) = cached {
                        data
                    } else {
                        let fetch_len = STREAM_CHUNK_SIZE
                            .min(file_record.size.saturating_sub(chunk_start))
                            as usize;
                        let fetched =
                            hooks.read_remote_range(&file_record.id, chunk_start, fetch_len)?;
                        if let Ok(mut cache) = self.stream_cache.lock() {
                            if cache.len() >= MAX_CACHED_STREAM_CHUNKS {
                                cache.remove(0);
                            }
                            cache.push(((file_record.id.clone(), chunk_start), fetched.clone()));
                        }
                        fetched
                    }
                };

                if inner >= chunk_data.len() {
                    break;
                }
                let avail = chunk_data.len() - inner;
                let to_copy = avail.min(buf.len() - copied);
                buf[copied..copied + to_copy].copy_from_slice(&chunk_data[inner..inner + to_copy]);
                copied += to_copy;
            }
            return Ok(copied);
        }

        if let Some(hooks) = &self.hooks {
            hooks.ensure_cached(&file_record.id, &cache_path)?;
        } else {
            return Err(CoreError::NotFound(format!(
                "file {} is not cached locally",
                file_record.name
            )));
        }

        let mut f = File::open(&cache_path)?;
        f.seek(SeekFrom::Start(offset))?;
        let n = f.read(buf)?;
        Ok(n)
    }

    fn staging_dir(&self) -> PathBuf {
        let dir = self.cache_dir.join("staging");
        let _ = fs::create_dir_all(&dir);
        dir
    }

    fn commit_written_file(&self, virtual_path: &str, staged_path: &Path) -> Result<VfsMetadata> {
        let (parent_path, name) = split_parent_and_name(virtual_path)?;
        let file_size = fs::metadata(staged_path)?.len();

        let (folder_id, record) = {
            let store = self
                .store
                .lock()
                .map_err(|_| CoreError::Config("index lock poisoned".into()))?;
            let folder_id = match store.resolve_path(&parent_path)? {
                DirEntry::Folder(f) => f.id,
                DirEntry::File(_) => {
                    return Err(CoreError::InvalidPath(format!(
                        "parent {parent_path} is not a directory"
                    )));
                }
            };
            let rec = store.upsert_file(&folder_id, &name, file_size, None, None, false, None, &[])?;
            (folder_id, rec)
        };

        let cache_path = self.cache_file_path(&record.id);
        let _ = fs::copy(staged_path, &cache_path);

        if let Some(hooks) = &self.hooks {
            hooks.on_file_written(&folder_id, &name, &cache_path);
        }

        Ok(VfsMetadata {
            name: record.name,
            is_dir: false,
            size: record.size,
            created_at: record.created_at,
            updated_at: record.updated_at,
        })
    }
}

fn split_parent_and_name(virtual_path: &str) -> Result<(String, String)> {
    let segments = split_virtual_path(virtual_path);
    let (name, parent_segs) = segments
        .split_last()
        .ok_or_else(|| CoreError::InvalidPath(virtual_path.to_string()))?;
    let parent_path = if parent_segs.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parent_segs.join("/"))
    };
    Ok((parent_path, (*name).to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vfs_mkdir_readdir_write_read_and_rename() {
        let store = Arc::new(Mutex::new(IndexStore::open_in_memory().unwrap()));
        let vfs = SqliteVfsBackend::new(Arc::clone(&store));

        vfs.create_dir("/Projects").unwrap();
        vfs.create_dir("/Archive").unwrap();

        let staged = vfs.staging_dir().join("test-notes.txt");
        fs::write(&staged, b"Hello Tele2Drive Rust!").unwrap();
        vfs.commit_written_file("/Projects/notes.txt", &staged)
            .unwrap();
        let _ = fs::remove_file(&staged);

        let mut buf = [0u8; 32];
        let n = vfs.read_file("/Projects/notes.txt", 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"Hello Tele2Drive Rust!");

        let root_items = vfs.read_dir("/").unwrap();
        assert_eq!(root_items.len(), 2);

        vfs.rename("/Projects/notes.txt", "/Archive/notes-final.txt")
            .unwrap();
        let meta = vfs.metadata("/Archive/notes-final.txt").unwrap();
        assert_eq!(meta.size, 22);
        assert!(!meta.is_dir);
    }
}
