use std::path::Path;

use crate::vfs::VirtualFsBackend;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MountState {
    Unmounted,
    Mounted { drive_letter: String },
    Error(String),
}

/// Check if the WinFsp runtime DLL is installed on this Windows machine.
pub fn is_winfsp_installed() -> bool {
    let candidates = [
        r"C:\Program Files (x86)\WinFsp\bin\winfsp-x64.dll",
        r"C:\Program Files\WinFsp\bin\winfsp-x64.dll",
    ];
    candidates.iter().any(|p| Path::new(p).exists())
}

#[cfg(feature = "winfsp-native")]
mod native {
    use std::ffi::c_void;
    use std::fs::{self, File, OpenOptions};
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use chrono::{DateTime, Utc};
    use uuid::Uuid;
    use windows::Win32::Foundation::{
        STATUS_ACCESS_DENIED, STATUS_DIRECTORY_NOT_EMPTY, STATUS_END_OF_FILE,
        STATUS_NOT_A_DIRECTORY, STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND,
    };
    use windows::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    };
    use windows::Win32::System::LibraryLoader::LoadLibraryW;
    use windows::core::HSTRING;
    use winfsp::filesystem::{
        DirBuffer, DirInfo, DirMarker, FileInfo, FileSecurity, FileSystemContext, OpenFileInfo,
        VolumeInfo, WideNameInfo,
    };
    use winfsp::host::{FileSystemHost, VolumeParams};
    use winfsp::{FspError, Result as FspResult, U16CStr};

    use crate::vfs::{VfsMetadata, VirtualFsBackend};

    /// FILE_DIRECTORY_FILE create option flag (0x00000001).
    const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
    /// FspCleanupDelete flag (0x01).
    const FSP_CLEANUP_DELETE: u32 = 0x01;
    /// 1 PiB virtual capacity reported to Windows Explorer.
    const VIRTUAL_TOTAL_BYTES: u64 = 1024 * 1024 * 1024 * 1024 * 1024;
    /// Unix epoch (1970-01-01) in Windows FILETIME (100-ns ticks since 1601-01-01).
    const UNIX_EPOCH_FILETIME: i64 = 116_444_736_000_000_000;

    pub struct StagingState {
        pub path: PathBuf,
        pub file: File,
        pub dirty: bool,
    }

    pub struct OpenHandle {
        pub path: String,
        pub is_dir: bool,
        pub dir_buffer: DirBuffer,
        pub delete_on_close: AtomicBool,
        pub staging: Mutex<Option<StagingState>>,
    }

    pub struct Tele2DriveFs {
        backend: Arc<dyn VirtualFsBackend>,
    }

    impl Tele2DriveFs {
        pub fn new(backend: Arc<dyn VirtualFsBackend>) -> Self {
            Self { backend }
        }

        fn ensure_staging(&self, handle: &OpenHandle) -> FspResult<()> {
            let mut guard = handle
                .staging
                .lock()
                .map_err(|_| FspError::from(STATUS_ACCESS_DENIED))?;
            if guard.is_none() {
                let staged_path = self
                    .backend
                    .staging_dir()
                    .join(format!("{}.tmp", Uuid::new_v4()));
                let file = OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .read(true)
                    .write(true)
                    .open(&staged_path)
                    .map_err(|_| FspError::from(STATUS_ACCESS_DENIED))?;
                *guard = Some(StagingState {
                    path: staged_path,
                    file,
                    dirty: false,
                });
            }
            Ok(())
        }
    }

    fn to_virtual_path(file_name: &U16CStr) -> String {
        let s = file_name.to_string_lossy();
        let normalized = s.replace('\\', "/");
        if normalized.is_empty() {
            "/".to_string()
        } else {
            normalized
        }
    }

    fn dt_to_filetime(dt: DateTime<Utc>) -> u64 {
        let nanos = dt.timestamp_nanos_opt().unwrap_or(0);
        let ticks = (nanos / 100) + UNIX_EPOCH_FILETIME;
        ticks.max(0) as u64
    }

    fn fill_file_info(meta: &VfsMetadata, info: &mut FileInfo) {
        info.file_attributes = if meta.is_dir {
            FILE_ATTRIBUTE_DIRECTORY.0
        } else {
            FILE_ATTRIBUTE_NORMAL.0
        };
        info.file_size = meta.size;
        info.allocation_size = (meta.size + 4095) & !4095;
        let created = dt_to_filetime(meta.created_at);
        let updated = dt_to_filetime(meta.updated_at);
        info.creation_time = created;
        info.last_access_time = updated;
        info.last_write_time = updated;
        info.change_time = updated;
    }

    fn map_core_err(err: tele2drive_core::CoreError) -> FspError {
        match err {
            tele2drive_core::CoreError::NotFound(_) => STATUS_OBJECT_NAME_NOT_FOUND.into(),
            tele2drive_core::CoreError::AlreadyExists(_) => STATUS_OBJECT_NAME_COLLISION.into(),
            tele2drive_core::CoreError::InvalidPath(_) => STATUS_NOT_A_DIRECTORY.into(),
            _ => STATUS_ACCESS_DENIED.into(),
        }
    }

    impl FileSystemContext for Tele2DriveFs {
        type FileContext = OpenHandle;

        fn get_volume_info(&self, out_volume_info: &mut VolumeInfo) -> FspResult<()> {
            out_volume_info.total_size = VIRTUAL_TOTAL_BYTES;
            out_volume_info.free_size = VIRTUAL_TOTAL_BYTES;
            out_volume_info.set_volume_label("Tele2Drive");
            Ok(())
        }

        fn get_security_by_name(
            &self,
            file_name: &U16CStr,
            _security_descriptor: Option<&mut [c_void]>,
            _reparse_point_resolver: impl FnOnce(&U16CStr) -> Option<FileSecurity>,
        ) -> FspResult<FileSecurity> {
            let vpath = to_virtual_path(file_name);
            let meta = self.backend.metadata(&vpath).map_err(map_core_err)?;
            let attributes = if meta.is_dir {
                FILE_ATTRIBUTE_DIRECTORY.0
            } else {
                FILE_ATTRIBUTE_NORMAL.0
            };
            Ok(FileSecurity {
                reparse: false,
                sz_security_descriptor: 0,
                attributes,
            })
        }

        fn get_security(
            &self,
            _context: &Self::FileContext,
            _security_descriptor: Option<&mut [c_void]>,
        ) -> FspResult<u64> {
            Ok(0)
        }

        fn open(
            &self,
            file_name: &U16CStr,
            _create_options: u32,
            _granted_access: u32,
            file_info: &mut OpenFileInfo,
        ) -> FspResult<Self::FileContext> {
            let vpath = to_virtual_path(file_name);
            let meta = self.backend.metadata(&vpath).map_err(map_core_err)?;
            fill_file_info(&meta, file_info.as_mut());

            Ok(OpenHandle {
                path: vpath,
                is_dir: meta.is_dir,
                dir_buffer: DirBuffer::new(),
                delete_on_close: AtomicBool::new(false),
                staging: Mutex::new(None),
            })
        }

        fn close(&self, context: Self::FileContext) {
            if let Ok(mut guard) = context.staging.lock()
                && let Some(mut st) = guard.take()
            {
                let _ = st.file.flush();
                drop(st.file);
                if st.dirty && !context.delete_on_close.load(Ordering::SeqCst) {
                    let _ = self.backend.commit_written_file(&context.path, &st.path);
                }
                let _ = fs::remove_file(&st.path);
            }
        }

        fn create(
            &self,
            file_name: &U16CStr,
            create_options: u32,
            _granted_access: u32,
            _file_attributes: u32,
            _security_descriptor: Option<&[c_void]>,
            _allocation_size: u64,
            _extra_buffer: Option<&[u8]>,
            _extra_buffer_is_reparse_point: bool,
            file_info: &mut OpenFileInfo,
        ) -> FspResult<Self::FileContext> {
            let vpath = to_virtual_path(file_name);
            if (create_options & FILE_DIRECTORY_FILE) != 0 {
                let meta = self.backend.create_dir(&vpath).map_err(map_core_err)?;
                fill_file_info(&meta, file_info.as_mut());
                return Ok(OpenHandle {
                    path: vpath,
                    is_dir: true,
                    dir_buffer: DirBuffer::new(),
                    delete_on_close: AtomicBool::new(false),
                    staging: Mutex::new(None),
                });
            }

            let meta = self
                .backend
                .create_empty_file(&vpath)
                .map_err(map_core_err)?;
            fill_file_info(&meta, file_info.as_mut());

            let staged_path = self
                .backend
                .staging_dir()
                .join(format!("{}.tmp", Uuid::new_v4()));
            let file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .open(&staged_path)
                .map_err(|_| FspError::from(STATUS_ACCESS_DENIED))?;

            Ok(OpenHandle {
                path: vpath,
                is_dir: false,
                dir_buffer: DirBuffer::new(),
                delete_on_close: AtomicBool::new(false),
                staging: Mutex::new(Some(StagingState {
                    path: staged_path,
                    file,
                    dirty: true,
                })),
            })
        }

        fn flush(
            &self,
            context: Option<&Self::FileContext>,
            file_info: &mut FileInfo,
        ) -> FspResult<()> {
            if let Some(ctx) = context {
                if let Ok(mut guard) = ctx.staging.lock()
                    && let Some(st) = guard.as_mut()
                {
                    let _ = st.file.flush();
                    if let Ok(meta) = st.file.metadata() {
                        file_info.file_size = meta.len();
                        file_info.allocation_size = (meta.len() + 4095) & !4095;
                        return Ok(());
                    }
                }
                if let Ok(meta) = self.backend.metadata(&ctx.path) {
                    fill_file_info(&meta, file_info);
                }
            }
            Ok(())
        }

        fn get_file_info(
            &self,
            context: &Self::FileContext,
            file_info: &mut FileInfo,
        ) -> FspResult<()> {
            let meta = self.backend.metadata(&context.path).map_err(map_core_err)?;
            fill_file_info(&meta, file_info);
            if let Ok(guard) = context.staging.lock()
                && let Some(st) = guard.as_ref()
                && let Ok(st_meta) = st.file.metadata()
            {
                file_info.file_size = st_meta.len();
                file_info.allocation_size = (st_meta.len() + 4095) & !4095;
            }
            Ok(())
        }

        fn read(
            &self,
            context: &Self::FileContext,
            buffer: &mut [u8],
            offset: u64,
        ) -> FspResult<u32> {
            if context.is_dir {
                return Err(STATUS_ACCESS_DENIED.into());
            }

            if let Ok(mut guard) = context.staging.lock()
                && let Some(st) = guard.as_mut()
            {
                st.file
                    .seek(SeekFrom::Start(offset))
                    .map_err(|_| FspError::from(STATUS_ACCESS_DENIED))?;
                let n = st
                    .file
                    .read(buffer)
                    .map_err(|_| FspError::from(STATUS_ACCESS_DENIED))?;
                if n == 0 && !buffer.is_empty() {
                    return Err(STATUS_END_OF_FILE.into());
                }
                return Ok(n as u32);
            }

            let n = self
                .backend
                .read_file(&context.path, offset, buffer)
                .map_err(map_core_err)?;
            if n == 0 && !buffer.is_empty() {
                return Err(STATUS_END_OF_FILE.into());
            }
            Ok(n as u32)
        }

        fn write(
            &self,
            context: &Self::FileContext,
            buffer: &[u8],
            offset: u64,
            write_to_end_of_file: bool,
            _constrained_io: bool,
            file_info: &mut FileInfo,
        ) -> FspResult<u32> {
            if context.is_dir {
                return Err(STATUS_ACCESS_DENIED.into());
            }
            self.ensure_staging(context)?;

            let mut guard = context
                .staging
                .lock()
                .map_err(|_| FspError::from(STATUS_ACCESS_DENIED))?;
            let st = guard
                .as_mut()
                .ok_or_else(|| FspError::from(STATUS_ACCESS_DENIED))?;

            let target_pos = if write_to_end_of_file {
                SeekFrom::End(0)
            } else {
                SeekFrom::Start(offset)
            };
            st.file
                .seek(target_pos)
                .map_err(|_| FspError::from(STATUS_ACCESS_DENIED))?;
            st.file
                .write_all(buffer)
                .map_err(|_| FspError::from(STATUS_ACCESS_DENIED))?;
            st.dirty = true;

            let new_len = st.file.metadata().map(|m| m.len()).unwrap_or(0);
            file_info.file_attributes = FILE_ATTRIBUTE_NORMAL.0;
            file_info.file_size = new_len;
            file_info.allocation_size = (new_len + 4095) & !4095;
            Ok(buffer.len() as u32)
        }

        fn set_file_size(
            &self,
            context: &Self::FileContext,
            new_size: u64,
            set_allocation_size: bool,
            file_info: &mut FileInfo,
        ) -> FspResult<()> {
            if context.is_dir {
                return Err(STATUS_ACCESS_DENIED.into());
            }
            if !set_allocation_size {
                self.ensure_staging(context)?;
                if let Ok(mut guard) = context.staging.lock()
                    && let Some(st) = guard.as_mut()
                {
                    st.file
                        .set_len(new_size)
                        .map_err(|_| FspError::from(STATUS_ACCESS_DENIED))?;
                    st.dirty = true;
                }
            }
            file_info.file_attributes = FILE_ATTRIBUTE_NORMAL.0;
            file_info.file_size = new_size;
            file_info.allocation_size = (new_size + 4095) & !4095;
            Ok(())
        }

        fn read_directory(
            &self,
            context: &Self::FileContext,
            _pattern: Option<&U16CStr>,
            marker: DirMarker,
            buffer: &mut [u8],
        ) -> FspResult<u32> {
            if !context.is_dir {
                return Err(STATUS_NOT_A_DIRECTORY.into());
            }

            if let Ok(lock) = context.dir_buffer.acquire(marker.is_none(), None) {
                let entries = self.backend.read_dir(&context.path).map_err(map_core_err)?;

                if context.path != "/" {
                    for dot in [".", ".."] {
                        let mut info = DirInfo::<255>::new();
                        info.file_info_mut().file_attributes = FILE_ATTRIBUTE_DIRECTORY.0;
                        let wide: Vec<u16> = dot.encode_utf16().collect();
                        if info.set_name_raw(wide.as_slice()).is_ok() {
                            let _ = lock.write(&mut info);
                        }
                    }
                }

                for entry in entries {
                    let mut info = DirInfo::<255>::new();
                    fill_file_info(&entry, info.file_info_mut());
                    let wide: Vec<u16> = entry.name.encode_utf16().collect();
                    if info.set_name_raw(wide.as_slice()).is_ok() {
                        let _ = lock.write(&mut info);
                    }
                }
            }

            Ok(context.dir_buffer.read(marker, buffer))
        }

        fn rename(
            &self,
            _context: &Self::FileContext,
            file_name: &U16CStr,
            new_file_name: &U16CStr,
            _replace_if_exists: bool,
        ) -> FspResult<()> {
            let from = to_virtual_path(file_name);
            let to = to_virtual_path(new_file_name);
            self.backend.rename(&from, &to).map_err(map_core_err)
        }

        fn overwrite(
            &self,
            context: &Self::FileContext,
            _file_attributes: u32,
            _replace_file_attributes: bool,
            _allocation_size: u64,
            _extra_buffer: Option<&[u8]>,
            file_info: &mut FileInfo,
        ) -> FspResult<()> {
            if context.is_dir {
                return Err(STATUS_ACCESS_DENIED.into());
            }
            self.ensure_staging(context)?;
            if let Ok(mut guard) = context.staging.lock()
                && let Some(st) = guard.as_mut()
            {
                let _ = st.file.set_len(0);
                st.dirty = true;
            }
            if let Ok(meta) = self.backend.metadata(&context.path) {
                fill_file_info(&meta, file_info);
                file_info.file_size = 0;
                file_info.allocation_size = 0;
            }
            Ok(())
        }

        fn set_basic_info(
            &self,
            context: &Self::FileContext,
            _file_attributes: u32,
            _creation_time: u64,
            _last_access_time: u64,
            _last_write_time: u64,
            _last_change_time: u64,
            file_info: &mut FileInfo,
        ) -> FspResult<()> {
            if let Ok(meta) = self.backend.metadata(&context.path) {
                fill_file_info(&meta, file_info);
            }
            Ok(())
        }

        fn set_delete(
            &self,
            context: &Self::FileContext,
            _file_name: &U16CStr,
            delete_file: bool,
        ) -> FspResult<()> {
            if delete_file && context.is_dir {
                if let Ok(entries) = self.backend.read_dir(&context.path)
                    && !entries.is_empty()
                {
                    return Err(STATUS_DIRECTORY_NOT_EMPTY.into());
                }
            }
            context.delete_on_close.store(delete_file, Ordering::SeqCst);
            Ok(())
        }

        fn cleanup(
            &self,
            context: &Self::FileContext,
            _file_name: Option<&U16CStr>,
            flags: u32,
        ) {
            if (flags & FSP_CLEANUP_DELETE) != 0 || context.delete_on_close.load(Ordering::SeqCst) {
                if let Ok(mut guard) = context.staging.lock()
                    && let Some(st) = guard.take()
                {
                    drop(st.file);
                    let _ = fs::remove_file(&st.path);
                }
                let _ = self.backend.remove_file(&context.path);
                return;
            }

            if let Ok(mut guard) = context.staging.lock()
                && let Some(mut st) = guard.take()
            {
                let _ = st.file.flush();
                drop(st.file);
                if st.dirty {
                    let _ = self.backend.commit_written_file(&context.path, &st.path);
                }
                let _ = fs::remove_file(&st.path);
            }
        }
    }

    fn preload_winfsp_dll() -> Result<(), String> {
        let candidates = [
            r"C:\Program Files (x86)\WinFsp\bin\winfsp-x64.dll",
            r"C:\Program Files\WinFsp\bin\winfsp-x64.dll",
            "winfsp-x64.dll",
        ];
        for path in candidates {
            let wide = HSTRING::from(path);
            let loaded = unsafe { LoadLibraryW(&wide) };
            if loaded.is_ok() {
                return Ok(());
            }
        }
        Err("Failed to load winfsp-x64.dll. Install WinFsp via: winget install WinFsp.WinFsp".into())
    }

    pub struct MountedHost {
        host: FileSystemHost<Tele2DriveFs>,
    }

    impl MountedHost {
        pub fn start(
            drive_letter: &str,
            backend: Arc<dyn VirtualFsBackend>,
        ) -> Result<Self, String> {
            preload_winfsp_dll()?;
            winfsp::winfsp_init().map_err(|e| format!("winfsp_init failed: {e:?}"))?;

            let mut params = VolumeParams::new();
            params
                .filesystem_name("Tele2Drive")
                .sector_size(4096)
                .sectors_per_allocation_unit(1)
                .max_component_length(255)
                .case_preserved_names(true)
                .unicode_on_disk(true)
                .post_cleanup_when_modified_only(true);

            let fs = Tele2DriveFs::new(backend);
            let mut host = FileSystemHost::new(params, fs)
                .map_err(|e| format!("FileSystemHost::new failed: {e:?}"))?;
            host.mount(drive_letter)
                .map_err(|e| format!("mount({drive_letter}) failed: {e:?}"))?;
            host.start()
                .map_err(|e| format!("WinFsp dispatcher start failed: {e:?}"))?;

            Ok(Self { host })
        }

        pub fn stop(mut self) {
            self.host.stop();
            self.host.unmount();
        }
    }
}

/// Manages the lifecycle of the virtual Windows drive (e.g., `T:`).
pub struct DriveMounter {
    state: MountState,
    #[cfg(feature = "winfsp-native")]
    active_host: Option<native::MountedHost>,
}

impl Default for DriveMounter {
    fn default() -> Self {
        Self::new()
    }
}

impl DriveMounter {
    pub fn new() -> Self {
        Self {
            state: MountState::Unmounted,
            #[cfg(feature = "winfsp-native")]
            active_host: None,
        }
    }

    pub fn state(&self) -> &MountState {
        &self.state
    }

    /// Mount the virtual drive at `drive_letter` (e.g. `"T:"`).
    pub fn mount<B: VirtualFsBackend + 'static>(
        &mut self,
        drive_letter: &str,
        backend: B,
    ) -> Result<(), String> {
        if !is_winfsp_installed() {
            let msg = "WinFsp is not installed. Run: winget install WinFsp.WinFsp".to_string();
            self.state = MountState::Error(msg.clone());
            return Err(msg);
        }

        #[cfg(feature = "winfsp-native")]
        {
            self.unmount();
            let host = native::MountedHost::start(drive_letter, std::sync::Arc::new(backend))?;
            self.active_host = Some(host);
            tracing::info!("Mounted virtual drive {drive_letter} via native WinFsp");
            self.state = MountState::Mounted {
                drive_letter: drive_letter.to_string(),
            };
            Ok(())
        }

        #[cfg(not(feature = "winfsp-native"))]
        {
            let _ = backend;
            let msg = format!(
                "WinFsp detected, but this binary was compiled without `--features winfsp-native` (requested {drive_letter})."
            );
            self.state = MountState::Error(msg.clone());
            Err(msg)
        }
    }

    pub fn unmount(&mut self) {
        #[cfg(feature = "winfsp-native")]
        if let Some(host) = self.active_host.take() {
            host.stop();
        }
        if let MountState::Mounted { drive_letter } = &self.state {
            tracing::info!("Unmounting virtual drive {drive_letter}");
        }
        self.state = MountState::Unmounted;
    }
}

impl Drop for DriveMounter {
    fn drop(&mut self) {
        self.unmount();
    }
}

#[cfg(all(test, feature = "winfsp-native"))]
mod live_tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tele2drive_core::IndexStore;
    use crate::vfs::SqliteVfsBackend;

    #[test]
    #[ignore]
    fn probe_live_winfsp_mount() {
        let store = Arc::new(Mutex::new(IndexStore::open_in_memory().unwrap()));
        let backend = SqliteVfsBackend::new(store);
        let mut mounter = DriveMounter::new();
        mounter.mount("U:", backend).unwrap();

        // 1. Create folder directly on U:\
        std::fs::create_dir("U:\\TestFolder").unwrap();
        // 1b. Enumerate root directory and verify NO infinite loop / exact count!
        let root_names: Vec<String> = std::fs::read_dir("U:\\")
            .unwrap()
            .take(10)
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        println!("ROOT ENTRIES: {root_names:?}");
        assert_eq!(root_names, vec!["TestFolder".to_string()]);
        // 2. Write file directly on U:\
        std::fs::write("U:\\TestFolder\\hello.txt", b"Tele2Drive WinFsp Live Read/Write!").unwrap();
        // 3. Read file back directly from U:\
        let content = std::fs::read_to_string("U:\\TestFolder\\hello.txt").unwrap();
        assert_eq!(content, "Tele2Drive WinFsp Live Read/Write!");
        // 4. Rename file directly on U:\
        std::fs::rename("U:\\TestFolder\\hello.txt", "U:\\TestFolder\\renamed.txt").unwrap();
        assert!(std::path::Path::new("U:\\TestFolder\\renamed.txt").exists());
        // 5. Delete file AND folder directly on U:\
        std::fs::remove_file("U:\\TestFolder\\renamed.txt").unwrap();
        std::fs::remove_dir("U:\\TestFolder").unwrap();
        assert!(!std::path::Path::new("U:\\TestFolder").exists());

        println!("LIVE WINFSP U:\\ CRUD (mkdir/write/read/rename/delete) = 100% PASSED!");
        mounter.unmount();
    }
}
