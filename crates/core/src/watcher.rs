use std::path::PathBuf;
use std::sync::mpsc;

use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};

use crate::config::WatchFolderConfig;
use crate::error::{CoreError, Result};

#[derive(Debug, Clone)]
pub struct WatchFileEvent {
    pub local_path: PathBuf,
    pub remote_folder_name: String,
}

/// Watches one or more local folders and emits events whenever files are created or modified.
pub struct FolderWatcher {
    _watchers: Vec<RecommendedWatcher>,
}

impl FolderWatcher {
    pub fn start(
        configs: &[WatchFolderConfig],
        tx: mpsc::Sender<WatchFileEvent>,
    ) -> Result<Self> {
        let mut watchers = Vec::new();

        for cfg in configs {
            if !cfg.enabled || !cfg.local_path.exists() {
                continue;
            }
            let remote_name = cfg.remote_folder_name.clone();
            let event_tx = tx.clone();

            let mut watcher = notify::recommended_watcher(move |res: notify::Result<Event>| {
                if let Ok(event) = res {
                    let is_relevant = matches!(
                        event.kind,
                        EventKind::Create(_) | EventKind::Modify(_)
                    );
                    if !is_relevant {
                        return;
                    }
                    for path in event.paths {
                        if !path.is_file() {
                            continue;
                        }
                        if is_temp_or_ignored(&path) {
                            continue;
                        }
                        let _ = event_tx.send(WatchFileEvent {
                            local_path: path,
                            remote_folder_name: remote_name.clone(),
                        });
                    }
                }
            })
            .map_err(|e| CoreError::Config(format!("folder watcher init failed: {e}")))?;

            watcher
                .watch(&cfg.local_path, RecursiveMode::Recursive)
                .map_err(|e| {
                    CoreError::Config(format!(
                        "cannot watch {}: {e}",
                        cfg.local_path.display()
                    ))
                })?;

            watchers.push(watcher);
        }

        Ok(Self {
            _watchers: watchers,
        })
    }
}

fn is_temp_or_ignored(path: &std::path::Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return true;
    };
    name.starts_with("~$")
        || name.starts_with('.')
        || name.ends_with(".tmp")
        || name.ends_with(".part")
        || name.ends_with(".crdownload")
}
