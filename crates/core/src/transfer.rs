use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::index::MAX_PART_SIZE;

/// Telegram MTProto optimal part chunk size (512 KiB).
pub const MTPROTO_CHUNK_SIZE: usize = 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferDirection {
    Upload,
    Download,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferStatus {
    Queued,
    Active,
    Paused,
    Completed,
    Failed(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferTask {
    pub id: String,
    pub file_name: String,
    pub virtual_path: String,
    pub direction: TransferDirection,
    pub status: TransferStatus,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub speed_bps: u64,
    pub created_at: DateTime<Utc>,
}

impl TransferTask {
    pub fn progress(&self) -> f32 {
        if self.bytes_total == 0 {
            return if self.status == TransferStatus::Completed {
                1.0
            } else {
                0.0
            };
        }
        (self.bytes_done as f64 / self.bytes_total as f64).clamp(0.0, 1.0) as f32
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartSlice {
    pub part_index: u32,
    pub offset: u64,
    pub size: u64,
}

/// Split any file size into Telegram-safe parts (<= 1.9 GiB each).
pub fn plan_file_parts(total_size: u64) -> Vec<PartSlice> {
    if total_size == 0 {
        return vec![PartSlice {
            part_index: 0,
            offset: 0,
            size: 0,
        }];
    }
    let mut parts = Vec::new();
    let mut offset = 0u64;
    let mut idx = 0u32;
    while offset < total_size {
        let remaining = total_size - offset;
        let size = remaining.min(MAX_PART_SIZE);
        parts.push(PartSlice {
            part_index: idx,
            offset,
            size,
        });
        offset += size;
        idx += 1;
    }
    parts
}

/// Parse Telegram `FLOOD_WAIT_X` duration in seconds from an error message.
pub fn parse_flood_wait_seconds(err_msg: &str) -> Option<u64> {
    let idx = err_msg.find("FLOOD_WAIT_")?;
    let after = &err_msg[idx + "FLOOD_WAIT_".len()..];
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
}

/// Thread-safe transfer queue with Pause/Resume and Bandwidth Limiter support.
#[derive(Clone, Default)]
pub struct TransferQueue {
    inner: Arc<RwLock<Vec<TransferTask>>>,
    bandwidth_limit_kbps: Arc<AtomicU64>,
}

impl TransferQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_bandwidth_limit_kbps(&self, kbps: u64) {
        self.bandwidth_limit_kbps.store(kbps, Ordering::Relaxed);
    }

    pub fn bandwidth_limit_kbps(&self) -> u64 {
        self.bandwidth_limit_kbps.load(Ordering::Relaxed)
    }

    /// Compute how long to sleep after transferring `chunk_bytes` to honor `bandwidth_limit_kbps`.
    pub fn throttle_delay(&self, chunk_bytes: usize) -> Option<Duration> {
        let limit_kbps = self.bandwidth_limit_kbps();
        if limit_kbps == 0 || chunk_bytes == 0 {
            return None;
        }
        let bytes_per_sec = (limit_kbps * 1024) as f64;
        let secs = chunk_bytes as f64 / bytes_per_sec;
        if secs > 0.001 {
            Some(Duration::from_secs_f64(secs))
        } else {
            None
        }
    }

    pub fn enqueue(
        &self,
        file_name: impl Into<String>,
        virtual_path: impl Into<String>,
        direction: TransferDirection,
        bytes_total: u64,
    ) -> String {
        let id = Uuid::new_v4().to_string();
        let task = TransferTask {
            id: id.clone(),
            file_name: file_name.into(),
            virtual_path: virtual_path.into(),
            direction,
            status: TransferStatus::Queued,
            bytes_done: 0,
            bytes_total,
            speed_bps: 0,
            created_at: Utc::now(),
        };
        if let Ok(mut guard) = self.inner.write() {
            guard.push(task);
        }
        id
    }

    pub fn pause(&self, id: &str) {
        if let Ok(mut guard) = self.inner.write()
            && let Some(t) = guard.iter_mut().find(|t| t.id == id)
            && matches!(t.status, TransferStatus::Active | TransferStatus::Queued)
        {
            t.status = TransferStatus::Paused;
            t.speed_bps = 0;
        }
    }

    pub fn resume(&self, id: &str) {
        if let Ok(mut guard) = self.inner.write()
            && let Some(t) = guard.iter_mut().find(|t| t.id == id)
            && t.status == TransferStatus::Paused
        {
            t.status = TransferStatus::Active;
        }
    }

    pub fn is_paused(&self, id: &str) -> bool {
        self.inner
            .read()
            .ok()
            .and_then(|g| g.iter().find(|t| t.id == id).map(|t| t.status == TransferStatus::Paused))
            .unwrap_or(false)
    }

    /// Async helper: waits while the transfer task is paused.
    pub async fn wait_if_paused(&self, id: &str) {
        while self.is_paused(id) {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    pub fn update_progress(&self, id: &str, bytes_done: u64, speed_bps: u64) {
        if let Ok(mut guard) = self.inner.write()
            && let Some(t) = guard.iter_mut().find(|t| t.id == id)
        {
            if t.status != TransferStatus::Paused {
                t.status = TransferStatus::Active;
            }
            t.bytes_done = bytes_done.min(t.bytes_total);
            t.speed_bps = speed_bps;
        }
    }

    pub fn set_status(&self, id: &str, status: TransferStatus) {
        if let Ok(mut guard) = self.inner.write()
            && let Some(t) = guard.iter_mut().find(|t| t.id == id)
        {
            if status == TransferStatus::Completed {
                t.bytes_done = t.bytes_total;
                t.speed_bps = 0;
            }
            t.status = status;
        }
    }

    pub fn clear_finished(&self) {
        if let Ok(mut guard) = self.inner.write() {
            guard.retain(|t| {
                !matches!(
                    t.status,
                    TransferStatus::Completed | TransferStatus::Failed(_)
                )
            });
        }
    }

    pub fn snapshot(&self) -> Vec<TransferTask> {
        self.inner.read().map(|g| g.clone()).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_large_file_into_parts() {
        let five_gb = 5 * 1024 * 1024 * 1024u64;
        let parts = plan_file_parts(five_gb);
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0].offset, 0);
        assert_eq!(parts[0].size, MAX_PART_SIZE);
        let sum: u64 = parts.iter().map(|p| p.size).sum();
        assert_eq!(sum, five_gb);
    }

    #[test]
    fn queue_pause_resume_and_throttle() {
        let q = TransferQueue::new();
        q.set_bandwidth_limit_kbps(512);
        let delay = q.throttle_delay(512 * 1024).unwrap();
        assert!((delay.as_secs_f64() - 1.0).abs() < 0.05);

        let id = q.enqueue("video.mp4", "/Videos/video.mp4", TransferDirection::Upload, 1000);
        q.update_progress(&id, 500, 128_000);
        q.pause(&id);
        assert!(q.is_paused(&id));
        q.resume(&id);
        assert!(!q.is_paused(&id));

        q.set_status(&id, TransferStatus::Completed);
        q.clear_finished();
        assert!(q.snapshot().is_empty());
    }

    #[test]
    fn flood_wait_parser() {
        assert_eq!(
            parse_flood_wait_seconds("rpc error 420: FLOOD_WAIT_37 caused by messages.sendMedia"),
            Some(37)
        );
        assert_eq!(parse_flood_wait_seconds("normal error"), None);
    }
}
