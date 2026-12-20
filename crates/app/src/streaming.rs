use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock, mpsc as std_mpsc};
use std::time::Duration;

use tele2drive_core::IndexStore;
use tele2drive_core::crypto::MasterKey;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::worker::WorkerCommand;

const STREAM_CHUNK_BYTES: usize = 512 * 1024;
const MAX_CONCURRENT_STREAMS: usize = 16;
const MAX_HTTP_HEADERS: usize = 64;

struct ActiveConnGuard(Arc<AtomicUsize>);
impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Local loopback-only (`127.0.0.1`) HTTP `206 Partial Content` streaming server.
/// Enables instant video/audio playback & seeking in VLC, MPV, or browser without
/// downloading the entire file or mounting a WinFsp drive.
pub struct LocalStreamServer {
    port: u16,
    token: String,
    channel_title: Arc<RwLock<String>>,
}

impl LocalStreamServer {
    pub fn start(
        store: Arc<Mutex<IndexStore>>,
        cache_dir: PathBuf,
        cmd_tx: mpsc::UnboundedSender<WorkerCommand>,
        master_key: Arc<RwLock<Option<MasterKey>>>,
        initial_channel: String,
    ) -> Option<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).ok()?;
        let port = listener.local_addr().ok()?.port();
        let token = Uuid::new_v4().simple().to_string();
        let channel_title = Arc::new(RwLock::new(initial_channel));

        let srv_token = token.clone();
        let srv_channel = Arc::clone(&channel_title);
        let active_conns = Arc::new(AtomicUsize::new(0));

        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                if prev >= MAX_CONCURRENT_STREAMS {
                    active_conns.fetch_sub(1, Ordering::AcqRel);
                    let mut s = stream;
                    let _ = write_simple_response(
                        &mut s,
                        "503 Service Unavailable",
                        "Too many concurrent streams",
                    );
                    continue;
                }
                let guard = ActiveConnGuard(Arc::clone(&active_conns));
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

                let store_c = Arc::clone(&store);
                let cache_c = cache_dir.clone();
                let tx_c = cmd_tx.clone();
                let mk_c = Arc::clone(&master_key);
                let ch_c = Arc::clone(&srv_channel);
                let tok_c = srv_token.clone();

                std::thread::spawn(move || {
                    let _guard = guard;
                    let _ = handle_connection(stream, &store_c, &cache_c, &tx_c, &mk_c, &ch_c, &tok_c);
                });
            }
        });

        Some(Self {
            port,
            token,
            channel_title,
        })
    }

    pub fn update_channel(&self, channel: &str) {
        if let Ok(mut g) = self.channel_title.write() {
            *g = channel.to_string();
        }
    }

    pub fn stream_url(&self, file_id: &str) -> String {
        format!(
            "http://127.0.0.1:{}/stream/{}?token={}",
            self.port, file_id, self.token
        )
    }
}

/// Open a stream URL in VLC (if installed) or fall back to the default system browser/media handler.
pub fn open_stream_url(url: &str) -> Result<String, String> {
    if !url.starts_with("http://127.0.0.1:")
        || url.chars().any(|c| c.is_whitespace() || c == '"' || c == '\'' || c == '&' || c == '|')
    {
        return Err("Refusing to open invalid local stream URL".into());
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let vlc_candidates = [
            r"C:\Program Files\VideoLAN\VLC\vlc.exe",
            r"C:\Program Files (x86)\VideoLAN\VLC\vlc.exe",
        ];
        for vlc in vlc_candidates {
            if Path::new(vlc).exists()
                && Command::new(vlc)
                    .arg(url)
                    .creation_flags(CREATE_NO_WINDOW)
                    .spawn()
                    .is_ok()
            {
                return Ok("Streaming in VLC Media Player...".to_string());
            }
        }
        // Fallback: open in default browser / OS URL handler
        Command::new(r"C:\Windows\System32\rundll32.exe")
            .args(["url.dll,FileProtocolHandler", url])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("Failed to open stream URL: {e}"))?;
        Ok("Streaming opened in default browser/player...".to_string())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = url;
        Err("Opening external player is only implemented on Windows".into())
    }
}

fn handle_connection(
    mut stream: TcpStream,
    store: &Arc<Mutex<IndexStore>>,
    cache_dir: &Path,
    cmd_tx: &mpsc::UnboundedSender<WorkerCommand>,
    master_key: &Arc<RwLock<Option<MasterKey>>>,
    channel_title: &Arc<RwLock<String>>,
    expected_token: &str,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    let mut range_header: Option<String> = None;
    let mut header_count = 0usize;
    loop {
        header_count += 1;
        if header_count > MAX_HTTP_HEADERS {
            return write_simple_response(&mut stream, "431 Request Header Fields Too Large", "Too many headers");
        }
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if line.len() > 4096 {
            return write_simple_response(&mut stream, "431 Request Header Fields Too Large", "Header too long");
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("range")
        {
            range_header = Some(v.trim().to_string());
        }
    }

    if method != "GET" && method != "HEAD" {
        return write_simple_response(&mut stream, "405 Method Not Allowed", "Method not allowed");
    }

    // Parse `/stream/<file_id>?token=<secret>` with constant-time token comparison
    let Some((path_part, query_part)) = target.split_once('?') else {
        return write_simple_response(&mut stream, "403 Forbidden", "Missing token");
    };
    let token_ok = query_part
        .split('&')
        .filter_map(|kv| kv.strip_prefix("token="))
        .any(|tok| constant_time_eq(tok.as_bytes(), expected_token.as_bytes()));
    if !token_ok {
        return write_simple_response(&mut stream, "403 Forbidden", "Invalid token");
    }
    let Some(file_id) = path_part.strip_prefix("/stream/") else {
        return write_simple_response(&mut stream, "404 Not Found", "Not found");
    };

    let file_rec = match store.lock().ok().and_then(|s| s.get_file(file_id).ok()) {
        Some(r) => r,
        None => return write_simple_response(&mut stream, "404 Not Found", "File not found"),
    };

    let cache_path = cache_dir.join(format!("{file_id}.bin"));
    if file_rec.compressed && !cache_path.exists() {
        return write_simple_response(
            &mut stream,
            "400 Bad Request",
            "Compressed files must be cached/downloaded before streaming",
        );
    }

    let total_size = file_rec.size;
    let mime = guess_mime(&file_rec.name);
    let Some((start, end, is_partial)) = parse_range(range_header.as_deref(), total_size) else {
        let hdr = format!(
            "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{total_size}\r\nConnection: close\r\n\r\n"
        );
        return stream.write_all(hdr.as_bytes());
    };

    let content_len = if total_size == 0 { 0 } else { end - start + 1 };
    let status = if is_partial {
        "206 Partial Content"
    } else {
        "200 OK"
    };

    let mut headers = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {mime}\r\nAccept-Ranges: bytes\r\nContent-Length: {content_len}\r\nConnection: close\r\n"
    );
    if is_partial && total_size > 0 {
        headers.push_str(&format!("Content-Range: bytes {start}-{end}/{total_size}\r\n"));
    }
    headers.push_str("\r\n");
    stream.write_all(headers.as_bytes())?;

    if method == "HEAD" || content_len == 0 {
        return stream.flush();
    }

    // Serve from local cache if already cached
    if cache_path.exists() {
        let mut f = std::fs::File::open(&cache_path)?;
        f.seek(SeekFrom::Start(start))?;
        let mut rem = content_len;
        let mut buf = vec![0u8; 64 * 1024];
        while rem > 0 {
            let want = (rem as usize).min(buf.len());
            let n = f.read(&mut buf[..want])?;
            if n == 0 {
                break;
            }
            stream.write_all(&buf[..n])?;
            rem -= n as u64;
        }
        return stream.flush();
    }

    // Stream directly from Telegram in 512 KB seekable chunks (with AES-256-CTR decrypt on the fly)
    let ch = channel_title
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|_| "GramDrive".to_string());
    let mk = master_key.read().ok().and_then(|g| g.clone());

    let mut cursor = start;
    while cursor <= end {
        let want = ((end - cursor + 1) as usize).min(STREAM_CHUNK_BYTES);
        let (tx, rx) = std_mpsc::channel();
        if cmd_tx
            .send(WorkerCommand::ReadRangeForVfs {
                file_id: file_id.to_string(),
                offset: cursor,
                len: want,
                channel_title: ch.clone(),
                master_key: mk.clone(),
                reply: tx,
            })
            .is_err()
        {
            break;
        }
        match rx.recv() {
            Ok(Ok(bytes)) if !bytes.is_empty() => {
                if stream.write_all(&bytes).is_err() {
                    break;
                }
                cursor += bytes.len() as u64;
            }
            _ => break,
        }
    }
    let _ = stream.flush();
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn parse_range(header: Option<&str>, total_size: u64) -> Option<(u64, u64, bool)> {
    if total_size == 0 {
        return Some((0, 0, false));
    }
    let Some(h) = header.and_then(|s| s.strip_prefix("bytes=")) else {
        return Some((0, total_size - 1, false));
    };
    let first_range = h.split(',').next().unwrap_or("").trim();
    let (s_str, e_str) = first_range.split_once('-')?;
    let s_str = s_str.trim();
    let e_str = e_str.trim();

    if s_str.is_empty() {
        // Suffix byte range: `bytes=-N` (last N bytes — critical for MP4 moov atom seeking!)
        let suffix_len = e_str.parse::<u64>().ok()?;
        if suffix_len == 0 {
            return None;
        }
        let start = total_size.saturating_sub(suffix_len);
        return Some((start, total_size - 1, true));
    }

    let start = s_str.parse::<u64>().ok()?;
    if start >= total_size {
        return None;
    }
    let end = if e_str.is_empty() {
        total_size - 1
    } else {
        e_str.parse::<u64>().ok()?.min(total_size - 1)
    };
    if start > end {
        return None;
    }
    Some((start, end, true))
}

fn guess_mime(name: &str) -> &'static str {
    let ext = Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "mp4" | "m4v" => "video/mp4",
        "mkv" => "video/x-matroska",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        "avi" => "video/x-msvideo",
        "mp3" => "audio/mpeg",
        "flac" => "audio/flac",
        "wav" => "audio/wav",
        "ogg" | "opus" => "audio/ogg",
        "m4a" | "aac" => "audio/mp4",
        "pdf" => "application/pdf",
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "webp" => "image/webp",
        "gif" => "image/gif",
        _ => "application/octet-stream",
    }
}

fn write_simple_response(stream: &mut TcpStream, status: &str, body: &str) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes())
}
