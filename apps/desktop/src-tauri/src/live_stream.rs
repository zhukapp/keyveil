use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::header::{ACCEPT, AUTHORIZATION, CACHE_CONTROL};
use reqwest::{redirect, Client, StatusCode};
use serde::Serialize;
use serde_json::Value;
use tauri::{AppHandle, Emitter, Runtime};
use tokio::task::AbortHandle;

use crate::http_bridge::join_server_path;
use crate::keychain::TokenStore;
use crate::profiles::{validate_operator_token, ProfileStore};

pub const EVENT_LIVE_EVENT: &str = "keyveil://live-event";
pub const EVENT_LIVE_STATUS: &str = "keyveil://live-status";

const USER_AGENT: &str = concat!("KeyveilDesktop/", env!("CARGO_PKG_VERSION"));
const CONNECT_TIMEOUT_SECS: u64 = 15;
const BACKOFF_SECS: &[u64] = &[1, 2, 5, 10];
const MAX_LINE_BYTES: usize = 2 * 1024 * 1024;
const MAX_EVENT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LiveStatusPayload {
    pub status: &'static str,
}

impl LiveStatusPayload {
    pub const LIVE: Self = Self { status: "live" };
    pub const RECONNECTING: Self = Self {
        status: "reconnecting",
    };
    pub const DISCONNECTED: Self = Self {
        status: "disconnected",
    };
}

/// Incremental SSE frame parser resilient to arbitrary TCP chunk splits,
/// multi-byte UTF-8 boundaries, CRLF/LF endings, `: ping` comments, and malformed JSON.
#[derive(Debug, Default)]
pub struct SseLineParser {
    byte_buf: Vec<u8>,
    data_lines: Vec<String>,
    data_bytes: usize,
    saw_first_line: bool,
}

impl SseLineParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds raw bytes from a streaming HTTP chunk and returns all complete,
    /// valid JSON `data:` payloads decoded from finished SSE frames.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> Vec<Value> {
        let mut events = Vec::new();
        if chunk.is_empty() {
            return events;
        }

        if self.byte_buf.len().saturating_add(chunk.len()) > MAX_LINE_BYTES {
            // Protect against an unbounded line without a newline delimiter.
            self.byte_buf.clear();
            self.data_lines.clear();
            self.data_bytes = 0;
            return events;
        }

        self.byte_buf.extend_from_slice(chunk);

        while let Some(newline_pos) = self.byte_buf.iter().position(|&b| b == b'\n') {
            let mut raw_line: Vec<u8> = self.byte_buf.drain(..=newline_pos).collect();
            // Strip trailing '\n'
            raw_line.pop();
            // Strip optional trailing '\r' (CRLF)
            if raw_line.last() == Some(&b'\r') {
                raw_line.pop();
            }

            let decoded = String::from_utf8_lossy(&raw_line);
            let line = if !self.saw_first_line {
                self.saw_first_line = true;
                decoded.strip_prefix('\u{feff}').unwrap_or(&decoded)
            } else {
                decoded.as_ref()
            };

            if let Some(event) = self.process_line(line) {
                events.push(event);
            }
        }

        events
    }

    fn process_line(&mut self, line: &str) -> Option<Value> {
        // Blank line dispatches the accumulated SSE event frame.
        if line.is_empty() {
            if self.data_lines.is_empty() {
                return None;
            }
            let payload = self.data_lines.join("\n");
            self.data_lines.clear();
            self.data_bytes = 0;
            return serde_json::from_str::<Value>(&payload).ok();
        }

        // Comment line (e.g. ": ping" keepalive) — ignore.
        if line.starts_with(':') {
            return None;
        }

        let (field, raw_value) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };

        if field == "data" {
            let next_len = self.data_bytes.saturating_add(raw_value.len()).saturating_add(1);
            if next_len > MAX_EVENT_BYTES {
                self.data_lines.clear();
                self.data_bytes = 0;
                return None;
            }
            self.data_bytes = next_len;
            self.data_lines.push(raw_value.to_string());
        }

        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamOutcome {
    /// Auth failed (401/403) or profile/token missing — stop retrying cleanly.
    StopDisconnected,
    /// Transient transport/HTTP error or stream EOF — retry with exponential backoff.
    RetryWithBackoff { reset_backoff: bool },
}

fn build_streaming_client() -> Result<Client, String> {
    Client::builder()
        .redirect(redirect::Policy::none())
        .connect_timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS))
        .user_agent(USER_AGENT)
        .build()
        .map_err(|err| format!("Failed to initialize SSE streaming client: {err}"))
}

async fn connect_and_stream_once<FStatus, FEvent>(
    client: &Client,
    server_url: &str,
    token: &str,
    mut on_status: FStatus,
    mut on_event: FEvent,
) -> StreamOutcome
where
    FStatus: FnMut(LiveStatusPayload),
    FEvent: FnMut(Value),
{
    let target_url = match join_server_path(server_url, "/api/v1/events/stream") {
        Ok(url) => url,
        Err(_) => {
            on_status(LiveStatusPayload::DISCONNECTED);
            return StreamOutcome::StopDisconnected;
        }
    };

    let response = match client
        .get(target_url)
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .header(ACCEPT, "text/event-stream")
        .header(CACHE_CONTROL, "no-cache")
        .send()
        .await
    {
        Ok(resp) => resp,
        Err(_) => {
            on_status(LiveStatusPayload::RECONNECTING);
            return StreamOutcome::RetryWithBackoff {
                reset_backoff: false,
            };
        }
    };

    let status = response.status();
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        on_status(LiveStatusPayload::DISCONNECTED);
        return StreamOutcome::StopDisconnected;
    }

    if !status.is_success() {
        on_status(LiveStatusPayload::RECONNECTING);
        return StreamOutcome::RetryWithBackoff {
            reset_backoff: false,
        };
    }

    on_status(LiveStatusPayload::LIVE);

    let mut resp = response;
    let mut parser = SseLineParser::new();

    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                for event in parser.push_bytes(&chunk) {
                    on_event(event);
                }
            }
            Ok(None) | Err(_) => {
                on_status(LiveStatusPayload::RECONNECTING);
                return StreamOutcome::RetryWithBackoff {
                    reset_backoff: true,
                };
            }
        }
    }
}

/// Manages a single background Tokio SSE streaming task backed by OS Keychain tokens.
pub struct LiveStreamState {
    client: Client,
    abort_handle: Mutex<Option<AbortHandle>>,
    active_running: Arc<AtomicBool>,
    generation: Arc<AtomicU64>,
}

impl LiveStreamState {
    pub fn new() -> Result<Self, String> {
        Ok(Self {
            client: build_streaming_client()?,
            abort_handle: Mutex::new(None),
            active_running: Arc::new(AtomicBool::new(false)),
            generation: Arc::new(AtomicU64::new(0)),
        })
    }

    pub fn is_active(&self) -> bool {
        self.active_running.load(Ordering::SeqCst)
    }

    /// Aborts any prior stream and starts streaming events for the currently active profile.
    pub fn start<R: Runtime>(
        &self,
        app: &AppHandle<R>,
        profiles: Arc<ProfileStore>,
        token_store: Arc<dyn TokenStore>,
    ) -> Result<(), String> {
        let mut guard = self
            .abort_handle
            .lock()
            .map_err(|_| "Live stream state lock poisoned.".to_string())?;

        if let Some(handle) = guard.take() {
            handle.abort();
        }

        let my_gen = self.generation.fetch_add(1, Ordering::SeqCst) + 1;

        // If no active profile exists, remain disconnected cleanly without spinning.
        if profiles.resolve_profile(None).is_err() {
            self.active_running.store(false, Ordering::SeqCst);
            let _ = app.emit(EVENT_LIVE_STATUS, LiveStatusPayload::DISCONNECTED);
            return Ok(());
        }

        self.active_running.store(true, Ordering::SeqCst);

        let client = self.client.clone();
        let app_handle = app.clone();
        let active_running = Arc::clone(&self.active_running);
        let generation = Arc::clone(&self.generation);

        let join_handle = tauri::async_runtime::handle().inner().spawn(async move {
            let mut backoff_idx: usize = 0;

            loop {
                if generation.load(Ordering::SeqCst) != my_gen {
                    break;
                }

                let profile = match profiles.resolve_profile(None) {
                    Ok(p) => p,
                    Err(_) => {
                        if generation.load(Ordering::SeqCst) == my_gen {
                            active_running.store(false, Ordering::SeqCst);
                            let _ = app_handle
                                .emit(EVENT_LIVE_STATUS, LiveStatusPayload::DISCONNECTED);
                        }
                        break;
                    }
                };

                let token = match token_store
                    .get_token(&profile.id)
                    .and_then(|raw| validate_operator_token(&raw))
                {
                    Ok(t) => t,
                    Err(_) => {
                        if generation.load(Ordering::SeqCst) == my_gen {
                            active_running.store(false, Ordering::SeqCst);
                            let _ = app_handle
                                .emit(EVENT_LIVE_STATUS, LiveStatusPayload::DISCONNECTED);
                        }
                        break;
                    }
                };

                let profile_id = profile.id.clone();
                let outcome = connect_and_stream_once(
                    &client,
                    &profile.server_url,
                    &token,
                    |status_payload| {
                        if generation.load(Ordering::SeqCst) == my_gen {
                            if status_payload == LiveStatusPayload::LIVE {
                                let _ = profiles.touch_last_connected(&profile_id);
                            }
                            let _ = app_handle.emit(EVENT_LIVE_STATUS, status_payload);
                        }
                    },
                    |event_val| {
                        if generation.load(Ordering::SeqCst) == my_gen {
                            let _ = app_handle.emit(EVENT_LIVE_EVENT, event_val);
                        }
                    },
                )
                .await;

                if generation.load(Ordering::SeqCst) != my_gen {
                    break;
                }

                match outcome {
                    StreamOutcome::StopDisconnected => {
                        active_running.store(false, Ordering::SeqCst);
                        break;
                    }
                    StreamOutcome::RetryWithBackoff { reset_backoff } => {
                        if reset_backoff {
                            backoff_idx = 0;
                        }
                        let wait_secs = BACKOFF_SECS[backoff_idx];
                        backoff_idx = (backoff_idx + 1).min(BACKOFF_SECS.len() - 1);
                        tokio::time::sleep(Duration::from_secs(wait_secs)).await;
                    }
                }
            }
        });

        *guard = Some(join_handle.abort_handle());
        Ok(())
    }

    /// Aborts any running stream task and emits `disconnected`.
    pub fn stop<R: Runtime>(&self, app: &AppHandle<R>) -> Result<(), String> {
        let mut guard = self
            .abort_handle
            .lock()
            .map_err(|_| "Live stream state lock poisoned.".to_string())?;

        self.generation.fetch_add(1, Ordering::SeqCst);
        if let Some(handle) = guard.take() {
            handle.abort();
        }
        self.active_running.store(false, Ordering::SeqCst);
        let _ = app.emit(EVENT_LIVE_STATUS, LiveStatusPayload::DISCONNECTED);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn sse_parser_handles_split_chunks_and_split_utf8_sequences() {
        let mut parser = SseLineParser::new();

        // Includes multi-byte UTF-8 em-dash (3 bytes: E2 80 94) split right across chunks
        let frame = b"data: {\"type\":\"proxy.hit\",\"actor\":\"Ops \xE2\x80\x94 Primary\"}\n\n";
        let split_a = 12;
        let split_b = 41; // right inside the 3-byte UTF-8 em-dash

        assert!(parser.push_bytes(&frame[..split_a]).is_empty());
        assert!(parser.push_bytes(&frame[split_a..split_b]).is_empty());
        let events = parser.push_bytes(&frame[split_b..]);

        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["type"], "proxy.hit");
        assert_eq!(events[0]["actor"], "Ops — Primary");
    }

    #[test]
    fn sse_parser_ignores_ping_comments_and_handles_crlf_and_multiline_data() {
        let mut parser = SseLineParser::new();

        let stream = concat!(
            "\u{feff}: ping\r\n\r\n",
            ": another keepalive comment\n",
            "data: {\"type\":\"connected\",\r\n",
            "data: \"timestamp\":\"2026-01-01T00:00:00Z\"}\r\n",
            "\r\n",
            ": ping\n\n"
        );

        let events = parser.push_bytes(stream.as_bytes());
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["type"], "connected");
        assert_eq!(events[0]["timestamp"], "2026-01-01T00:00:00Z");
    }

    #[test]
    fn sse_parser_handles_multi_event_chunks_and_tolerates_invalid_json() {
        let mut parser = SseLineParser::new();

        let chunk = concat!(
            "data:{\"type\":\"connected\"}\n\n",
            "data: {not-valid-json\n\n",
            "event: custom\n",
            "id: 42\n",
            "data: {\"type\":\"secret.changed\",\"organizationId\":\"org_1\"}\n\n",
            "data: {\"type\":\"system.changed\",\"summary\":{\"globalKillSwitch\":true}}\n\n"
        );

        let events = parser.push_bytes(chunk.as_bytes());
        assert_eq!(events.len(), 3);
        assert_eq!(events[0]["type"], "connected");
        assert_eq!(events[1]["type"], "secret.changed");
        assert_eq!(events[1]["organizationId"], "org_1");
        assert_eq!(events[2]["type"], "system.changed");
        assert_eq!(events[2]["summary"]["globalKillSwitch"], true);
    }

    #[test]
    fn connect_and_stream_once_streams_events_and_stops_on_auth_rejection() {
        let client = build_streaming_client().expect("streaming client");

        // 1) Happy-path 200 OK streaming multiple SSE frames in separate TCP writes
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().unwrap();
        let server_thread = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();

            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
            stream
                .write_all(b"data: {\"type\":\"connected\",\"timestamp\":\"2026-01-01T00:00:00Z\"}\n\n")
                .unwrap();
            stream.flush().unwrap();
            stream.write_all(b": ping\n\n").unwrap();
            stream
                .write_all(b"data: {\"type\":\"proxy.hit\",\"summary\":{\"statusCode\":200}}\n\n")
                .unwrap();
            stream.flush().unwrap();
            req
        });

        let mut statuses = Vec::new();
        let mut received = Vec::new();
        let outcome = tauri::async_runtime::block_on(connect_and_stream_once(
            &client,
            &format!("http://127.0.0.1:{}", addr.port()),
            "kvo_live_stream_token_123",
            |s| statuses.push(s),
            |e| received.push(e),
        ));

        let req_raw = server_thread.join().unwrap();
        let req_lower = req_raw.to_ascii_lowercase();
        assert!(req_raw.starts_with("GET /api/v1/events/stream HTTP/1.1"));
        assert!(req_lower.contains("authorization: bearer kvo_live_stream_token_123"));
        assert!(req_lower.contains("accept: text/event-stream"));
        assert_eq!(
            statuses,
            vec![LiveStatusPayload::LIVE, LiveStatusPayload::RECONNECTING]
        );
        assert_eq!(received.len(), 2);
        assert_eq!(received[0]["type"], "connected");
        assert_eq!(received[1]["type"], "proxy.hit");
        assert_eq!(
            outcome,
            StreamOutcome::RetryWithBackoff {
                reset_backoff: true
            }
        );

        // 2) 401 Unauthorized must emit disconnected and stop retrying
        let unauth_listener = TcpListener::bind("127.0.0.1:0").expect("bind unauth");
        let unauth_addr = unauth_listener.local_addr().unwrap();
        let unauth_thread = thread::spawn(move || {
            let (mut stream, _) = unauth_listener.accept().expect("accept");
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            stream
                .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .unwrap();
        });

        let mut unauth_statuses = Vec::new();
        let unauth_outcome = tauri::async_runtime::block_on(connect_and_stream_once(
            &client,
            &format!("http://127.0.0.1:{}", unauth_addr.port()),
            "kvo_revoked_token_12345",
            |s| unauth_statuses.push(s),
            |_| {},
        ));
        let _ = unauth_thread.join();

        assert_eq!(unauth_statuses, vec![LiveStatusPayload::DISCONNECTED]);
        assert_eq!(unauth_outcome, StreamOutcome::StopDisconnected);
    }

    #[test]
    fn live_status_payload_serializes_exact_camel_case_contract() {
        assert_eq!(
            serde_json::to_value(LiveStatusPayload::LIVE).unwrap(),
            serde_json::json!({ "status": "live" })
        );
        assert_eq!(
            serde_json::to_value(LiveStatusPayload::RECONNECTING).unwrap(),
            serde_json::json!({ "status": "reconnecting" })
        );
        assert_eq!(
            serde_json::to_value(LiveStatusPayload::DISCONNECTED).unwrap(),
            serde_json::json!({ "status": "disconnected" })
        );
    }
}
