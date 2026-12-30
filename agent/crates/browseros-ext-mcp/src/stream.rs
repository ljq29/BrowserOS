//! Live screencast streams over CDP `Page.startScreencast`.
//!
//! MCP tools only control stream lifecycle and single-frame snapshots. Continuous media flows
//! through authenticated HTTP endpoints on the same axum listener:
//! - `GET /v1/streams/{id}/mjpeg` (multipart/x-mixed-replace)
//! - `GET /v1/streams/{id}/frames` (WebSocket JSON messages with seq/timestamp/target/JPEG)
//! - `GET /v1/streams/{id}/latest.jpg` (image/jpeg)
//!
//! Every screencast frame is ACKed immediately regardless of fps throttling. Delivery to slow
//! clients uses a bounded broadcast ring so old frames are dropped rather than queued. A stream
//! stops when explicitly stopped, when its target disappears, or when its last connected client
//! disconnects.

use std::{
    collections::HashMap,
    convert::Infallible,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    body::{Body, Bytes},
    extract::{
        Path, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::{SinkExt, StreamExt, stream::SplitSink};
use serde_json::{Value, json};
use tokio::{sync::broadcast, task::JoinHandle};
use tokio_util::sync::CancellationToken;

use crate::{
    ToolOutput,
    cdp::CdpManager,
    config::Config,
    error::{ToolError, extension_id_from_url},
    ziputil,
};

const STREAM_CHANNEL_CAPACITY: usize = 16;
const WS_SEND_TIMEOUT: Duration = Duration::from_secs(10);

pub struct FrameData {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub jpeg: Bytes,
    pub base64_jpeg: String,
    pub width: u32,
    pub height: u32,
}

pub struct StreamHandle {
    pub stream_id: String,
    pub target_id: String,
    pub session_id: browseros_cdp::SessionId,
    pub target_type: String,
    pub target_url: String,
    pub extension_id: Option<String>,
    pub fps: u32,
    pub max_width: u32,
    pub max_height: u32,
    pub quality: u8,
    pub format: String,
    pub started_at_ms: u64,
    pub started_instant: Instant,
    pub latest: RwLock<Option<Arc<FrameData>>>,
    pub tx: broadcast::Sender<Arc<FrameData>>,
    pub clients: AtomicUsize,
    pub ever_had_client: AtomicBool,
    pub next_seq: AtomicU64,
    pub received_frames: AtomicU64,
    pub emitted_frames: AtomicU64,
    pub dropped_frames: AtomicU64,
    pub stopped: AtomicBool,
    pub stop: CancellationToken,
    pub task: tokio::sync::Mutex<Option<JoinHandle<()>>>,
}

pub struct StreamManager {
    pub config: Config,
    pub cdp: Arc<CdpManager>,
    pub streams: Arc<RwLock<HashMap<String, Arc<StreamHandle>>>>,
    pub cancel: CancellationToken,
}

struct ClientLease {
    handle: Arc<StreamHandle>,
    released: bool,
}

impl Drop for ClientLease {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        let prev = self.handle.clients.fetch_sub(1, Ordering::SeqCst);
        if prev == 1 && self.handle.ever_had_client.load(Ordering::SeqCst) {
            // Last client left: stop capture and release Page screencast resources.
            self.handle.stop.cancel();
        }
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl StreamManager {
    pub fn new(config: Config, cdp: Arc<CdpManager>) -> Arc<Self> {
        Arc::new(Self {
            config,
            cdp,
            streams: Arc::new(RwLock::new(HashMap::new())),
            cancel: CancellationToken::new(),
        })
    }

    fn ws_base_url(&self) -> String {
        let http_base = self.config.base_http_url();
        if let Some(rest) = http_base.strip_prefix("https://") {
            format!("wss://{rest}")
        } else {
            http_base.replacen("http://", "ws://", 1)
        }
    }

    fn stream_urls(&self, stream_id: &str) -> Value {
        let http_base = self.config.base_http_url();
        let ws_base = self.ws_base_url();
        json!({
            "mjpegUrl": format!("{http_base}/v1/streams/{stream_id}/mjpeg"),
            "framesWsUrl": format!("{ws_base}/v1/streams/{stream_id}/frames"),
            "latestJpgUrl": format!("{http_base}/v1/streams/{stream_id}/latest.jpg"),
            "authNote": "Pass an Authorization Bearer header or append the token query parameter yourself; server URLs never embed tokens.",
        })
    }

    fn prune_stopped(&self, map: &mut HashMap<String, Arc<StreamHandle>>) {
        map.retain(|_, h| !h.stopped.load(Ordering::SeqCst));
    }

    pub async fn start(&self, args: &Value) -> Result<Value, ToolError> {
        let target_id = req_str(args, "targetId")?;
        let format = opt_str(args, "format").unwrap_or_else(|| "jpeg".to_string());
        if !format.eq_ignore_ascii_case("jpeg") {
            return Err(ToolError::invalid(
                "only 'jpeg' format is supported by MJPEG/JPEG endpoints",
            ));
        }
        let fps = opt_u64(args, "fps")
            .unwrap_or(10)
            .clamp(1, u64::from(self.config.max_stream_fps)) as u32;
        let max_width = opt_u64(args, "maxWidth").unwrap_or(1280).clamp(64, 4096) as u32;
        let max_height = opt_u64(args, "maxHeight").unwrap_or(800).clamp(64, 4096) as u32;
        let quality = opt_u64(args, "quality").unwrap_or(80).clamp(1, 100) as u8;
        let unconsumed_timeout_secs = opt_u64(args, "unconsumedTimeoutSec")
            .unwrap_or(300)
            .clamp(10, 3600);

        let infos = self.cdp.refresh_targets().await.map_err(|e| {
            ToolError::from_anyhow("Target.getTargets failed", &e, &self.cdp.redactor)
        })?;
        let info = infos
            .iter()
            .find(|t| t.get("targetId").and_then(Value::as_str) == Some(target_id.as_str()))
            .cloned()
            .ok_or_else(|| ToolError::not_found("targetId"))?;
        let target_type = info
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        if target_type != "page" {
            let hint = if target_type == "service_worker" || target_type == "background_page" {
                "Service workers and offscreen background pages have no visual surface and cannot be captured as video"
            } else {
                "Screencast requires a visual 'page' target"
            };
            return Err(ToolError::new(
                "NON_VISUAL_TARGET",
                format!(
                    "{hint}. For content scripts, pass the host page's targetId (targetId={target_id}, type={target_type})."
                ),
                422,
            ));
        }
        let target_url = info
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let extension_id = extension_id_from_url(&target_url);

        {
            let mut map = self
                .streams
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.prune_stopped(&mut map);
            let total_active = map.values().filter(|h| !h.stop.is_cancelled()).count();
            if total_active >= self.config.max_streams_global {
                return Err(ToolError::new(
                    "STREAM_LIMIT_GLOBAL",
                    format!(
                        "global concurrent stream limit ({}) reached",
                        self.config.max_streams_global
                    ),
                    429,
                ));
            }
            let per_target = map
                .values()
                .filter(|h| h.target_id == target_id && !h.stop.is_cancelled())
                .count();
            if per_target >= self.config.max_streams_per_target {
                return Err(ToolError::new(
                    "STREAM_LIMIT_TARGET",
                    format!(
                        "per-target concurrent stream limit ({}) reached for targetId={target_id}",
                        self.config.max_streams_per_target
                    ),
                    429,
                ));
            }
        }

        // Dedicated flat session per stream: Chromium allows only one active Page.startScreencast
        // per session, so concurrent streams on one target must use separate sessions.
        let attach_res = self
            .cdp
            .root_send(
                "Target.attachToTarget",
                json!({"targetId": target_id, "flatten": true}),
            )
            .await
            .map_err(|e| {
                ToolError::from_anyhow(
                    "cannot attach dedicated screencast session",
                    &e,
                    &self.cdp.redactor,
                )
            })?;
        let dedicated_sid_str = attach_res
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ToolError::new(
                    "CDP_UNEXPECTED_REPLY",
                    "attachToTarget missing sessionId",
                    502,
                )
            })?
            .to_string();
        let dedicated_session_id = browseros_cdp::SessionId(dedicated_sid_str);
        let _ = self
            .cdp
            .send_session(&dedicated_session_id, "Page.enable", json!({}))
            .await;

        // Subscribe before Page.startScreencast so the very first frame cannot be missed.
        let mut frame_rx = self.cdp.client.events_targeted("Page.screencastFrame");
        let start_params = json!({
            "format": "jpeg",
            "quality": quality,
            "maxWidth": max_width,
            "maxHeight": max_height,
            "everyNthFrame": 1,
        });
        self.cdp
            .send_session(&dedicated_session_id, "Page.startScreencast", start_params)
            .await
            .map_err(|e| {
                ToolError::from_anyhow(
                    "Page.startScreencast failed on target",
                    &e,
                    &self.cdp.redactor,
                )
            })?;

        let stream_id = uuid::Uuid::new_v4().to_string();
        let (tx, _) = broadcast::channel(STREAM_CHANNEL_CAPACITY);
        let handle = Arc::new(StreamHandle {
            stream_id: stream_id.clone(),
            target_id: target_id.clone(),
            session_id: dedicated_session_id.clone(),
            target_type,
            target_url,
            extension_id,
            fps,
            max_width,
            max_height,
            quality,
            format: "jpeg".to_string(),
            started_at_ms: now_ms(),
            started_instant: Instant::now(),
            latest: RwLock::new(None),
            tx,
            clients: AtomicUsize::new(0),
            ever_had_client: AtomicBool::new(false),
            next_seq: AtomicU64::new(1),
            received_frames: AtomicU64::new(0),
            emitted_frames: AtomicU64::new(0),
            dropped_frames: AtomicU64::new(0),
            stopped: AtomicBool::new(false),
            stop: CancellationToken::new(),
            task: tokio::sync::Mutex::new(None),
        });

        self.streams
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(stream_id.clone(), handle.clone());

        let cdp_client = self.cdp.client.clone();
        let weak_cdp = Arc::downgrade(&self.cdp);
        let streams_map = self.streams.clone();
        let manager_cancel = self.cancel.child_token();
        let task_handle = handle.clone();
        let task_stream_id = stream_id.clone();
        let task = tokio::spawn(async move {
            let min_interval = Duration::from_secs_f64(1.0 / f64::from(fps));
            let mut last_emit: Option<Instant> = None;
            let mut watchdog = tokio::time::interval(Duration::from_secs(1));
            watchdog.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                tokio::select! {
                    _ = task_handle.stop.cancelled() => break,
                    _ = manager_cancel.cancelled() => break,
                    _ = watchdog.tick() => {
                        // Reap streams that were started but never had a client connect.
                        if !task_handle.ever_had_client.load(Ordering::SeqCst)
                            && task_handle.started_instant.elapsed() > Duration::from_secs(unconsumed_timeout_secs)
                        {
                            break;
                        }
                        if let Some(cdp) = weak_cdp.upgrade() {
                            let info_res = tokio::time::timeout(
                                Duration::from_secs(3),
                                cdp.root_send("Target.getTargetInfo", json!({"targetId": target_id})),
                            ).await;
                            let gone = match info_res {
                                Ok(Ok(v)) => v.get("targetInfo").is_none_or(Value::is_null),
                                Ok(Err(_)) => true,
                                Err(_) => false,
                            };
                            if gone {
                                break;
                            }
                        }
                    }
                    received = frame_rx.recv() => {
                        let Some(ev) = received else { break; };
                        if ev.session_id.as_ref() != Some(&dedicated_session_id) {
                            continue;
                        }
                        let Some(data_b64) = ev.params.get("data").and_then(Value::as_str) else {
                            continue;
                        };
                        let Some(screencast_session) = ev.params.get("sessionId").and_then(Value::as_u64) else {
                            continue;
                        };
                        // ACK every received frame immediately on the flat session, independent of fps throttling.
                        let ack_client = cdp_client.clone();
                        let ack_session = dedicated_session_id.clone();
                        tokio::spawn(async move {
                            let _ = tokio::time::timeout(
                                Duration::from_secs(5),
                                ack_client.send(
                                    "Page.screencastFrameAck",
                                    json!({"sessionId": screencast_session}),
                                    Some(&ack_session),
                                ),
                            ).await;
                        });

                        task_handle.received_frames.fetch_add(1, Ordering::SeqCst);
                        let now = Instant::now();
                        if let Some(prev) = last_emit
                            && now.duration_since(prev) < min_interval {
                                task_handle.dropped_frames.fetch_add(1, Ordering::SeqCst);
                                continue;
                            }
                        let Ok(jpeg_vec) = STANDARD.decode(data_b64) else { continue; };
                        let dims = imagesize::blob_size(&jpeg_vec).ok();
                        let meta = ev.params.get("metadata");
                        let width = dims
                            .as_ref()
                            .map(|d| d.width as u32)
                            .or_else(|| meta.and_then(|m| m.get("deviceWidth")).and_then(Value::as_u64).map(|v| v as u32))
                            .unwrap_or(0);
                        let height = dims
                            .as_ref()
                            .map(|d| d.height as u32)
                            .or_else(|| meta.and_then(|m| m.get("deviceHeight")).and_then(Value::as_u64).map(|v| v as u32))
                            .unwrap_or(0);
                        let seq = task_handle.next_seq.fetch_add(1, Ordering::SeqCst);
                        let frame = Arc::new(FrameData {
                            seq,
                            timestamp_ms: now_ms(),
                            base64_jpeg: data_b64.to_string(),
                            jpeg: Bytes::from(jpeg_vec),
                            width,
                            height,
                        });
                        last_emit = Some(now);
                        if let Ok(mut slot) = task_handle.latest.write() {
                            *slot = Some(frame.clone());
                        }
                        task_handle.emitted_frames.fetch_add(1, Ordering::SeqCst);
                        // When zero clients are subscribed, send returns Err — expected and harmless.
                        let _ = task_handle.tx.send(frame);
                    }
                }
            }

            task_handle.stopped.store(true, Ordering::SeqCst);
            if let Some(cdp) = weak_cdp.upgrade() {
                let _ = tokio::time::timeout(
                    Duration::from_secs(3),
                    cdp.send_session(&dedicated_session_id, "Page.stopScreencast", json!({})),
                )
                .await;
                let _ = tokio::time::timeout(
                    Duration::from_secs(3),
                    cdp.root_send(
                        "Target.detachFromTarget",
                        json!({"sessionId": dedicated_session_id.0}),
                    ),
                )
                .await;
            }
            let mut map = streams_map
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if map
                .get(&task_stream_id)
                .is_some_and(|h| Arc::ptr_eq(h, &task_handle))
            {
                map.remove(&task_stream_id);
            }
        });
        *handle.task.lock().await = Some(task);

        Ok(json!({
            "ok": true,
            "streamId": handle.stream_id,
            "status": "running",
            "targetId": handle.target_id,
            "fps": fps,
            "maxWidth": max_width,
            "maxHeight": max_height,
            "quality": quality,
            "format": "jpeg",
            "codec": "mjpeg-screencast",
            "audioSupported": false,
            "note": "MJPEG is a video-only stream (no audio, not H.264/WebRTC). Content script visuals are captured through their host page targetId.",
            "urls": self.stream_urls(&stream_id),
            "endpoints": self.stream_urls(&stream_id),
        }))
    }

    pub fn list(&self, _args: &Value) -> Result<Value, ToolError> {
        let map = self
            .streams
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut list: Vec<Value> = map
            .values()
            .filter(|h| !h.stopped.load(Ordering::SeqCst) && !h.stop.is_cancelled())
            .map(|h| {
                let latest_dims = h
                    .latest
                    .read()
                    .ok()
                    .and_then(|slot| slot.as_ref().map(|f| (f.width, f.height)));
                let elapsed_s = h.started_instant.elapsed().as_secs_f64();
                let emitted = h.emitted_frames.load(Ordering::SeqCst);
                let actual_fps = if elapsed_s > 0.05 {
                    (emitted as f64 / elapsed_s * 100.0).round() / 100.0
                } else {
                    0.0
                };
                json!({
                    "streamId": h.stream_id,
                    "targetId": h.target_id,
                    "status": "running",
                    "fps": h.fps,
                    "actualFps": actual_fps,
                    "resolution": latest_dims.map(|(w, height)| json!({"width": w, "height": height})),
                    "clients": h.clients.load(Ordering::SeqCst),
                    "receivedFrames": h.received_frames.load(Ordering::SeqCst),
                    "emittedFrames": emitted,
                    "droppedFrames": h.dropped_frames.load(Ordering::SeqCst),
                    "maxWidth": h.max_width,
                    "maxHeight": h.max_height,
                    "quality": h.quality,
                    "format": h.format,
                    "audioSupported": false,
                    "startedAtMs": h.started_at_ms,
                    "target": {
                        "targetId": h.target_id,
                        "type": h.target_type,
                        "url": h.target_url,
                        "extensionId": h.extension_id,
                    },
                    "urls": self.stream_urls(&h.stream_id),
                })
            })
            .collect();
        list.sort_by(|a, b| {
            a.get("streamId")
                .and_then(Value::as_str)
                .cmp(&b.get("streamId").and_then(Value::as_str))
        });
        Ok(json!({
            "ok": true,
            "count": list.len(),
            "streams": list,
            "limits": {
                "maxGlobal": self.config.max_streams_global,
                "maxPerTarget": self.config.max_streams_per_target,
                "maxFps": self.config.max_stream_fps,
            }
        }))
    }

    pub async fn stop(&self, args: &Value) -> Result<Value, ToolError> {
        let stream_id = req_str(args, "streamId")?;
        let handle = {
            let map = self
                .streams
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            map.get(&stream_id).cloned()
        }
        .ok_or_else(|| ToolError::not_found("stream"))?;

        self.stop_handle(&handle).await;
        Ok(json!({
            "ok": true,
            "stopped": true,
            "streamId": stream_id,
            "receivedFrames": handle.received_frames.load(Ordering::SeqCst),
            "emittedFrames": handle.emitted_frames.load(Ordering::SeqCst),
            "droppedFrames": handle.dropped_frames.load(Ordering::SeqCst),
        }))
    }

    pub async fn stop_handle(&self, handle: &Arc<StreamHandle>) {
        handle.stop.cancel();
        if let Some(task) = handle.task.lock().await.take() {
            let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        }
        self.streams
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&handle.stream_id);
    }

    fn get_live_handle(&self, stream_id: &str) -> Option<Arc<StreamHandle>> {
        let map = self
            .streams
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let h = map.get(stream_id)?;
        if h.stopped.load(Ordering::SeqCst) || h.stop.is_cancelled() {
            None
        } else {
            Some(h.clone())
        }
    }

    fn acquire_client(&self, stream_id: &str) -> Option<(Arc<StreamHandle>, ClientLease)> {
        let handle = self.get_live_handle(stream_id)?;
        handle.ever_had_client.store(true, Ordering::SeqCst);
        handle.clients.fetch_add(1, Ordering::SeqCst);
        if handle.stop.is_cancelled() || handle.stopped.load(Ordering::SeqCst) {
            handle.clients.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        let lease = ClientLease {
            handle: handle.clone(),
            released: false,
        };
        Some((handle, lease))
    }

    pub async fn latest_frame_tool(&self, args: &Value) -> Result<ToolOutput, ToolError> {
        let stream_id = match opt_str(args, "streamId") {
            Some(id) => id,
            None => {
                let target_id = req_str(args, "targetId")?;
                let found = {
                    let map = self
                        .streams
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    map.values()
                        .find(|h| h.target_id == target_id && !h.stopped.load(Ordering::SeqCst))
                        .map(|h| h.stream_id.clone())
                };
                found.ok_or_else(|| {
                    ToolError::not_found(
                        "running stream for targetId (call extension_stream_start first)",
                    )
                })?
            }
        };
        let handle = self.get_live_handle(&stream_id).ok_or_else(|| {
            ToolError::not_found(
                "active stream (it may have stopped after its last client disconnected)",
            )
        })?;
        let wait_ms = opt_u64(args, "waitMs").unwrap_or(3000).clamp(100, 15_000);
        let deadline = Instant::now() + Duration::from_millis(wait_ms);
        loop {
            let latest = handle.latest.read().ok().and_then(|s| s.clone());
            if let Some(frame) = latest {
                let summary = json!({
                    "ok": true,
                    "streamId": stream_id,
                    "targetId": handle.target_id,
                    "seq": frame.seq,
                    "timestampMs": frame.timestamp_ms,
                    "width": frame.width,
                    "height": frame.height,
                    "sizeBytes": frame.jpeg.len() as u64,
                    "sha256": ziputil::sha256_hex(&frame.jpeg),
                    "mimeType": "image/jpeg",
                });
                return Ok(ToolOutput {
                    value: summary,
                    images: vec![(frame.base64_jpeg.clone(), "image/jpeg".to_string())],
                });
            }
            if Instant::now() >= deadline || handle.stop.is_cancelled() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        Err(ToolError::timeout(
            "extension_stream_latest_frame (no frame yet)",
            wait_ms,
        ))
    }

    pub async fn snapshot_tool(&self, args: &Value) -> Result<ToolOutput, ToolError> {
        let target_id = req_str(args, "targetId")?;
        let quality = opt_u64(args, "quality").unwrap_or(85).clamp(1, 100);
        let info = self.cdp.refresh_targets().await.map_err(|e| {
            ToolError::from_anyhow("Target.getTargets failed", &e, &self.cdp.redactor)
        })?;
        let target_type = info
            .iter()
            .find(|t| t.get("targetId").and_then(Value::as_str) == Some(target_id.as_str()))
            .and_then(|t| t.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        if target_type != "page" {
            return Err(ToolError::new(
                "NON_VISUAL_TARGET",
                format!(
                    "extension_snapshot requires a visual page target (got type {target_type})"
                ),
                422,
            ));
        }
        let entry = self.cdp.session_for_target(&target_id).await.map_err(|e| {
            ToolError::from_anyhow("cannot attach target for snapshot", &e, &self.cdp.redactor)
        })?;
        let res = tokio::time::timeout(
            Duration::from_secs(15),
            self.cdp.send_session(
                &entry.session_id,
                "Page.captureScreenshot",
                json!({"format": "jpeg", "quality": quality}),
            ),
        )
        .await
        .map_err(|_| ToolError::timeout("extension_snapshot", 15_000))?
        .map_err(|e| {
            ToolError::from_anyhow("Page.captureScreenshot failed", &e, &self.cdp.redactor)
        })?;
        let data = res.get("data").and_then(Value::as_str).ok_or_else(|| {
            ToolError::new(
                "SNAPSHOT_EMPTY",
                "Page.captureScreenshot returned no data",
                502,
            )
        })?;
        let jpeg = STANDARD
            .decode(data)
            .map_err(|e| ToolError::new("SNAPSHOT_DECODE", e.to_string(), 500))?;
        let dims = imagesize::blob_size(&jpeg).ok();
        let sha = ziputil::sha256_hex(&jpeg);

        let mut saved_path = None;
        if let Some(save) = opt_str(args, "savePath") {
            let p = self
                .config
                .authorize_artifact_path(std::path::Path::new(&save), false)
                .map_err(|e| ToolError::forbidden(e.to_string()))?;
            if let Some(parent) = p.parent() {
                tokio::fs::create_dir_all(parent)
                    .await
                    .map_err(|e| ToolError::new("IO_ERROR", e.to_string(), 500))?;
            }
            tokio::fs::write(&p, &jpeg)
                .await
                .map_err(|e| ToolError::new("IO_ERROR", e.to_string(), 500))?;
            saved_path = Some(p);
        }

        let include_image = if saved_path.is_some() {
            args.get("returnImage")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        } else {
            args.get("returnImage")
                .and_then(Value::as_bool)
                .unwrap_or(true)
        };
        let value = json!({
            "ok": true,
            "targetId": target_id,
            "width": dims.as_ref().map(|d| d.width as u32),
            "height": dims.as_ref().map(|d| d.height as u32),
            "sizeBytes": jpeg.len() as u64,
            "sha256": sha,
            "path": saved_path,
            "mimeType": "image/jpeg",
        });
        Ok(ToolOutput {
            value,
            images: if include_image {
                vec![(STANDARD.encode(&jpeg), "image/jpeg".to_string())]
            } else {
                Vec::new()
            },
        })
    }

    pub async fn shutdown(&self) {
        self.cancel.cancel();
        let handles: Vec<Arc<StreamHandle>> = {
            let map = self
                .streams
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            map.values().cloned().collect()
        };
        for h in &handles {
            h.stop.cancel();
        }
        for h in handles {
            if let Some(task) = h.task.lock().await.take() {
                let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
            }
        }
        self.streams
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}

// ---------- Authenticated HTTP media handlers ----------

pub async fn mjpeg_handler(
    State(manager): State<Arc<StreamManager>>,
    Path(stream_id): Path<String>,
) -> Response {
    let Some((handle, lease)) = manager.acquire_client(&stream_id) else {
        return error_response(
            StatusCode::NOT_FOUND,
            "stream_not_found",
            "stream is not running or has no active capture",
        );
    };
    let rx = handle.tx.subscribe();
    let initial = handle.latest.read().ok().and_then(|s| s.clone());

    struct MjpegState {
        handle: Arc<StreamHandle>,
        rx: broadcast::Receiver<Arc<FrameData>>,
        initial: Option<Arc<FrameData>>,
        last_sent_seq: u64,
        _lease: Option<ClientLease>,
    }

    let state = MjpegState {
        handle: handle.clone(),
        rx,
        initial,
        last_sent_seq: 0,
        _lease: Some(lease),
    };
    let stream = futures_util::stream::unfold(state, |mut st| async move {
        loop {
            if st.handle.stop.is_cancelled() {
                return None;
            }
            if let Some(frame) = st.initial.take() {
                st.last_sent_seq = frame.seq;
                return Some((Ok::<Bytes, Infallible>(mjpeg_part(&frame)), st));
            }
            tokio::select! {
                _ = st.handle.stop.cancelled() => return None,
                ev = st.rx.recv() => {
                    match ev {
                        Ok(frame) => {
                            if frame.seq <= st.last_sent_seq {
                                continue;
                            }
                            st.last_sent_seq = frame.seq;
                            return Some((Ok::<Bytes, Infallible>(mjpeg_part(&frame)), st));
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            // Slow client: drop backlog implicitly via broadcast ring and continue with next/newest frame.
                            st.handle.dropped_frames.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        Err(broadcast::error::RecvError::Closed) => return None,
                    }
                }
            }
        }
    });

    let body = Body::from_stream(stream);
    Response::builder()
        .status(StatusCode::OK)
        .header(
            header::CONTENT_TYPE,
            "multipart/x-mixed-replace; boundary=frame",
        )
        .header(header::CACHE_CONTROL, "no-store, no-cache, must-revalidate")
        .header(header::PRAGMA, "no-cache")
        .header("X-Accel-Buffering", "no")
        .header("Content-Security-Policy", "default-src 'none'")
        .body(body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn mjpeg_part(frame: &FrameData) -> Bytes {
    let head = format!(
        "--frame\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\nX-Frame-Seq: {}\r\nX-Frame-Timestamp-Ms: {}\r\nX-Frame-Width: {}\r\nX-Frame-Height: {}\r\n\r\n",
        frame.jpeg.len(),
        frame.seq,
        frame.timestamp_ms,
        frame.width,
        frame.height
    );
    let mut out = Vec::with_capacity(head.len() + frame.jpeg.len() + 2);
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(&frame.jpeg);
    out.extend_from_slice(b"\r\n");
    Bytes::from(out)
}

pub async fn frames_ws_handler(
    State(manager): State<Arc<StreamManager>>,
    Path(stream_id): Path<String>,
    upgrade: WebSocketUpgrade,
) -> Response {
    let Some((handle, lease)) = manager.acquire_client(&stream_id) else {
        return error_response(
            StatusCode::NOT_FOUND,
            "stream_not_found",
            "stream is not running",
        );
    };
    upgrade.on_upgrade(move |socket| serve_ws(socket, handle, lease))
}

async fn serve_ws(socket: WebSocket, handle: Arc<StreamHandle>, lease: ClientLease) {
    let (mut sink, mut incoming) = socket.split();
    let mut rx = handle.tx.subscribe();
    let initial = handle.latest.read().ok().and_then(|s| s.clone());
    let mut last_sent_seq = 0u64;
    let _lease_guard = lease; // Held for entire WS lifetime; Drop decrements clients.

    if let Some(frame) = initial {
        if send_ws_frame(&mut sink, &handle, &frame).await.is_err() {
            return;
        }
        last_sent_seq = frame.seq;
    }

    loop {
        tokio::select! {
            _ = handle.stop.cancelled() => break,
            maybe_msg = incoming.next() => {
                match maybe_msg {
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    _ => {}
                }
            }
            ev = rx.recv() => {
                match ev {
                    Ok(frame) => {
                        if frame.seq <= last_sent_seq {
                            continue;
                        }
                        if send_ws_frame(&mut sink, &handle, &frame).await.is_err() {
                            return;
                        }
                        last_sent_seq = frame.seq;
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
    let _ = tokio::time::timeout(Duration::from_millis(500), sink.send(Message::Close(None))).await;
}

async fn send_ws_frame(
    sink: &mut SplitSink<WebSocket, Message>,
    handle: &StreamHandle,
    frame: &FrameData,
) -> Result<(), ()> {
    let msg = json!({
        "type": "frame",
        "streamId": handle.stream_id,
        "seq": frame.seq,
        "timestampMs": frame.timestamp_ms,
        "target": {
            "targetId": handle.target_id,
            "type": handle.target_type,
            "url": handle.target_url,
            "extensionId": handle.extension_id,
        },
        "width": frame.width,
        "height": frame.height,
        "mimeType": "image/jpeg",
        "format": "jpeg",
        "dataBase64": frame.base64_jpeg,
    });
    let text = msg.to_string();
    match tokio::time::timeout(WS_SEND_TIMEOUT, sink.send(Message::Text(text.into()))).await {
        Ok(Ok(())) => Ok(()),
        _ => Err(()),
    }
}

pub async fn latest_jpg_handler(
    State(manager): State<Arc<StreamManager>>,
    Path(stream_id): Path<String>,
) -> Response {
    let Some(handle) = manager.get_live_handle(&stream_id) else {
        return error_response(
            StatusCode::NOT_FOUND,
            "stream_not_found",
            "stream is not running",
        );
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let latest = handle.latest.read().ok().and_then(|s| s.clone());
        if let Some(frame) = latest {
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "image/jpeg")
                .header(header::CACHE_CONTROL, "no-store")
                .header("X-Frame-Seq", frame.seq.to_string())
                .header("X-Frame-Width", frame.width.to_string())
                .header("X-Frame-Height", frame.height.to_string())
                .body(Body::from(frame.jpeg.clone()))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
        }
        if handle.stop.is_cancelled() || Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    error_response(
        StatusCode::GATEWAY_TIMEOUT,
        "no_frame_available",
        "stream has not produced a frame yet",
    )
}

fn error_response(status: StatusCode, code: &str, message: &str) -> Response {
    let body = serde_json::to_vec(&json!({"error": code, "message": message}))
        .unwrap_or_else(|_| b"{\"error\":\"stream error\"}".to_vec());
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );
    resp
}

fn req_str(args: &Value, key: &str) -> Result<String, ToolError> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .ok_or_else(|| ToolError::invalid(format!("required non-empty string parameter '{key}'")))
}

fn opt_str(args: &Value, key: &str) -> Option<String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|s| !s.is_empty())
}

fn opt_u64(args: &Value, key: &str) -> Option<u64> {
    args.get(key).and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_f64().filter(|f| *f >= 0.0).map(|f| f as u64))
    })
}
