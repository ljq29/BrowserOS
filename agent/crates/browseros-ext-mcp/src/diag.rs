//! Network capture, Performance metrics, real Trace (.json.gz) and Heap Snapshot diagnostics.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use crate::params::{opt_str, opt_u64, req_str};
use base64::{Engine, engine::general_purpose::STANDARD};
use flate2::{Compression, write::GzEncoder};
use serde_json::{Value, json};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::{
    cdp::{CdpManager, SessionEntry},
    config::Config,
    error::{ToolError, extension_id_from_url},
    redact::Redactor,
    ziputil,
};

const MAX_TRACE_EVENTS: usize = 1_500_000;

struct CaptureEntry {
    capture_id: String,
    running: bool,
    started_at_ms: u64,
    stopped_at_ms: Option<u64>,
    target_ids: Vec<String>,
    extension_id: Option<String>,
    follow_worker: bool,
    include_bodies: bool,
    max_body_bytes: usize,
    records: HashMap<String, Value>,
    request_keys: HashMap<String, String>,
    order_keys: VecDeque<String>,
    next_order: u64,
    dropped_overflow: u64,
}

pub struct DiagService {
    pub config: Config,
    pub cdp: Arc<CdpManager>,
    pub redactor: Redactor,
    cancel: CancellationToken,
    captures: Arc<Mutex<HashMap<String, CaptureEntry>>>,
    session_routes: Arc<Mutex<HashMap<String, HashSet<String>>>>,
    body_semaphore: Arc<tokio::sync::Semaphore>,
    traces: Mutex<HashMap<String, Arc<TraceRun>>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

struct TraceRun {
    trace_id: String,
    session_id: Option<browseros_cdp::SessionId>,
    dir: PathBuf,
    started_at_ms: u64,
    state: Mutex<TraceState>,
    notify: tokio::sync::Notify,
    cancel: CancellationToken,
    task: Mutex<Option<JoinHandle<()>>>,
}

struct TraceState {
    events: Vec<Value>,
    done: bool,
    truncated: bool,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl DiagService {
    pub fn new(config: Config, cdp: Arc<CdpManager>, redactor: Redactor) -> Arc<Self> {
        let service = Arc::new(Self {
            config,
            cdp,
            redactor,
            cancel: CancellationToken::new(),
            captures: Arc::new(Mutex::new(HashMap::new())),
            session_routes: Arc::new(Mutex::new(HashMap::new())),
            body_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
            traces: Mutex::new(HashMap::new()),
            tasks: Mutex::new(Vec::new()),
        });
        service.spawn_network_pumps();
        service.spawn_worker_reconciler();
        service
    }

    fn spawn_network_pumps(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        for method in [
            "Network.requestWillBeSent",
            "Network.responseReceived",
            "Network.loadingFinished",
            "Network.loadingFailed",
        ] {
            let mut rx = self.cdp.client.events_targeted(method);
            let weak_inner = weak.clone();
            let handle = tokio::spawn(async move {
                while let Some(ev) = rx.recv().await {
                    let Some(svc) = weak_inner.upgrade() else {
                        break;
                    };
                    let body_jobs = svc.apply_network_event(method, &ev);
                    for job in body_jobs {
                        svc.spawn_body_fetch(job);
                    }
                }
            });
            lock(&self.tasks).push(handle);
        }
    }

    fn spawn_worker_reconciler(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        let cancel = self.cancel.clone();
        let handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(250));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        let Some(svc) = weak.upgrade() else { break; };
                        svc.reconcile_worker_captures().await;
                    }
                }
            }
        });
        lock(&self.tasks).push(handle);
    }

    async fn reconcile_worker_captures(&self) {
        // Collect active capture IDs that follow an extension's service worker.
        let specs: Vec<(String, String)> = {
            let caps = lock(&self.captures);
            caps.values()
                .filter(|c| c.running && c.follow_worker)
                .filter_map(|c| {
                    c.extension_id
                        .clone()
                        .map(|eid| (c.capture_id.clone(), eid))
                })
                .collect()
        };
        if specs.is_empty() {
            return;
        }
        for (cap_id, ext_id) in specs {
            let infos = self.cdp.refresh_targets().await.unwrap_or_default();
            for info in infos {
                let is_sw = info.get("type").and_then(Value::as_str) == Some("service_worker");
                let matches_ext = info
                    .get("url")
                    .and_then(Value::as_str)
                    .and_then(extension_id_from_url)
                    .as_deref()
                    == Some(ext_id.as_str());
                if is_sw
                    && matches_ext
                    && let Some(tid) = info.get("targetId").and_then(Value::as_str)
                    && let Ok(entry) = self.cdp.session_for_target(tid).await
                {
                    let need_add = {
                        let routes = lock(&self.session_routes);
                        !routes
                            .get(&entry.session_id.0)
                            .is_some_and(|set| set.contains(&cap_id))
                    };
                    if need_add
                        && self
                            .cdp
                            .send_session(&entry.session_id, "Network.enable", json!({}))
                            .await
                            .is_ok()
                    {
                        lock(&self.session_routes)
                            .entry(entry.session_id.0.clone())
                            .or_default()
                            .insert(cap_id.clone());
                    }
                }
            }
        }
    }

    pub async fn network_start(&self, args: &Value) -> Result<Value, ToolError> {
        let target_ids_arg: Vec<String> = match args.get("targetIds").and_then(Value::as_array) {
            Some(arr) => arr
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect(),
            None => opt_str(args, "targetId").into_iter().collect(),
        };
        if target_ids_arg.is_empty() && opt_str(args, "extensionId").is_none() {
            return Err(ToolError::invalid(
                "network_start requires targetId, targetIds, or extensionId",
            ));
        }

        let include_bodies = args
            .get("includeBodies")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let max_body_bytes = opt_u64(args, "maxBodyBytes")
            .unwrap_or(65_536)
            .clamp(1024, 262_144) as usize;
        let follow_worker = args
            .get("followWorker")
            .and_then(Value::as_bool)
            .unwrap_or(true);

        let mut resolved_entries: Vec<SessionEntry> = Vec::new();
        let mut target_ids: Vec<String> = Vec::new();
        let mut extension_id = opt_str(args, "extensionId");

        for tid in &target_ids_arg {
            let entry = self.cdp.session_for_target(tid).await.map_err(|e| {
                ToolError::from_anyhow(
                    "cannot attach target for network capture",
                    &e,
                    &self.cdp.redactor,
                )
            })?;
            if extension_id.is_none() {
                extension_id = extension_id_from_url(&entry.url);
            }
            target_ids.push(tid.clone());
            resolved_entries.push(entry);
        }
        if resolved_entries.is_empty()
            && let Some(eid) = &extension_id
        {
            let entry = self.cdp.worker_session(eid).await.map_err(|e| {
                ToolError::from_anyhow(
                    "cannot attach extension worker for network capture",
                    &e,
                    &self.cdp.redactor,
                )
            })?;
            target_ids.push(entry.target_id.clone());
            resolved_entries.push(entry);
        }

        // Enable Network domain synchronously on every target session before returning so
        // actions taken after start are guaranteed to be observed.
        for entry in &resolved_entries {
            self.cdp
                .send_session(&entry.session_id, "Network.enable", json!({}))
                .await
                .map_err(|e| {
                    ToolError::from_anyhow(
                        "Network.enable failed on target session",
                        &e,
                        &self.cdp.redactor,
                    )
                })?;
        }

        let capture_id = uuid::Uuid::new_v4().to_string();
        let primary_target_id = target_ids.first().cloned().unwrap_or_default();
        let dir = self.config.artifact_dir.join("network").join(&capture_id);
        if include_bodies {
            std::fs::create_dir_all(&dir)
                .map_err(|e| ToolError::new("IO_ERROR", e.to_string(), 500))?;
        }

        {
            let mut caps = lock(&self.captures);
            caps.insert(
                capture_id.clone(),
                CaptureEntry {
                    capture_id: capture_id.clone(),
                    running: true,
                    started_at_ms: now_ms(),
                    stopped_at_ms: None,
                    target_ids: target_ids.clone(),
                    extension_id: extension_id.clone(),
                    follow_worker,
                    include_bodies,
                    max_body_bytes,
                    records: HashMap::new(),
                    request_keys: HashMap::new(),
                    order_keys: VecDeque::new(),
                    next_order: 1,
                    dropped_overflow: 0,
                },
            );
            let mut routes = lock(&self.session_routes);
            for entry in &resolved_entries {
                routes
                    .entry(entry.session_id.0.clone())
                    .or_default()
                    .insert(capture_id.clone());
            }
        }

        Ok(json!({
            "ok": true,
            "captureId": capture_id,
            "running": true,
            "startedAtMs": now_ms(),
            "targetIds": target_ids,
            "primaryTargetId": primary_target_id,
            "extensionId": extension_id,
            "followWorker": follow_worker,
            "includeBodies": include_bodies,
            "maxBodyBytes": max_body_bytes,
            "bodyStorageDir": dir,
            "sensitiveHeadersPolicy": "Cookie, Set-Cookie, Authorization and token-bearing query keys are redacted at ingestion",
            "note": "Network.enable completed on each listed session before captureId was returned. Start before the action under test.",
        }))
    }

    pub async fn network_stop(&self, args: &Value) -> Result<Value, ToolError> {
        let capture_id = req_str(args, "captureId")?;
        let mut sessions_to_disable: Vec<String> = Vec::new();
        let summary = {
            let mut caps = lock(&self.captures);
            let cap = caps
                .get_mut(&capture_id)
                .ok_or_else(|| ToolError::not_found("network capture"))?;
            cap.running = false;
            cap.stopped_at_ms = Some(now_ms());
            let mut statuses = json!({});
            let mut failed_count = 0u64;
            for rec in cap.records.values() {
                if rec.get("failed").and_then(Value::as_bool).unwrap_or(false) {
                    failed_count += 1;
                }
                if let Some(st) = rec.get("status").and_then(Value::as_i64) {
                    let key = st.to_string();
                    let cur = statuses.get(&key).and_then(Value::as_u64).unwrap_or(0);
                    statuses[key] = json!(cur + 1);
                }
            }
            let mut sessions_touched: Vec<String> = cap
                .order_keys
                .iter()
                .filter_map(|k| k.split_once('|').map(|(s, _)| s.to_string()))
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();
            for tid in &cap.target_ids {
                if let Some(e) = self.cdp.session_entry(tid) {
                    sessions_touched.push(e.session_id.0);
                }
            }
            sessions_touched.sort();
            sessions_touched.dedup();
            let mut routes = lock(&self.session_routes);
            for sid in sessions_touched {
                let still_used = if let Some(set) = routes.get_mut(&sid) {
                    set.remove(&capture_id);
                    !set.is_empty()
                } else {
                    false
                };
                if !still_used {
                    routes.remove(&sid);
                    sessions_to_disable.push(sid);
                }
            }
            json!({
                "capturedRequests": cap.records.len(),
                "droppedOverflow": cap.dropped_overflow,
                "failedRequests": failed_count,
                "statusCounts": statuses,
            })
        };
        // Disable Network on sessions no other capture uses.
        for sid in sessions_to_disable {
            if let Some(entry) = self.entry_for_session_id(&sid) {
                let _ = self
                    .cdp
                    .send_session(&entry.session_id, "Network.disable", json!({}))
                    .await;
            }
        }
        Ok(json!({
            "ok": true,
            "stopped": true,
            "captureId": capture_id,
            "summary": summary,
            "recordsRetainedForRead": true,
        }))
    }

    pub fn network_read(&self, args: &Value) -> Result<Value, ToolError> {
        let capture_id = req_str(args, "captureId")?;
        let url_contains = opt_str(args, "urlContains");
        let method_filter = opt_str(args, "method").map(|m| m.to_ascii_uppercase());
        let target_filter = opt_str(args, "targetId");
        let failed_only = args
            .get("failedOnly")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let after_order = opt_u64(args, "afterOrder").or_else(|| opt_u64(args, "cursor"));

        let (total_matching, requests, running, dropped_overflow, started_at_ms) = {
            let caps = lock(&self.captures);
            let cap = caps
                .get(&capture_id)
                .ok_or_else(|| ToolError::not_found("network capture"))?;
            let mut all: Vec<&Value> = cap.records.values().collect();
            all.sort_by_key(|r| r.get("order").and_then(Value::as_u64).unwrap_or(0));
            all.retain(|r| {
                if let Some(u) = &url_contains
                    && !r
                        .get("url")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .contains(u.as_str())
                {
                    return false;
                }
                if let Some(m) = &method_filter
                    && !r
                        .get("method")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .eq_ignore_ascii_case(m)
                {
                    return false;
                }
                if let Some(t) = &target_filter
                    && r.get("targetId").and_then(Value::as_str) != Some(t.as_str())
                {
                    return false;
                }
                if failed_only && !r.get("failed").and_then(Value::as_bool).unwrap_or(false) {
                    return false;
                }
                if let Some(o) = after_order
                    && r.get("order").and_then(Value::as_u64).unwrap_or(0) <= o
                {
                    return false;
                }
                true
            });
            let limit = opt_u64(args, "limit").unwrap_or(100).clamp(1, 500) as usize;
            let slice: Vec<Value> = all
                .iter()
                .take(limit)
                .map(|v| self.redactor.clean_value(v))
                .collect();
            (
                all.len(),
                slice,
                cap.running,
                cap.dropped_overflow,
                cap.started_at_ms,
            )
        };
        let next_cursor = requests
            .last()
            .and_then(|r| r.get("order").and_then(Value::as_u64));
        let active_capture_targets: Vec<Value> = {
            let routes = lock(&self.session_routes);
            routes
                .iter()
                .filter(|(_, set)| set.contains(&capture_id))
                .map(|(sid, _)| {
                    let tid = self
                        .cdp
                        .target_for_session(sid)
                        .map(|e| e.target_id)
                        .unwrap_or_default();
                    json!({"sessionId": sid, "targetId": tid})
                })
                .collect()
        };
        Ok(json!({
            "ok": true,
            "captureId": capture_id,
            "activeCaptureTargets": active_capture_targets,
            "running": running,
            "totalMatching": total_matching,
            "returned": requests.len(),
            "requests": requests,
            "nextCursor": next_cursor,
            "droppedOverflow": dropped_overflow,
            "captureStartedAtMs": started_at_ms,
            "sensitiveDataRedacted": true,
        }))
    }

    pub async fn metrics_read(&self, args: &Value) -> Result<Value, ToolError> {
        let target_id = req_str(args, "targetId")?;
        let entry = self.cdp.session_for_target(&target_id).await.map_err(|e| {
            ToolError::from_anyhow("cannot attach target for metrics", &e, &self.cdp.redactor)
        })?;
        let is_sw = entry.target_type == "service_worker";

        if is_sw {
            let heap = self
                .cdp
                .send_session(&entry.session_id, "Runtime.getHeapUsage", json!({}))
                .await
                .map_err(|e| {
                    ToolError::from_anyhow(
                        "Runtime.getHeapUsage failed on worker",
                        &e,
                        &self.cdp.redactor,
                    )
                })?;
            let probe_expr = "(async () => { const t0 = performance.now(); let s = 0; for (let i = 0; i < 200000; i++) s += Math.sqrt(i); const cpuMs = performance.now() - t0; const beforeTimer = performance.now(); await new Promise(r => setTimeout(r, 0)); const timerDelayMs = performance.now() - beforeTimer; return { cpuMs, timerDelayMs, uptimeMs: beforeTimer }; })()";
            let probe_res = tokio::time::timeout(
                Duration::from_secs(5),
                self.cdp.send_session(
                    &entry.session_id,
                    "Runtime.evaluate",
                    json!({"expression": probe_expr, "awaitPromise": true, "returnByValue": true}),
                ),
            )
            .await;
            let mut map = serde_json::Map::new();
            for (src, dst) in [
                ("usedSize", "JSHeapUsedSize"),
                ("totalSize", "JSHeapTotalSize"),
                ("embedderHeapUsedSize", "EmbedderHeapUsedSize"),
                ("backingStorageSize", "BackingStorageSize"),
            ] {
                if let Some(v) = heap.get(src).and_then(Value::as_f64) {
                    map.insert(dst.to_string(), json!(v));
                }
            }
            if let Ok(Ok(r)) = probe_res
                && let Some(val) = r.get("result").and_then(|x| x.get("value"))
            {
                if let Some(c) = val.get("cpuMs").and_then(Value::as_f64) {
                    map.insert("ScriptBenchmarkCpuMs".to_string(), json!(c));
                }
                if let Some(t) = val.get("timerDelayMs").and_then(Value::as_f64) {
                    map.insert("TimerTurnaroundMs".to_string(), json!(t));
                }
                if let Some(u) = val.get("uptimeMs").and_then(Value::as_f64) {
                    map.insert("WorkerUptimeMs".to_string(), json!(u));
                }
            }
            let ext_id = extension_id_from_url(&entry.url);
            let worker = ext_id.as_deref().and_then(|id| self.cdp.worker_state(id));
            let exceptions = self
                .cdp
                .exception_snapshot()
                .into_iter()
                .filter(|e| e.get("targetId").and_then(Value::as_str) == Some(target_id.as_str()))
                .count();
            return Ok(json!({
                "ok": true,
                "targetId": target_id,
                "targetType": entry.target_type,
                "url": entry.url,
                "extensionId": ext_id,
                "serviceWorker": true,
                "metricsSource": "Runtime.getHeapUsage and measured script/timer probes (CDP Performance domain is not exposed on MV3 worker sessions)",
                "metrics": Value::Object(map),
                "worker": worker.map(|w| json!({
                    "generation": w.generation,
                    "restartCount": w.restart_count,
                    "running": w.running,
                    "attachedAtMs": w.attached_at_ms,
                })),
                "capturedExceptionsForTarget": exceptions,
                "note": "LCP, CLS and paint timings are not applicable to Service Workers and are omitted.",
            }));
        }

        self.cdp
            .send_session(&entry.session_id, "Performance.enable", json!({}))
            .await
            .map_err(|e| {
                ToolError::from_anyhow("Performance.enable failed", &e, &self.cdp.redactor)
            })?;
        let raw = self
            .cdp
            .send_session(&entry.session_id, "Performance.getMetrics", json!({}))
            .await
            .map_err(|e| {
                ToolError::from_anyhow("Performance.getMetrics failed", &e, &self.cdp.redactor)
            })?;
        let mut map = serde_json::Map::new();
        if let Some(arr) = raw.get("metrics").and_then(Value::as_array) {
            for item in arr {
                if let (Some(name), Some(value)) = (
                    item.get("name").and_then(Value::as_str),
                    item.get("value").cloned(),
                ) {
                    map.insert(name.to_string(), value);
                }
            }
        }

        let mut long_tasks = Value::Array(Vec::new());
        if entry.target_type == "page" {
            let expr = "new Promise((resolve) => { const out = []; try { const obs = new PerformanceObserver((list) => { for (const e of list.getEntries()) out.push({startTime: e.startTime, duration: e.duration}); }); obs.observe({type: 'longtask', buffered: true}); setTimeout(() => { obs.disconnect(); resolve(out); }, 60); } catch (e) { resolve([]); } })";
            if let Ok(Ok(val)) = tokio::time::timeout(
                Duration::from_millis(2000),
                self.cdp.send_session(
                    &entry.session_id,
                    "Runtime.evaluate",
                    json!({"expression": expr, "awaitPromise": true, "returnByValue": true}),
                ),
            )
            .await
            {
                long_tasks = val
                    .get("result")
                    .and_then(|r| r.get("value"))
                    .cloned()
                    .unwrap_or_else(|| json!([]));
            }
        }
        Ok(json!({
            "ok": true,
            "targetId": target_id,
            "targetType": entry.target_type,
            "url": entry.url,
            "extensionId": extension_id_from_url(&entry.url),
            "serviceWorker": false,
            "metricsSource": "Performance.getMetrics and PerformanceObserver longtask",
            "metrics": Value::Object(map),
            "longTasks": long_tasks,
        }))
    }

    pub async fn trace_start(&self, args: &Value) -> Result<Value, ToolError> {
        let trace_id = uuid::Uuid::new_v4().to_string();
        let (session_id, target_id, url) = match opt_str(args, "targetId") {
            Some(tid) => {
                let entry = self.cdp.session_for_target(&tid).await.map_err(|e| {
                    ToolError::from_anyhow("cannot attach target for trace", &e, &self.cdp.redactor)
                })?;
                (Some(entry.session_id), Some(tid), entry.url)
            }
            None => (None, None, "browser-root-session".to_string()),
        };
        let categories = opt_str(args, "categories").unwrap_or_else(|| {
            "devtools.timeline,v8,blink.user_timing,disabled-by-default-devtools.timeline,disabled-by-default-devtools.timeline.frame".to_string()
        });
        let dir = self.config.artifact_dir.join("traces").join(&trace_id);
        std::fs::create_dir_all(&dir)
            .map_err(|e| ToolError::new("IO_ERROR", e.to_string(), 500))?;

        // Subscribe to Tracing events BEFORE calling Tracing.start.
        let mut data_rx = self.cdp.client.events_targeted("Tracing.dataCollected");
        let mut complete_rx = self.cdp.client.events_targeted("Tracing.tracingComplete");

        let mut params = json!({
            "categories": categories,
            "options": "sampling-frequency=10000",
            "transferMode": "ReportEvents",
        });
        if args.get("traceConfig").is_some() {
            params = json!({
                "traceConfig": args.get("traceConfig").cloned().unwrap_or(Value::Null),
                "transferMode": "ReportEvents",
            });
        }
        let start_res = match &session_id {
            Some(sid) => self.cdp.send_session(sid, "Tracing.start", params).await,
            None => self.cdp.root_send("Tracing.start", params).await,
        };
        if let Err(e) = start_res {
            return Err(ToolError::from_anyhow(
                "Tracing.start failed",
                &e,
                &self.cdp.redactor,
            ));
        }

        let run = Arc::new(TraceRun {
            trace_id: trace_id.clone(),
            session_id: session_id.clone(),
            dir: dir.clone(),
            started_at_ms: now_ms(),
            state: Mutex::new(TraceState {
                events: Vec::new(),
                done: false,
                truncated: false,
            }),
            notify: tokio::sync::Notify::new(),
            cancel: self.cancel.child_token(),
            task: Mutex::new(None),
        });

        let weak_run = Arc::downgrade(&run);
        let svc_cancel = self.cancel.clone();
        let handle = tokio::spawn(async move {
            let append_batch = |run: &Arc<TraceRun>, ev: &browseros_cdp::CdpEvent| {
                if ev.session_id != run.session_id {
                    return;
                }
                if let Some(arr) = ev.params.get("value").and_then(Value::as_array) {
                    let mut st = lock(&run.state);
                    for item in arr {
                        if st.events.len() < MAX_TRACE_EVENTS {
                            st.events.push(item.clone());
                        } else {
                            st.truncated = true;
                        }
                    }
                }
            };
            loop {
                tokio::select! {
                    biased;
                    _ = svc_cancel.cancelled() => break,
                    _ = async {
                        if let Some(r) = weak_run.upgrade() {
                            r.cancel.cancelled().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => break,
                    maybe_ev = data_rx.recv() => {
                        let Some(ev) = maybe_ev else { break; };
                        let Some(run) = weak_run.upgrade() else { break; };
                        append_batch(&run, &ev);
                    }
                    maybe_complete = complete_rx.recv() => {
                        let Some(ev) = maybe_complete else { break; };
                        let Some(run) = weak_run.upgrade() else { break; };
                        if ev.session_id == run.session_id {
                            // Single CDP reader enqueues data before tracingComplete; drain all batches
                            // already queued in data_rx before marking the trace complete.
                            while let Ok(queued) = data_rx.try_recv() {
                                append_batch(&run, &queued);
                            }
                            let mut st = lock(&run.state);
                            st.done = true;
                            run.notify.notify_waiters();
                            break;
                        }
                    }
                }
            }
            if let Some(run) = weak_run.upgrade() {
                let mut st = lock(&run.state);
                st.done = true;
                run.notify.notify_waiters();
            }
        });
        *lock(&run.task) = Some(handle);
        lock(&self.traces).insert(trace_id.clone(), run);

        Ok(json!({
            "ok": true,
            "traceId": trace_id,
            "running": true,
            "targetId": target_id,
            "url": url,
            "startedAtMs": now_ms(),
            "directory": dir,
            "note": "Tracing is active with ReportEvents. Call extension_trace_stop to flush, write trace.json.gz and compute summary.",
        }))
    }

    pub async fn trace_stop(&self, args: &Value) -> Result<Value, ToolError> {
        let trace_id = req_str(args, "traceId")?;
        let run = lock(&self.traces)
            .get(&trace_id)
            .cloned()
            .ok_or_else(|| ToolError::not_found("trace run"))?;
        if lock(&run.task).is_some() {
            match &run.session_id {
                Some(sid) => {
                    let _ = self.cdp.send_session(sid, "Tracing.end", json!({})).await;
                }
                None => {
                    let _ = self.cdp.root_send("Tracing.end", json!({})).await;
                }
            }
            // Wait for Tracing.tracingComplete or collector completion (15s max).
            let wait_done = async {
                loop {
                    if lock(&run.state).done {
                        break;
                    }
                    run.notify.notified().await;
                }
            };
            let mut timed_out_complete = false;
            if tokio::time::timeout(Duration::from_secs(15), wait_done)
                .await
                .is_err()
            {
                timed_out_complete = true;
                run.cancel.cancel();
            }
            let collector_task = { lock(&run.task).take() };
            if let Some(h) = collector_task {
                let _ = tokio::time::timeout(Duration::from_secs(3), h).await;
            }
            let (raw_events, truncated) = {
                let mut st = lock(&run.state);
                st.done = true;
                let ev = std::mem::take(&mut st.events);
                (ev, st.truncated || timed_out_complete)
            };

            let raw_json_path = run.dir.join("trace.json");
            let gz_path = run.dir.join("trace.json.gz");
            let document = json!({"traceEvents": raw_events});
            let bytes = serde_json::to_vec(&document)
                .map_err(|e| ToolError::new("SERIALIZE_ERROR", e.to_string(), 500))?;
            let event_count = raw_events.len();
            // Compute summary from real trace event records.
            let summary = summarize_trace(&raw_events);
            drop(raw_events);

            let gz_bytes = {
                let mut enc = GzEncoder::new(Vec::new(), Compression::default());
                std::io::Write::write_all(&mut enc, &bytes)
                    .map_err(|e| ToolError::new("TRACE_WRITE_ERROR", e.to_string(), 500))?;
                enc.finish()
                    .map_err(|e| ToolError::new("TRACE_WRITE_ERROR", e.to_string(), 500))?
            };
            tokio::fs::write(&gz_path, &gz_bytes)
                .await
                .map_err(|e| ToolError::new("TRACE_WRITE_ERROR", e.to_string(), 500))?;
            // Also persist uncompressed trace.json for tools that expect plain trace files,
            // bounded to <= 100 MiB to protect disk.
            let mut json_written = false;
            if bytes.len() <= 100 * 1024 * 1024
                && tokio::fs::write(&raw_json_path, &bytes).await.is_ok()
            {
                json_written = true;
            }
            let sha256 = ziputil::sha256_hex(&gz_bytes);
            let summary_out = json!({
                "traceEventCount": summary.event_count,
                "durationMs": summary.duration_ms,
                "longTaskCount": summary.long_task_count,
                "topEventNames": summary.top_names,
                "categories": summary.categories,
                "truncated": truncated,
            });
            lock(&self.traces).remove(&trace_id);
            let trace_duration_ms = now_ms().saturating_sub(run.started_at_ms);
            return Ok(json!({
                "ok": true,
                "traceId": run.trace_id,
                "startedAtMs": run.started_at_ms,
                "traceDurationMs": trace_duration_ms,
                "targetSession": run.session_id.as_ref().map(|s| s.0.clone()),
                "traceEventCount": event_count,
                "traceJsonGzPath": gz_path,
                "traceJsonPath": if json_written { Some(raw_json_path) } else { None },
                "sizeBytes": gz_bytes.len() as u64,
                "uncompressedBytes": bytes.len() as u64,
                "sha256": sha256,
                "timedOutWaitingTracingComplete": timed_out_complete,
                "summary": summary_out,
            }));
        }
        Err(ToolError::invalid("trace was already stopped"))
    }

    pub async fn heap_snapshot(&self, args: &Value) -> Result<Value, ToolError> {
        let target_id = req_str(args, "targetId")?;
        let entry = self.cdp.session_for_target(&target_id).await.map_err(|e| {
            ToolError::from_anyhow(
                "cannot attach target for heap snapshot",
                &e,
                &self.cdp.redactor,
            )
        })?;
        let dir = self.config.artifact_dir.join("heap");
        std::fs::create_dir_all(&dir)
            .map_err(|e| ToolError::new("IO_ERROR", e.to_string(), 500))?;
        let heap_id = uuid::Uuid::new_v4().to_string();
        let path = dir.join(format!("{heap_id}.heapsnapshot"));

        let mut chunks_rx = self
            .cdp
            .client
            .events_targeted("HeapProfiler.addHeapSnapshotChunk");

        self.cdp
            .send_session(&entry.session_id, "HeapProfiler.enable", json!({}))
            .await
            .map_err(|e| {
                ToolError::from_anyhow("HeapProfiler.enable failed", &e, &self.cdp.redactor)
            })?;

        // Drive takeHeapSnapshot and chunk reception in a single task so chunks queued before
        // the command reply are never lost by aborting a background reader.
        let mut chunks: Vec<String> = Vec::new();
        let mut take_fut = Box::pin(tokio::time::timeout(
            Duration::from_secs(60),
            self.cdp.send_session(
                &entry.session_id,
                "HeapProfiler.takeHeapSnapshot",
                json!({"reportProgress": false}),
            ),
        ));
        let take_outcome = loop {
            tokio::select! {
                biased;
                maybe_chunk = chunks_rx.recv() => {
                    if let Some(ev) = maybe_chunk
                        && ev.session_id.as_ref() == Some(&entry.session_id)
                            && let Some(chunk) = ev.params.get("chunk").and_then(Value::as_str) {
                                chunks.push(chunk.to_string());
                            }
                }
                res = &mut take_fut => {
                    break res;
                }
            }
        };
        while let Ok(ev) = chunks_rx.try_recv() {
            if ev.session_id.as_ref() == Some(&entry.session_id)
                && let Some(chunk) = ev.params.get("chunk").and_then(Value::as_str)
            {
                chunks.push(chunk.to_string());
            }
        }

        match take_outcome {
            Err(_) => return Err(ToolError::timeout("extension_heap_snapshot", 60_000)),
            Ok(Err(err)) => {
                return Err(ToolError::from_anyhow(
                    "HeapProfiler.takeHeapSnapshot failed",
                    &err,
                    &self.cdp.redactor,
                ));
            }
            Ok(Ok(_)) => {}
        }
        let mut bytes = Vec::new();
        for chunk in chunks {
            bytes.extend_from_slice(chunk.as_bytes());
        }
        if bytes.len() < 20 {
            return Err(ToolError::new(
                "HEAP_EMPTY",
                "heap snapshot produced no chunk data",
                502,
            ));
        }
        tokio::fs::write(&path, &bytes)
            .await
            .map_err(|e| ToolError::new("IO_ERROR", e.to_string(), 500))?;
        Ok(json!({
            "ok": true,
            "targetId": target_id,
            "path": path,
            "sizeBytes": bytes.len() as u64,
            "sha256": ziputil::sha256_hex(&bytes),
        }))
    }

    fn entry_for_session_id(&self, session_id: &str) -> Option<SessionEntry> {
        self.cdp.target_for_session(session_id)
    }

    fn apply_network_event(&self, method: &str, ev: &browseros_cdp::CdpEvent) -> Vec<BodyJob> {
        let Some(session_id) = ev.session_id.as_ref() else {
            return Vec::new();
        };
        let capture_ids: Vec<String> = {
            let routes = lock(&self.session_routes);
            routes
                .get(&session_id.0)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default()
        };
        if capture_ids.is_empty() {
            return Vec::new();
        }

        let request_id = ev
            .params
            .get("requestId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if request_id.is_empty() {
            return Vec::new();
        }
        // Ignore events arriving on sessions that have already been removed as stale locally.
        let target_entry = self.cdp.target_for_session(&session_id.0);
        let Some(target_entry_val) = target_entry.clone() else {
            return Vec::new();
        };
        let base_key = format!("{}|{}", session_id.0, request_id);
        let (target_id, target_url) = (
            target_entry_val.target_id.clone(),
            target_entry_val.url.clone(),
        );
        let extension_id = extension_id_from_url(&target_url);
        let ts = ev
            .params
            .get("timestamp")
            .and_then(Value::as_f64)
            .unwrap_or(0.0);

        let mut body_jobs = Vec::new();
        let mut caps = lock(&self.captures);
        for cap_id in capture_ids {
            let Some(cap) = caps.get_mut(&cap_id) else {
                continue;
            };
            if !cap.running {
                continue;
            }
            // Same browser request may be observed by more than one session; deduplicate by requestId
            // per capture so each network request produces one logical record.
            let key = cap
                .request_keys
                .get(&request_id)
                .cloned()
                .unwrap_or_else(|| base_key.clone());
            match method {
                "Network.requestWillBeSent" => {
                    let req = ev
                        .params
                        .get("request")
                        .cloned()
                        .unwrap_or_else(|| json!({}));
                    let is_redirect = ev.params.get("redirectResponse").is_some();
                    if cap.records.contains_key(&key) && !is_redirect {
                        // Late duplicate event: ignore so count stays clean.
                        continue;
                    }
                    if !cap.records.contains_key(&key) {
                        if cap.records.len() >= 2000
                            && let Some(oldest) = cap.order_keys.pop_front()
                        {
                            cap.records.remove(&oldest);
                            cap.dropped_overflow += 1;
                        }
                        let order = cap.next_order;
                        cap.next_order += 1;
                        cap.order_keys.push_back(key.clone());
                        let wall_ms = ev
                            .params
                            .get("wallTime")
                            .and_then(Value::as_f64)
                            .unwrap_or(0.0)
                            * 1000.0;
                        let record = json!({
                            "key": key,
                            "order": order,
                            "requestId": request_id,
                            "sessionId": session_id.0,
                            "targetId": target_id,
                            "targetUrl": target_url,
                            "extensionId": extension_id,
                            "url": self.redactor.redact_url(req.get("url").and_then(Value::as_str).unwrap_or("")),
                            "method": req.get("method").and_then(Value::as_str).unwrap_or("GET"),
                            "resourceType": ev.params.get("type").and_then(Value::as_str).unwrap_or("Other"),
                            "initiatorType": ev.params.get("initiator").and_then(|i| i.get("type")).and_then(Value::as_str),
                            "startTimestampMs": wall_ms.round() as u64,
                            "startMonotonicMs": ts * 1000.0,
                            "requestHeaders": self.redactor.redact_headers(req.get("headers").unwrap_or(&Value::Null)),
                            "hasPostData": req.get("hasPostData").and_then(Value::as_bool).unwrap_or(false),
                            "redirectCount": 0,
                            "finished": false,
                            "failed": false,
                        });
                        cap.records.insert(key.clone(), record);
                        cap.request_keys.insert(request_id.clone(), key.clone());
                    } else if is_redirect && let Some(rec) = cap.records.get_mut(&key) {
                        let count = rec
                            .get("redirectCount")
                            .and_then(Value::as_i64)
                            .unwrap_or(0)
                            + 1;
                        rec["redirectCount"] = json!(count);
                    }
                }
                "Network.responseReceived" => {
                    let resp = ev
                        .params
                        .get("response")
                        .cloned()
                        .unwrap_or_else(|| json!({}));
                    if !cap.records.contains_key(&key) {
                        if cap.records.len() >= 2000
                            && let Some(oldest) = cap.order_keys.pop_front()
                        {
                            cap.records.remove(&oldest);
                            cap.dropped_overflow += 1;
                        }
                        let order = cap.next_order;
                        cap.next_order += 1;
                        cap.order_keys.push_back(key.clone());
                        cap.request_keys.insert(request_id.clone(), key.clone());
                        cap.records.insert(
                            key.clone(),
                            json!({
                                "key": key, "order": order, "requestId": request_id,
                                "sessionId": session_id.0, "targetId": target_id,
                                "extensionId": extension_id, "url": self.redactor.redact_url(resp.get("url").and_then(Value::as_str).unwrap_or("")),
                                "method": "GET", "finished": false, "failed": false,
                            }),
                        );
                    }
                    let Some(rec) = cap.records.get_mut(&key) else {
                        continue;
                    };
                    if let Some(map) = rec.as_object_mut() {
                        map.insert(
                            "status".to_string(),
                            resp.get("status").cloned().unwrap_or(json!(0)),
                        );
                        map.insert(
                            "statusText".to_string(),
                            resp.get("statusText").cloned().unwrap_or(json!("")),
                        );
                        map.insert(
                            "mimeType".to_string(),
                            resp.get("mimeType").cloned().unwrap_or(json!("")),
                        );
                        map.insert(
                            "protocol".to_string(),
                            resp.get("protocol").cloned().unwrap_or(json!("")),
                        );
                        map.insert(
                            "url".to_string(),
                            json!(
                                self.redactor.redact_url(
                                    resp.get("url").and_then(Value::as_str).unwrap_or("")
                                )
                            ),
                        );
                        map.insert(
                            "responseHeaders".to_string(),
                            self.redactor
                                .redact_headers(resp.get("headers").unwrap_or(&Value::Null)),
                        );
                        map.insert("responseMonotonicMs".to_string(), json!(ts * 1000.0));
                        if let Some(rt) = ev.params.get("type").and_then(Value::as_str) {
                            map.insert("resourceType".to_string(), json!(rt));
                        }
                    }
                }
                "Network.loadingFinished" => {
                    let mut need_body = false;
                    if let Some(rec) = cap.records.get_mut(&key)
                        && let Some(map) = rec.as_object_mut()
                    {
                        if !map
                            .get("finished")
                            .and_then(Value::as_bool)
                            .unwrap_or(false)
                        {
                            map.insert("finished".to_string(), json!(true));
                            map.insert("endMonotonicMs".to_string(), json!(ts * 1000.0));
                            if let Some(start) = map.get("startMonotonicMs").and_then(Value::as_f64)
                                && start > 0.0
                            {
                                let dur = (ts * 1000.0 - start).max(0.0);
                                map.insert(
                                    "durationMs".to_string(),
                                    json!((dur * 10.0).round() / 10.0),
                                );
                            }
                        }
                        map.insert(
                            "encodedDataLength".to_string(),
                            ev.params
                                .get("encodedDataLength")
                                .cloned()
                                .unwrap_or(json!(0)),
                        );
                    }
                    if cap.include_bodies
                        && let Some(rec) = cap.records.get(&key)
                        && rec.get("bodyPath").is_none()
                    {
                        need_body = true;
                    }
                    if need_body {
                        body_jobs.push(BodyJob {
                            capture_id: cap.capture_id.clone(),
                            record_key: key.clone(),
                            session_id: session_id.clone(),
                            request_id: request_id.clone(),
                            max_bytes: cap.max_body_bytes,
                            dir: self
                                .config
                                .artifact_dir
                                .join("network")
                                .join(&cap.capture_id),
                        });
                    }
                }
                "Network.loadingFailed" => {
                    if let Some(rec) = cap.records.get_mut(&key)
                        && let Some(map) = rec.as_object_mut()
                    {
                        map.insert("failed".to_string(), json!(true));
                        map.insert("finished".to_string(), json!(true));
                        map.insert("endMonotonicMs".to_string(), json!(ts * 1000.0));
                        map.insert(
                            "errorText".to_string(),
                            ev.params.get("errorText").cloned().unwrap_or(json!("")),
                        );
                        map.insert(
                            "canceled".to_string(),
                            ev.params.get("canceled").cloned().unwrap_or(json!(false)),
                        );
                        if let Some(start) = map.get("startMonotonicMs").and_then(Value::as_f64)
                            && start > 0.0
                        {
                            map.insert(
                                "durationMs".to_string(),
                                json!(((ts * 1000.0 - start).max(0.0) * 10.0).round() / 10.0),
                            );
                        }
                    }
                }
                _ => {}
            }
        }
        body_jobs
    }

    fn spawn_body_fetch(&self, job: BodyJob) {
        let weak_caps = Arc::downgrade(&self.captures);
        let cdp = self.cdp.clone();
        let sem = self.body_semaphore.clone();
        tokio::spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return;
            };
            let fetch = tokio::time::timeout(
                Duration::from_secs(8),
                cdp.send_session(
                    &job.session_id,
                    "Network.getResponseBody",
                    json!({"requestId": job.request_id}),
                ),
            )
            .await;
            let mut body_error = None;
            let mut bytes_to_write: Vec<u8> = Vec::new();
            let mut full_size = 0usize;
            let mut truncated = false;
            match fetch {
                Ok(Ok(res)) => {
                    let encoded = res
                        .get("base64Encoded")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let body = res.get("body").and_then(Value::as_str).unwrap_or("");
                    let full_bytes = if encoded {
                        STANDARD.decode(body).unwrap_or_default()
                    } else {
                        body.as_bytes().to_vec()
                    };
                    full_size = full_bytes.len();
                    let keep = full_size.min(job.max_bytes);
                    bytes_to_write = full_bytes[..keep].to_vec();
                    truncated = full_size > job.max_bytes;
                }
                Ok(Err(e)) => {
                    body_error = Some(e.to_string());
                }
                Err(_) => {
                    body_error = Some("timed out fetching response body".to_string());
                }
            }

            let outcome = if let Some(err) = body_error {
                json!({"bodyError": err, "bodyTruncated": truncated})
            } else {
                if let Err(e) = tokio::fs::create_dir_all(&job.dir).await {
                    json!({"bodyError": e.to_string()})
                } else {
                    let safe_name: String = job
                        .record_key
                        .chars()
                        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                        .take(120)
                        .collect();
                    let file_path = job.dir.join(format!("{safe_name}.body"));
                    match tokio::fs::write(&file_path, &bytes_to_write).await {
                        Ok(()) => {
                            json!({
                                "bodyPath": file_path,
                                "bodyBytes": bytes_to_write.len() as u64,
                                "bodyTotalDecodedBytes": full_size as u64,
                                "bodySha256": ziputil::sha256_hex(&bytes_to_write),
                                "bodyTruncated": truncated,
                            })
                        }
                        Err(e) => json!({"bodyError": e.to_string()}),
                    }
                }
            };
            if let Some(caps_arc) = weak_caps.upgrade()
                && let Some(cap) = lock(&caps_arc).get_mut(&job.capture_id)
                && let Some(rec) = cap.records.get_mut(&job.record_key)
                && let (Some(map), Some(add)) = (rec.as_object_mut(), outcome.as_object())
            {
                for (k, v) in add {
                    map.insert(k.clone(), v.clone());
                }
            }
        });
    }

    pub async fn shutdown(&self) {
        self.cancel.cancel();
        // Stop any still-active traces so screencasts/network do not keep running.
        let active_traces: Vec<String> = lock(&self.traces).keys().cloned().collect();
        for tid in active_traces {
            let fake_args = json!({"traceId": tid});
            let _ = self.trace_stop(&fake_args).await;
        }
        for h in lock(&self.tasks).drain(..) {
            h.abort();
        }
        let mut caps = lock(&self.captures);
        caps.clear();
        lock(&self.session_routes).clear();
    }
}

struct BodyJob {
    capture_id: String,
    record_key: String,
    session_id: browseros_cdp::SessionId,
    request_id: String,
    max_bytes: usize,
    dir: PathBuf,
}

struct TraceSummary {
    event_count: usize,
    duration_ms: Option<f64>,
    long_task_count: u64,
    top_names: Value,
    categories: Value,
}

fn summarize_trace(events: &[Value]) -> TraceSummary {
    let mut min_ts: Option<f64> = None;
    let mut max_end: Option<f64> = None;
    let mut long_tasks = 0u64;
    let mut name_counts: HashMap<String, u64> = HashMap::new();
    let mut cat_counts: HashMap<String, u64> = HashMap::new();
    for e in events {
        if let Some(ts) = e.get("ts").and_then(Value::as_f64) {
            let dur = e.get("dur").and_then(Value::as_f64).unwrap_or(0.0);
            min_ts = Some(min_ts.map(|m| m.min(ts)).unwrap_or(ts));
            max_end = Some(max_end.map(|m| m.max(ts + dur)).unwrap_or(ts + dur));
            let name = e.get("name").and_then(Value::as_str).unwrap_or("");
            if name == "RunTask" && dur >= 50_000.0 {
                long_tasks += 1;
            }
            if !name.is_empty() {
                *name_counts.entry(name.to_string()).or_insert(0) += 1;
            }
            if let Some(cat) = e.get("cat").and_then(Value::as_str) {
                for part in cat.split(',').take(2) {
                    if !part.is_empty() {
                        *cat_counts.entry(part.to_string()).or_insert(0) += 1;
                    }
                }
            }
        }
    }
    let top_n = |map: HashMap<String, u64>| -> Value {
        let mut v: Vec<(String, u64)> = map.into_iter().collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        Value::Array(
            v.into_iter()
                .take(10)
                .map(|(name, count)| json!({"name": name, "count": count}))
                .collect(),
        )
    };
    let duration_ms = match (min_ts, max_end) {
        (Some(a), Some(b)) => Some(((b - a) / 1000.0 * 100.0).round() / 100.0),
        _ => None,
    };
    TraceSummary {
        event_count: events.len(),
        duration_ms,
        long_task_count: long_tasks,
        top_names: top_n(name_counts),
        categories: top_n(cat_counts),
    }
}

pub fn ensure_artifact_subdir(config: &Config, name: &str) -> anyhow::Result<PathBuf> {
    let safe = Path::new(name);
    anyhow::ensure!(
        safe.components().count() == 1 && safe.file_name().is_some(),
        "artifact subdir must be a single directory name"
    );
    let dir = config.artifact_dir.join(safe);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}
