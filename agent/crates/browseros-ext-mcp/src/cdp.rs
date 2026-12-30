//! Browser-level CDP connection, flat session lifecycle and MV3 worker tracking.
//!
//! Targets are keyed by `targetId`, while sessions (`sessionId`) and socket epochs are
//! revalidated on reconnect. Service workers are modeled as a logical
//! `(extensionId -> generation/targetId/sessionId)` record so restarts do not orphan console
//! buffers or network captures.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
};

use anyhow::{Context, bail};
use browseros_cdp::{CdpClient, CdpEvent, ConnectOptions, ReconnectPolicy, SessionId};
use serde_json::{Value, json};
use tokio::{io::AsyncBufReadExt, task::JoinHandle};
use tokio_util::sync::CancellationToken;

use crate::{config::Config, error::extension_id_from_url, redact::Redactor};

const CONSOLE_CAPACITY: usize = 2000;
const EXCEPTION_CAPACITY: usize = 1000;
const CONTEXT_SNAPSHOT_NOTE: &str = "content scripts run in isolated-world execution contexts on a page Target, not separate CDP targets";

#[derive(Debug, Clone)]
pub struct SessionEntry {
    pub target_id: String,
    pub session_id: SessionId,
    pub target_type: String,
    pub url: String,
    pub epoch: u64,
}

#[derive(Debug, Clone)]
pub struct WorkerState {
    pub extension_id: String,
    pub last_target_id: Option<String>,
    pub current_session_id: Option<String>,
    pub generation: u64,
    pub restart_count: u64,
    pub running: bool,
    pub attached_at_ms: u64,
    pub history: VecDeque<Value>,
}

struct BoundedEntries {
    items: VecDeque<Value>,
    keys: VecDeque<String>,
    key_set: HashSet<String>,
    capacity: usize,
}

impl BoundedEntries {
    fn new(capacity: usize) -> Self {
        Self {
            items: VecDeque::with_capacity(capacity),
            keys: VecDeque::new(),
            key_set: HashSet::new(),
            capacity,
        }
    }

    fn push_dedup(&mut self, key: String, value: Value) -> bool {
        if self.key_set.contains(&key) {
            return false;
        }
        self.items.push_back(value);
        self.keys.push_back(key.clone());
        self.key_set.insert(key);
        while self.items.len() > self.capacity {
            self.items.pop_front();
        }
        while self.keys.len() > self.capacity * 2 {
            if let Some(old) = self.keys.pop_front() {
                self.key_set.remove(&old);
            }
        }
        true
    }

    fn snapshot(&self) -> Vec<Value> {
        self.items.iter().cloned().collect()
    }
}

pub struct CdpManager {
    pub client: CdpClient,
    pub config: Config,
    pub redactor: Redactor,
    pub cancel: CancellationToken,
    child: tokio::sync::Mutex<Option<tokio::process::Child>>,
    profile_dir: Option<PathBuf>,
    profile_owned: bool,
    browser_pid: Option<u32>,
    sessions: RwLock<HashMap<String, SessionEntry>>,
    session_targets: RwLock<HashMap<String, String>>,
    attach_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    domains_ready: Mutex<HashSet<String>>,
    session_tokens: Mutex<HashMap<String, CancellationToken>>,
    targets_cache: RwLock<Vec<Value>>,
    contexts: Mutex<HashMap<String, HashMap<i64, Value>>>,
    console: Mutex<BoundedEntries>,
    exceptions: Mutex<BoundedEntries>,
    script_maps: Mutex<HashMap<String, String>>,
    workers: Mutex<HashMap<String, WorkerState>>,
    next_console_seq: AtomicU64,
    next_exc_seq: AtomicU64,
    tasks: Mutex<Vec<JoinHandle<()>>>,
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

impl CdpManager {
    pub async fn start(config: Config, redactor: Redactor) -> anyhow::Result<Arc<Self>> {
        let mut child: Option<tokio::process::Child> = None;
        let mut profile_dir: Option<PathBuf> = None;
        let mut profile_owned = false;
        let mut browser_pid = None;

        let port = if let Some(exe) = &config.launch_browser {
            let (dir, owned) = prepare_profile_dir(&config)?;
            profile_dir = Some(dir.clone());
            profile_owned = owned;
            let mut cmd = tokio::process::Command::new(exe);
            cmd.arg("--remote-debugging-port=0")
                .arg(format!("--user-data-dir={}", dir.display()))
                .arg("--no-first-run")
                .arg("--no-default-browser-check")
                .arg("--disable-background-timer-throttling")
                .arg("--disable-backgrounding-occluded-windows")
                .arg("--disable-renderer-backgrounding")
                .arg("--enable-unsafe-extension-debugging")
                .arg("--disable-browseros-server")
                .arg("--disable-browseros-server-updater")
                .arg("--no-default-browser-check")
                .arg("--disable-breakpad");
            if config.no_sandbox {
                cmd.arg("--no-sandbox");
            }
            cmd.arg("about:blank");
            cmd.stdin(std::process::Stdio::null());
            let log_path = dir.join("chrome-debug.log");
            let log_file = std::fs::File::create(&log_path).ok();
            match log_file {
                Some(f) => {
                    if let Ok(clone) = f.try_clone() {
                        cmd.stderr(std::process::Stdio::from(clone));
                    }
                    cmd.stdout(std::process::Stdio::from(f));
                }
                None => {
                    cmd.stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null());
                }
            }
            let spawned = cmd.spawn().with_context(|| {
                format!("failed to launch browser executable {}", exe.display())
            })?;
            browser_pid = spawned.id();
            child = Some(spawned);

            let port_file = dir.join("DevToolsActivePort");
            let mut found = None;
            for _ in 0..200 {
                if let Ok(text) = std::fs::read_to_string(&port_file)
                    && let Some(first) = text.lines().next()
                    && let Ok(p) = first.trim().parse::<u16>()
                    && p > 0
                {
                    found = Some(p);
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            let port = found.context(
                "browser did not write DevToolsActivePort within 20s; check chrome-debug.log in the profile directory",
            )?;
            tracing::info!(port, profile = %dir.display(), "launched isolated dev browser");
            port
        } else {
            config.cdp_port.unwrap_or(9222)
        };

        let mut opts = ConnectOptions::new(port);
        opts.host = Some("127.0.0.1".to_string());
        opts.reconnect_policy = ReconnectPolicy::KeepTrying;
        opts.connect_max_retries = 30;
        opts.connect_retry_delay = std::time::Duration::from_millis(500);
        opts.request_timeout = std::time::Duration::from_secs(20);
        let client = CdpClient::connect(opts)
            .await
            .context("cannot connect to browser CDP endpoint")?;

        let manager = Arc::new(Self {
            client,
            config,
            redactor,
            cancel: CancellationToken::new(),
            child: tokio::sync::Mutex::new(child),
            profile_dir,
            profile_owned,
            browser_pid,
            sessions: RwLock::new(HashMap::new()),
            session_targets: RwLock::new(HashMap::new()),
            attach_locks: Mutex::new(HashMap::new()),
            domains_ready: Mutex::new(HashSet::new()),
            session_tokens: Mutex::new(HashMap::new()),
            targets_cache: RwLock::new(Vec::new()),
            contexts: Mutex::new(HashMap::new()),
            console: Mutex::new(BoundedEntries::new(CONSOLE_CAPACITY)),
            exceptions: Mutex::new(BoundedEntries::new(EXCEPTION_CAPACITY)),
            script_maps: Mutex::new(HashMap::new()),
            workers: Mutex::new(HashMap::new()),
            next_console_seq: AtomicU64::new(1),
            next_exc_seq: AtomicU64::new(1),
            tasks: Mutex::new(Vec::new()),
        });

        manager.spawn_pumps();
        manager
            .root_send("Target.setDiscoverTargets", json!({"discover": true}))
            .await
            .context("Target.setDiscoverTargets failed after CDP connect")?;
        manager.refresh_targets().await.ok();
        Ok(manager)
    }

    pub fn browser_pid(&self) -> Option<u32> {
        self.browser_pid
    }

    pub fn chrome_log_path(&self) -> Option<PathBuf> {
        self.profile_dir
            .as_ref()
            .map(|d| d.join("chrome-debug.log"))
    }

    fn spawn_pumps(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        let manager = self.clone();

        // Console pump: Runtime.consoleAPICalled carries worker and page console calls.
        let mut console_rx = manager.client.events_targeted("Runtime.consoleAPICalled");
        let weak_console = weak.clone();
        self.push_task(tokio::spawn(async move {
            while let Some(ev) = console_rx.recv().await {
                if let Some(m) = weak_console.upgrade() {
                    m.handle_console_event(&ev);
                } else {
                    break;
                }
            }
        }));

        // Exception pump: Runtime.exceptionThrown covers uncaught errors and unhandled rejections.
        let mut exc_rx = manager.client.events_targeted("Runtime.exceptionThrown");
        let weak_exc = weak.clone();
        self.push_task(tokio::spawn(async move {
            while let Some(ev) = exc_rx.recv().await {
                if let Some(m) = weak_exc.upgrade() {
                    m.handle_exception_event(&ev);
                } else {
                    break;
                }
            }
        }));

        // Execution contexts are tracked per CDP session for isolated-world lookup.
        let mut ctx_created = manager
            .client
            .events_targeted("Runtime.executionContextCreated");
        let weak_ctx = weak.clone();
        self.push_task(tokio::spawn(async move {
            while let Some(ev) = ctx_created.recv().await {
                if let Some(m) = weak_ctx.upgrade() {
                    if let Some(session_id) = ev.session_id.as_ref().map(|s| s.0.clone())
                        && let Some(ctx) = ev.params.get("context")
                        && let Some(id) = ctx.get("id").and_then(Value::as_i64)
                    {
                        let mut all = lock(&m.contexts);
                        all.entry(session_id).or_default().insert(id, ctx.clone());
                    }
                } else {
                    break;
                }
            }
        }));

        let mut ctx_destroyed = manager
            .client
            .events_targeted("Runtime.executionContextDestroyed");
        let weak_ctxd = weak.clone();
        self.push_task(tokio::spawn(async move {
            while let Some(ev) = ctx_destroyed.recv().await {
                if let Some(m) = weak_ctxd.upgrade() {
                    if let (Some(sid), Some(id)) = (
                        ev.session_id.as_ref().map(|s| s.0.clone()),
                        ev.params.get("executionContextId").and_then(Value::as_i64),
                    ) && let Some(map) = lock(&m.contexts).get_mut(&sid)
                    {
                        map.remove(&id);
                    }
                } else {
                    break;
                }
            }
        }));

        let mut script_rx = manager.client.events_targeted("Debugger.scriptParsed");
        let weak_script = weak.clone();
        self.push_task(tokio::spawn(async move {
            while let Some(ev) = script_rx.recv().await {
                if let Some(m) = weak_script.upgrade() {
                    let url = ev.params.get("url").and_then(Value::as_str).unwrap_or("");
                    let sm = ev
                        .params
                        .get("sourceMapURL")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if !url.is_empty() && !sm.is_empty() {
                        let mut maps = lock(&m.script_maps);
                        if maps.len() > 20_000 {
                            maps.clear();
                        }
                        maps.insert(url.to_string(), sm.to_string());
                    }
                } else {
                    break;
                }
            }
        }));

        // Target lifecycle events: detach cleanup, immediate SW attach on creation.
        let mut destroyed_rx = manager.client.events_targeted("Target.targetDestroyed");
        let weak_destroyed = weak.clone();
        self.push_task(tokio::spawn(async move {
            while let Some(ev) = destroyed_rx.recv().await {
                if let Some(m) = weak_destroyed.upgrade() {
                    if let Some(tid) = ev.params.get("targetId").and_then(Value::as_str) {
                        m.remove_session_by_target(tid);
                        m.mark_worker_stopped(tid);
                        m.remove_cached_target(tid);
                    }
                } else {
                    break;
                }
            }
        }));

        let mut detach_rx = manager.client.events_targeted("Target.detachedFromTarget");
        let weak_detach = weak.clone();
        self.push_task(tokio::spawn(async move {
            while let Some(ev) = detach_rx.recv().await {
                if let Some(m) = weak_detach.upgrade() {
                    if let Some(sid) = ev.params.get("sessionId").and_then(Value::as_str) {
                        m.remove_session_by_session_id(sid);
                    }
                } else {
                    break;
                }
            }
        }));

        let mut created_rx = manager.client.events_targeted("Target.targetCreated");
        let weak_created = weak.clone();
        self.push_task(tokio::spawn(async move {
            while let Some(ev) = created_rx.recv().await {
                if let Some(m) = weak_created.upgrade() {
                    if let Some(info) = ev.params.get("targetInfo") {
                        m.upsert_cached_target(info.clone());
                        m.handle_discovered_target(info.clone()).await;
                    }
                } else {
                    break;
                }
            }
        }));

        // Periodic reconciliation covers SW targets started between polls and socket epochs.
        self.push_task(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_millis(1000));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut last_epoch = 0u64;
            loop {
                tokio::select! {
                    _ = manager.cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        let epoch = manager.client.epoch();
                        if epoch != last_epoch {
                            last_epoch = epoch;
                            manager.sessions.write()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .clear();
                            manager.session_targets.write()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .clear();
                            lock(&manager.domains_ready).clear();
                            let mut tokens = lock(&manager.session_tokens);
                            for (_, t) in tokens.drain() {
                                t.cancel();
                            }
                        }
                        if let Ok(infos) = manager.refresh_targets().await {
                            let live_ids: HashSet<String> = infos
                                .iter()
                                .filter_map(|t| t.get("targetId").and_then(Value::as_str).map(str::to_string))
                                .collect();
                            let stale_targets: Vec<String> = manager
                                .sessions
                                .read()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .values()
                                .filter(|e| !live_ids.contains(&e.target_id))
                                .map(|e| e.target_id.clone())
                                .collect();
                            for tid in stale_targets {
                                manager.remove_session_by_target(&tid);
                                manager.mark_worker_stopped(&tid);
                            }
                            manager.attach_all_service_workers(&infos).await;
                        }
                    }
                }
            }
        }));
    }

    fn push_task(&self, handle: JoinHandle<()>) {
        lock(&self.tasks).push(handle);
    }

    pub async fn root_send(&self, method: &str, params: Value) -> anyhow::Result<Value> {
        self.client
            .send(method, params, None)
            .await
            .map_err(anyhow::Error::from)
    }

    pub async fn send_session(
        &self,
        session_id: &SessionId,
        method: &str,
        params: Value,
    ) -> anyhow::Result<Value> {
        let cancel = lock(&self.session_tokens).get(&session_id.0).cloned();
        match cancel {
            Some(token) => {
                tokio::select! {
                    _ = token.cancelled() => Err(anyhow::anyhow!("session closed or worker restarted before command reply (session={})", session_id.0)),
                    r = self.client.send(method, params, Some(session_id)) => r.map_err(anyhow::Error::from),
                }
            }
            None => self
                .client
                .send(method, params, Some(session_id))
                .await
                .map_err(anyhow::Error::from),
        }
    }

    pub async fn refresh_targets(&self) -> anyhow::Result<Vec<Value>> {
        let res = self.root_send("Target.getTargets", json!({})).await?;
        let infos = res
            .get("targetInfos")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        *self
            .targets_cache
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = infos.clone();
        self.mark_workers_running_from_targets(&infos);
        Ok(infos)
    }

    pub fn cached_targets(&self) -> Vec<Value> {
        self.targets_cache
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn get_cached_target(&self, target_id: &str) -> Option<Value> {
        self.targets_cache
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .find(|t| t.get("targetId").and_then(Value::as_str) == Some(target_id))
            .cloned()
    }

    pub fn session_entry(&self, target_id: &str) -> Option<SessionEntry> {
        let entry = self
            .sessions
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(target_id)
            .cloned();
        match entry {
            Some(e) if e.epoch == self.client.epoch() => Some(e),
            _ => None,
        }
    }

    pub fn target_for_session(&self, session_id: &str) -> Option<SessionEntry> {
        let target_id = self
            .session_targets
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(session_id)
            .cloned()?;
        self.session_entry(&target_id)
    }

    pub async fn session_for_target(&self, target_id: &str) -> anyhow::Result<SessionEntry> {
        if let Some(existing) = self.session_entry(target_id) {
            return Ok(existing);
        }
        let lock_handle = {
            let mut map = lock(&self.attach_locks);
            map.entry(target_id.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                .clone()
        };
        let _guard = lock_handle.lock().await;
        if let Some(existing) = self.session_entry(target_id) {
            return Ok(existing);
        }

        let res = self
            .root_send(
                "Target.attachToTarget",
                json!({"targetId": target_id, "flatten": true}),
            )
            .await?;
        let session_id = res
            .get("sessionId")
            .and_then(Value::as_str)
            .map(str::to_string)
            .context("Target.attachToTarget did not return sessionId")?;
        let session_id = SessionId(session_id);

        let info = self
            .root_send("Target.getTargetInfo", json!({"targetId": target_id}))
            .await
            .ok()
            .and_then(|v| v.get("targetInfo").cloned())
            .or_else(|| self.get_cached_target(target_id))
            .unwrap_or_else(|| json!({}));
        let target_type = info
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let url = info
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let entry = SessionEntry {
            target_id: target_id.to_string(),
            session_id: session_id.clone(),
            target_type: target_type.clone(),
            url,
            epoch: self.client.epoch(),
        };
        self.sessions
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(target_id.to_string(), entry.clone());
        self.session_targets
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(session_id.0.clone(), target_id.to_string());
        lock(&self.session_tokens).insert(session_id.0.clone(), CancellationToken::new());

        self.enable_base_domains(&entry).await;
        Ok(entry)
    }

    async fn enable_base_domains(&self, entry: &SessionEntry) {
        let key = format!("{}:{}", entry.session_id.0, entry.epoch);
        {
            let mut ready = lock(&self.domains_ready);
            if !ready.insert(key) {
                return;
            }
        }
        let runtime = self
            .send_session(&entry.session_id, "Runtime.enable", json!({}))
            .await;
        let _ = runtime;
        let _ = self
            .send_session(&entry.session_id, "Debugger.enable", json!({}))
            .await;
        if entry.target_type == "page" || entry.target_type == "background_page" {
            let _ = self
                .send_session(&entry.session_id, "Page.enable", json!({}))
                .await;
        }
    }

    pub async fn send_on_target(
        &self,
        target_id: &str,
        method: &str,
        params: Value,
    ) -> anyhow::Result<Value> {
        let entry = self.session_for_target(target_id).await?;
        self.send_session(&entry.session_id, method, params).await
    }

    pub async fn worker_session(&self, extension_id: &str) -> anyhow::Result<SessionEntry> {
        let infos = self.refresh_targets().await?;
        let mut candidates: Vec<&Value> = infos
            .iter()
            .filter(|t| {
                t.get("url")
                    .and_then(Value::as_str)
                    .and_then(extension_id_from_url)
                    .as_deref()
                    == Some(extension_id)
            })
            .collect();
        candidates.sort_by_key(|t| {
            if t.get("type").and_then(Value::as_str) == Some("service_worker") {
                0
            } else {
                1
            }
        });
        for t in candidates {
            if let Some(tid) = t.get("targetId").and_then(Value::as_str)
                && let Ok(entry) = self.session_for_target(tid).await
            {
                return Ok(entry);
            }
        }
        bail!(
            "no live target found for extension {extension_id}; is its service worker or a page running?"
        )
    }

    pub async fn extension_page_session(&self, extension_id: &str) -> anyhow::Result<SessionEntry> {
        let infos = self.refresh_targets().await?;
        for t in &infos {
            let is_ext = t
                .get("url")
                .and_then(Value::as_str)
                .and_then(extension_id_from_url)
                .as_deref()
                == Some(extension_id);
            let kind = t.get("type").and_then(Value::as_str).unwrap_or("");
            if is_ext
                && kind != "service_worker"
                && kind != "worker"
                && let Some(tid) = t.get("targetId").and_then(Value::as_str)
                && let Ok(entry) = self.session_for_target(tid).await
            {
                return Ok(entry);
            }
        }
        self.worker_session(extension_id).await
    }

    async fn handle_discovered_target(&self, info: Value) {
        let ty = info.get("type").and_then(Value::as_str).unwrap_or("");
        if ty != "service_worker" {
            return;
        }
        let url = info.get("url").and_then(Value::as_str).unwrap_or("");
        if extension_id_from_url(url).is_none() {
            return;
        }
        if let Some(tid) = info.get("targetId").and_then(Value::as_str)
            && let Ok(entry) = self.session_for_target(tid).await
        {
            self.record_worker_attached(&entry);
        }
    }

    async fn attach_all_service_workers(&self, infos: &[Value]) {
        for info in infos {
            self.handle_discovered_target(info.clone()).await;
        }
    }

    fn record_worker_attached(&self, entry: &SessionEntry) {
        let Some(ext_id) = extension_id_from_url(&entry.url) else {
            return;
        };
        let mut workers = lock(&self.workers);
        let state = workers
            .entry(ext_id.clone())
            .or_insert_with(|| WorkerState {
                extension_id: ext_id.clone(),
                last_target_id: None,
                current_session_id: None,
                generation: 0,
                restart_count: 0,
                running: true,
                attached_at_ms: now_ms(),
                history: VecDeque::new(),
            });
        let changed = state.last_target_id.as_deref() != Some(entry.target_id.as_str())
            || state.current_session_id.as_deref() != Some(entry.session_id.0.as_str());
        if changed {
            if state.generation > 0 {
                state.restart_count += 1;
            }
            state.generation += 1;
            state.last_target_id = Some(entry.target_id.clone());
            state.current_session_id = Some(entry.session_id.0.clone());
            state.running = true;
            state.attached_at_ms = now_ms();
            state.history.push_back(json!({
                "generation": state.generation,
                "targetId": entry.target_id,
                "sessionId": entry.session_id.0,
                "attachedAtMs": state.attached_at_ms,
            }));
            while state.history.len() > 50 {
                state.history.pop_front();
            }
        } else {
            state.running = true;
        }
    }

    fn mark_worker_stopped(&self, target_id: &str) {
        let mut workers = lock(&self.workers);
        for w in workers.values_mut() {
            if w.last_target_id.as_deref() == Some(target_id) {
                w.running = false;
            }
        }
    }

    fn mark_workers_running_from_targets(&self, infos: &[Value]) {
        let running_targets: HashSet<&str> = infos
            .iter()
            .filter_map(|t| t.get("targetId").and_then(Value::as_str))
            .collect();
        let mut workers = lock(&self.workers);
        for w in workers.values_mut() {
            w.running = w
                .last_target_id
                .as_deref()
                .is_some_and(|tid| running_targets.contains(tid));
        }
    }

    pub fn worker_state(&self, extension_id: &str) -> Option<WorkerState> {
        lock(&self.workers).get(extension_id).cloned()
    }

    pub fn all_worker_states(&self) -> Vec<WorkerState> {
        lock(&self.workers).values().cloned().collect()
    }

    fn upsert_cached_target(&self, info: Value) {
        if let Some(tid) = info.get("targetId").and_then(Value::as_str) {
            let mut cache = self
                .targets_cache
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(existing) = cache
                .iter_mut()
                .find(|t| t.get("targetId").and_then(Value::as_str) == Some(tid))
            {
                *existing = info;
            } else {
                cache.push(info);
            }
        }
    }

    fn remove_cached_target(&self, target_id: &str) {
        self.targets_cache
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|t| t.get("targetId").and_then(Value::as_str) != Some(target_id));
    }

    fn remove_session_by_target(&self, target_id: &str) {
        let removed = self
            .sessions
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(target_id);
        if let Some(entry) = removed {
            let sid = entry.session_id.0.clone();
            if let Some(tok) = lock(&self.session_tokens).remove(&sid) {
                tok.cancel();
            }
            self.session_targets
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&sid);
            lock(&self.contexts).remove(&sid);
            // Chrome does not always emit Target.detachedFromTarget when an MV3 worker is stopped;
            // explicitly detach so zombie sessions stop receiving Network/Runtime events.
            if tokio::runtime::Handle::try_current().is_ok() {
                let client = self.client.clone();
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_secs(2),
                        client.send("Target.detachFromTarget", json!({"sessionId": sid}), None),
                    )
                    .await;
                });
            }
        }
    }

    fn remove_session_by_session_id(&self, session_id: &str) {
        if let Some(tok) = lock(&self.session_tokens).remove(session_id) {
            tok.cancel();
        }
        let target_id = self
            .session_targets
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(session_id);
        if let Some(tid) = target_id {
            let current_is_this = self
                .sessions
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&tid)
                .is_some_and(|e| e.session_id.0 == session_id);
            if current_is_this {
                self.remove_session_by_target(&tid);
            }
        }
        lock(&self.contexts).remove(session_id);
    }

    fn handle_console_event(&self, ev: &CdpEvent) {
        let session_id = ev.session_id.as_ref().map(|s| s.0.as_str()).unwrap_or("");
        let entry = self
            .target_for_session(session_id)
            .map(|e| (e.target_id, e.url, e.target_type))
            .unwrap_or_else(|| (String::new(), String::new(), String::new()));
        let level_raw = ev
            .params
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("log")
            .to_string();
        let level = match level_raw.as_str() {
            "warning" => "warn",
            other => other,
        };
        let args = ev
            .params
            .get("args")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut text_parts = Vec::new();
        let mut arg_values = Vec::new();
        for a in &args {
            let val = a.get("value").cloned().unwrap_or_else(|| {
                a.get("description").cloned().unwrap_or_else(|| {
                    json!(a.get("type").and_then(Value::as_str).unwrap_or("unknown"))
                })
            });
            let part = match &val {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            text_parts.push(part);
            arg_values.push(val);
        }
        let text = text_parts.join(" ");
        let timestamp = ev
            .params
            .get("timestamp")
            .and_then(Value::as_f64)
            .unwrap_or(0.0);
        let context_id = ev.params.get("executionContextId").and_then(Value::as_i64);
        let dedup_key = format!(
            "{}|{}|{}|{:.3}|{}|{}",
            entry.1,
            entry.2,
            level,
            timestamp,
            context_id.unwrap_or(-1),
            text
        );
        let mut buf = lock(&self.console);
        if buf.key_set.contains(&dedup_key) {
            return;
        }
        let seq = self.next_console_seq.fetch_add(1, Ordering::Relaxed);
        let extension_id = extension_id_from_url(&entry.1);
        let is_sw = entry.2 == "service_worker";
        let stack = compact_stack(ev.params.get("stackTrace"));
        let mut item = json!({
            "seq": seq,
            "type": "console",
            "level": level,
            "rawLevel": level_raw,
            "text": text,
            "args": arg_values,
            "timestampMs": timestamp as u64,
            "timestamp": timestamp,
            "receivedAtMs": now_ms(),
            "targetId": entry.0,
            "targetUrl": entry.1,
            "targetType": entry.2,
            "extensionId": extension_id,
            "isServiceWorker": is_sw,
            "contextId": context_id,
        });
        if let (Some(map), Some(st)) = (item.as_object_mut(), stack) {
            map.insert("stackTrace".to_string(), st);
        }
        buf.push_dedup(dedup_key, item);
    }

    fn handle_exception_event(&self, ev: &CdpEvent) {
        let session_id = ev.session_id.as_ref().map(|s| s.0.as_str()).unwrap_or("");
        let entry = self
            .target_for_session(session_id)
            .map(|e| (e.target_id, e.url, e.target_type))
            .unwrap_or_else(|| (String::new(), String::new(), String::new()));
        let details = ev
            .params
            .get("exceptionDetails")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let exc = details
            .get("exception")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let description = exc
            .get("description")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| exc.get("value").map(|v| v.to_string()))
            .unwrap_or_else(|| {
                details
                    .get("text")
                    .and_then(Value::as_str)
                    .unwrap_or("uncaught exception")
                    .to_string()
            });
        let timestamp = ev
            .params
            .get("timestamp")
            .and_then(Value::as_f64)
            .unwrap_or(0.0);
        let line = details
            .get("lineNumber")
            .and_then(Value::as_i64)
            .unwrap_or(-1);
        let col = details
            .get("columnNumber")
            .and_then(Value::as_i64)
            .unwrap_or(-1);
        let url = details.get("url").and_then(Value::as_str).unwrap_or("");
        let dedup_key = format!("{:.3}|{}:{}|{}|{}", timestamp, line, col, url, description);
        let mut buf = lock(&self.exceptions);
        if buf.key_set.contains(&dedup_key) {
            return;
        }
        let seq = self.next_exc_seq.fetch_add(1, Ordering::Relaxed);
        let mut frames = Vec::new();
        if let Some(call_frames) = details
            .get("stackTrace")
            .and_then(|st| st.get("callFrames"))
            .and_then(Value::as_array)
        {
            for f in call_frames.iter().take(30) {
                let furl = f.get("url").and_then(Value::as_str).unwrap_or("");
                let source_map_url = lock(&self.script_maps).get(furl).cloned();
                frames.push(json!({
                    "functionName": f.get("functionName").and_then(Value::as_str).unwrap_or(""),
                    "url": furl,
                    "lineNumber": f.get("lineNumber").and_then(Value::as_i64),
                    "columnNumber": f.get("columnNumber").and_then(Value::as_i64),
                    "sourceMapUrl": source_map_url,
                }));
            }
        }
        let extension_id = extension_id_from_url(&entry.1).or_else(|| {
            if url.starts_with("chrome-extension://") {
                extension_id_from_url(url)
            } else {
                None
            }
        });
        let mut item = json!({
            "seq": seq,
            "type": "exception",
            "description": description,
            "text": details.get("text").and_then(Value::as_str).unwrap_or(""),
            "url": url,
            "lineNumber": line,
            "columnNumber": col,
            "exceptionId": details.get("exceptionId").and_then(Value::as_i64),
            "timestampMs": timestamp as u64,
            "timestamp": timestamp,
            "receivedAtMs": now_ms(),
            "targetId": entry.0,
            "targetUrl": entry.1,
            "targetType": entry.2,
            "extensionId": extension_id,
            "isServiceWorker": entry.2 == "service_worker",
            "stackFrames": frames,
        });
        if let Some(v) = exc.get("value")
            && let Some(map) = item.as_object_mut()
        {
            map.insert("value".to_string(), v.clone());
        }
        buf.push_dedup(dedup_key, item);
    }

    pub fn console_snapshot(&self) -> Vec<Value> {
        lock(&self.console).snapshot()
    }

    pub fn exception_snapshot(&self) -> Vec<Value> {
        lock(&self.exceptions).snapshot()
    }

    pub fn contexts_for_session(&self, session_id: &str) -> Vec<Value> {
        lock(&self.contexts)
            .get(session_id)
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn context_info(&self, session_id: &str, context_id: i64) -> Option<Value> {
        lock(&self.contexts)
            .get(session_id)
            .and_then(|m| m.get(&context_id).cloned())
    }

    pub fn context_isolated_note(&self) -> &'static str {
        CONTEXT_SNAPSHOT_NOTE
    }

    pub async fn create_target(
        &self,
        url: &str,
        new_window: bool,
        width: Option<u32>,
        height: Option<u32>,
    ) -> anyhow::Result<String> {
        let mut params = json!({"url": url, "newWindow": new_window});
        if let Some(w) = width {
            params["width"] = json!(w);
        }
        if let Some(h) = height {
            params["height"] = json!(h);
        }
        let res = self.root_send("Target.createTarget", params).await?;
        res.get("targetId")
            .and_then(Value::as_str)
            .map(str::to_string)
            .context("Target.createTarget returned no targetId")
    }

    pub async fn close_target(&self, target_id: &str) -> anyhow::Result<()> {
        self.root_send("Target.closeTarget", json!({"targetId": target_id}))
            .await?;
        self.remove_session_by_target(target_id);
        Ok(())
    }

    pub async fn activate_target(&self, target_id: &str) -> anyhow::Result<()> {
        self.root_send("Target.activateTarget", json!({"targetId": target_id}))
            .await?;
        Ok(())
    }

    pub async fn shutdown(&self) {
        self.cancel.cancel();
        {
            let mut tokens = lock(&self.session_tokens);
            for (_, t) in tokens.drain() {
                t.cancel();
            }
        }
        let mut child_guard = self.child.lock().await;
        if let Some(child) = child_guard.as_mut() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        *child_guard = None;
        self.client.disconnect().await;
        for h in lock(&self.tasks).drain(..) {
            h.abort();
        }
        if self.profile_owned
            && let Some(dir) = &self.profile_dir
            && dir.join(".ext-dev-mcp-profile").exists()
        {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

fn compact_stack(stack: Option<&Value>) -> Option<Value> {
    let frames = stack?.get("callFrames")?.as_array()?;
    let compact: Vec<Value> = frames
        .iter()
        .take(10)
        .map(|f| {
            json!({
                "functionName": f.get("functionName").and_then(Value::as_str).unwrap_or(""),
                "url": f.get("url").and_then(Value::as_str).unwrap_or(""),
                "lineNumber": f.get("lineNumber").and_then(Value::as_i64),
                "columnNumber": f.get("columnNumber").and_then(Value::as_i64),
            })
        })
        .collect();
    Some(Value::Array(compact))
}

fn prepare_profile_dir(config: &Config) -> anyhow::Result<(PathBuf, bool)> {
    let marker = ".ext-dev-mcp-profile";
    if let Some(dir) = &config.profile_dir {
        let abs = if dir.is_absolute() {
            dir.clone()
        } else {
            std::env::current_dir()?.join(dir)
        };
        std::fs::create_dir_all(&abs)?;
        let canon = crate::config::canonical_clean(&abs)?;
        let low = canon.to_string_lossy().to_ascii_lowercase();
        if low.ends_with("google\\chrome\\user data")
            || low.ends_with("browseros\\user data")
            || low.ends_with("browseros neo\\user data")
            || low.ends_with("microsoft\\edge\\user data")
        {
            bail!(
                "refusing to use a daily browser profile directory: {}",
                canon.display()
            );
        }
        let non_empty = std::fs::read_dir(&canon)?.next().is_some();
        if non_empty && !canon.join(marker).exists() {
            bail!(
                "profile directory {} is non-empty and not managed by browseros-ext-mcp; refusing to attach to a non-isolated profile",
                canon.display()
            );
        }
        std::fs::write(canon.join(marker), b"isolated dev profile")?;
        Ok((canon, false))
    } else {
        let dir = std::env::temp_dir().join(format!(
            "browseros-ext-mcp-profile-{}-{:08x}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join(marker), b"isolated dev profile")?;
        Ok((dir, true))
    }
}

/// Returns socket address of a free loopback port for ephemeral test HTTP servers.
pub fn free_loopback_addr() -> std::io::Result<SocketAddr> {
    let l = std::net::TcpListener::bind("127.0.0.1:0")?;
    l.local_addr()
}

pub fn profile_dir_of(entry: &CdpManager) -> Option<&Path> {
    entry.profile_dir.as_deref()
}

/// Reads lines from a file without loading arbitrarily large log files into memory.
pub async fn read_file_tail_lines(path: &Path, max_lines: usize) -> Vec<String> {
    let Ok(file) = tokio::fs::File::open(path).await else {
        return Vec::new();
    };
    let mut reader = tokio::io::BufReader::new(file);
    let mut lines = VecDeque::new();
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        if lines.len() == max_lines {
            lines.pop_front();
        }
        lines.push_back(line.trim_end().to_string());
    }
    lines.into_iter().collect()
}
