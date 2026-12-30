//! Extension project scaffolding, validation, restricted builds, debounced watch and packaging.

use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    io::Write as _,
    path::{Component, Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};

use crate::params::{opt_str, opt_u64, req_str};
use serde_json::{Map, Value, json};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::Command,
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::Config,
    crx,
    error::{ToolError, extension_id_from_url},
    ziputil,
};

const BUILD_RUNNERS: &[&str] = &["node", "node.exe", "bun", "bun.exe"];
const LOG_TAIL_CAP: usize = 64 * 1024;

#[derive(Clone, Default)]
pub struct BuildSpec {
    pub command: String,
    pub args: Vec<String>,
    pub output_dir: String,
    pub timeout_ms: u64,
}

pub struct WatchRecord {
    pub watch_id: String,
    pub directory: PathBuf,
    pub debounce_ms: u64,
    pub auto_reload: bool,
    pub extension_id: Option<String>,
    pub running: bool,
    pub build_count: u64,
    pub reload_count: u64,
    pub last_build_ok: Option<bool>,
    pub last_build_at_ms: Option<u64>,
    pub last_reload_at_ms: Option<u64>,
    pub last_error: Option<String>,
    pub last_exit_code: Option<i32>,
    pub history: VecDeque<Value>,
}

impl WatchRecord {
    pub fn to_value(&self) -> Value {
        json!({
            "watchId": self.watch_id,
            "directory": self.directory,
            "debounceMs": self.debounce_ms,
            "autoReload": self.auto_reload,
            "extensionId": self.extension_id,
            "running": self.running,
            "buildCount": self.build_count,
            "reloadCount": self.reload_count,
            "lastBuildOk": self.last_build_ok,
            "lastBuildAtMs": self.last_build_at_ms,
            "lastReloadAtMs": self.last_reload_at_ms,
            "lastError": self.last_error,
            "lastExitCode": self.last_exit_code,
            "history": self.history,
        })
    }
}

struct WatchHandle {
    record: Arc<Mutex<WatchRecord>>,
    cancel: CancellationToken,
    task: Mutex<Option<JoinHandle<()>>>,
}

pub struct ProjectService {
    pub config: Config,
    cdp: std::sync::Weak<crate::cdp::CdpManager>,
    watches: Mutex<HashMap<String, Arc<WatchHandle>>>,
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

impl ProjectService {
    pub fn new(config: Config, cdp: std::sync::Weak<crate::cdp::CdpManager>) -> Arc<Self> {
        Arc::new(Self {
            config,
            cdp,
            watches: Mutex::new(HashMap::new()),
        })
    }

    pub fn cdp_ref(&self) -> Option<std::sync::Arc<crate::cdp::CdpManager>> {
        self.cdp.upgrade()
    }

    pub fn scaffold(&self, args: &Value) -> Result<Value, ToolError> {
        let directory_str = req_str(args, "directory")?;
        let dir_arg = PathBuf::from(&directory_str);
        let dir = self
            .config
            .authorize_project_path(&dir_arg, false)
            .map_err(|e| ToolError::forbidden(e.to_string()))?;
        if dir.exists() {
            if !dir.is_dir() {
                return Err(ToolError::new(
                    "NOT_A_DIRECTORY",
                    "scaffold directory path exists and is a file",
                    409,
                ));
            }
            let has_entries = std::fs::read_dir(&dir)
                .map_err(|e| ToolError::new("IO_ERROR", e.to_string(), 500))?
                .next()
                .is_some();
            if has_entries {
                return Err(ToolError::new(
                    "DIRECTORY_NOT_EMPTY",
                    "refusing to overwrite files in a non-empty directory",
                    409,
                ));
            }
        }

        let name = opt_str(args, "name")
            .unwrap_or_else(|| "BrowserOS Extension".to_string())
            .chars()
            .take(80)
            .collect::<String>();
        let name = if name.trim().is_empty() {
            "BrowserOS Extension".to_string()
        } else {
            name
        };

        let manifest = json!({
            "manifest_version": 3,
            "name": name,
            "version": "1.0.0",
            "description": "Minimal MV3 extension scaffolded by browseros-ext-mcp",
            "icons": {
                "16": "icons/icon16.png",
                "48": "icons/icon48.png",
                "128": "icons/icon128.png"
            },
            "background": { "service_worker": "background.js" },
            "action": {
                "default_title": name,
                "default_popup": "popup.html",
                "default_icon": {
                    "16": "icons/icon16.png",
                    "48": "icons/icon48.png",
                    "128": "icons/icon128.png"
                }
            },
            "permissions": ["storage"],
            "content_security_policy": {
                "extension_pages": "script-src 'self'; object-src 'self'"
            }
        });
        let manifest_text = serde_json::to_string_pretty(&manifest)
            .map_err(|e| ToolError::new("SERIALIZE_ERROR", e.to_string(), 500))?;

        let mut files: Vec<(String, Vec<u8>)> = vec![
            ("manifest.json".to_string(), manifest_text.into_bytes()),
            (
                "background.js".to_string(),
                b"console.log('scaffold background worker started');\nchrome.runtime.onMessage.addListener((msg, sender, sendResponse) => { if (msg && msg.type === 'ping') { sendResponse({ pong: true, from: 'service_worker' }); } return false; });\n".to_vec(),
            ),
            (
                "popup.html".to_string(),
                b"<!doctype html><html><head><meta charset=\"utf-8\"><title>Popup</title></head><body><h1>Scaffold Extension</h1><p id=\"status\">ready</p><script src=\"popup.js\"></script></body></html>\n".to_vec(),
            ),
            (
                "popup.js".to_string(),
                b"console.log('scaffold popup loaded');\ndocument.getElementById('status').textContent = 'popup-ready';\n".to_vec(),
            ),
            (
                "extension.dev.json".to_string(),
                serde_json::to_vec_pretty(&json!({
                    "build": {
                        "command": "node",
                        "args": ["scripts/build.mjs"],
                        "outputDir": "dist",
                        "timeoutMs": 60000
                    }
                }))
                .map_err(|e| ToolError::new("SERIALIZE_ERROR", e.to_string(), 500))?,
            ),
            ("scripts/build.mjs".to_string(), scaffold_build_script().as_bytes().to_vec()),
        ];
        for size in [16u32, 48, 128] {
            let rel = format!("icons/icon{size}.png");
            files.push((rel, solid_png(size, size, [66, 133, 244])?));
        }

        // Preflight every destination before writing any file.
        for (rel, _) in &files {
            if dir.join(rel).exists() {
                return Err(ToolError::new(
                    "FILE_EXISTS",
                    format!("refusing to overwrite existing file: {rel}"),
                    409,
                ));
            }
        }
        std::fs::create_dir_all(&dir)
            .map_err(|e| ToolError::new("IO_ERROR", e.to_string(), 500))?;
        let mut created = Vec::new();
        for (rel, content) in &files {
            let full = dir.join(rel);
            if let Some(parent) = full.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| ToolError::new("IO_ERROR", e.to_string(), 500))?;
            }
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&full)
                .map_err(|e| {
                    ToolError::new("IO_ERROR", format!("cannot create {rel}: {e}"), 500)
                })?;
            f.write_all(content)
                .map_err(|e| ToolError::new("IO_ERROR", e.to_string(), 500))?;
            created.push(rel.clone());
        }

        Ok(json!({
            "ok": true,
            "directory": dir,
            "template": "minimal",
            "name": name,
            "filesCreated": created,
            "manifestPath": dir.join("manifest.json"),
            "note": "All files were created with create_new; no existing file was overwritten."
        }))
    }

    pub fn validate(&self, args: &Value) -> Result<Value, ToolError> {
        let dir_arg = PathBuf::from(req_str(args, "directory")?);
        let dir = self
            .config
            .authorize_project_path(&dir_arg, true)
            .map_err(|e| ToolError::forbidden(e.to_string()))?;
        let compare = opt_str(args, "compareDirectory")
            .map(PathBuf::from)
            .map(|p| {
                self.config
                    .authorize_project_path(&p, true)
                    .map_err(|e| ToolError::forbidden(e.to_string()))
            })
            .transpose()?;
        Ok(validate_dir(&dir, compare.as_deref()))
    }

    pub async fn build(&self, args: &Value) -> Result<Value, ToolError> {
        let dir_arg = PathBuf::from(req_str(args, "directory")?);
        let dir = self
            .config
            .authorize_project_path(&dir_arg, true)
            .map_err(|e| ToolError::forbidden(e.to_string()))?;
        let timeout_ms = opt_u64(args, "timeoutMs")
            .unwrap_or(120_000)
            .clamp(1_000, 600_000);
        let report = run_build(&self.config, &dir, timeout_ms).await?;
        if report.get("ok").and_then(Value::as_bool) == Some(false) {
            let code = report
                .get("exitCode")
                .and_then(Value::as_i64)
                .map(|c| format!("exit code {c}"))
                .unwrap_or_else(|| "timeout".to_string());
            return Err(ToolError::new(
                "BUILD_FAILED",
                format!("extension build failed ({code})"),
                422,
            )
            .with_details(report));
        }
        Ok(report)
    }

    pub async fn package(&self, args: &Value) -> Result<Value, ToolError> {
        let dir_arg = PathBuf::from(req_str(args, "directory")?);
        let dir = self
            .config
            .authorize_project_path(&dir_arg, true)
            .map_err(|e| ToolError::forbidden(e.to_string()))?;
        let manifest_path = dir.join("manifest.json");
        let manifest_bytes = std::fs::read(&manifest_path)
            .map_err(|_| ToolError::not_found("manifest.json in package directory"))?;
        let manifest: Value = serde_json::from_slice(&manifest_bytes)
            .map_err(|e| ToolError::invalid(format!("manifest.json is not valid JSON: {e}")))?;
        if manifest.get("manifest_version").and_then(Value::as_i64) != Some(3) {
            return Err(ToolError::invalid(
                "extension_package requires manifest_version 3",
            ));
        }
        let version = manifest
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or("0.0.0");
        let name_slug = manifest
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("extension")
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '-'
                }
            })
            .collect::<String>()
            .trim_matches('-')
            .to_ascii_lowercase();
        let name_slug = if name_slug.is_empty() {
            "extension".to_string()
        } else {
            name_slug
        };

        let zip_path = match opt_str(args, "outputPath") {
            Some(p) => {
                let full = PathBuf::from(p);
                self.config
                    .authorize_artifact_path(&full, false)
                    .map_err(|e| ToolError::forbidden(e.to_string()))?
            }
            None => {
                let dir_out = self.config.artifact_dir.join("packages");
                std::fs::create_dir_all(&dir_out)
                    .map_err(|e| ToolError::new("IO_ERROR", e.to_string(), 500))?;
                dir_out.join(format!("{name_slug}-{version}.zip"))
            }
        };
        let excludes = ["extension.dev.json", "build-extra.json"];
        let (file_count, size_bytes, sha256) =
            ziputil::write_zip_dir(&dir, &zip_path, &excludes)
                .map_err(|e| ToolError::new("ZIP_ERROR", e.to_string(), 500))?;

        let mut result = json!({
            "ok": true,
            "zipPath": zip_path,
            "sizeBytes": size_bytes,
            "fileCount": file_count,
            "sha256": sha256,
            "signed": false,
            "crxPath": null,
            "signingStatus": "unsigned-zip",
        });

        if let Some(signing) = args.get("signing").and_then(Value::as_object) {
            let key_str = signing
                .get("privateKeyPath")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    ToolError::invalid(
                        "signing.privateKeyPath is required when signing is supplied",
                    )
                })?;
            let key_path = self
                .config
                .authorize_project_path(Path::new(key_str), true)
                .map_err(|e| {
                    ToolError::forbidden(format!(
                        "CRX signing key must be inside authorized project directories: {}",
                        e
                    ))
                })?;
            let zip_bytes = std::fs::read(&zip_path)
                .map_err(|e| ToolError::new("IO_ERROR", e.to_string(), 500))?;
            let openssl_str = signing.get("opensslPath").and_then(Value::as_str);
            let crx_res = crx::sign_crx3(
                &self.config,
                &zip_path,
                &zip_bytes,
                &key_path,
                openssl_str.map(Path::new),
            )
            .await
            .map_err(|e| ToolError::new("CRX_SIGN_FAILED", e.to_string(), 500))?;
            if let Some(map) = result.as_object_mut() {
                map.insert("signed".to_string(), json!(true));
                map.insert("crxPath".to_string(), json!(crx_res.crx_path));
                map.insert("crxSizeBytes".to_string(), json!(crx_res.size_bytes));
                map.insert("crxSha256".to_string(), json!(crx_res.sha256));
                map.insert("crxId".to_string(), json!(crx_res.crx_id_hex));
                map.insert(
                    "signingStatus".to_string(),
                    json!("signed-crx3-explicit-key"),
                );
            }
        }

        Ok(result)
    }

    pub async fn watch_start(
        self: &Arc<Self>,
        args: &Value,
        reload_fn: ReloadFn,
    ) -> Result<Value, ToolError> {
        let dir_arg = PathBuf::from(req_str(args, "directory")?);
        let dir = self
            .config
            .authorize_project_path(&dir_arg, true)
            .map_err(|e| ToolError::forbidden(e.to_string()))?;
        let debounce_ms = opt_u64(args, "debounceMs").unwrap_or(300).clamp(50, 10_000);
        let auto_reload = args
            .get("autoReload")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let mut extension_id = opt_str(args, "extensionId");
        if extension_id.is_none()
            && let Some(cdp) = self.cdp.upgrade()
            && let Ok(extensions) = load_installed_extensions(&cdp).await
        {
            let out = load_out_dir_name(&dir);
            extension_id = find_extension_by_path(&extensions, &dir, out.as_deref());
        }
        let watch_id = uuid::Uuid::new_v4().to_string();
        let cancel = CancellationToken::new();
        let record = Arc::new(Mutex::new(WatchRecord {
            watch_id: watch_id.clone(),
            directory: dir.clone(),
            debounce_ms,
            auto_reload,
            extension_id: extension_id.clone(),
            running: true,
            build_count: 0,
            reload_count: 0,
            last_build_ok: None,
            last_build_at_ms: None,
            last_reload_at_ms: None,
            last_error: None,
            last_exit_code: None,
            history: VecDeque::new(),
        }));

        let weak_service = Arc::downgrade(self);
        let weak_record = Arc::downgrade(&record);
        let child_cancel = cancel.clone();
        let config = self.config.clone();
        let task = tokio::spawn(async move {
            let mut previous = snapshot_tree(&dir, &load_out_dir_name(&dir)).unwrap_or_default();
            let mut dirty = false;
            let mut last_change = std::time::Instant::now();
            let mut poll = tokio::time::interval(Duration::from_millis(150));
            poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = child_cancel.cancelled() => break,
                    _ = poll.tick() => {
                        let current = match snapshot_tree(&dir, &load_out_dir_name(&dir)) {
                            Ok(s) => s,
                            Err(_) => continue,
                        };
                        if current != previous {
                            previous = current;
                            dirty = true;
                            last_change = std::time::Instant::now();
                        }
                        if dirty && last_change.elapsed() >= Duration::from_millis(debounce_ms) {
                            dirty = false;
                            let Some(rec_arc) = weak_record.upgrade() else { break; };
                            let build_res = run_build(&config, &dir, 120_000).await;
                            let (ok, exit_code, err_msg) = match &build_res {
                                Ok(rep) => {
                                    let ok = rep.get("ok").and_then(Value::as_bool).unwrap_or(false);
                                    let ec = rep.get("exitCode").and_then(Value::as_i64).map(|v| v as i32);
                                    let msg = if ok {
                                        None
                                    } else {
                                        Some(rep.get("stderr").and_then(Value::as_str).unwrap_or("build failed").to_string())
                                    };
                                    (ok, ec, msg)
                                }
                                Err(e) => (false, None, Some(e.message.clone())),
                            };
                            let mut did_reload = false;
                            let mut reload_err: Option<String> = None;
                            if ok && auto_reload {
                                let mut ext_id_opt = lock(&rec_arc).extension_id.clone();
                                if ext_id_opt.is_none()
                                    && let Some(svc) = weak_service.upgrade()
                                        && let Some(cdp) = svc.cdp.upgrade()
                                            && let Ok(extensions) = load_installed_extensions(&cdp).await {
                                                let out = load_out_dir_name(&dir);
                                                let resolved = find_extension_by_path(
                                                    &extensions,
                                                    &dir,
                                                    out.as_deref(),
                                                );
                                                if let Some(found) = resolved {
                                                    lock(&rec_arc).extension_id = Some(found.clone());
                                                    ext_id_opt = Some(found);
                                                }
                                            }
                                if let Some(ext_id) = ext_id_opt {
                                    match reload_fn(ext_id).await {
                                        Ok(_) => did_reload = true,
                                        Err(msg) => reload_err = Some(msg),
                                    }
                                } else {
                                    reload_err = Some("no installed extension matched the watched directory for reload".to_string());
                                }
                            }
                            let mut rec = lock(&rec_arc);
                            rec.build_count += 1;
                            rec.last_build_ok = Some(ok);
                            rec.last_build_at_ms = Some(now_ms());
                            rec.last_exit_code = exit_code;
                            rec.last_error = err_msg.clone().or_else(|| reload_err.clone());
                            if did_reload {
                                rec.reload_count += 1;
                                rec.last_reload_at_ms = Some(now_ms());
                            }
                            let last_error_snapshot = rec.last_error.clone();
                            rec.history.push_back(json!({
                                "atMs": now_ms(),
                                "buildOk": ok,
                                "reloaded": did_reload,
                                "exitCode": exit_code,
                                "error": last_error_snapshot,
                                "reloadError": reload_err,
                            }));
                            while rec.history.len() > 20 {
                                rec.history.pop_front();
                            }
                        }
                    }
                }
            }
            if let Some(rec_arc) = weak_record.upgrade() {
                lock(&rec_arc).running = false;
            }
        });

        let handle = Arc::new(WatchHandle {
            record: record.clone(),
            cancel,
            task: Mutex::new(Some(task)),
        });
        lock(&self.watches).insert(watch_id.clone(), handle);
        let snapshot = lock(&record).to_value();
        Ok(json!({ "ok": true, "watchId": watch_id, "watch": snapshot }))
    }

    pub fn watch_stop(&self, args: &Value) -> Result<Value, ToolError> {
        let watch_id = req_str(args, "watchId")?;
        let handle = lock(&self.watches)
            .get(&watch_id)
            .cloned()
            .ok_or_else(|| ToolError::not_found("watch"))?;
        handle.cancel.cancel();
        if let Some(task) = lock(&handle.task).take() {
            // Abort after cancel so watch_stop never blocks on an in-flight build process.
            task.abort();
        }
        let snapshot = {
            let mut rec = lock(&handle.record);
            rec.running = false;
            rec.to_value()
        };
        Ok(json!({ "ok": true, "stopped": true, "watch": snapshot }))
    }

    pub fn watch_list(&self) -> Result<Value, ToolError> {
        let handles: Vec<_> = lock(&self.watches).values().cloned().collect();
        let list: Vec<Value> = handles.iter().map(|h| lock(&h.record).to_value()).collect();
        Ok(json!({ "ok": true, "count": list.len(), "watches": list }))
    }

    pub async fn shutdown(&self) {
        let handles: Vec<_> = lock(&self.watches).values().cloned().collect();
        for h in handles {
            h.cancel.cancel();
            if let Some(t) = lock(&h.task).take() {
                t.abort();
            }
            lock(&h.record).running = false;
        }
    }
}

pub type ReloadFn = Arc<
    dyn Fn(String) -> futures_util::future::BoxFuture<'static, Result<Value, String>> + Send + Sync,
>;

async fn load_installed_extensions(cdp: &crate::cdp::CdpManager) -> anyhow::Result<Vec<Value>> {
    let res = cdp.root_send("Extensions.getExtensions", json!({})).await?;
    Ok(res
        .get("extensions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default())
}

fn snapshot_tree(
    dir: &Path,
    out_dir: &Option<String>,
) -> anyhow::Result<HashMap<String, (u128, u64)>> {
    let mut map = HashMap::new();
    let files = ziputil::collect_files(dir, 20_000)?;
    for rel in files {
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if let Some(out) = out_dir
            && (rel_str == *out || rel_str.starts_with(&format!("{out}/")))
        {
            continue;
        }
        let full = dir.join(&rel);
        let meta = std::fs::metadata(&full)?;
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        map.insert(rel_str, (mtime, meta.len()));
    }
    Ok(map)
}

fn find_extension_by_path(
    extensions: &[Value],
    dir: &Path,
    out_dir: Option<&str>,
) -> Option<String> {
    let target_dir = out_dir
        .map(|o| dir.join(o))
        .unwrap_or_else(|| dir.to_path_buf());
    for ext in extensions {
        if let Some(p) = ext.get("path").and_then(Value::as_str) {
            let canon = crate::config::canonical_clean(Path::new(p)).ok();
            if let Some(c) = canon
                && (c == target_dir || c == dir)
            {
                return ext.get("id").and_then(Value::as_str).map(str::to_string);
            }
        }
    }
    None
}

pub fn load_out_dir_name(dir: &Path) -> Option<String> {
    load_build_spec(dir)
        .ok()
        .flatten()
        .map(|s| s.output_dir)
        .or(Some("dist".to_string()))
}

pub fn load_build_spec(dir: &Path) -> anyhow::Result<Option<BuildSpec>> {
    let path = dir.join("extension.dev.json");
    if !path.exists() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(&path)?;
    let value: Value = serde_json::from_str(&text)?;
    let build = value.get("build").cloned().unwrap_or(Value::Null);
    if build.is_null() {
        return Ok(None);
    }
    let command = build
        .get("command")
        .and_then(Value::as_str)
        .unwrap_or("node")
        .to_string();
    let args: Vec<String> = build
        .get("args")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_else(|| vec!["scripts/build.mjs".to_string()]);
    let output_dir = build
        .get("outputDir")
        .and_then(Value::as_str)
        .unwrap_or("dist")
        .to_string();
    let timeout_ms = build
        .get("timeoutMs")
        .and_then(Value::as_u64)
        .unwrap_or(120_000)
        .clamp(1_000, 600_000);
    Ok(Some(BuildSpec {
        command,
        args,
        output_dir,
        timeout_ms,
    }))
}

fn validate_runner(command: &str) -> Result<String, ToolError> {
    let p = Path::new(command);
    let file_name = p
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !BUILD_RUNNERS.contains(&file_name.as_str()) {
        return Err(ToolError::forbidden(format!(
            "build runner '{command}' is not in allowlist (node, bun); shell commands and .cmd/.bat wrappers are not executed"
        )));
    }
    Ok(file_name)
}

fn safe_relative_dir(project: &Path, rel: &str) -> Result<PathBuf, ToolError> {
    let p = Path::new(rel);
    if p.is_absolute()
        || p.components()
            .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return Err(ToolError::forbidden(format!(
            "build outputDir must be a relative directory inside the project: {rel}"
        )));
    }
    Ok(project.join(p))
}

fn build_report_base(mode: &str, dir: &Path) -> Value {
    json!({
        "ok": false,
        "buildMode": mode,
        "directory": dir,
        "startedAtMs": now_ms(),
    })
}

pub async fn run_build(config: &Config, dir: &Path, timeout_ms: u64) -> Result<Value, ToolError> {
    if !dir.is_dir() {
        return Err(ToolError::invalid("build directory does not exist"));
    }
    let spec = load_build_spec(dir)
        .map_err(|e| ToolError::invalid(format!("cannot parse extension.dev.json: {e}")))?;

    let Some(spec) = spec else {
        let mut report = build_report_base("source-direct", dir);
        let validation = validate_dir(dir, None);
        let perm_changes = json!({
            "mode": "source-direct",
            "addedPermissions": [],
            "removedPermissions": [],
            "changed": false,
        });
        let artifacts = list_artifacts(dir, None).unwrap_or_default();
        if let Some(m) = report.as_object_mut() {
            m.insert(
                "ok".to_string(),
                json!(
                    validation
                        .get("ok")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                ),
            );
            m.insert("outputDir".to_string(), json!(dir));
            m.insert("exitCode".to_string(), json!(0));
            m.insert("timedOut".to_string(), json!(false));
            m.insert("durationMs".to_string(), json!(0));
            m.insert("stdout".to_string(), json!(""));
            m.insert("stderr".to_string(), json!(""));
            m.insert("validation".to_string(), validation);
            m.insert("permissionChanges".to_string(), perm_changes);
            m.insert("artifacts".to_string(), json!(artifacts));
            m.insert("note".to_string(), json!("No extension.dev.json build block configured; project source directory is the unpacked extension."));
        }
        return Ok(report);
    };

    let runner = validate_runner(&spec.command)?;
    let output_dir = safe_relative_dir(dir, &spec.output_dir)?;
    let before_out_manifest = read_manifest_value(&output_dir.join("manifest.json"));
    let source_manifest = read_manifest_value(&dir.join("manifest.json"));

    if spec.args.is_empty() {
        return Err(ToolError::invalid("build args must include a script file"));
    }
    let mut script_seen = false;
    for arg in &spec.args {
        if matches!(arg.as_str(), "-e" | "--eval" | "-p" | "--print") {
            return Err(ToolError::forbidden(
                "inline eval flags (-e/--eval/-p/--print) are not allowed in build configuration; configure a script file in the project",
            ));
        }
        if arg.contains('\0') || arg.contains("&&") || arg.contains("||") || arg.contains(';') {
            return Err(ToolError::forbidden(
                "shell operators or NUL bytes are not allowed in build arguments",
            ));
        }
        if !arg.starts_with('-') && is_script_name(arg) {
            script_seen = true;
            let script_path = dir.join(arg);
            let canon = crate::config::canonical_clean(&script_path).map_err(|e| {
                ToolError::invalid(format!("build script file does not exist ({arg}): {e}"))
            })?;
            if !canon.starts_with(dir) || !canon.is_file() {
                return Err(ToolError::forbidden(
                    "build script must be a file inside the project directory",
                ));
            }
        }
    }
    if !script_seen {
        return Err(ToolError::invalid(
            "build args must reference a project script file (.js/.mjs/.cjs/.ts)",
        ));
    }

    let effective_timeout = spec.timeout_ms.min(timeout_ms).max(1_000);
    let mut cmd = Command::new(&runner);
    cmd.args(&spec.args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let start = std::time::Instant::now();
    let mut child = cmd.spawn().map_err(|e| {
        ToolError::new(
            "BUILD_SPAWN_FAILED",
            format!("cannot spawn {runner}: {e}"),
            500,
        )
    })?;

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out_handle = tokio::spawn(async move {
        match stdout {
            Some(r) => read_tail(r, LOG_TAIL_CAP).await,
            None => String::new(),
        }
    });
    let err_handle = tokio::spawn(async move {
        match stderr {
            Some(r) => read_tail(r, LOG_TAIL_CAP).await,
            None => String::new(),
        }
    });

    let (timed_out, exit_code) =
        match tokio::time::timeout(Duration::from_millis(effective_timeout), child.wait()).await {
            Ok(Ok(status)) => (false, status.code()),
            Ok(Err(e)) => {
                let _ = child.kill().await;
                return Err(ToolError::new(
                    "BUILD_WAIT_FAILED",
                    format!("error waiting for build process: {e}"),
                    500,
                ));
            }
            Err(_) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                (true, None)
            }
        };
    let out_text = out_handle.await.unwrap_or_default();
    let err_text = err_handle.await.unwrap_or_default();
    let duration_ms = start.elapsed().as_millis() as u64;
    let ok = !timed_out && exit_code == Some(0);

    let out_validation = if output_dir.join("manifest.json").exists() {
        validate_dir(&output_dir, Some(dir))
    } else {
        validate_dir(dir, None)
    };

    let after_out_manifest = read_manifest_value(&output_dir.join("manifest.json"));
    let output_diff = permission_diff_values(
        before_out_manifest.as_ref(),
        after_out_manifest.as_ref(),
        "beforeBuildOutput vs afterBuildOutput",
    );
    let source_diff = permission_diff_values(
        source_manifest.as_ref(),
        after_out_manifest.as_ref().or(source_manifest.as_ref()),
        "source manifest vs build output manifest",
    );

    let mut report = build_report_base("script", dir);
    if let Some(m) = report.as_object_mut() {
        m.insert("ok".to_string(), json!(ok));
        m.insert("command".to_string(), json!([runner, spec.args.join(" ")]));
        m.insert("outputDir".to_string(), json!(output_dir));
        m.insert("exitCode".to_string(), json!(exit_code));
        m.insert("timedOut".to_string(), json!(timed_out));
        m.insert("durationMs".to_string(), json!(duration_ms));
        m.insert(
            "stdout".to_string(),
            json!(config_redact_out(config, &out_text)),
        );
        m.insert(
            "stderr".to_string(),
            json!(config_redact_out(config, &err_text)),
        );
        m.insert("validation".to_string(), out_validation);
        m.insert(
            "permissionChanges".to_string(),
            json!({
                "buildOutputBeforeVsAfter": output_diff,
                "sourceVsBuildOutput": source_diff,
            }),
        );
        if ok {
            let artifacts_root = if output_dir.join("manifest.json").exists() {
                &output_dir
            } else {
                dir
            };
            m.insert(
                "artifacts".to_string(),
                json!(list_artifacts(artifacts_root, None).unwrap_or_default()),
            );
        }
    }
    Ok(report)
}

fn config_redact_out(config: &Config, text: &str) -> String {
    // Never echo the configured MCP token if a build script accidentally prints env vars.
    if config.token.len() >= 8 {
        text.replace(&config.token, "[REDACTED]")
    } else {
        text.to_string()
    }
}

async fn read_tail<R: AsyncRead + Unpin>(mut reader: R, cap: usize) -> String {
    let mut buf = Vec::with_capacity(cap.min(8192));
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > cap * 2 {
                    let drop_n = buf.len() - cap;
                    buf.drain(..drop_n);
                }
            }
        }
    }
    if buf.len() > cap {
        let start = buf.len() - cap;
        buf.drain(..start);
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn is_script_name(s: &str) -> bool {
    s.ends_with(".js") || s.ends_with(".mjs") || s.ends_with(".cjs") || s.ends_with(".ts")
}

fn list_artifacts(root: &Path, exclude_out: Option<&Path>) -> anyhow::Result<Vec<Value>> {
    let files = ziputil::collect_files(root, 10_000)?;
    let mut out = Vec::new();
    for rel in files {
        if let Some(ex) = exclude_out
            && rel.starts_with(ex.strip_prefix(root).unwrap_or(&rel))
            && rel.components().count() > 0
            && let Some(first) = rel.components().next()
            && first.as_os_str() == ex.file_name().unwrap_or_default()
            && ex.parent() == Some(root)
        {
            continue;
        }
        let name = rel.to_string_lossy().replace('\\', "/");
        if name == "extension.dev.json"
            || name.starts_with("dist/") && root.join("manifest.json").exists()
        {
            continue;
        }
        let full = root.join(&rel);
        let size = std::fs::metadata(&full)?.len();
        let sha = ziputil::sha256_file(&full)?;
        out.push(json!({
            "path": full,
            "relativePath": name,
            "sizeBytes": size,
            "sha256": sha,
        }));
    }
    Ok(out)
}

pub fn read_manifest_value(path: &Path) -> Option<Value> {
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
}

fn string_set(value: Option<&Value>) -> BTreeSet<String> {
    value
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn content_script_matches(manifest: Option<&Value>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if let Some(arr) = manifest
        .and_then(|m| m.get("content_scripts"))
        .and_then(Value::as_array)
    {
        for cs in arr {
            for m in string_set(cs.get("matches")) {
                out.insert(m);
            }
        }
    }
    out
}

fn permission_diff_values(before: Option<&Value>, after: Option<&Value>, mode: &str) -> Value {
    let bp = string_set(before.and_then(|m| m.get("permissions")));
    let ap = string_set(after.and_then(|m| m.get("permissions")));
    let bh = string_set(before.and_then(|m| m.get("host_permissions")));
    let ah = string_set(after.and_then(|m| m.get("host_permissions")));
    let bm = content_script_matches(before);
    let am = content_script_matches(after);
    let set_diff = |a: &BTreeSet<String>, b: &BTreeSet<String>| -> Vec<String> {
        a.difference(b).cloned().collect()
    };
    json!({
        "mode": mode,
        "beforePermissions": bp.iter().cloned().collect::<Vec<_>>(),
        "afterPermissions": ap.iter().cloned().collect::<Vec<_>>(),
        "addedPermissions": set_diff(&ap, &bp),
        "removedPermissions": set_diff(&bp, &ap),
        "addedHostPermissions": set_diff(&ah, &bh),
        "removedHostPermissions": set_diff(&bh, &ah),
        "addedContentScriptMatches": set_diff(&am, &bm),
        "removedContentScriptMatches": set_diff(&bm, &am),
        "changed": bp != ap || bh != ah || bm != am,
    })
}

pub fn validate_dir(dir: &Path, compare_dir: Option<&Path>) -> Value {
    let mut errors: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let manifest_path = dir.join("manifest.json");
    if !manifest_path.exists() {
        return json!({
            "ok": false,
            "directory": dir,
            "manifestPath": manifest_path,
            "errors": ["manifest.json not found"],
            "warnings": [],
        });
    }
    let raw = match std::fs::read_to_string(&manifest_path) {
        Ok(s) => s,
        Err(e) => {
            return json!({
                "ok": false,
                "directory": dir,
                "errors": [format!("cannot read manifest.json: {e}")],
                "warnings": [],
            });
        }
    };
    let manifest: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            return json!({
                "ok": false,
                "directory": dir,
                "errors": [format!("manifest.json JSON parse error: {e}")],
                "warnings": [],
            });
        }
    };

    match manifest.get("manifest_version").and_then(Value::as_i64) {
        Some(3) => {}
        Some(other) => errors.push(format!(
            "manifest_version must be 3 for MV3 extensions (found {other})"
        )),
        None => errors.push("manifest_version is required and must be 3".to_string()),
    }

    if manifest
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .is_empty()
    {
        errors.push("manifest name is missing or empty".to_string());
    }
    let version = manifest
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !valid_chrome_version(version) {
        errors.push(format!(
            "version '{version}' is not a valid Chrome version (1-4 dot-separated integers 0..65535)"
        ));
    }

    if let Some(bg) = manifest.get("background") {
        if bg.get("service_worker").and_then(Value::as_str).is_some() {
            if let Some(sw) = bg.get("service_worker").and_then(Value::as_str)
                && !dir.join(sw).is_file()
            {
                errors.push(format!("background.service_worker file not found: {sw}"));
            }
        } else {
            errors.push("MV3 background block must declare a string service_worker".to_string());
        }
        if bg.get("scripts").is_some() || bg.get("page").is_some() {
            errors
                .push("MV2 background.scripts/background.page are not allowed in MV3".to_string());
        }
    } else {
        warnings.push("manifest has no background block".to_string());
    }

    if let Some(action) = manifest.get("action")
        && let Some(popup) = action.get("default_popup").and_then(Value::as_str)
        && !dir.join(popup).is_file()
    {
        errors.push(format!("action.default_popup file not found: {popup}"));
    }
    if let Some(options_page) = manifest.get("options_page").and_then(Value::as_str)
        && !dir.join(options_page).is_file()
    {
        errors.push(format!("options_page file not found: {options_page}"));
    }
    if let Some(oui) = manifest.get("options_ui").and_then(Value::as_object) {
        if let Some(page) = oui.get("page").and_then(Value::as_str) {
            if !dir.join(page).is_file() {
                errors.push(format!("options_ui.page file not found: {page}"));
            }
        } else {
            errors.push("options_ui.page is required when options_ui is set".to_string());
        }
    }
    if let Some(sp) = manifest.get("side_panel").and_then(Value::as_object)
        && let Some(path) = sp.get("default_path").and_then(Value::as_str)
        && !dir.join(path).is_file()
    {
        errors.push(format!("side_panel.default_path file not found: {path}"));
    }
    if let Some(cs) = manifest.get("content_scripts").and_then(Value::as_array) {
        for (i, entry) in cs.iter().enumerate() {
            let matches = string_set(entry.get("matches"));
            if matches.is_empty() {
                errors.push(format!("content_scripts[{i}] has no matches"));
            }
            if let Some(js) = entry.get("js").and_then(Value::as_array) {
                for j in js.iter().filter_map(Value::as_str) {
                    if !dir.join(j).is_file() {
                        errors.push(format!("content_scripts[{i}].js file not found: {j}"));
                    }
                }
            }
            if entry.get("all_frames").and_then(Value::as_bool) == Some(true) {
                warnings.push(format!(
                    "content_scripts[{i}] uses all_frames=true (verify it is required)"
                ));
            }
        }
    }

    let permissions = string_set(manifest.get("permissions"));
    let host_permissions = string_set(manifest.get("host_permissions"));
    for p in &permissions {
        if p.starts_with("http://") || p.starts_with("https://") || p == "<all_urls>" {
            warnings.push(format!(
                "'{p}' belongs in host_permissions rather than permissions in MV3"
            ));
        }
    }
    for h in &host_permissions {
        if h == "<all_urls>" || h.contains("*://*/*") {
            warnings.push(format!(
                "broad host permission '{h}' requested; narrow it to required origins"
            ));
        } else if h.starts_with("http://") {
            let host = h
                .trim_start_matches("http://")
                .split('/')
                .next()
                .unwrap_or("");
            if !host.starts_with("127.0.0.1") && !host.starts_with("localhost") {
                warnings.push(format!("insecure non-localhost http host permission: {h}"));
            }
        }
    }

    if let Some(csp) = manifest.get("content_security_policy") {
        let policies: Vec<String> = match csp {
            Value::String(s) => vec![s.clone()],
            Value::Object(map) => {
                for k in map.keys() {
                    if k != "extension_pages" && k != "sandbox" {
                        warnings.push(format!("unusual CSP policy key in MV3: {k}"));
                    }
                }
                map.values()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            }
            _ => vec![],
        };
        for policy in policies {
            let low = policy.to_ascii_lowercase();
            if low.contains("unsafe-eval") {
                errors
                    .push("MV3 CSP must not include 'unsafe-eval' in extension_pages".to_string());
            }
            for token in low.split_whitespace() {
                if (token.starts_with("http://") || token.starts_with("https://"))
                    && !token.contains("127.0.0.1")
                    && !token.contains("localhost")
                {
                    errors.push(format!(
                        "MV3 extension_pages CSP must not load remote scripts from {token}"
                    ));
                }
            }
        }
    }

    let mut icons_checked = Vec::new();
    let mut icon_paths = Vec::new();
    if let Some(icons) = manifest.get("icons").and_then(Value::as_object) {
        for (_, v) in icons {
            if let Some(s) = v.as_str() {
                icon_paths.push(s.to_string());
            }
        }
    }
    if let Some(default_icon) = manifest.get("action").and_then(|a| a.get("default_icon")) {
        match default_icon {
            Value::String(s) => icon_paths.push(s.clone()),
            Value::Object(map) => {
                for v in map.values() {
                    if let Some(s) = v.as_str() {
                        icon_paths.push(s.to_string());
                    }
                }
            }
            _ => {}
        }
    }
    if icon_paths.is_empty() {
        warnings.push("no icons declared in manifest".to_string());
    }
    for ip in &icon_paths {
        let p = dir.join(ip);
        let ok = std::fs::read(&p)
            .map(|b| {
                b.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]) && b.len() > 24
            })
            .unwrap_or(false);
        icons_checked.push(json!({"path": ip, "validPng": ok}));
        if !ok {
            errors.push(format!("icon missing or not a valid PNG file: {ip}"));
        }
    }

    let compare_manifest = compare_dir
        .map(|c| c.join("manifest.json"))
        .filter(|p| p.exists())
        .and_then(|p| read_manifest_value(&p));
    let permission_changes = if compare_manifest.is_some() {
        permission_diff_values(
            compare_manifest.as_ref(),
            Some(&manifest),
            "compareDirectory baseline vs directory candidate",
        )
    } else {
        permission_diff_values(
            Some(&manifest),
            Some(&manifest),
            "self (no compareDirectory supplied)",
        )
    };

    json!({
        "ok": errors.is_empty(),
        "directory": dir,
        "manifestPath": manifest_path,
        "name": manifest.get("name").cloned().unwrap_or(Value::Null),
        "version": manifest.get("version").cloned().unwrap_or(Value::Null),
        "permissions": permissions.iter().cloned().collect::<Vec<_>>(),
        "hostPermissions": host_permissions.iter().cloned().collect::<Vec<_>>(),
        "errors": errors,
        "warnings": warnings,
        "iconsChecked": icons_checked,
        "permissionChanges": permission_changes,
    })
}

fn valid_chrome_version(v: &str) -> bool {
    if v.is_empty() {
        return false;
    }
    let parts: Vec<&str> = v.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return false;
    }
    parts.iter().all(|p| {
        !p.is_empty()
            && p.chars().all(|c| c.is_ascii_digit())
            && p.parse::<u32>().ok().is_some_and(|n| n <= 65535)
    })
}

fn solid_png(width: u32, height: u32, rgb: [u8; 3]) -> Result<Vec<u8>, ToolError> {
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, width, height);
        encoder.set_color(png::ColorType::Rgb);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder
            .write_header()
            .map_err(|e| ToolError::new("PNG_ERROR", e.to_string(), 500))?;
        let mut data = Vec::with_capacity(width as usize * height as usize * 3);
        for _ in 0..(width * height) {
            data.extend_from_slice(&rgb);
        }
        writer
            .write_image_data(&data)
            .map_err(|e| ToolError::new("PNG_ERROR", e.to_string(), 500))?;
    }
    Ok(out)
}

fn scaffold_build_script() -> String {
    r#"import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';

const root = process.cwd();
const out = path.join(root, 'dist');
const staging = path.join(root, `.staging-${process.pid}`);
fs.rmSync(staging, { recursive: true, force: true });
fs.mkdirSync(staging, { recursive: true });

function copyFiltered(src, dst) {
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    if (['dist', '.git', 'node_modules', 'scripts', 'extension.dev.json', 'build-extra.json'].includes(entry.name) || entry.name.startsWith('.staging')) continue;
    const s = path.join(src, entry.name);
    const d = path.join(dst, entry.name);
    if (entry.isDirectory()) { fs.mkdirSync(d, { recursive: true }); copyFiltered(s, d); }
    else if (entry.isFile()) {
      if (s.endsWith('.js') || s.endsWith('.mjs')) new vm.Script(fs.readFileSync(s, 'utf8'), { filename: s });
      fs.mkdirSync(path.dirname(d), { recursive: true });
      fs.copyFileSync(s, d);
    }
  }
}
copyFiltered(root, staging);
const manifestPath = path.join(staging, 'manifest.json');
const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
const extraPath = path.join(root, 'build-extra.json');
if (fs.existsSync(extraPath)) {
  const extra = JSON.parse(fs.readFileSync(extraPath, 'utf8'));
  if (Array.isArray(extra.permissions)) manifest.permissions = [...new Set([...(manifest.permissions || []), ...extra.permissions])];
  if (Array.isArray(extra.host_permissions)) manifest.host_permissions = [...new Set([...(manifest.host_permissions || []), ...extra.host_permissions])];
}
fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
fs.mkdirSync(out, { recursive: true });
for (const entry of fs.readdirSync(staging)) {
  fs.cpSync(path.join(staging, entry), path.join(out, entry), { recursive: true });
}
fs.rmSync(staging, { recursive: true, force: true });
console.log('build ok -> dist');
"#.to_string()
}

pub fn map_to_value(map: Map<String, Value>) -> Value {
    Value::Object(map)
}

pub fn extension_id_of_url(url: &str) -> Option<String> {
    extension_id_from_url(url)
}
