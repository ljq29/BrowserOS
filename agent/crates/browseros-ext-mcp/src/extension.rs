//! Extension lifecycle operations backed by Chromium's CDP `Extensions` domain.

use std::{
    collections::HashMap,
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use crate::params::{opt_str, opt_u64, req_str};
use serde_json::{Value, json};

use crate::{
    cdp::CdpManager,
    config::Config,
    error::{ToolError, extension_id_from_url},
    project::{ProjectService, validate_dir},
};

pub struct ExtensionService {
    pub config: Config,
    pub cdp: Arc<CdpManager>,
    pub project: Arc<ProjectService>,
    managed: Mutex<HashMap<String, PathBuf>>,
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

impl ExtensionService {
    pub fn new(config: Config, cdp: Arc<CdpManager>, project: Arc<ProjectService>) -> Arc<Self> {
        Arc::new(Self {
            config,
            cdp,
            project,
            managed: Mutex::new(HashMap::new()),
        })
    }

    pub fn is_managed(&self, extension_id: &str) -> bool {
        lock(&self.managed).contains_key(extension_id)
    }

    /// Storage writes and reads are restricted to extensions loaded from an authorized
    /// project root or installed during this server session.
    pub async fn is_extension_authorized(&self, extension_id: &str) -> bool {
        if self.is_managed(extension_id) {
            return true;
        }
        if let Ok(res) = self
            .cdp
            .root_send("Extensions.getExtensions", json!({}))
            .await
            && let Some(arr) = res.get("extensions").and_then(Value::as_array)
        {
            for ext in arr {
                if ext.get("id").and_then(Value::as_str) == Some(extension_id)
                    && let Some(p) = ext.get("path").and_then(Value::as_str)
                    && self
                        .config
                        .authorize_project_path(Path::new(p), false)
                        .is_ok()
                {
                    return true;
                }
            }
        }
        false
    }

    pub async fn install_unpacked(&self, args: &Value) -> Result<Value, ToolError> {
        let path_arg = PathBuf::from(req_str(args, "path")?);
        let path = self
            .config
            .authorize_project_path(&path_arg, true)
            .map_err(|e| ToolError::forbidden(e.to_string()))?;
        let validation = validate_dir(&path, None);
        let mut params = json!({ "path": path.to_string_lossy() });
        if let Some(v) = args.get("enableInIncognito").and_then(Value::as_bool) {
            params["enableInIncognito"] = json!(v);
        }
        let res = self
            .cdp
            .root_send("Extensions.loadUnpacked", params)
            .await
            .map_err(|e| {
                ToolError::from_anyhow("Extensions.loadUnpacked failed", &e, &self.cdp.redactor)
                    .with_details(json!({"path": path, "validation": validation}))
            })?;
        let extension_id = res
            .get("id")
            .or_else(|| res.get("extensionId"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| {
                ToolError::new(
                    "CDP_UNEXPECTED_REPLY",
                    "Extensions.loadUnpacked returned no extension id",
                    502,
                )
            })?;
        lock(&self.managed).insert(extension_id.clone(), path.clone());
        tokio::time::sleep(Duration::from_millis(250)).await;
        let _ = self.cdp.refresh_targets().await;
        let _ = self.cdp.worker_session(&extension_id).await;
        let info = self.extension_summary(&extension_id).await.ok();

        Ok(json!({
            "ok": true,
            "extensionId": extension_id,
            "id": extension_id,
            "path": path,
            "validation": validation,
            "extension": info,
        }))
    }

    pub async fn list(&self, _args: &Value) -> Result<Value, ToolError> {
        let extensions = self.installed_extensions().await.map_err(|e| {
            ToolError::from_anyhow("Extensions.getExtensions failed", &e, &self.cdp.redactor)
        })?;
        let targets = self.cdp.refresh_targets().await.map_err(|e| {
            ToolError::from_anyhow("Target.getTargets failed", &e, &self.cdp.redactor)
        })?;
        let workers = self.cdp.all_worker_states();
        let mut out = Vec::new();
        for ext in extensions {
            let Some(id) = ext.get("id").and_then(Value::as_str) else {
                continue;
            };
            let ext_targets: Vec<Value> = targets
                .iter()
                .filter(|t| {
                    t.get("url")
                        .and_then(Value::as_str)
                        .and_then(extension_id_from_url)
                        .as_deref()
                        == Some(id)
                })
                .map(|t| {
                    json!({
                        "targetId": t.get("targetId"),
                        "type": t.get("type"),
                        "url": t.get("url"),
                        "title": t.get("title"),
                    })
                })
                .collect();
            let worker = workers.iter().find(|w| w.extension_id == id);
            let path_str = ext.get("path").and_then(Value::as_str).unwrap_or("");
            let validation = if !path_str.is_empty() {
                self.config
                    .authorize_project_path(Path::new(path_str), true)
                    .ok()
                    .map(|p| validate_dir(&p, None))
            } else {
                None
            };
            let mut errors = Vec::new();
            if let Some(v) = &validation
                && let Some(arr) = v.get("errors").and_then(Value::as_array)
            {
                for e in arr.iter().filter_map(Value::as_str) {
                    errors.push(e.to_string());
                }
            }
            out.push(json!({
                "id": id,
                "extensionId": id,
                "name": ext.get("name"),
                "version": ext.get("version"),
                "enabled": ext.get("enabled"),
                "path": ext.get("path"),
                "errors": errors,
                "manifestValidation": validation,
                "targets": ext_targets,
                "serviceWorker": worker.as_ref().map(|w| json!({
                    "targetId": w.last_target_id,
                    "running": w.running,
                    "generation": w.generation,
                    "restartCount": w.restart_count,
                })),
                "managedByServer": self.is_managed(id),
            }));
        }
        Ok(json!({
            "ok": true,
            "count": out.len(),
            "extensions": out,
        }))
    }

    pub async fn reload(&self, args: &Value) -> Result<Value, ToolError> {
        let extension_id = req_str(args, "extensionId")?;
        reload_extension_by_id(&self.cdp, &extension_id)
            .await
            .map_err(|e| ToolError::new("RELOAD_FAILED", e, 502))
    }

    pub async fn trigger_action(&self, args: &Value) -> Result<Value, ToolError> {
        let extension_id = req_str(args, "extensionId")?;
        let tab_res = self
            .cdp
            .root_send(
                "Target.getTargets",
                json!({"filter": [{"type": "tab", "exclude": false}]}),
            )
            .await
            .map_err(|e| {
                ToolError::from_anyhow(
                    "Target.getTargets(filter tab) failed",
                    &e,
                    &self.cdp.redactor,
                )
            })?;
        let tab_targets: Vec<Value> = tab_res
            .get("targetInfos")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if tab_targets.is_empty() {
            return Err(ToolError::new(
                "NO_TAB_TARGET",
                "no browser tab target available to trigger extension action on",
                404,
            ));
        }
        let tab_target_id = match opt_str(args, "targetId") {
            Some(tid) => {
                if tab_targets
                    .iter()
                    .any(|t| t.get("targetId").and_then(Value::as_str) == Some(tid.as_str()))
                {
                    tid
                } else {
                    // Allow passing a page targetId that belongs to the same tab URL as a fallback.
                    let page_targets = self.cdp.refresh_targets().await.unwrap_or_default();
                    let page_url = page_targets
                        .iter()
                        .find(|t| t.get("targetId").and_then(Value::as_str) == Some(tid.as_str()))
                        .and_then(|t| t.get("url"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let matched = tab_targets
                        .iter()
                        .find(|t| t.get("url").and_then(Value::as_str) == Some(page_url));
                    match matched
                        .and_then(|t| t.get("targetId"))
                        .and_then(Value::as_str)
                    {
                        Some(t) => t.to_string(),
                        None => {
                            return Err(ToolError::invalid(
                                "targetId is not a tab target; omit targetId or pass a tab target from extension_list_targets (kind='tab')",
                            ));
                        }
                    }
                }
            }
            None => {
                let non_ui_tab = tab_targets.iter().find(|t| {
                    let u = t.get("url").and_then(Value::as_str).unwrap_or("");
                    !u.starts_with("chrome-extension://") && !u.starts_with("chrome://")
                });
                non_ui_tab
                    .or(tab_targets.first())
                    .and_then(|t| t.get("targetId"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string()
            }
        };

        self.cdp
            .root_send(
                "Extensions.triggerAction",
                json!({"id": extension_id, "targetId": tab_target_id}),
            )
            .await
            .map_err(|e| {
                ToolError::from_anyhow("Extensions.triggerAction failed", &e, &self.cdp.redactor)
            })?;
        tokio::time::sleep(Duration::from_millis(800)).await;
        let after = self.cdp.refresh_targets().await.unwrap_or_default();
        let popup_targets: Vec<Value> = after
            .iter()
            .filter(|t| {
                t.get("url")
                    .and_then(Value::as_str)
                    .and_then(extension_id_from_url)
                    .as_deref()
                    == Some(extension_id.as_str())
                    && t.get("type").and_then(Value::as_str) == Some("page")
            })
            .map(|t| {
                json!({
                    "targetId": t.get("targetId"),
                    "url": t.get("url"),
                })
            })
            .collect();
        Ok(json!({
            "ok": true,
            "triggered": true,
            "extensionId": extension_id,
            "targetId": tab_target_id,
            "tabTargetId": tab_target_id,
            "extensionPageTargetsAfterTrigger": popup_targets,
            "popupOpened": popup_targets.iter().any(|t| t.get("url").and_then(Value::as_str).unwrap_or("").contains("popup")),
        }))
    }

    pub async fn uninstall(&self, args: &Value) -> Result<Value, ToolError> {
        let extension_id = req_str(args, "extensionId")?;
        self.cdp
            .root_send("Extensions.uninstall", json!({"id": extension_id}))
            .await
            .map_err(|e| {
                ToolError::from_anyhow("Extensions.uninstall failed", &e, &self.cdp.redactor)
            })?;
        lock(&self.managed).remove(&extension_id);
        let after = self.installed_extensions().await.map_err(|e| {
            ToolError::from_anyhow(
                "Extensions.getExtensions verification failed",
                &e,
                &self.cdp.redactor,
            )
        })?;
        let still_present = after
            .iter()
            .any(|e| e.get("id").and_then(Value::as_str) == Some(extension_id.as_str()));
        if still_present {
            return Err(ToolError::new(
                "UNINSTALL_NOT_CONFIRMED",
                "Extensions.uninstall succeeded but extension is still listed",
                500,
            ));
        }
        Ok(json!({
            "ok": true,
            "uninstalled": true,
            "extensionId": extension_id,
        }))
    }

    pub async fn open_page(&self, args: &Value) -> Result<Value, ToolError> {
        let extension_id = req_str(args, "extensionId")?;
        let page_spec = opt_str(args, "page").unwrap_or_else(|| "popup".to_string());
        let mode = opt_str(args, "mode").unwrap_or_else(|| "tab".to_string());
        if mode != "tab" && mode != "window" {
            return Err(ToolError::invalid("mode must be 'tab' or 'window'"));
        }

        let manifest = self.read_manifest_via_cdp(&extension_id).await?;
        let (rel_path, logical_kind) = resolve_page_spec(&manifest, &page_spec)?;
        let url = format!("chrome-extension://{extension_id}/{rel_path}");
        let width = opt_u64(args, "width").map(|v| v as u32);
        let height = opt_u64(args, "height").map(|v| v as u32);
        let (win_w, win_h) = if mode == "window" {
            (width.or(Some(420)), height.or(Some(600)))
        } else {
            (None, None)
        };
        let target_id = self
            .cdp
            .create_target(&url, mode == "window", win_w, win_h)
            .await
            .map_err(|e| {
                ToolError::from_anyhow("Target.createTarget failed", &e, &self.cdp.redactor)
            })?;
        tokio::time::sleep(Duration::from_millis(400)).await;
        let entry = self.cdp.session_for_target(&target_id).await.ok();
        let mut ui_constraint = None;
        if logical_kind == "side_panel" {
            ui_constraint = Some(
                "Side panel surface is browser-UI controlled: chrome.sidePanel.open() requires a user gesture. Opening side_panel.default_path via Target.createTarget creates a regular extension page (contextType TAB), useful for debugging DOM/JS/storage but not an actual SIDE_PANEL context.",
            );
        }
        Ok(json!({
            "ok": true,
            "extensionId": extension_id,
            "targetId": target_id,
            "url": url,
            "logicalKind": logical_kind,
            "mode": mode,
            "actualCdpTargetType": entry.map(|e| e.target_type),
            "uiConstraint": ui_constraint,
        }))
    }

    async fn read_manifest_via_cdp(&self, extension_id: &str) -> Result<Value, ToolError> {
        let entry = self.cdp.worker_session(extension_id).await.map_err(|e| {
            ToolError::from_anyhow("cannot find extension context", &e, &self.cdp.redactor)
        })?;
        let res = self
            .cdp
            .send_session(
                &entry.session_id,
                "Runtime.evaluate",
                json!({
                    "expression": "chrome.runtime.getManifest()",
                    "returnByValue": true,
                    "awaitPromise": true,
                }),
            )
            .await
            .map_err(|e| {
                ToolError::from_anyhow("chrome.runtime.getManifest failed", &e, &self.cdp.redactor)
            })?;
        res.get("result")
            .and_then(|r| r.get("value"))
            .cloned()
            .ok_or_else(|| {
                ToolError::new(
                    "MANIFEST_UNAVAILABLE",
                    "chrome.runtime.getManifest returned no value",
                    502,
                )
            })
    }

    pub async fn installed_extensions(&self) -> anyhow::Result<Vec<Value>> {
        let res = self
            .cdp
            .root_send("Extensions.getExtensions", json!({}))
            .await?;
        Ok(res
            .get("extensions")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default())
    }

    async fn extension_summary(&self, extension_id: &str) -> anyhow::Result<Value> {
        let all = self.installed_extensions().await?;
        Ok(all
            .into_iter()
            .find(|e| e.get("id").and_then(Value::as_str) == Some(extension_id))
            .unwrap_or_else(|| json!({"id": extension_id})))
    }
}

pub fn resolve_page_spec(manifest: &Value, spec: &str) -> Result<(String, String), ToolError> {
    let clean_spec = spec.trim();
    let (raw_path, logical_kind) = match clean_spec {
        "popup" => (
            manifest
                .get("action")
                .and_then(|a| a.get("default_popup"))
                .and_then(Value::as_str)
                .unwrap_or("popup.html")
                .to_string(),
            "popup".to_string(),
        ),
        "options" => (
            manifest
                .get("options_ui")
                .and_then(|o| o.get("page"))
                .and_then(Value::as_str)
                .or_else(|| manifest.get("options_page").and_then(Value::as_str))
                .unwrap_or("options.html")
                .to_string(),
            "options".to_string(),
        ),
        "side_panel" | "sidePanel" => (
            manifest
                .get("side_panel")
                .and_then(|s| s.get("default_path"))
                .and_then(Value::as_str)
                .unwrap_or("sidepanel.html")
                .to_string(),
            "side_panel".to_string(),
        ),
        "offscreen" => (
            "offscreen.html".to_string(),
            "offscreen_document".to_string(),
        ),
        other => {
            let without_prefix = if let Some(rest) = other.strip_prefix("chrome-extension://") {
                rest.split_once('/')
                    .map(|(_, p)| p.to_string())
                    .ok_or_else(|| {
                        ToolError::invalid("extension URL must include a page path after the host")
                    })?
            } else {
                other.to_string()
            };
            let path_part = without_prefix
                .split(['?', '#'])
                .next()
                .unwrap_or("")
                .to_string();
            let p = Path::new(&path_part);
            if path_part.is_empty()
                || p.is_absolute()
                || p.components()
                    .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
            {
                return Err(ToolError::forbidden(
                    "extension page path must be a relative file path inside the extension (no '..')",
                ));
            }
            let kind = if path_part.contains("sidepanel") {
                "side_panel".to_string()
            } else if path_part.contains("offscreen") {
                "offscreen_document".to_string()
            } else if path_part.contains("options") {
                "options".to_string()
            } else if path_part.contains("popup") {
                "popup".to_string()
            } else {
                "extension_page".to_string()
            };
            (without_prefix, kind)
        }
    };
    let path_only = raw_path.split(['?', '#']).next().unwrap_or("");
    let p = Path::new(path_only);
    if path_only.is_empty()
        || p.is_absolute()
        || p.components()
            .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return Err(ToolError::forbidden(
            "resolved extension page path must be relative and stay inside the extension",
        ));
    }
    Ok((raw_path, logical_kind))
}

pub async fn reload_extension_by_id(
    cdp: &Arc<CdpManager>,
    extension_id: &str,
) -> Result<Value, String> {
    let before_targets = cdp.refresh_targets().await.map_err(|e| e.to_string())?;
    let old_ids: Vec<String> = before_targets
        .iter()
        .filter(|t| {
            t.get("url")
                .and_then(Value::as_str)
                .and_then(extension_id_from_url)
                .as_deref()
                == Some(extension_id)
        })
        .filter_map(|t| {
            t.get("targetId")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .collect();
    let old_sw_target = before_targets
        .iter()
        .find(|t| {
            t.get("type").and_then(Value::as_str) == Some("service_worker")
                && t.get("url")
                    .and_then(Value::as_str)
                    .and_then(extension_id_from_url)
                    .as_deref()
                    == Some(extension_id)
        })
        .and_then(|t| t.get("targetId"))
        .and_then(Value::as_str)
        .map(str::to_string);

    let all_ext = cdp
        .root_send("Extensions.getExtensions", json!({}))
        .await
        .map_err(|e| e.to_string())?;
    let ext_info = all_ext
        .get("extensions")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .find(|e| e.get("id").and_then(Value::as_str) == Some(extension_id))
        })
        .cloned()
        .ok_or_else(|| format!("extension {extension_id} is not installed"))?;

    // Extensions.loadUnpacked on the original unpacked path reloads files AND manifest.json from
    // disk while keeping the path-derived extension ID. `chrome.runtime.reload()` alone may not
    // re-read manifest version/permissions in current Chromium.
    let ext_path = ext_info.get("path").and_then(Value::as_str).unwrap_or("");
    let method;
    if !ext_path.is_empty() {
        method = "Extensions.loadUnpacked(path)";
        let loaded = cdp
            .root_send("Extensions.loadUnpacked", json!({"path": ext_path}))
            .await
            .map_err(|e| e.to_string())?;
        if let Some(new_id) = loaded.get("id").and_then(Value::as_str)
            && new_id != extension_id
        {
            return Err(format!(
                "reloading unpacked path returned different extension id ({new_id} != {extension_id})"
            ));
        }
    } else if let Ok(entry) = cdp.extension_page_session(extension_id).await {
        method = "chrome.runtime.reload()";
        let _ = tokio::time::timeout(
            Duration::from_millis(2500),
            cdp.send_session(
                &entry.session_id,
                "Runtime.evaluate",
                json!({
                    "expression": "chrome.runtime.reload()",
                    "returnByValue": true,
                    "awaitPromise": false,
                }),
            ),
        )
        .await;
    } else {
        return Err(format!(
            "cannot reload extension {extension_id}: no unpacked path and no live context"
        ));
    }

    // Confirm extension remains installed.
    let mut installed = false;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(150)).await;
        if let Ok(res) = cdp.root_send("Extensions.getExtensions", json!({})).await
            && let Some(arr) = res.get("extensions").and_then(Value::as_array)
            && arr
                .iter()
                .any(|e| e.get("id").and_then(Value::as_str) == Some(extension_id))
        {
            installed = true;
            break;
        }
    }
    if !installed {
        return Err(format!(
            "extension {extension_id} disappeared from Extensions.getExtensions after reload"
        ));
    }

    // Best-effort wake of the MV3 worker via ServiceWorker.startWorker on a page session.
    let scope_url = format!("chrome-extension://{extension_id}/");
    let page_for_sw = cdp
        .refresh_targets()
        .await
        .unwrap_or_default()
        .into_iter()
        .find(|t| {
            t.get("type").and_then(Value::as_str) == Some("page")
                && t.get("url").and_then(Value::as_str) == Some("about:blank")
        })
        .or_else(|| {
            cdp.cached_targets()
                .into_iter()
                .find(|t| t.get("type").and_then(Value::as_str) == Some("page"))
        });
    let mut started_via_domain = false;
    if let Some(pt) = page_for_sw
        && let Some(ptid) = pt.get("targetId").and_then(Value::as_str)
        && let Ok(pentry) = cdp.session_for_target(ptid).await
    {
        started_via_domain = tokio::time::timeout(
            Duration::from_secs(3),
            cdp.send_session(
                &pentry.session_id,
                "ServiceWorker.startWorker",
                json!({"scopeURL": scope_url}),
            ),
        )
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false);
    }

    tokio::time::sleep(Duration::from_millis(400)).await;
    let after_targets = cdp.refresh_targets().await.map_err(|e| e.to_string())?;
    let new_ids: Vec<String> = after_targets
        .iter()
        .filter(|t| {
            t.get("url")
                .and_then(Value::as_str)
                .and_then(extension_id_from_url)
                .as_deref()
                == Some(extension_id)
        })
        .filter_map(|t| {
            t.get("targetId")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .collect();
    let new_sw_target = after_targets
        .iter()
        .find(|t| {
            t.get("type").and_then(Value::as_str) == Some("service_worker")
                && t.get("url")
                    .and_then(Value::as_str)
                    .and_then(extension_id_from_url)
                    .as_deref()
                    == Some(extension_id)
        })
        .and_then(|t| t.get("targetId"))
        .and_then(Value::as_str)
        .map(str::to_string);
    if let Some(tid) = &new_sw_target {
        let _ = cdp.session_for_target(tid).await;
    }
    let worker = cdp.worker_state(extension_id);
    Ok(json!({
        "ok": true,
        "extensionId": extension_id,
        "method": method,
        "reloadedAtMs": now_ms(),
        "oldTargetIds": old_ids,
        "newTargetIds": new_ids,
        "oldServiceWorkerTargetId": old_sw_target,
        "newServiceWorkerTargetId": new_sw_target,
        "serviceWorkerStartedByDomain": started_via_domain,
        "serviceWorkerGeneration": worker.as_ref().map(|w| w.generation),
        "serviceWorkerRestartCount": worker.as_ref().map(|w| w.restart_count),
        "note": "MV3 service workers may sleep again when idle; worker sessions are tracked by extensionId + generation.",
    }))
}
