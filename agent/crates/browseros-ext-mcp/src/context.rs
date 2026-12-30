//! Target/context discovery, script evaluation, console/exception logs, messages and storage.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::{Duration, Instant},
};

use crate::params::{opt_i64, opt_str, opt_u64, req_str};
use serde_json::{Value, json};

use crate::{
    cdp::CdpManager,
    config::Config,
    error::{ToolError, extension_id_from_url},
    extension::ExtensionService,
};

struct ChosenSender {
    entry: crate::cdp::SessionEntry,
    helper: bool,
}

pub struct ContextService {
    pub config: Config,
    pub cdp: Arc<CdpManager>,
    pub extensions: Arc<ExtensionService>,
}

impl ContextService {
    pub fn new(
        config: Config,
        cdp: Arc<CdpManager>,
        extensions: Arc<ExtensionService>,
    ) -> Arc<Self> {
        Arc::new(Self {
            config,
            cdp,
            extensions,
        })
    }

    pub async fn list_targets(&self, args: &Value) -> Result<Value, ToolError> {
        let include_contexts = args
            .get("includeContexts")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let only_extension = opt_str(args, "extensionId");
        let infos = self.cdp.refresh_targets().await.map_err(|e| {
            ToolError::from_anyhow("Target.getTargets failed", &e, &self.cdp.redactor)
        })?;

        // Query chrome.runtime.getContexts + getManifest once per extension (short cache in
        // this call) so offscreen documents (CDP type background_page), side panels and
        // options pages get their real browser context type.
        let mut ext_meta: HashMap<String, Option<Value>> = HashMap::new();
        let ext_ids: HashSet<String> = infos
            .iter()
            .filter_map(|t| {
                t.get("url")
                    .and_then(Value::as_str)
                    .and_then(extension_id_from_url)
            })
            .collect();
        for eid in &ext_ids {
            if let Some(filter) = &only_extension
                && eid != filter
            {
                continue;
            }
            let meta = self.fetch_extension_runtime_meta(eid).await;
            ext_meta.insert(eid.clone(), meta);
        }

        if include_contexts {
            let mut newly_attached = 0usize;
            for info in &infos {
                let ty = info.get("type").and_then(Value::as_str).unwrap_or("");
                let url = info.get("url").and_then(Value::as_str).unwrap_or("");
                let is_ext_url = url.starts_with("chrome-extension://");
                if ty == "service_worker" || (ty != "page" && !is_ext_url) {
                    continue;
                }
                if let Some(tid) = info.get("targetId").and_then(Value::as_str) {
                    if self.cdp.session_entry(tid).is_none() {
                        newly_attached += 1;
                    }
                    let _ = self.cdp.session_for_target(tid).await;
                }
            }
            if newly_attached > 0 {
                tokio::time::sleep(Duration::from_millis(80)).await;
            }
        }
        let mut targets_out = Vec::new();
        let mut content_script_contexts = Vec::new();
        // Also include Chromium's separate `tab` UI targets (not returned by unfiltered Target.getTargets).
        let tab_infos = self
            .cdp
            .root_send(
                "Target.getTargets",
                json!({"filter": [{"type": "tab", "exclude": false}]}),
            )
            .await
            .ok()
            .and_then(|v| v.get("targetInfos").and_then(Value::as_array).cloned())
            .unwrap_or_default();
        for t in tab_infos {
            let Some(tid) = t.get("targetId").and_then(Value::as_str) else {
                continue;
            };
            let url = t.get("url").and_then(Value::as_str).unwrap_or("");
            let eid = extension_id_from_url(url);
            if let Some(filter) = &only_extension
                && eid.as_deref() != Some(filter.as_str())
                && !include_host_flag(args)
            {
                continue;
            }
            targets_out.push(json!({
                "targetId": tid,
                "kind": "tab",
                "cdpTargetType": "tab",
                "url": url,
                "title": t.get("title"),
                "extensionId": eid,
                "declaredPageRole": null,
                "classificationSource": "target-filter-type-tab",
                "attached": false,
                "serviceWorker": null,
                "contexts": [],
            }));
        }

        let mut isolate_ext_cache: HashMap<(String, i64), Option<String>> = HashMap::new();

        for info in &infos {
            let target_id = info
                .get("targetId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if target_id.is_empty() {
                continue;
            }
            let cdp_type = info
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string();
            let url = info
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let extension_id = extension_id_from_url(&url);

            if let Some(filter) = &only_extension {
                let matches_ext = extension_id.as_deref() == Some(filter.as_str());
                if !matches_ext {
                    // Keep non-extension pages out unless includeHostPages requested.
                    let include_hosts = args
                        .get("includeHostPages")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    if !(include_hosts && cdp_type == "page") {
                        continue;
                    }
                }
            }

            let meta = extension_id
                .as_ref()
                .and_then(|id| ext_meta.get(id))
                .and_then(|m| m.as_ref());
            let (kind, declared_role, classification_source) =
                classify_extension_target(&cdp_type, &url, extension_id.as_deref(), meta);

            let mut context_list = Vec::new();
            if include_contexts
                && (cdp_type == "page" || extension_id.is_some())
                && let Ok(entry) = self.cdp.session_for_target(&target_id).await
            {
                let ctxs = self.cdp.contexts_for_session(&entry.session_id.0);
                for ctx in ctxs {
                    let cid = match ctx.get("id").and_then(Value::as_i64) {
                        Some(v) => v,
                        None => continue,
                    };
                    let aux = ctx.get("auxData").cloned().unwrap_or_else(|| json!({}));
                    let is_default = aux
                        .get("isDefault")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    let origin = ctx
                        .get("origin")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let origin_ext = extension_id_from_url(&format!("{origin}/"));
                    let mut ctx_extension_id = origin_ext;
                    if !is_default && ctx_extension_id.is_none() {
                        let key = (entry.session_id.0.clone(), cid);
                        if let Some(cached) = isolate_ext_cache.get(&key) {
                            ctx_extension_id = cached.clone();
                        } else {
                            let found = self
                                    .eval_in_session(
                                        &entry.session_id,
                                        Some(cid),
                                        "typeof chrome !== 'undefined' && chrome.runtime ? chrome.runtime.id : null",
                                        1500,
                                    )
                                    .await
                                    .ok()
                                    .and_then(|v| v.as_str().map(str::to_string));
                            isolate_ext_cache.insert(key, found.clone());
                            ctx_extension_id = found;
                        }
                    }
                    let (ctx_kind, is_cs) = if is_default {
                        ("main_world", false)
                    } else if ctx_extension_id.is_some() {
                        ("content_script", true)
                    } else {
                        ("isolated_world", false)
                    };
                    let ctx_entry = json!({
                        "contextId": cid,
                        "executionContextId": cid,
                        "kind": ctx_kind,
                        "isDefaultWorld": is_default,
                        "isIsolatedWorld": !is_default,
                        "isContentScriptContext": is_cs,
                        "separateCdpTarget": false,
                        "targetId": target_id,
                        "pageTargetId": target_id,
                        "pageUrl": url,
                        "origin": origin,
                        "name": ctx.get("name").and_then(Value::as_str).unwrap_or(""),
                        "extensionId": ctx_extension_id,
                    });
                    if is_cs {
                        content_script_contexts.push(ctx_entry.clone());
                    }
                    context_list.push(ctx_entry);
                }
            }

            let worker = if cdp_type == "service_worker" {
                extension_id
                    .as_deref()
                    .and_then(|eid| self.cdp.worker_state(eid))
            } else {
                None
            };

            targets_out.push(json!({
                "targetId": target_id,
                "kind": kind,
                "cdpTargetType": cdp_type,
                "url": url,
                "title": info.get("title"),
                "extensionId": extension_id,
                "declaredPageRole": declared_role,
                "classificationSource": classification_source,
                "attached": self.cdp.session_entry(&target_id).is_some(),
                "serviceWorker": worker.map(|w| json!({
                    "running": w.running,
                    "generation": w.generation,
                    "restartCount": w.restart_count,
                    "trackedTargetId": w.last_target_id,
                    "attachedAtMs": w.attached_at_ms,
                })),
                "contexts": context_list,
            }));
        }

        Ok(json!({
            "ok": true,
            "count": targets_out.len(),
            "targets": targets_out,
            "contentScriptContexts": content_script_contexts,
            "contentScriptModel": "content scripts are isolated-world execution contexts (contextId) on their host page targetId; they are not independent CDP targets",
            "workerModel": "service workers are tracked by extensionId + generation and re-attached automatically across restarts",
        }))
    }

    pub async fn evaluate(&self, args: &Value) -> Result<Value, ToolError> {
        let target_id = match opt_str(args, "targetId") {
            Some(t) => t,
            None => {
                if let Some(eid) = opt_str(args, "extensionId") {
                    self.cdp
                        .worker_session(&eid)
                        .await
                        .map_err(|e| {
                            ToolError::from_anyhow(
                                "cannot resolve worker for extension",
                                &e,
                                &self.cdp.redactor,
                            )
                        })?
                        .target_id
                } else {
                    return Err(ToolError::invalid("targetId (or extensionId) is required"));
                }
            }
        };
        let expression = req_str(args, "expression")?;
        if expression.len() > 1024 * 1024 {
            return Err(ToolError::invalid("expression exceeds 1 MiB limit"));
        }
        let context_id = opt_i64(args, "contextId");
        let await_promise = args
            .get("awaitPromise")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let return_by_value = args
            .get("returnByValue")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let user_gesture = args
            .get("userGesture")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let timeout_ms = opt_u64(args, "timeoutMs")
            .unwrap_or(15_000)
            .clamp(500, 120_000);

        let entry = self.cdp.session_for_target(&target_id).await.map_err(|e| {
            ToolError::from_anyhow("cannot attach to target", &e, &self.cdp.redactor)
        })?;

        let start = Instant::now();
        let result = self
            .eval_raw(
                &entry.session_id,
                context_id,
                &expression,
                await_promise,
                return_by_value,
                user_gesture,
                timeout_ms,
            )
            .await?;
        let value = extract_eval_value(&self.cdp.redactor, result)?;
        Ok(json!({
            "ok": true,
            "targetId": target_id,
            "contextId": context_id,
            "sessionId": entry.session_id.0,
            "value": value.0,
            "valueType": value.1,
            "returnedByValue": return_by_value,
            "tookMs": start.elapsed().as_millis() as u64,
        }))
    }

    async fn eval_in_session(
        &self,
        session_id: &browseros_cdp::SessionId,
        context_id: Option<i64>,
        expression: &str,
        timeout_ms: u64,
    ) -> Result<Value, ToolError> {
        let raw = self
            .eval_raw(
                session_id, context_id, expression, true, true, true, timeout_ms,
            )
            .await?;
        Ok(extract_eval_value(&self.cdp.redactor, raw)?.0)
    }

    #[allow(clippy::too_many_arguments)]
    async fn eval_raw(
        &self,
        session_id: &browseros_cdp::SessionId,
        context_id: Option<i64>,
        expression: &str,
        await_promise: bool,
        return_by_value: bool,
        user_gesture: bool,
        timeout_ms: u64,
    ) -> Result<Value, ToolError> {
        let mut params = json!({
            "expression": expression,
            "awaitPromise": await_promise,
            "returnByValue": return_by_value,
            "userGesture": user_gesture,
        });
        if let Some(cid) = context_id {
            params["contextId"] = json!(cid);
        }
        let fut = self
            .cdp
            .send_session(session_id, "Runtime.evaluate", params);
        tokio::time::timeout(Duration::from_millis(timeout_ms), fut)
            .await
            .map_err(|_| ToolError::timeout("Runtime.evaluate", timeout_ms))?
            .map_err(|e| {
                ToolError::from_anyhow(
                    "Runtime.evaluate failed (target or worker may have restarted)",
                    &e,
                    &self.cdp.redactor,
                )
            })
    }

    pub fn console_read(&self, args: &Value) -> Result<Value, ToolError> {
        let mut entries = self.cdp.console_snapshot();
        let ext_filter = opt_str(args, "extensionId");
        let target_filter = opt_str(args, "targetId");
        let levels: HashSet<String> = match args.get("level") {
            Some(Value::String(s)) => normalize_levels(vec![s.clone()]).into_iter().collect(),
            Some(Value::Array(arr)) => normalize_levels(
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect(),
            )
            .into_iter()
            .collect(),
            _ => HashSet::new(),
        };
        let include_sw = args
            .get("includeServiceWorker")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let sw_only = args
            .get("serviceWorkerOnly")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let since_seq = opt_u64(args, "sinceSeq").or_else(|| opt_u64(args, "cursor"));
        let since_ts = opt_u64(args, "sinceTimestampMs");
        let text_contains = opt_str(args, "textContains");

        entries.retain(|e| {
            if let Some(f) = &ext_filter
                && e.get("extensionId").and_then(Value::as_str) != Some(f.as_str())
            {
                return false;
            }
            if let Some(f) = &target_filter
                && e.get("targetId").and_then(Value::as_str) != Some(f.as_str())
            {
                return false;
            }
            let lvl = e.get("level").and_then(Value::as_str).unwrap_or("log");
            if !levels.is_empty() && !levels.contains(lvl) {
                return false;
            }
            let is_sw = e
                .get("isServiceWorker")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if sw_only && !is_sw {
                return false;
            }
            if !include_sw && is_sw {
                return false;
            }
            if let Some(seq) = since_seq
                && e.get("seq").and_then(Value::as_u64).unwrap_or(0) <= seq
            {
                return false;
            }
            if let Some(ts) = since_ts
                && e.get("timestampMs").and_then(Value::as_u64).unwrap_or(0) < ts
            {
                return false;
            }
            if let Some(substr) = &text_contains
                && !e
                    .get("text")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .contains(substr.as_str())
            {
                return false;
            }
            true
        });

        let total = entries.len();
        let page_size = opt_u64(args, "pageSize")
            .or_else(|| opt_u64(args, "limit"))
            .unwrap_or(100)
            .clamp(1, 1000) as usize;
        let page = opt_u64(args, "page").unwrap_or(1).max(1) as usize;
        let slice: Vec<Value> = if since_seq.is_some() {
            entries.iter().take(page_size).cloned().collect()
        } else {
            let skip = (page - 1) * page_size;
            entries.iter().skip(skip).take(page_size).cloned().collect()
        };
        let next_cursor = slice
            .last()
            .and_then(|e| e.get("seq").and_then(Value::as_u64));
        Ok(json!({
            "ok": true,
            "totalMatching": total,
            "returned": slice.len(),
            "entries": slice,
            "nextCursor": next_cursor,
            "page": page,
            "pageSize": page_size,
        }))
    }

    pub fn exception_read(&self, args: &Value) -> Result<Value, ToolError> {
        let mut entries = self.cdp.exception_snapshot();
        let ext_filter = opt_str(args, "extensionId");
        let target_filter = opt_str(args, "targetId");
        let since_seq = opt_u64(args, "sinceSeq").or_else(|| opt_u64(args, "cursor"));
        let sw_only = args
            .get("serviceWorkerOnly")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let text_contains = opt_str(args, "textContains");
        entries.retain(|e| {
            if let Some(f) = &ext_filter
                && e.get("extensionId").and_then(Value::as_str) != Some(f.as_str())
            {
                return false;
            }
            if let Some(f) = &target_filter
                && e.get("targetId").and_then(Value::as_str) != Some(f.as_str())
            {
                return false;
            }
            if sw_only
                && !e
                    .get("isServiceWorker")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            {
                return false;
            }
            if let Some(seq) = since_seq
                && e.get("seq").and_then(Value::as_u64).unwrap_or(0) <= seq
            {
                return false;
            }
            if let Some(substr) = &text_contains {
                let hay = format!(
                    "{} {}",
                    e.get("description").and_then(Value::as_str).unwrap_or(""),
                    e.get("text").and_then(Value::as_str).unwrap_or("")
                );
                if !hay.contains(substr.as_str()) {
                    return false;
                }
            }
            true
        });
        let total = entries.len();
        let limit = opt_u64(args, "limit")
            .or_else(|| opt_u64(args, "pageSize"))
            .unwrap_or(100)
            .clamp(1, 1000) as usize;
        let page = opt_u64(args, "page").unwrap_or(1).max(1) as usize;
        let slice: Vec<Value> = if since_seq.is_some() {
            entries.iter().take(limit).cloned().collect()
        } else {
            entries
                .iter()
                .skip((page - 1) * limit)
                .take(limit)
                .cloned()
                .collect()
        };
        let next_cursor = slice
            .last()
            .and_then(|e| e.get("seq").and_then(Value::as_u64));
        Ok(json!({
            "ok": true,
            "totalMatching": total,
            "returned": slice.len(),
            "exceptions": slice,
            "nextCursor": next_cursor,
        }))
    }

    pub async fn send_message(&self, args: &Value) -> Result<Value, ToolError> {
        if args.get("confirm").and_then(Value::as_bool) != Some(true) {
            return Err(ToolError::forbidden(
                "extension_send_message requires confirm=true to explicitly authorize message channel testing",
            ));
        }
        let extension_id = req_str(args, "extensionId")?;
        let message = args.get("message").cloned().unwrap_or(json!({}));
        let kind = opt_str(args, "kind").unwrap_or_else(|| "runtime".to_string());
        let timeout_ms = opt_u64(args, "timeoutMs")
            .unwrap_or(10_000)
            .clamp(1000, 60_000);
        let start = Instant::now();

        let msg_json = serde_json::to_string(&message)
            .map_err(|e| ToolError::invalid(format!("message must be JSON serializable: {e}")))?;
        let ext_json =
            serde_json::to_string(&extension_id).map_err(|e| ToolError::invalid(e.to_string()))?;

        let mut helper_target_to_close: Option<String> = None;
        let (entry, expression, resolved_tab_id) = match kind.as_str() {
            "runtime" => {
                let entry = if let Some(tid) = opt_str(args, "targetId") {
                    self.cdp.session_for_target(&tid).await.map_err(|e| {
                        ToolError::from_anyhow(
                            "cannot attach sender targetId",
                            &e,
                            &self.cdp.redactor,
                        )
                    })?
                } else {
                    let chosen = self.sender_session_for_runtime(&extension_id).await?;
                    if chosen.helper {
                        helper_target_to_close = Some(chosen.entry.target_id.clone());
                    }
                    chosen.entry
                };
                let expr = format!(
                    "new Promise((resolve, reject) => {{ const timer = setTimeout(() => reject(new Error('runtime.sendMessage timeout')), {ms}); try {{ chrome.runtime.sendMessage({ext}, {msg}, (resp) => {{ clearTimeout(timer); const err = chrome.runtime.lastError; if (err) reject(new Error(err.message)); else resolve(resp === undefined ? null : resp); }}); }} catch (e) {{ clearTimeout(timer); reject(e); }} }})",
                    ms = timeout_ms,
                    ext = ext_json,
                    msg = msg_json,
                );
                (entry, expr, None)
            }
            "tab" => {
                let sw_entry = self.cdp.worker_session(&extension_id).await.map_err(|e| {
                    ToolError::from_anyhow(
                        "cannot find extension worker for tabs.sendMessage",
                        &e,
                        &self.cdp.redactor,
                    )
                })?;
                let mut tab_id = opt_u64(args, "tabId").map(|v| v as i64);
                if tab_id.is_none()
                    && let Some(pattern) = opt_str(args, "urlPattern")
                {
                    let pat_json = serde_json::to_string(&pattern)
                        .map_err(|e| ToolError::invalid(e.to_string()))?;
                    let v = self
                            .eval_in_session(
                                &sw_entry.session_id,
                                None,
                                &format!("chrome.tabs.query({{url: {pat_json}}}).then(t => (t[0] && t[0].id !== undefined) ? t[0].id : null)"),
                                5000,
                            )
                            .await
                            .map_err(|e| ToolError::invalid(e.message))?;
                    tab_id = v.as_i64();
                }
                let tab = tab_id.ok_or_else(|| {
                    ToolError::invalid("kind='tab' requires numeric tabId or a matching urlPattern")
                })?;
                let expr = format!(
                    "new Promise((resolve, reject) => {{ const timer = setTimeout(() => reject(new Error('tabs.sendMessage timeout')), {ms}); try {{ chrome.tabs.sendMessage({tab}, {msg}, (resp) => {{ clearTimeout(timer); const err = chrome.runtime.lastError; if (err) reject(new Error(err.message)); else resolve(resp === undefined ? null : resp); }}); }} catch (e) {{ clearTimeout(timer); reject(e); }} }})",
                    ms = timeout_ms,
                    tab = tab,
                    msg = msg_json,
                );
                (sw_entry, expr, Some(tab))
            }
            other => {
                return Err(ToolError::invalid(format!(
                    "kind must be 'runtime' or 'tab', got '{other}'"
                )));
            }
        };

        let eval_outcome = self
            .eval_raw(
                &entry.session_id,
                None,
                &expression,
                true,
                true,
                true,
                timeout_ms,
            )
            .await;
        if let Some(helper_tid) = &helper_target_to_close {
            let _ = self.cdp.close_target(helper_tid).await;
        }
        let raw = eval_outcome.map_err(|e| {
            if e.code == "TIMEOUT" {
                e
            } else {
                ToolError::new("MESSAGE_TRANSPORT_ERROR", e.message, 502)
                    .with_details(json!({"code": e.code}))
            }
        })?;
        let value = extract_eval_value(&self.cdp.redactor, raw).map_err(|e| {
            ToolError::new("MESSAGE_FAILED", e.message, 422)
                .with_details(e.details.unwrap_or_else(|| json!({})))
        })?;
        Ok(json!({
            "ok": true,
            "kind": kind,
            "extensionId": extension_id,
            "tabId": resolved_tab_id,
            "senderTargetId": entry.target_id,
            "response": value.0,
            "tookMs": start.elapsed().as_millis() as u64,
        }))
    }

    async fn sender_session_for_runtime(
        &self,
        extension_id: &str,
    ) -> Result<ChosenSender, ToolError> {
        let infos = self.cdp.refresh_targets().await.map_err(|e| {
            ToolError::from_anyhow("Target.getTargets failed", &e, &self.cdp.redactor)
        })?;
        for info in &infos {
            let ty = info.get("type").and_then(Value::as_str).unwrap_or("");
            let ext = info
                .get("url")
                .and_then(Value::as_str)
                .and_then(extension_id_from_url);
            if ext.as_deref() == Some(extension_id)
                && ty != "service_worker"
                && let Some(tid) = info.get("targetId").and_then(Value::as_str)
                && let Ok(e) = self.cdp.session_for_target(tid).await
            {
                return Ok(ChosenSender {
                    entry: e,
                    helper: false,
                });
            }
        }
        let page_file = {
            let from_manifest = |manifest: &Value| {
                manifest
                    .get("action")
                    .and_then(|a| a.get("default_popup"))
                    .and_then(Value::as_str)
                    .or_else(|| {
                        manifest
                            .get("options_ui")
                            .and_then(|o| o.get("page"))
                            .and_then(Value::as_str)
                    })
                    .or_else(|| manifest.get("options_page").and_then(Value::as_str))
                    .or_else(|| {
                        manifest
                            .get("side_panel")
                            .and_then(|sp| sp.get("default_path"))
                            .and_then(Value::as_str)
                    })
                    .map(str::to_string)
            };
            let mut resolved: Option<String> = None;
            if let Ok(sw) = self.cdp.worker_session(extension_id).await
                && let Ok(val) = self
                    .eval_in_session(&sw.session_id, None, "chrome.runtime.getManifest()", 3000)
                    .await
            {
                resolved = from_manifest(&val);
            }
            if resolved.is_none()
                && let Ok(res) = self
                    .cdp
                    .root_send("Extensions.getExtensions", json!({}))
                    .await
                && let Some(ext) = res
                    .get("extensions")
                    .and_then(Value::as_array)
                    .and_then(|arr| {
                        arr.iter()
                            .find(|e| e.get("id").and_then(Value::as_str) == Some(extension_id))
                    })
                && let Some(p) = ext.get("path").and_then(Value::as_str)
                && let Ok(dir) = self
                    .config
                    .authorize_project_path(std::path::Path::new(p), true)
                && let Some(m) = crate::project::read_manifest_value(&dir.join("manifest.json"))
            {
                resolved = from_manifest(&m);
            }
            resolved.unwrap_or_else(|| "popup.html".to_string())
        };
        let helper_url = format!("chrome-extension://{extension_id}/{page_file}");
        let tid = self
            .cdp
            .create_target(&helper_url, false, None, None)
            .await
            .map_err(|e| ToolError::new("HELPER_TARGET_FAILED", e.to_string(), 502))?;
        tokio::time::sleep(Duration::from_millis(500)).await;
        match self.cdp.session_for_target(&tid).await {
            Ok(e) => Ok(ChosenSender {
                entry: e,
                helper: true,
            }),
            Err(err) => {
                let _ = self.cdp.close_target(&tid).await;
                Err(ToolError::new("HELPER_TARGET_FAILED", err.to_string(), 502))
            }
        }
    }

    pub async fn storage_read(&self, args: &Value) -> Result<Value, ToolError> {
        let extension_id = req_str(args, "extensionId")?;
        let area = opt_str(args, "storageArea").unwrap_or_else(|| "local".to_string());
        validate_storage_area(&area)?;
        let entry = self.cdp.worker_session(&extension_id).await.map_err(|e| {
            ToolError::from_anyhow(
                "cannot find live extension context for storage read",
                &e,
                &self.cdp.redactor,
            )
        })?;
        let mut params = json!({"id": extension_id, "storageArea": area});
        if let Some(keys) = args.get("keys").and_then(Value::as_array) {
            let k: Vec<&str> = keys.iter().filter_map(Value::as_str).collect();
            params["keys"] = json!(k);
        }
        let res = self
            .cdp
            .send_session(&entry.session_id, "Extensions.getStorageItems", params)
            .await
            .map_err(|e| {
                ToolError::from_anyhow("Extensions.getStorageItems failed", &e, &self.cdp.redactor)
            })?;
        let mut data = res.get("data").cloned().unwrap_or_else(|| json!({}));
        if let (Some(keys), Some(map)) = (
            args.get("keys").and_then(Value::as_array),
            data.as_object_mut(),
        ) {
            let allowed: HashSet<&str> = keys.iter().filter_map(Value::as_str).collect();
            map.retain(|k, _| allowed.contains(k.as_str()));
        }
        Ok(json!({
            "ok": true,
            "extensionId": extension_id,
            "storageArea": area,
            "data": data,
        }))
    }

    pub async fn storage_write(&self, args: &Value) -> Result<Value, ToolError> {
        if args.get("confirm").and_then(Value::as_bool) != Some(true) {
            return Err(ToolError::forbidden(
                "extension_storage_write requires confirm=true for every write, remove or clear",
            ));
        }
        let extension_id = req_str(args, "extensionId")?;
        if !self.extensions.is_extension_authorized(&extension_id).await {
            return Err(ToolError::forbidden(
                "storage writes are restricted to extensions installed via this server or loaded from an authorized project directory",
            ));
        }
        let area = opt_str(args, "storageArea").unwrap_or_else(|| "local".to_string());
        validate_storage_area(&area)?;
        let op = req_str(args, "operation")?;
        let entry = self.cdp.worker_session(&extension_id).await.map_err(|e| {
            ToolError::from_anyhow(
                "cannot find live extension context for storage write",
                &e,
                &self.cdp.redactor,
            )
        })?;

        let (method, params) = match op.as_str() {
            "set" => {
                let values = args
                    .get("values")
                    .and_then(Value::as_object)
                    .cloned()
                    .ok_or_else(|| {
                        ToolError::invalid("operation='set' requires non-empty values object")
                    })?;
                if values.is_empty() {
                    return Err(ToolError::invalid(
                        "values object must not be empty for operation='set'",
                    ));
                }
                if values.len() > 100
                    || serde_json::to_vec(&values)
                        .map(|v| v.len())
                        .unwrap_or(usize::MAX)
                        > 2 * 1024 * 1024
                {
                    return Err(ToolError::invalid(
                        "storage set payload exceeds limits (<=100 keys, <=2 MiB)",
                    ));
                }
                (
                    "Extensions.setStorageItems",
                    json!({"id": extension_id, "storageArea": area, "values": Value::Object(values)}),
                )
            }
            "remove" => {
                let keys = args
                    .get("keys")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                if keys.is_empty() || keys.len() > 500 {
                    return Err(ToolError::invalid(
                        "operation='remove' requires 1..=500 keys",
                    ));
                }
                (
                    "Extensions.removeStorageItems",
                    json!({"id": extension_id, "storageArea": area, "keys": Value::Array(keys)}),
                )
            }
            "clear" => (
                "Extensions.clearStorageItems",
                json!({"id": extension_id, "storageArea": area}),
            ),
            other => {
                return Err(ToolError::invalid(format!(
                    "operation must be set, remove or clear (got '{other}')"
                )));
            }
        };

        self.cdp
            .send_session(&entry.session_id, method, params.clone())
            .await
            .map_err(|e| {
                ToolError::from_anyhow("extension storage write failed", &e, &self.cdp.redactor)
            })?;

        // Return post-write state for proof.
        let read_params = json!({"id": extension_id, "storageArea": area});
        let after = self
            .cdp
            .send_session(&entry.session_id, "Extensions.getStorageItems", read_params)
            .await
            .ok()
            .and_then(|r| r.get("data").cloned())
            .unwrap_or(Value::Null);
        Ok(json!({
            "ok": true,
            "extensionId": extension_id,
            "storageArea": area,
            "operation": op,
            "authorized": true,
            "confirmed": true,
            "dataAfter": after,
        }))
    }

    async fn fetch_extension_runtime_meta(&self, extension_id: &str) -> Option<Value> {
        let entry = self.cdp.worker_session(extension_id).await.ok()?;
        let raw = self
            .eval_raw(
                &entry.session_id,
                None,
                "(async () => { const [contexts, manifest] = await Promise.all([chrome.runtime.getContexts({}), Promise.resolve(chrome.runtime.getManifest())]); return { contexts: contexts.map(c => ({contextType: c.contextType, documentUrl: c.documentUrl || null})), manifest }; })()",
                true,
                true,
                true,
                3000,
            )
            .await
            .ok()?;
        extract_eval_value(&self.cdp.redactor, raw)
            .ok()
            .map(|v| v.0)
    }
}

fn classify_extension_target(
    cdp_type: &str,
    url: &str,
    extension_id: Option<&str>,
    meta: Option<&Value>,
) -> (String, Option<String>, String) {
    if cdp_type == "service_worker" {
        return (
            "service_worker".to_string(),
            None,
            "cdp-target-type".to_string(),
        );
    }
    let Some(eid) = extension_id else {
        if cdp_type == "background_page" {
            return (
                "background_page".to_string(),
                None,
                "cdp-target-type".to_string(),
            );
        }
        return (cdp_type.to_string(), None, "cdp-target-type".to_string());
    };
    let prefix = format!("chrome-extension://{eid}/");
    let rel = url.strip_prefix(&prefix).unwrap_or("");
    let path_only = rel.split(['?', '#']).next().unwrap_or("").to_string();
    let manifest = meta.and_then(|m| m.get("manifest"));
    let declared = declared_role_for_path(manifest, &path_only);

    if let Some(contexts) = meta
        .and_then(|m| m.get("contexts"))
        .and_then(Value::as_array)
    {
        for c in contexts {
            let doc = c.get("documentUrl").and_then(Value::as_str).unwrap_or("");
            let doc_path = doc
                .strip_prefix(&prefix)
                .unwrap_or(doc)
                .split(['?', '#'])
                .next()
                .unwrap_or("");
            if doc == url || doc_path == path_only {
                let ct = c.get("contextType").and_then(Value::as_str).unwrap_or("");
                let kind = match ct {
                    "OFFSCREEN_DOCUMENT" => Some("offscreen_document"),
                    "SIDE_PANEL" => Some("side_panel"),
                    "POPUP" => Some("popup"),
                    "OPTIONS_PAGE" => Some("options"),
                    "BACKGROUND" => Some("service_worker"),
                    "TAB" => Some("extension_page"),
                    _ => None,
                };
                if let Some(k) = kind {
                    return (
                        k.to_string(),
                        declared,
                        format!("chrome.runtime.getContexts ({ct})"),
                    );
                }
            }
        }
    }
    if cdp_type == "background_page" {
        if declared.as_deref() == Some("side_panel") {
            return (
                "side_panel".to_string(),
                declared,
                "manifest-path-fallback".to_string(),
            );
        }
        return (
            "offscreen_document".to_string(),
            declared,
            "background_page+url-fallback".to_string(),
        );
    }
    (
        declared
            .clone()
            .unwrap_or_else(|| "extension_page".to_string()),
        declared,
        "manifest-path-fallback".to_string(),
    )
}

fn declared_role_for_path(manifest: Option<&Value>, path_only: &str) -> Option<String> {
    let manifest = manifest?;
    let popup = manifest
        .get("action")
        .and_then(|a| a.get("default_popup"))
        .and_then(Value::as_str);
    if popup == Some(path_only) {
        return Some("popup".to_string());
    }
    let options = manifest
        .get("options_ui")
        .and_then(|o| o.get("page"))
        .and_then(Value::as_str)
        .or_else(|| manifest.get("options_page").and_then(Value::as_str));
    if options == Some(path_only) {
        return Some("options".to_string());
    }
    let sp = manifest
        .get("side_panel")
        .and_then(|s| s.get("default_path"))
        .and_then(Value::as_str);
    if sp == Some(path_only) {
        return Some("side_panel".to_string());
    }
    if path_only.contains("offscreen") {
        return Some("offscreen_document".to_string());
    }
    None
}

fn extract_eval_value(
    redactor: &crate::redact::Redactor,
    raw: Value,
) -> Result<(Value, String), ToolError> {
    if let Some(exc) = raw.get("exceptionDetails") {
        let desc = exc
            .get("exception")
            .and_then(|e| e.get("description"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| exc.get("text").and_then(Value::as_str).map(str::to_string))
            .unwrap_or_else(|| "script threw an exception".to_string());
        return Err(
            ToolError::new("EVALUATE_EXCEPTION", desc, 422).with_details(json!({
                "lineNumber": exc.get("lineNumber"),
                "columnNumber": exc.get("columnNumber"),
                "url": exc.get("url"),
                "exceptionDetails": redactor.clean_value(exc),
            })),
        );
    }
    let result = raw.get("result").cloned().unwrap_or_else(|| json!({}));
    let value_type = result
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("undefined")
        .to_string();
    if let Some(v) = result.get("value") {
        Ok((v.clone(), value_type))
    } else if value_type == "undefined" {
        Ok((Value::Null, value_type))
    } else {
        Ok((
            json!({
                "type": value_type,
                "className": result.get("className"),
                "description": result.get("description"),
                "note": "value was not returnByValue serializable; summary returned",
            }),
            value_type,
        ))
    }
}

fn validate_storage_area(area: &str) -> Result<(), ToolError> {
    if matches!(area, "local" | "session" | "sync" | "managed") {
        Ok(())
    } else {
        Err(ToolError::invalid(
            "storageArea must be one of local, session, sync, managed",
        ))
    }
}

fn normalize_levels(levels: Vec<String>) -> Vec<String> {
    levels
        .into_iter()
        .map(|l| match l.to_ascii_lowercase().as_str() {
            "warning" => "warn".to_string(),
            other => other.to_string(),
        })
        .collect()
}

fn include_host_flag(args: &Value) -> bool {
    args.get("includeHostPages")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}
