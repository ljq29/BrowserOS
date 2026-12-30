//! Tool catalog: names, descriptions, JSON Schemas, annotations and per-tool timeouts.

use std::sync::Arc;

use rmcp::model::{JsonObject, Tool};
use serde_json::{Map, Value, json};

pub struct ToolSpec {
    pub tool: Tool,
    pub timeout_ms: u64,
    pub mutating: bool,
}

fn s(desc: &str) -> Value {
    json!({"type": "string", "description": desc})
}

fn i(desc: &str, min: i64, max: i64) -> Value {
    json!({"type": "integer", "description": desc, "minimum": min, "maximum": max})
}

fn b(desc: &str) -> Value {
    json!({"type": "boolean", "description": desc})
}

fn obj_schema(props: Value, required: &[&str]) -> Value {
    let mut req = required.to_vec();
    req.sort();
    json!({
        "type": "object",
        "properties": props,
        "required": req,
    })
}

fn to_json_map(v: &Value) -> Arc<JsonObject> {
    match v {
        Value::Object(m) => Arc::new(m.clone()),
        _ => Arc::new(Map::new()),
    }
}

struct Def {
    name: &'static str,
    desc: &'static str,
    input: Value,
    read_only: bool,
    destructive: bool,
    mutating: bool,
    timeout_ms: u64,
}

fn d(
    name: &'static str,
    desc: &'static str,
    input: Value,
    read_only: bool,
    destructive: bool,
    mutating: bool,
    timeout_ms: u64,
) -> Def {
    Def {
        name,
        desc,
        input,
        read_only,
        destructive,
        mutating,
        timeout_ms,
    }
}

pub fn all_specs() -> Vec<ToolSpec> {
    let defs = vec![
        d(
            "extension_scaffold",
            "Generate a minimal MV3 extension project (manifest.json, Service Worker, popup, icons, restricted build script) without overwriting any existing file.",
            obj_schema(
                json!({
                    "directory": s("Absolute or relative target directory inside an authorized project root; must be empty or non-existent."),
                    "name": s("Extension display name (optional; defaults to BrowserOS Extension)."),
                }),
                &["directory"],
            ),
            false,
            false,
            true,
            30_000,
        ),
        d(
            "extension_validate",
            "Validate manifest.json MV3 rules, service worker, HTML/JS references, permissions, host_permissions, CSP, icons, and optional permission changes vs compareDirectory.",
            obj_schema(
                json!({
                    "directory": s("Extension directory containing manifest.json (must be in authorized roots)."),
                    "compareDirectory": s("Optional baseline directory: addedPermissions/addedHostPermissions are present in directory but not in compareDirectory; removed* are present in compareDirectory but not in directory."),
                }),
                &["directory"],
            ),
            true,
            false,
            false,
            15_000,
        ),
        d(
            "extension_build",
            "Run the build command explicitly configured in the project's extension.dev.json using an allowlisted node/bun runner and a project script file (never an arbitrary shell command). Returns structured stdout/stderr, artifact list and permission changes.",
            obj_schema(
                json!({
                    "directory": s("Project directory containing extension.dev.json (or plain source MV3 directory without build config)."),
                    "timeoutMs": i("Build timeout in ms (1000..600000, default 120000).", 1000, 600000),
                }),
                &["directory"],
            ),
            false,
            false,
            true,
            605_000,
        ),
        d(
            "extension_watch_start",
            "Start debounced source watching and restricted builds. Reloads the extension ONLY after a successful build; failed builds keep the last working loaded version and record real errors.",
            obj_schema(
                json!({
                    "directory": s("Project directory to watch (in authorized roots)."),
                    "debounceMs": i("Quiet period after last file change before building (default 300 ms).", 50, 10000),
                    "autoReload": b("Reload extension after successful build (default true)."),
                    "extensionId": s("Optional extension ID to reload; otherwise matched by loaded path."),
                }),
                &["directory"],
            ),
            false,
            false,
            true,
            30_000,
        ),
        d(
            "extension_watch_stop",
            "Stop a running extension watch task by watchId and return its final statistics.",
            obj_schema(
                json!({
                    "watchId": s("Watch ID returned by extension_watch_start."),
                }),
                &["watchId"],
            ),
            false,
            false,
            true,
            15_000,
        ),
        d(
            "extension_watch_list",
            "List active and completed-in-session watch tasks with build/reload counts and last errors.",
            obj_schema(json!({}), &[]),
            true,
            false,
            false,
            10_000,
        ),
        d(
            "extension_package",
            "Package an MV3 extension directory into a distributable ZIP. Generates a signed CRX3 ONLY if explicit signing.privateKeyPath (inside an authorized project directory) is supplied via openssl; never uses a hardcoded key.",
            obj_schema(
                json!({
                    "directory": s("Extension output directory containing manifest_version 3 manifest.json."),
                    "outputPath": s("Optional ZIP output path inside authorized project or artifact directories."),
                    "signing": json!({
                        "type": "object",
                        "description": "Optional explicit CRX3 signing configuration. Omit for unsigned ZIP.",
                        "properties": {
                            "privateKeyPath": s("Path to PEM RSA private key inside authorized project directories."),
                            "opensslPath": s("Optional path to openssl executable (defaults to openssl on PATH).")
                        },
                        "required": ["privateKeyPath"]
                    }),
                }),
                &["directory"],
            ),
            false,
            false,
            true,
            180_000,
        ),
        d(
            "extension_install_unpacked",
            "Install an unpacked extension from an absolute directory path inside authorized project roots using CDP Extensions.loadUnpacked. Returns the real Chrome extension ID.",
            obj_schema(
                json!({
                    "path": s("Absolute path to unpacked extension directory inside authorized roots."),
                    "enableInIncognito": b("Whether to enable in incognito (default false)."),
                }),
                &["path"],
            ),
            false,
            false,
            true,
            60_000,
        ),
        d(
            "extension_list",
            "List installed extensions with ID, name, version, enabled state, validation errors, service worker state and recognizable CDP targets.",
            obj_schema(json!({}), &[]),
            true,
            false,
            false,
            20_000,
        ),
        d(
            "extension_reload",
            "Reload an extension by extensionId via chrome.runtime.reload() (or Extensions.loadUnpacked fallback) and report old/new target IDs and worker generation.",
            obj_schema(
                json!({
                    "extensionId": s("Chrome extension ID (32 lowercase letters a-p)."),
                }),
                &["extensionId"],
            ),
            false,
            false,
            true,
            30_000,
        ),
        d(
            "extension_trigger_action",
            "Trigger an extension's default action via CDP Extensions.triggerAction on a given tab targetId (or an active non-extension page).",
            obj_schema(
                json!({
                    "extensionId": s("Chrome extension ID."),
                    "targetId": s("Optional tab targetId on which to trigger the default action."),
                }),
                &["extensionId"],
            ),
            false,
            false,
            true,
            20_000,
        ),
        d(
            "extension_uninstall",
            "Uninstall the specified extension via CDP Extensions.uninstall and verify it is removed.",
            obj_schema(
                json!({
                    "extensionId": s("Chrome extension ID to uninstall."),
                }),
                &["extensionId"],
            ),
            false,
            true,
            true,
            30_000,
        ),
        d(
            "extension_open_page",
            "Open an extension popup, options, side_panel, offscreen or custom HTML page in a tab or new window. Documents browser UI constraints for real side panel surfaces.",
            obj_schema(
                json!({
                    "extensionId": s("Chrome extension ID."),
                    "page": s("Logical page: popup, options, side_panel, offscreen, or an extension-relative file path (default popup)."),
                    "mode": json!({"type": "string", "enum": ["tab", "window"], "description": "Open in tab (default) or separate window."}),
                    "width": i("Window width when mode=window (default 420).", 100, 4000),
                    "height": i("Window height when mode=window (default 600).", 100, 4000),
                }),
                &["extensionId"],
            ),
            false,
            false,
            true,
            20_000,
        ),
        d(
            "extension_list_targets",
            "List CDP targets classified as service_worker, popup, options, side_panel, offscreen_document, extension_page, page, and their execution contexts. Content scripts are modeled as isolated-world contextIds on host page targets (not separate targets).",
            obj_schema(
                json!({
                    "includeContexts": b("Enumerate execution contexts including isolated worlds (default true)."),
                    "extensionId": s("Optional extension ID filter."),
                    "includeHostPages": b("When extensionId filter set, also include non-extension page targets (default false)."),
                }),
                &[],
            ),
            true,
            false,
            false,
            45_000,
        ),
        d(
            "extension_evaluate",
            "Evaluate synchronous or async (Promise) JavaScript in a target's session or specific execution contextId (e.g., a content script isolated world). Returns JSON-serializable results and real exception details.",
            obj_schema(
                json!({
                    "targetId": s("CDP target ID (or pass extensionId to evaluate in the extension worker)."),
                    "extensionId": s("Optional extension ID alternative when evaluating in its service worker."),
                    "contextId": i("Optional numeric CDP Runtime executionContextId (isolated-world context IDs come from extension_list_targets).", 1, 2147483647),
                    "expression": s("JavaScript expression to evaluate."),
                    "awaitPromise": b("Await Promise results (default true)."),
                    "returnByValue": b("Return JSON value by value (default true)."),
                    "userGesture": b("Treat evaluation as user gesture (default true)."),
                    "timeoutMs": i("Evaluation timeout in ms (default 15000).", 500, 120000),
                }),
                &["expression"],
            ),
            false,
            true,
            true,
            130_000,
        ),
        d(
            "extension_console_read",
            "Read captured console messages with filters for level, targetId, extensionId, Service Worker inclusion, cursor/sinceSeq and page/pageSize. Bounded ring buffer (2000 entries).",
            obj_schema(
                json!({
                    "level": json!({
                        "description": "Console level string or array of levels (log, info, warn/warning, error, debug).",
                        "oneOf": [ {"type": "string"}, {"type": "array", "items": {"type": "string"}} ]
                    }),
                    "targetId": s("Filter by CDP targetId."),
                    "extensionId": s("Filter by extension ID."),
                    "includeServiceWorker": b("Include Service Worker console events (default true)."),
                    "serviceWorkerOnly": b("Return only Service Worker console events (default false)."),
                    "sinceSeq": i("Only return entries with seq greater than this cursor.", 0, 9_007_199_254_740_991i64),
                    "cursor": i("Alias for sinceSeq.", 0, 9_007_199_254_740_991i64),
                    "sinceTimestampMs": i("Only return entries at or after epoch ms timestamp.", 0, 9_007_199_254_740_991i64),
                    "textContains": s("Substring filter on console text."),
                    "page": i("1-based page number when not using cursor (default 1).", 1, 1_000_000),
                    "pageSize": i("Page size (default 100, max 1000).", 1, 1000),
                    "limit": i("Alias for pageSize.", 1, 1000),
                }),
                &[],
            ),
            true,
            false,
            false,
            10_000,
        ),
        d(
            "extension_exception_read",
            "Read captured uncaught exceptions and unhandled Promise rejections with stack frames and script sourceMapUrl links (bounded ring buffer).",
            obj_schema(
                json!({
                    "extensionId": s("Filter by extension ID."),
                    "targetId": s("Filter by target ID."),
                    "serviceWorkerOnly": b("Only exceptions from Service Worker targets (default false)."),
                    "textContains": s("Substring filter on exception description/text."),
                    "sinceSeq": i("Only return exceptions after this sequence cursor.", 0, 9_007_199_254_740_991i64),
                    "limit": i("Maximum entries returned (default 100, max 1000).", 1, 1000),
                    "page": i("1-based page number (default 1).", 1, 1_000_000),
                }),
                &[],
            ),
            true,
            false,
            false,
            10_000,
        ),
        d(
            "extension_send_message",
            "Test chrome.runtime.sendMessage or chrome.tabs.sendMessage channels. Requires confirm=true to explicitly authorize message testing; returns real listener response or lastError.",
            obj_schema(
                json!({
                    "extensionId": s("Target extension ID."),
                    "message": json!({"description": "JSON message payload to send (any JSON value)."}),
                    "kind": json!({"type": "string", "enum": ["runtime", "tab"], "description": "Message channel (default runtime)."}),
                    "targetId": s("Optional explicit sender targetId for runtime messages (defaults to an extension page/popup context so SW listeners receive it)."),
                    "tabId": i("Chrome tab ID for kind=tab (alternative to urlPattern).", 1, 2147483647),
                    "urlPattern": s("URL pattern to resolve a Chrome tabId via chrome.tabs.query for kind=tab."),
                    "confirm": b("Must be true to authorize sending test messages."),
                    "timeoutMs": i("Round-trip timeout ms (default 10000).", 1000, 60000),
                }),
                &["extensionId", "confirm"],
            ),
            false,
            false,
            true,
            30_000,
        ),
        d(
            "extension_storage_read",
            "Read chrome.storage local, session, sync or managed items via CDP Extensions.getStorageItems with optional key filtering.",
            obj_schema(
                json!({
                    "extensionId": s("Extension ID."),
                    "storageArea": json!({"type": "string", "enum": ["local", "session", "sync", "managed"], "description": "Storage area (default local)."}),
                    "keys": json!({"type": "array", "items": {"type": "string"}, "description": "Optional keys to read."}),
                }),
                &["extensionId"],
            ),
            true,
            false,
            false,
            20_000,
        ),
        d(
            "extension_storage_write",
            "Write, remove or clear chrome.storage items. Restricted to extensions loaded from authorized project directories or installed via this server, and ALWAYS requires confirm=true (dangerous remove/clear explicitly confirmed).",
            obj_schema(
                json!({
                    "extensionId": s("Extension ID."),
                    "storageArea": json!({"type": "string", "enum": ["local", "session", "sync", "managed"], "description": "Storage area (default local)."}),
                    "operation": json!({"type": "string", "enum": ["set", "remove", "clear"], "description": "Operation to perform."}),
                    "values": json!({"type": "object", "description": "Key/value map for operation=set (<=100 keys, <=2 MiB)."}),
                    "keys": json!({"type": "array", "items": {"type": "string"}, "description": "Keys for operation=remove (1..=500)."}),
                    "confirm": b("Must be true to confirm the storage mutation."),
                }),
                &["extensionId", "operation", "confirm"],
            ),
            false,
            true,
            true,
            30_000,
        ),
        d(
            "extension_network_start",
            "Enable Network domain per Target (before the action under test) and capture request/response/finished/failed events. Cookies, Authorization, Set-Cookie and token query params are redacted. Response bodies are off by default and stored on disk when enabled. Follows Service Worker restarts by default.",
            obj_schema(
                json!({
                    "targetId": s("Target ID to enable Network on (Service Worker, popup/options page, offscreen background_page, or page hosting content scripts)."),
                    "targetIds": json!({"type": "array", "items": {"type": "string"}, "description": "Multiple explicit target IDs to capture simultaneously."}),
                    "extensionId": s("Extension ID alternative to targetId (uses extension worker and follows its restarts)."),
                    "followWorker": b("Follow Service Worker restarts by attaching to new SW targets (default true)."),
                    "includeBodies": b("Fetch response bodies into local artifact files on disk (default false)."),
                    "maxBodyBytes": i("Max bytes per response body stored on disk (default 65536, max 262144).", 1024, 262144),
                }),
                &[],
            ),
            false,
            false,
            true,
            30_000,
        ),
        d(
            "extension_network_stop",
            "Stop a network capture by captureId, release Network.enable references and return status summary (records remain readable via extension_network_read).",
            obj_schema(
                json!({
                    "captureId": s("Capture ID returned by extension_network_start."),
                }),
                &["captureId"],
            ),
            false,
            false,
            true,
            20_000,
        ),
        d(
            "extension_network_read",
            "Read captured network entries filtered by urlContains, method, targetId, failedOnly and cursor, with durations, status, resourceType and redacted headers.",
            obj_schema(
                json!({
                    "captureId": s("Capture ID."),
                    "urlContains": s("Substring filter on redacted URL."),
                    "method": s("HTTP method filter (e.g. GET, POST)."),
                    "targetId": s("Filter by CDP targetId."),
                    "failedOnly": b("Only failed requests (default false)."),
                    "afterOrder": i("Only return records with order greater than cursor.", 0, 9_007_199_254_740_991i64),
                    "cursor": i("Alias for afterOrder.", 0, 9_007_199_254_740_991i64),
                    "limit": i("Max entries returned (default 100, max 500).", 1, 500),
                }),
                &["captureId"],
            ),
            true,
            false,
            false,
            15_000,
        ),
        d(
            "extension_metrics_read",
            "Return real Performance.getMetrics metrics for a target. Pages also report long tasks from PerformanceObserver; Service Workers report CPU/heap/task metrics and restart state without fabricating LCP/CLS.",
            obj_schema(
                json!({
                    "targetId": s("Target ID."),
                }),
                &["targetId"],
            ),
            true,
            false,
            false,
            15_000,
        ),
        d(
            "extension_trace_start",
            "Start a real Chromium Trace capture (Tracing.start ReportEvents) on a target session or browser root session.",
            obj_schema(
                json!({
                    "targetId": s("Optional target ID to trace; omit for browser root session tracing."),
                    "categories": s("Comma-separated tracing categories (sensible devtools.timeline/v8/blink defaults used when omitted)."),
                }),
                &[],
            ),
            false,
            false,
            true,
            20_000,
        ),
        d(
            "extension_trace_stop",
            "Stop trace collection, wait for Tracing.tracingComplete, write trace.json.gz (plus bounded trace.json) into artifact_dir and return size, SHA-256 and event/duration summary.",
            obj_schema(
                json!({
                    "traceId": s("Trace ID returned by extension_trace_start."),
                }),
                &["traceId"],
            ),
            false,
            false,
            true,
            35_000,
        ),
        d(
            "extension_heap_snapshot",
            "Capture a V8 heap snapshot via HeapProfiler.takeHeapSnapshot into artifact_dir and return file path, size and SHA-256 (never inline in MCP context).",
            obj_schema(
                json!({
                    "targetId": s("Target ID."),
                }),
                &["targetId"],
            ),
            false,
            false,
            true,
            75_000,
        ),
        d(
            "extension_stream_start",
            "Start a live JPEG screencast on a visual page target via Page.startScreencast. Returns authenticated MJPEG/WebSocket/latest.jpg endpoint URLs WITHOUT embedding tokens. Audio is not supported.",
            obj_schema(
                json!({
                    "targetId": s("Visual page target ID (use host page targetId for content scripts; service workers return NON_VISUAL_TARGET)."),
                    "fps": i("Target max delivery fps (default 10; capped by server max_stream_fps).", 1, 120),
                    "maxWidth": i("Maximum screencast width in px (default 1280).", 64, 4096),
                    "maxHeight": i("Maximum screencast height in px (default 800).", 64, 4096),
                    "quality": i("JPEG quality 1-100 (default 80).", 1, 100),
                    "format": json!({"type": "string", "enum": ["jpeg"], "description": "Image format (only jpeg supported)."}),
                    "unconsumedTimeoutSec": i("Stop capture if no client ever connects within this many seconds (default 300).", 10, 3600),
                }),
                &["targetId"],
            ),
            false,
            false,
            true,
            20_000,
        ),
        d(
            "extension_stream_list",
            "List running streams with stream ID, target metadata, configured and measured fps, resolution, client counts, frame/dropped counts and token-free endpoint URLs.",
            obj_schema(json!({}), &[]),
            true,
            false,
            false,
            10_000,
        ),
        d(
            "extension_stream_stop",
            "Stop a live stream by streamId, call Page.stopScreencast and release resources, even if clients remain connected.",
            obj_schema(
                json!({
                    "streamId": s("Stream ID returned by extension_stream_start."),
                }),
                &["streamId"],
            ),
            false,
            false,
            true,
            15_000,
        ),
        d(
            "extension_snapshot",
            "Capture a fresh screenshot via Page.captureScreenshot. Optionally save to an authorized artifact/project path and return an MCP image content block.",
            obj_schema(
                json!({
                    "targetId": s("Visual page target ID."),
                    "quality": i("JPEG quality (default 85).", 1, 100),
                    "savePath": s("Optional output file path inside artifact_dir or authorized project roots."),
                    "returnImage": b("Include image content block in MCP response (default true when no savePath)."),
                }),
                &["targetId"],
            ),
            true,
            false,
            false,
            20_000,
        ),
        d(
            "extension_stream_latest_frame",
            "Return the latest frame of an active stream as an MCP image content block plus JSON metadata. Intended for agent inspection of a single frame, NOT continuous video (use MJPEG/WebSocket endpoints).",
            obj_schema(
                json!({
                    "streamId": s("Stream ID (or pass targetId of a running stream)."),
                    "targetId": s("Target ID with an active stream when streamId is not given."),
                    "waitMs": i("Max time to wait for first frame (default 3000 ms).", 100, 15000),
                }),
                &[],
            ),
            true,
            false,
            false,
            20_000,
        ),
    ];

    defs.into_iter()
        .map(|def| {
            let input_arc = to_json_map(&def.input);
            let mut ann = rmcp::model::ToolAnnotations::new()
                .read_only(def.read_only)
                .idempotent(def.read_only)
                .destructive(def.destructive);
            ann.open_world_hint = Some(false);
            let tool = Tool::new(def.name, def.desc, input_arc)
                .with_raw_output_schema(to_json_map(&json!({
                    "type": "object",
                    "description": "Structured result; errors carry ok=false, code, message and httpStatus."
                })))
                .with_annotations(ann);
            ToolSpec {
                tool,
                timeout_ms: def.timeout_ms,
                mutating: def.mutating,
            }
        })
        .collect()
}
