//! Startup configuration from CLI flags and environment variables.
//!
//! Security invariants enforced here:
//! - The bearer token is read from `BROWSEROS_EXT_MCP_TOKEN` (or `--token-env`) and has no
//!   default value. Missing, blank or very short tokens abort startup.
//! - Binding to a non-loopback address requires `--allow-non-loopback` explicitly.
//! - Filesystem roots must canonicalize to existing directories; `artifact_dir` is tracked
//!   separately from project/extension roots.

use std::{
    env,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

use anyhow::{Context, bail};
use clap::Parser;

pub const DEFAULT_TOKEN_ENV: &str = "BROWSEROS_EXT_MCP_TOKEN";
pub const DEFAULT_BIND: &str = "127.0.0.1";
pub const DEFAULT_PORT: u16 = 8788;
pub const DEFAULT_MCP_PATH: &str = "/mcp";

#[derive(Debug, Parser)]
#[command(
    name = "browseros-ext-mcp",
    version,
    about = "BrowserOS neo extension development MCP server (Streamable HTTP + CDP + live screencast)"
)]
pub struct Cli {
    #[arg(long)]
    pub bind: Option<String>,
    #[arg(long)]
    pub port: Option<u16>,
    #[arg(long)]
    pub mcp_path: Option<String>,
    #[arg(long)]
    pub token_env: Option<String>,
    /// Run mutating tools in read-only mode; mutating calls return permission-denied errors.
    #[arg(long, default_value_t = false)]
    pub read_only: bool,

    /// Browser CDP port on 127.0.0.1 to attach to instead of launching a browser.
    #[arg(long)]
    pub cdp_port: Option<u16>,
    /// Path to a BrowserOS neo / Chromium chrome executable to launch with an isolated dev profile.
    #[arg(long)]
    pub launch_browser: Option<PathBuf>,
    /// Isolated user-data-dir for `--launch-browser` (defaults to a fresh temp directory).
    #[arg(long)]
    pub profile_dir: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    pub keep_profile: bool,
    /// Disable Chromium sandbox for the launched dev browser (use only in isolated test VMs/containers).
    #[arg(long, default_value_t = false)]
    pub no_sandbox: bool,

    /// Project/extension root directory that filesystem tools may read or write (repeatable).
    #[arg(long = "authorized-dir")]
    pub authorized_dirs: Vec<PathBuf>,
    /// Root directory for traces, heap snapshots, network bodies and packaged ZIPs.
    #[arg(long)]
    pub artifact_dir: Option<PathBuf>,
    /// Browser Origin value permitted for CORS requests (repeatable; wildcards rejected).
    #[arg(long = "allowed-origin")]
    pub allowed_origins: Vec<String>,
    #[arg(long, default_value_t = false)]
    pub allow_non_loopback: bool,

    #[arg(long)]
    pub max_body_bytes: Option<usize>,
    #[arg(long)]
    pub rate_limit_per_sec: Option<f64>,
    #[arg(long)]
    pub rate_limit_burst: Option<f64>,
    #[arg(long)]
    pub max_streams_global: Option<usize>,
    #[arg(long)]
    pub max_streams_per_target: Option<usize>,
    #[arg(long)]
    pub max_stream_fps: Option<u32>,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub bind: IpAddr,
    pub port: u16,
    pub mcp_path: String,
    pub token_env: String,
    pub token: String,
    pub read_only: bool,
    pub cdp_port: Option<u16>,
    pub launch_browser: Option<PathBuf>,
    pub profile_dir: Option<PathBuf>,
    pub keep_profile: bool,
    pub no_sandbox: bool,
    pub allowed_dirs: Vec<PathBuf>,
    pub artifact_dir: PathBuf,
    pub allowed_origins: Vec<String>,
    pub allow_non_loopback: bool,
    pub max_body_bytes: usize,
    pub rate_limit_per_sec: f64,
    pub rate_limit_burst: f64,
    pub max_streams_global: usize,
    pub max_streams_per_target: usize,
    pub max_stream_fps: u32,
}

impl Config {
    pub fn load(cli: Cli) -> anyhow::Result<Self> {
        let bind_str = cli
            .bind
            .or_else(|| env::var("MCP_BIND").ok())
            .unwrap_or_else(|| DEFAULT_BIND.to_string());
        let bind: IpAddr = bind_str
            .parse()
            .with_context(|| format!("invalid MCP bind address: {bind_str}"))?;
        let allow_non_loopback =
            cli.allow_non_loopback || env_flag("BROWSEROS_EXT_MCP_ALLOW_NON_LOOPBACK");
        if !bind.is_loopback() && !allow_non_loopback {
            bail!(
                "refusing non-loopback bind {bind}: pass --allow-non-loopback explicitly and terminate TLS at a trusted reverse proxy"
            );
        }

        let port = cli
            .port
            .or_else(|| env_u64("MCP_PORT").and_then(|v| u16::try_from(v).ok()))
            .unwrap_or(DEFAULT_PORT);

        let raw_path = cli
            .mcp_path
            .or_else(|| env::var("MCP_PATH").ok())
            .unwrap_or_else(|| DEFAULT_MCP_PATH.to_string());
        let trimmed = raw_path.trim().trim_matches('/');
        if trimmed.is_empty() || trimmed.contains("..") || trimmed.contains(char::is_whitespace) {
            bail!("invalid MCP path: {raw_path}");
        }
        let mcp_path = format!("/{trimmed}");

        let token_env = cli
            .token_env
            .or_else(|| env::var("BROWSEROS_EXT_MCP_TOKEN_ENV").ok())
            .unwrap_or_else(|| DEFAULT_TOKEN_ENV.to_string());
        let token = env::var(&token_env).with_context(|| {
            format!("required token environment variable {token_env} is not set")
        })?;
        if token.trim().is_empty() {
            bail!(
                "token environment variable {token_env} is empty; refusing to start unauthenticated service"
            );
        }
        if token.chars().count() < 8 {
            bail!("token in {token_env} must be at least 8 characters long");
        }

        let mut allowed_dirs: Vec<PathBuf> = cli.authorized_dirs;
        if let Ok(extra) = env::var("BROWSEROS_EXT_MCP_ALLOWED_DIRS") {
            allowed_dirs.extend(env::split_paths(&extra).filter(|p| !p.as_os_str().is_empty()));
        }
        let mut canon_dirs = Vec::new();
        for dir in allowed_dirs {
            let canon = canonical_clean(&dir).with_context(|| {
                format!("authorized directory is not accessible: {}", dir.display())
            })?;
            if !canon.is_dir() {
                bail!("authorized path is not a directory: {}", canon.display());
            }
            if !canon_dirs.contains(&canon) {
                canon_dirs.push(canon);
            }
        }

        let artifact_raw = cli
            .artifact_dir
            .or_else(|| env::var("ARTIFACT_DIR").ok().map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("dist/release"));
        std::fs::create_dir_all(&artifact_raw).with_context(|| {
            format!(
                "cannot create artifact directory {}",
                artifact_raw.display()
            )
        })?;
        let artifact_dir = canonical_clean(&artifact_raw)?;

        let mut allowed_origins = cli.allowed_origins;
        if let Ok(extra) = env::var("BROWSEROS_EXT_MCP_ALLOWED_ORIGINS") {
            allowed_origins.extend(extra.split(',').map(str::trim).map(str::to_string));
        }
        let mut clean_origins = Vec::new();
        for origin in allowed_origins {
            let o = origin.trim().trim_end_matches('/');
            if o.is_empty() {
                continue;
            }
            if o == "*" || o.eq_ignore_ascii_case("null") {
                bail!("wildcard or null CORS origins are not allowed: {o}");
            }
            let parsed =
                url::Url::parse(o).with_context(|| format!("invalid allowed origin: {o}"))?;
            if parsed.scheme() != "http" && parsed.scheme() != "https" {
                bail!("allowed origin must use http or https: {o}");
            }
            let normalized = o.to_ascii_lowercase();
            if !clean_origins.contains(&normalized) {
                clean_origins.push(normalized);
            }
        }

        let max_body_bytes = cli
            .max_body_bytes
            .or_else(|| {
                env_u64("BROWSEROS_EXT_MCP_MAX_BODY_BYTES").and_then(|v| usize::try_from(v).ok())
            })
            .unwrap_or(2 * 1024 * 1024)
            .clamp(64 * 1024, 64 * 1024 * 1024);
        let rate_limit_per_sec = cli.rate_limit_per_sec.unwrap_or(60.0).clamp(1.0, 100_000.0);
        let rate_limit_burst = cli
            .rate_limit_burst
            .unwrap_or(120.0)
            .clamp(1.0, 1_000_000.0);
        let max_streams_global = cli.max_streams_global.unwrap_or(16).clamp(1, 256);
        let max_streams_per_target = cli.max_streams_per_target.unwrap_or(4).clamp(1, 64);
        let max_stream_fps = cli.max_stream_fps.unwrap_or(30).clamp(1, 120);

        let launch_browser = cli
            .launch_browser
            .or_else(|| env::var("BROWSEROS_BINARY").ok().map(PathBuf::from));
        if let Some(exe) = &launch_browser
            && !exe.is_file()
        {
            bail!(
                "launch browser executable does not exist: {}",
                exe.display()
            );
        }

        Ok(Self {
            bind,
            port,
            mcp_path,
            token_env,
            token,
            read_only: cli.read_only,
            cdp_port: cli.cdp_port,
            launch_browser,
            profile_dir: cli.profile_dir,
            keep_profile: cli.keep_profile,
            no_sandbox: cli.no_sandbox,
            allowed_dirs: canon_dirs,
            artifact_dir,
            allowed_origins: clean_origins,
            allow_non_loopback,
            max_body_bytes,
            rate_limit_per_sec,
            rate_limit_burst,
            max_streams_global,
            max_streams_per_target,
            max_stream_fps,
        })
    }

    pub fn socket_addr(&self) -> SocketAddr {
        SocketAddr::new(self.bind, self.port)
    }

    pub fn base_http_url(&self) -> String {
        let host = match self.bind {
            IpAddr::V4(v4) if v4.is_unspecified() => "127.0.0.1".to_string(),
            IpAddr::V6(v6) if v6.is_unspecified() => "::1".to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
            other => other.to_string(),
        };
        format!("http://{host}:{}", self.port)
    }

    /// Checks that an existing or new path lies inside an authorized project root.
    pub fn authorize_project_path(&self, path: &Path, must_exist: bool) -> anyhow::Result<PathBuf> {
        let resolved = resolve_path(path, must_exist)?;
        if self
            .allowed_dirs
            .iter()
            .any(|root| resolved.starts_with(root))
        {
            return Ok(resolved);
        }
        bail!(
            "path {} is outside authorized project directories",
            path.display()
        )
    }

    /// Checks that a path lies inside either authorized project roots or `artifact_dir`.
    pub fn authorize_artifact_path(
        &self,
        path: &Path,
        must_exist: bool,
    ) -> anyhow::Result<PathBuf> {
        let resolved = resolve_path(path, must_exist)?;
        let in_project = self
            .allowed_dirs
            .iter()
            .any(|root| resolved.starts_with(root));
        if in_project || resolved.starts_with(&self.artifact_dir) {
            return Ok(resolved);
        }
        bail!(
            "path {} is outside authorized project and artifact directories",
            path.display()
        )
    }
}

pub fn canonical_clean(path: &Path) -> anyhow::Result<PathBuf> {
    let canon = std::fs::canonicalize(path)?;
    Ok(strip_verbatim(&canon))
}

pub fn strip_verbatim(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

/// Resolves symlinks on the existing ancestor chain and appends any new trailing components.
pub fn resolve_path(path: &Path, must_exist: bool) -> anyhow::Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()?.join(path)
    };
    if must_exist || abs.exists() {
        return canonical_clean(&abs);
    }
    let mut ancestors = Vec::new();
    let mut cursor = abs.as_path();
    loop {
        if cursor.exists() {
            break;
        }
        let name = cursor
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("cannot resolve non-existent path {}", abs.display()))?;
        if name == ".." {
            bail!("path traversal is not allowed: {}", abs.display());
        }
        ancestors.push(name.to_os_string());
        cursor = cursor
            .parent()
            .ok_or_else(|| anyhow::anyhow!("no parent directory for {}", abs.display()))?;
    }
    for component in &ancestors {
        if component == "." || component == ".." {
            bail!(
                "relative traversal components are not allowed: {}",
                abs.display()
            );
        }
    }
    let mut resolved = canonical_clean(cursor)?;
    for component in ancestors.iter().rev() {
        resolved.push(component);
    }
    Ok(resolved)
}

fn env_u64(key: &str) -> Option<u64> {
    env::var(key).ok()?.trim().parse().ok()
}

fn env_flag(key: &str) -> bool {
    env::var(key)
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}
