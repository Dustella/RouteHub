//! `routehub.toml`: parsing, validation and secret resolution.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, bail, ensure};
use axum::http::StatusCode;
use serde::Deserialize;

use crate::auth::Auth;
use crate::engine;
use crate::pastes::Site;
use crate::store::{Managed, Store};

const REDIRECT_STATUSES: [u16; 5] = [301, 302, 303, 307, 308];
const MIB: usize = 1024 * 1024;
/// Paths under this prefix belong to RouteHub itself (`/-/health`, `/-/reload`).
pub const RESERVED_PREFIX: &str = "/-/";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default = "default_listen")]
    listen: SocketAddr,
    #[serde(default = "default_max_concurrent_scripts")]
    max_concurrent_scripts: usize,
    #[serde(default)]
    limits: RawLimits,
    admin: Option<RawAdmin>,
    pastes: Option<RawPastes>,
    #[serde(default)]
    auth: BTreeMap<String, RawAuth>,
    #[serde(default, rename = "route")]
    routes: Vec<RawRoute>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAdmin {
    token: SecretSource,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPastes {
    host: String,
    auth: String,
    write_token: SecretSource,
    directory: PathBuf,
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8080))
}

fn default_max_concurrent_scripts() -> usize {
    32
}

#[derive(Deserialize, Default, Clone, Copy)]
#[serde(deny_unknown_fields)]
struct RawLimits {
    timeout_ms: Option<u64>,
    memory_mb: Option<usize>,
    max_fetches: Option<u32>,
    max_fetch_bytes: Option<usize>,
    max_request_bytes: Option<usize>,
    max_response_bytes: Option<usize>,
}

impl RawLimits {
    /// Fields set here win; unset ones come from `fallback`, then from [`Limits::default`].
    fn resolve(self, fallback: RawLimits) -> anyhow::Result<Limits> {
        let d = Limits::default();
        let limits = Limits {
            timeout: self.timeout_ms.or(fallback.timeout_ms).map_or(d.timeout, Duration::from_millis),
            memory_bytes: self.memory_mb.or(fallback.memory_mb).map_or(d.memory_bytes, |mb| mb.saturating_mul(MIB)),
            max_fetches: self.max_fetches.or(fallback.max_fetches).unwrap_or(d.max_fetches),
            max_fetch_bytes: self.max_fetch_bytes.or(fallback.max_fetch_bytes).unwrap_or(d.max_fetch_bytes),
            max_request_bytes: self.max_request_bytes.or(fallback.max_request_bytes).unwrap_or(d.max_request_bytes),
            max_response_bytes: self.max_response_bytes.or(fallback.max_response_bytes).unwrap_or(d.max_response_bytes),
        };
        ensure!(!limits.timeout.is_zero(), "limits.timeout_ms must be greater than 0");
        // QuickJS treats a memory limit of 0 as unlimited.
        ensure!(limits.memory_bytes > 0, "limits.memory_mb must be greater than 0");
        Ok(limits)
    }
}

/// A secret given inline (`"value"`) or read from the environment (`{ env = "NAME" }`).
#[derive(Deserialize)]
#[serde(untagged)]
enum SecretSource {
    Value(String),
    Env { env: String },
}

impl SecretSource {
    fn resolve(&self) -> anyhow::Result<String> {
        match self {
            Self::Value(value) => Ok(value.clone()),
            Self::Env { env } => std::env::var(env).with_context(|| format!("environment variable {env} is not set")),
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum RawAuth {
    Basic { realm: String, username: SecretSource, password_hash: SecretSource },
    Token { token: SecretSource },
}

impl RawAuth {
    fn resolve(self) -> anyhow::Result<Auth> {
        match self {
            Self::Basic { realm, username, password_hash } => {
                Auth::basic(&realm, username.resolve()?, &password_hash.resolve()?)
            }
            Self::Token { token } => Auth::token(token.resolve()?),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRoute {
    host: Option<String>,
    path: String,
    auth: Option<String>,
    paste: Option<PathBuf>,
    title: Option<String>,
    language: Option<String>,
    redirect: Option<String>,
    status: Option<u16>,
    #[serde(default)]
    keep_query: bool,
    script: Option<PathBuf>,
    #[serde(default)]
    secrets: BTreeMap<String, SecretSource>,
    token: Option<SecretSource>,
    #[serde(default)]
    allow_private_network: bool,
    limits: Option<RawLimits>,
}

/// Per-invocation resource limits of a script route.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Wall-clock budget for the whole invocation, host calls included.
    pub timeout: Duration,
    /// QuickJS heap limit.
    pub memory_bytes: usize,
    /// Outbound HTTP requests (`fetch` and `dns.resolve` each count once).
    pub max_fetches: u32,
    /// Largest response body a single outbound request may return.
    pub max_fetch_bytes: usize,
    /// Largest incoming request body handed to the script.
    pub max_request_bytes: usize,
    /// Largest response body the script may return.
    pub max_response_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(10),
            memory_bytes: 32 * MIB,
            max_fetches: 32,
            max_fetch_bytes: 8 * MIB,
            max_request_bytes: MIB,
            max_response_bytes: 8 * MIB,
        }
    }
}

pub struct Config {
    pub listen: SocketAddr,
    pub max_concurrent_scripts: usize,
    pub routes: Routes,
    pub(crate) pastes: Option<Site>,
    /// The config file and every script: a change to any of them triggers a reload.
    pub watched: Vec<PathBuf>,
    admin_token: Option<String>,
}

impl Config {
    /// Bearer token for `POST /-/reload`; the endpoint is disabled without one.
    pub fn admin_token(&self) -> Option<&str> {
        self.admin_token.as_deref()
    }
}

pub struct Route {
    pub path: String,
    pub(crate) auth: Option<Auth>,
    pub action: Action,
}

pub enum Action {
    Redirect { target: String, status: StatusCode, keep_query: bool },
    Script(Arc<Script>),
    Paste { file: PathBuf, title: Option<String>, language: Option<String> },
}

/// Open only the configured regular file. Editors can replace it between requests.
pub(crate) fn open_paste(path: &Path) -> std::io::Result<(fs::File, u64)> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x00200000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "paste must be a regular file"));
    }
    Ok((file, metadata.len()))
}

pub struct Script {
    /// Path of the script file as written in the config, used in logs and stack traces.
    pub name: String,
    pub source: String,
    /// `ctx.secrets`, serialized once at load time.
    pub secrets_json: String,
    pub limits: Limits,
    pub allow_private_network: bool,
}

#[derive(Default)]
struct Paths {
    exact: HashMap<String, Route>,
    prefixes: Vec<(String, Route)>,
}

/// A named host owns its entire namespace. Hostless routes serve other hosts.
#[derive(Default)]
pub struct Routes {
    hosts: HashMap<String, Paths>,
    default: Paths,
}

impl Routes {
    /// Exact paths win, then the longest prefix. The remainder excludes the prefix.
    pub fn find<'p>(&self, host: &str, path: &'p str) -> Option<(&Route, &'p str)> {
        let host = host.strip_suffix('.').unwrap_or(host);
        let folded;
        let host = if host.bytes().any(|c| c.is_ascii_uppercase()) {
            folded = host.to_ascii_lowercase();
            &folded
        } else {
            host
        };
        let paths = self.hosts.get(host).unwrap_or(&self.default);
        if let Some(route) = paths.exact.get(path) {
            return Some((route, ""));
        }
        paths.prefixes.iter().find_map(|(prefix, route)| path.strip_prefix(prefix.as_str()).map(|rest| (route, rest)))
    }

    pub fn len(&self) -> usize {
        self.hosts.values().chain([&self.default]).map(|p| p.exact.len() + p.prefixes.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn normalize_host(mut host: String) -> anyhow::Result<String> {
    host.make_ascii_lowercase();
    if host.ends_with('.') {
        host.pop();
    }
    ensure!(
        host.len() <= 253
            && host.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }),
        "host must be a DNS name without a scheme or port"
    );
    Ok(host)
}

impl RawPastes {
    fn build(
        self,
        base: &Path,
        routes: &mut Routes,
        policies: &HashMap<String, Auth>,
        admin: Option<&str>,
    ) -> anyhow::Result<Site> {
        let host = normalize_host(self.host)?;
        let Some(Auth::Basic(reader)) = policies.get(&self.auth) else {
            bail!("pastes.auth must name a Basic policy");
        };
        let writer = self.write_token.resolve()?;
        ensure!(
            writer.len() >= 32 && writer.bytes().all(|b| b.is_ascii_graphic()),
            "pastes.write_token requires at least 32 visible ASCII characters"
        );
        ensure!(admin != Some(writer.as_str()), "write and admin tokens must differ");
        for paths in routes.hosts.values().chain([&routes.default]) {
            for route in paths.exact.values().chain(paths.prefixes.iter().map(|(_, route)| route)) {
                ensure!(
                    !matches!(&route.auth, Some(Auth::Token(t)) if t.as_ref() == writer),
                    "write and route tokens must differ"
                );
            }
        }
        // Reserve even an empty collection's host, keeping unscoped routes off the editor origin.
        let paths = routes.hosts.entry(host.clone()).or_default();
        ensure!(paths.prefixes.is_empty(), "paste host cannot contain prefix routes");
        let mut managed = Vec::with_capacity(paths.exact.len());
        for route in paths.exact.values() {
            let Action::Paste { file, title, language } = &route.action else {
                bail!("paste host can only contain paste routes");
            };
            ensure!(
                matches!(&route.auth, Some(Auth::Basic(auth)) if Arc::ptr_eq(reader, auth)),
                "paste {} must use auth policy {}",
                route.path,
                self.auth
            );
            let path = &route.path;
            ensure!(
                path != "/p"
                    && !path.starts_with("/p/")
                    && path[1..].split('/').all(|part| {
                        !matches!(part, "" | "." | "..")
                            && part.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                    }),
                "unsupported or reserved managed paste path {path}"
            );
            managed.push(Managed {
                path: path.clone(),
                file: file.clone(),
                title: title.clone().unwrap_or_else(|| path[1..].to_owned()),
                language: language.clone().unwrap_or_else(|| "text".into()),
            });
        }
        let store = Store::new(base.join(self.directory), managed)?;
        Ok(Site { host, reader: reader.clone(), writer, store: Arc::new(store) })
    }
}

pub fn load(path: &Path) -> anyhow::Result<Config> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let raw: RawConfig = toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    ensure!(raw.max_concurrent_scripts > 0, "max_concurrent_scripts must be at least 1");
    let admin_token = raw.admin.map(|admin| admin.token.resolve()).transpose().context("admin.token")?;
    ensure!(admin_token.as_ref().is_none_or(|t| !t.is_empty()), "admin.token must not be empty");
    let base = path.parent().unwrap_or(Path::new("."));

    let mut policies = HashMap::new();
    for (name, policy) in raw.auth {
        ensure!(!name.is_empty(), "auth name must not be empty");
        let auth = policy.resolve().with_context(|| format!("auth.{name}"))?;
        policies.insert(name, auth);
    }
    let mut watched = vec![path.to_path_buf()];
    let mut routes = Routes::default();
    for mut raw_route in raw.routes {
        let paths = match raw_route.host.take() {
            None => &mut routes.default,
            Some(host) => routes.hosts.entry(normalize_host(host)?).or_default(),
        };
        let path = raw_route.path.clone();
        let route = build_route(raw_route, base, raw.limits, &mut watched, &policies)
            .with_context(|| format!("route {path}"))?;
        if let Some(prefix) = path.strip_suffix('*') {
            ensure!(!paths.prefixes.iter().any(|(p, _)| p == prefix), "route {path} is defined twice");
            paths.prefixes.push((prefix.to_owned(), route));
        } else {
            ensure!(!paths.exact.contains_key(&path), "route {path} is defined twice");
            paths.exact.insert(path, route);
        }
    }
    for paths in routes.hosts.values_mut().chain([&mut routes.default]) {
        paths.prefixes.sort_by_key(|(prefix, _)| std::cmp::Reverse(prefix.len()));
    }

    let pastes = raw
        .pastes
        .map(|site| site.build(base, &mut routes, &policies, admin_token.as_deref()))
        .transpose()
        .context("pastes")?;
    Ok(Config {
        listen: raw.listen,
        max_concurrent_scripts: raw.max_concurrent_scripts,
        routes,
        watched,
        admin_token,
        pastes,
    })
}

fn build_route(
    raw: RawRoute,
    base: &Path,
    default_limits: RawLimits,
    watched: &mut Vec<PathBuf>,
    policies: &HashMap<String, Auth>,
) -> anyhow::Result<Route> {
    ensure!(raw.path.starts_with('/'), "path must start with '/'");
    ensure!(!raw.path.starts_with(RESERVED_PREFIX), "paths under {RESERVED_PREFIX} are reserved for RouteHub");
    if let Some(star) = raw.path.find('*') {
        ensure!(star == raw.path.len() - 1 && raw.path.ends_with("/*"), "'*' is only allowed as a trailing '/*'");
    }
    let auth = match (raw.token, raw.auth) {
        (Some(_), Some(_)) => bail!("choose either token or auth"),
        (Some(token), None) => Some(Auth::token(token.resolve().context("token")?)?),
        (None, Some(name)) => Some(policies.get(&name).with_context(|| format!("unknown auth policy {name}"))?.clone()),
        (None, None) => None,
    };
    if raw.paste.is_none() {
        ensure!(raw.title.is_none() && raw.language.is_none(), "title and language are only allowed on paste routes");
    }
    if raw.script.is_none() {
        ensure!(raw.secrets.is_empty(), "secrets are only allowed on script routes");
        ensure!(raw.limits.is_none(), "limits are only allowed on script routes");
        ensure!(!raw.allow_private_network, "allow_private_network is only allowed on script routes");
    }
    if raw.redirect.is_none() {
        ensure!(raw.status.is_none(), "status is only allowed on redirect routes");
        ensure!(!raw.keep_query, "keep_query is only allowed on redirect routes");
    }
    let action = match (raw.redirect, raw.script, raw.paste) {
        (Some(target), None, None) => {
            ensure!(
                target.starts_with("https://") || target.starts_with("http://") || target.starts_with('/'),
                "redirect must be an http(s) URL or start with '/'"
            );
            let code = raw.status.unwrap_or(302);
            ensure!(REDIRECT_STATUSES.contains(&code), "status must be one of {REDIRECT_STATUSES:?}");
            let status = StatusCode::from_u16(code)?;
            Action::Redirect { target, status, keep_query: raw.keep_query }
        }
        (None, Some(script), None) => {
            let file = base.join(&script);
            let source = fs::read_to_string(&file).with_context(|| format!("reading script {}", file.display()))?;
            let name = script.to_string_lossy().replace('\\', "/");
            engine::check_syntax(&name, &source).map_err(|e| anyhow::anyhow!("{e}"))?;
            watched.push(file);
            let secrets = raw
                .secrets
                .iter()
                .map(|(name, source)| Ok((name.as_str(), source.resolve().with_context(|| format!("secret {name}"))?)))
                .collect::<anyhow::Result<BTreeMap<_, _>>>()?;
            Action::Script(Arc::new(Script {
                name,
                source,
                secrets_json: serde_json::to_string(&secrets)?,
                limits: raw.limits.unwrap_or_default().resolve(default_limits)?,
                allow_private_network: raw.allow_private_network,
            }))
        }
        (None, None, Some(paste)) => {
            ensure!(!raw.path.ends_with('*'), "paste requires an exact path");
            let file = base.join(paste);
            open_paste(&file).with_context(|| format!("opening paste {}", file.display()))?;
            Action::Paste { file, title: raw.title, language: raw.language }
        }
        _ => bail!("set exactly one of redirect, script or paste"),
    };
    Ok(Route { path: raw.path, auth, action })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load_str(toml: &str) -> anyhow::Result<Config> {
        let dir = tempfile::tempdir()?;
        fs::write(dir.path().join("ok.js"), "export default () => 'ok';")?;
        fs::write(dir.path().join("broken.js"), "export default () => {")?;
        let path = dir.path().join("routehub.toml");
        fs::write(&path, toml)?;
        load(&path)
    }

    fn error(toml: &str) -> String {
        format!("{:#}", load_str(toml).err().expect("config should be rejected"))
    }

    #[test]
    fn exact_routes_win_over_prefixes_and_longest_prefix_wins() {
        let config = load_str(
            r#"
            [[route]]
            path = "/a/*"
            redirect = "https://short.example/{rest}"
            [[route]]
            path = "/a/b/*"
            redirect = "https://long.example/{rest}"
            [[route]]
            path = "/a/b/c"
            redirect = "https://exact.example"
            "#,
        )
        .unwrap();
        let target = |path| match config.routes.find("example.com", path) {
            Some((Route { action: Action::Redirect { target, .. }, .. }, rest)) => Some((target.as_str(), rest)),
            _ => None,
        };
        assert_eq!(target("/a/b/c"), Some(("https://exact.example", "")));
        assert_eq!(target("/a/b/c/d"), Some(("https://long.example/{rest}", "c/d")));
        assert_eq!(target("/a/x"), Some(("https://short.example/{rest}", "x")));
        assert_eq!(target("/a"), None);
    }

    #[test]
    fn rejects_invalid_routes() {
        let cases = [
            ("[[route]]\npath = \"x\"\nredirect = \"/y\"", "must start with '/'"),
            ("[[route]]\npath = \"/-/reload\"\nredirect = \"/y\"", "reserved for RouteHub"),
            ("[admin]\ntoken = \"\"", "admin.token must not be empty"),
            ("[[route]]\npath = \"/a*b\"\nredirect = \"/y\"", "trailing '/*'"),
            ("[[route]]\npath = \"/a\"\nredirect = \"/y\"\nscript = \"ok.js\"", "exactly one"),
            ("[[route]]\npath = \"/a\"\npaste = \"ok.js\"\nscript = \"ok.js\"", "exactly one"),
            ("[[route]]\npath = \"/*\"\npaste = \"ok.js\"", "exact path"),
            ("[[route]]\npath = \"/a\"\npaste = \"missing\"", "opening paste"),
            ("[[route]]\npath = \"/a\"\npaste = \".\"", "opening paste"),
            ("[[route]]\npath = \"/a\"\nredirect = \"/b\"\nauth = \"absent\"", "unknown auth"),
            ("[[route]]\npath = \"/a\"\nredirect = \"/b\"\nauth = \"x\"\ntoken = \"y\"", "token or auth"),
            ("[[route]]\nhost = \"a:80\"\npath = \"/a\"\nredirect = \"/b\"", "DNS name"),
            ("[[route]]\npath = \"/a\"\nredirect = \"/b\"\nlanguage = \"yaml\"", "only allowed on paste"),
            ("[[route]]\npath = \"/a\"\nredirect = \"/y\"\nstatus = 200", "status must be one of"),
            ("[[route]]\npath = \"/a\"\nredirect = \"ftp://y\"", "http(s) URL"),
            ("[[route]]\npath = \"/a\"\nscript = \"ok.js\"\nstatus = 302", "only allowed on redirect"),
            (
                "[[route]]\npath = \"/a\"\nredirect = \"/y\"\n[[route]]\npath = \"/a\"\nredirect = \"/z\"",
                "defined twice",
            ),
            ("[[route]]\npath = \"/a\"\nscript = \"broken.js\"", "broken.js"),
            ("[[route]]\npath = \"/a\"\nscript = \"missing.js\"", "reading script"),
            (
                "[[route]]\npath = \"/a\"\nscript = \"ok.js\"\nsecrets = { S = { env = \"ROUTEHUB_TEST_UNSET_VAR\" } }",
                "ROUTEHUB_TEST_UNSET_VAR is not set",
            ),
            ("[[route]]\npath = \"/a\"\nscript = \"ok.js\"\nlimits = { memory_mb = 0 }", "memory_mb"),
        ];
        for (toml, expected) in cases {
            let message = error(toml);
            assert!(message.contains(expected), "{toml:?}: {message:?} lacks {expected:?}");
        }
    }

    #[test]
    fn route_limits_override_global_limits_field_by_field() {
        let config = load_str(
            r#"
            [limits]
            timeout_ms = 500
            memory_mb = 4
            [[route]]
            path = "/s"
            script = "ok.js"
            limits = { timeout_ms = 900 }
            "#,
        )
        .unwrap();
        let Some((Route { action: Action::Script(script), .. }, _)) = config.routes.find("example.com", "/s") else {
            panic!("script route missing");
        };
        assert_eq!(script.limits.timeout, Duration::from_millis(900));
        assert_eq!(script.limits.memory_bytes, 4 * MIB);
        assert_eq!(script.limits.max_fetches, Limits::default().max_fetches);
    }
}
