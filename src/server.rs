//! Route lookup, authentication, HTTP responses and hot reload.

use std::borrow::Cow;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use arc_swap::ArcSwap;
use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::header::{
    ALLOW, AUTHORIZATION, CACHE_CONTROL, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, LOCATION, TRANSFER_ENCODING,
    WWW_AUTHENTICATE, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::uri::Authority;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::runtime::Handle;
use tokio::sync::Semaphore;
use tokio_util::io::ReaderStream;
use tracing::{error, info, warn};

use crate::auth::Auth;
use crate::config::{self, Action, Config, Script};
use crate::engine;
use crate::net::Net;

const RELOAD_POLL: Duration = Duration::from_secs(1);
const TOKEN_PARAM: &str = "token";

pub struct App {
    config_path: PathBuf,
    config: ArcSwap<Config>,
    net: Net,
    script_slots: Arc<Semaphore>,
}

impl App {
    pub fn load(config_path: PathBuf) -> anyhow::Result<Self> {
        let config = config::load(&config_path)?;
        Ok(Self {
            script_slots: Arc::new(Semaphore::new(config.max_concurrent_scripts)),
            config: ArcSwap::from_pointee(config),
            net: Net::new()?,
            config_path,
        })
    }

    /// Reads the config file again and swaps it in, returning the new route count. On error
    /// the running configuration stays. `listen` and `max_concurrent_scripts` keep their
    /// startup values.
    pub fn reload(&self) -> anyhow::Result<usize> {
        let config = config::load(&self.config_path)?;
        let current = self.config.load();
        if config.listen != current.listen {
            warn!(old = %current.listen, new = %config.listen, "changing listen needs a restart");
        }
        if config.max_concurrent_scripts != current.max_concurrent_scripts {
            warn!("changing max_concurrent_scripts needs a restart");
        }
        let routes = config.routes.len();
        self.config.store(Arc::new(config));
        Ok(routes)
    }
}

pub fn router(app: Arc<App>) -> Router {
    Router::new().fallback(handle).with_state(app)
}

/// Serves `config_path` until Ctrl-C, reloading it whenever it or one of its scripts changes.
pub async fn run(config_path: PathBuf) -> anyhow::Result<()> {
    let app = Arc::new(App::load(config_path)?);
    let listen = app.config.load().listen;
    info!(routes = app.config.load().routes.len(), "loaded {}", app.config_path.display());
    tokio::spawn(watch(app.clone()));
    let listener = TcpListener::bind(listen).await?;
    info!("listening on http://{listen}");
    axum::serve(listener, router(app).into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

/// Polls the config file and its scripts, reloading when any of them changes. A
/// configuration that fails to load is logged and the previous one kept.
pub async fn watch(app: Arc<App>) {
    let mut seen = fingerprint(&app.config.load().watched);
    let mut tick = tokio::time::interval(RELOAD_POLL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if fingerprint(&app.config.load().watched) == seen {
            continue;
        }
        let app_ = app.clone();
        match tokio::task::spawn_blocking(move || app_.reload()).await {
            Ok(Ok(routes)) => info!(routes, "reloaded {}", app.config_path.display()),
            Ok(Err(e)) => error!("reload failed, keeping the previous configuration: {e:#}"),
            Err(e) => error!("reload panicked, keeping the previous configuration: {e}"),
        }
        // After a failed reload this is the unchanged config's file set at its new state,
        // so the same broken edit is not retried every second.
        seen = fingerprint(&app.config.load().watched);
    }
}

fn fingerprint(paths: &[PathBuf]) -> Vec<Option<(SystemTime, u64)>> {
    paths.iter().map(|path| stamp(path)).collect()
}

fn stamp(path: &Path) -> Option<(SystemTime, u64)> {
    let meta = fs::metadata(path).ok()?;
    Some((meta.modified().ok()?, meta.len()))
}

async fn handle(State(app): State<Arc<App>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, request: Request) -> Response {
    let started = Instant::now();
    let method = request.method().clone();
    // Logged without the query string, which may carry the route token.
    let path = request.uri().path().to_owned();
    let config = app.config.load_full();
    let response = dispatch(&app, &config, peer, request).await;
    info!(%method, %path, status = response.status().as_u16(), ms = started.elapsed().as_millis() as u64, "request");
    response
}

async fn dispatch(app: &Arc<App>, config: &Config, peer: SocketAddr, mut request: Request) -> Response {
    let uri = request.uri().clone();
    let authority;
    let host = if let Some(host) = uri.host() {
        host
    } else if let Some(value) = request.headers().get(HOST) {
        let Ok(parsed) = Authority::try_from(value.as_bytes()) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        if parsed.as_str().contains('@') {
            return StatusCode::BAD_REQUEST.into_response();
        }
        authority = parsed;
        authority.host()
    } else {
        ""
    };
    if let Some(site) = &config.pastes
        && site.handles(host, uri.path())
    {
        return site.respond(request).await;
    }
    if let Some(endpoint) = uri.path().strip_prefix(config::RESERVED_PREFIX) {
        return admin(app, config, endpoint, request.method(), request.headers()).await;
    }
    let Some((route, rest)) = config.routes.find(host, uri.path()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let raw_query = uri.query().unwrap_or("");
    let query = match &route.auth {
        Some(Auth::Token(token)) => {
            if !authorized(request.headers(), raw_query, token) {
                return StatusCode::NOT_FOUND.into_response();
            }
            strip_param(raw_query, TOKEN_PARAM)
        }
        Some(Auth::Basic(policy)) => {
            match policy.accepts(request.headers()).await {
                Ok(true) => {
                    request.headers_mut().remove(AUTHORIZATION);
                }
                Ok(false) => {
                    return (StatusCode::UNAUTHORIZED, [(WWW_AUTHENTICATE, policy.challenge.clone())]).into_response();
                }
                Err(status) => return status.into_response(),
            }
            Cow::Borrowed(raw_query)
        }
        None => Cow::Borrowed(raw_query),
    };
    match &route.action {
        Action::Redirect { target, status, keep_query } => {
            redirect(target, *status, rest, keep_query.then_some(query.as_ref()))
        }
        Action::Script(script) => run_script(app, script.clone(), request, peer, rest.to_owned(), &query).await,
        Action::Paste { file, .. } => serve_paste(file, request.method()).await,
    }
}

async fn serve_paste(file: &Path, method: &Method) -> Response {
    if method != Method::GET && method != Method::HEAD {
        return (StatusCode::METHOD_NOT_ALLOWED, [(ALLOW, "GET, HEAD")]).into_response();
    }
    let file = file.to_owned();
    let (file, len) = match tokio::task::spawn_blocking(move || config::open_paste(&file)).await {
        Ok(Ok(opened)) => opened,
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => return StatusCode::NOT_FOUND.into_response(),
        Ok(Err(e)) => {
            warn!("cannot open paste: {e}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        Body::from_stream(ReaderStream::new(tokio::fs::File::from_std(file)))
    };
    Response::builder()
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(CONTENT_LENGTH, len)
        .header(X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(CACHE_CONTROL, "private, no-store")
        .body(body)
        .expect("static headers and a numeric length")
}

/// `GET /-/health` always answers; `POST /-/reload` needs `Authorization: Bearer <admin.token>`
/// and answers 404, like an unknown path, without it.
async fn admin(app: &Arc<App>, config: &Config, endpoint: &str, method: &Method, headers: &HeaderMap) -> Response {
    match (method, endpoint) {
        (&Method::GET | &Method::HEAD, "health") => "ok\n".into_response(),
        (&Method::POST, "reload") => {
            let token_ok = config
                .admin_token()
                .is_some_and(|token| bearer(headers).is_some_and(|candidate| same_secret(candidate, token)));
            if !token_ok {
                return StatusCode::NOT_FOUND.into_response();
            }
            let app = app.clone();
            match tokio::task::spawn_blocking(move || app.reload()).await {
                Ok(Ok(routes)) => {
                    info!(routes, "reloaded through /-/reload");
                    format!("reloaded {routes} routes\n").into_response()
                }
                Ok(Err(e)) => {
                    warn!("reload through /-/reload failed, keeping the previous configuration: {e:#}");
                    (StatusCode::UNPROCESSABLE_ENTITY, format!("{e:#}\n")).into_response()
                }
                Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("reload panicked: {e}\n")).into_response(),
            }
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

pub(crate) fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers.get(AUTHORIZATION)?.to_str().ok()?.strip_prefix("Bearer ")
}

pub(crate) fn same_secret(candidate: &str, secret: &str) -> bool {
    bool::from(candidate.as_bytes().ct_eq(secret.as_bytes()))
}

fn authorized(headers: &HeaderMap, query: &str, token: &str) -> bool {
    bearer(headers).is_some_and(|candidate| same_secret(candidate, token))
        || form_urlencoded::parse(query.as_bytes())
            .any(|(name, value)| name == TOKEN_PARAM && same_secret(&value, token))
}

/// Drops every `name=…` pair while keeping the other pairs byte-for-byte.
fn strip_param<'q>(query: &'q str, name: &str) -> Cow<'q, str> {
    let is_named = |pair: &&str| form_urlencoded::parse(pair.as_bytes()).next().is_some_and(|(key, _)| key == name);
    if !query.split('&').any(|pair| is_named(&pair)) {
        return Cow::Borrowed(query);
    }
    Cow::Owned(query.split('&').filter(|pair| !pair.is_empty() && !is_named(pair)).collect::<Vec<_>>().join("&"))
}

fn redirect(target: &str, status: StatusCode, rest: &str, query: Option<&str>) -> Response {
    let mut location = target.replace("{rest}", rest);
    if let Some(query) = query.filter(|q| !q.is_empty()) {
        location.push(if location.contains('?') { '&' } else { '?' });
        location.push_str(query);
    }
    match HeaderValue::try_from(location) {
        Ok(location) => (status, [(LOCATION, location)]).into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "invalid redirect target").into_response(),
    }
}

async fn run_script(
    app: &App,
    script: Arc<Script>,
    request: Request,
    peer: SocketAddr,
    rest: String,
    query: &str,
) -> Response {
    let Ok(permit) = app.script_slots.clone().try_acquire_owned() else {
        return (StatusCode::SERVICE_UNAVAILABLE, "too many concurrent script runs").into_response();
    };
    let (parts, body) = request.into_parts();
    let Ok(body) = axum::body::to_bytes(body, script.limits.max_request_bytes).await else {
        return (StatusCode::PAYLOAD_TOO_LARGE, "request body too large").into_response();
    };
    let path = parts.uri.path();
    let input = engine::Request {
        method: parts.method.to_string(),
        url: if query.is_empty() { path.to_owned() } else { format!("{path}?{query}") },
        path: path.to_owned(),
        rest,
        query: form_urlencoded::parse(query.as_bytes()).fold(serde_json::Map::new(), |mut map, (name, value)| {
            map.entry(name.into_owned()).or_insert_with(|| value.into_owned().into());
            map
        }),
        headers: parts
            .headers
            .iter()
            .map(|(name, value)| (name.as_str().to_owned(), String::from_utf8_lossy(value.as_bytes()).into_owned()))
            .collect(),
        body: (!body.is_empty()).then(|| String::from_utf8_lossy(&body).into_owned()),
        ip: peer.ip().to_string(),
    };

    let net = app.net.clone();
    let handle = Handle::current();
    let script_ = script.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        engine::execute(&script_, &input, &net, &handle)
    })
    .await;
    let result = match outcome {
        Ok(Ok(output)) => into_response(output, script.limits.max_response_bytes),
        Ok(Err(error)) => Err(error),
        Err(join) => Err(engine::Error::Script(format!("script runner panicked: {join}"))),
    };
    result.unwrap_or_else(|error| {
        warn!(script = %script.name, "{error}");
        match error {
            engine::Error::Timeout(_) => (StatusCode::GATEWAY_TIMEOUT, "script timed out").into_response(),
            engine::Error::Script(_) => (StatusCode::INTERNAL_SERVER_ERROR, "script error").into_response(),
        }
    })
}

fn into_response(output: engine::Output, max_body: usize) -> Result<Response, engine::Error> {
    let invalid = |message: String| engine::Error::Script(format!("invalid response: {message}"));
    if output.body.len() > max_body {
        return Err(invalid(format!("body exceeds max_response_bytes ({max_body})")));
    }
    let status = StatusCode::from_u16(output.status).map_err(|_| invalid(format!("status {}", output.status)))?;
    let mut headers = HeaderMap::with_capacity(output.headers.len());
    for (name, value) in output.headers {
        let name = HeaderName::try_from(name.as_str()).map_err(|_| invalid(format!("header name {name:?}")))?;
        // The server frames the body itself; copied upstream framing headers would corrupt it.
        if [CONTENT_LENGTH, TRANSFER_ENCODING, CONNECTION].contains(&name) {
            continue;
        }
        let value = HeaderValue::try_from(value).map_err(|_| invalid(format!("value of header {name}")))?;
        headers.append(name, value);
    }
    let mut response = Response::new(Body::from(output.body));
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_only_the_named_parameter_and_keeps_encoding() {
        assert_eq!(strip_param("a=1&token=x&b=%20+", "token"), "a=1&b=%20+");
        assert_eq!(strip_param("token=x", "token"), "");
        assert_eq!(strip_param("tok%65n=x&a=1", "token"), "a=1", "percent-encoded names count");
        assert!(matches!(strip_param("a=1&tokens=2", "token"), Cow::Borrowed("a=1&tokens=2")));
    }

    #[test]
    fn accepts_bearer_or_query_token() {
        let mut headers = HeaderMap::new();
        assert!(authorized(&headers, "a=1&token=s%20t", "s t"));
        assert!(!authorized(&headers, "token=wrong", "s t"));
        assert!(!authorized(&headers, "", "s t"));
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer s t"));
        assert!(authorized(&headers, "", "s t"));
    }

    #[test]
    fn builds_redirect_locations() {
        let location = |target, rest, query| {
            redirect(target, StatusCode::FOUND, rest, query).headers()[LOCATION].to_str().unwrap().to_owned()
        };
        assert_eq!(location("https://a.example/{rest}", "x/y", None), "https://a.example/x/y");
        assert_eq!(location("https://a.example/p", "", Some("q=1")), "https://a.example/p?q=1");
        assert_eq!(location("https://a.example/p?x=1", "", Some("q=1")), "https://a.example/p?x=1&q=1");
        assert_eq!(location("/local", "", Some("")), "/local");
    }
}
