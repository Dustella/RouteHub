//! Runs one script invocation in a fresh QuickJS runtime.
//!
//! Every request gets its own runtime, so heap limits and global state never leak
//! between requests. [`execute`] blocks: call it from `spawn_blocking`. Host calls
//! (`fetch`, `dns.resolve`) run on the server's tokio runtime via [`Handle::block_on`]
//! and are bounded by the time left in the invocation's budget; JavaScript execution
//! is bounded by QuickJS's interrupt handler checking the same deadline.

use std::cell::Cell;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rquickjs::{CatchResultExt, Context, Ctx, Exception, Function, Module, Object, Promise, Runtime, Value};
use serde::{Deserialize, Serialize};
use tokio::runtime::Handle;

use crate::config::{Limits, Script};
use crate::net::{self, Net};

const PRELUDE: &str = include_str!("prelude.js");
const MAX_STACK_BYTES: usize = 512 * 1024;

/// The `request` argument of the script's handler.
#[derive(Serialize)]
pub struct Request {
    pub method: String,
    /// Path plus query string, without the route token.
    pub url: String,
    pub path: String,
    /// What a `/*` route matched after its prefix; empty for exact routes.
    pub rest: String,
    /// Decoded query parameters, first value per name, without the route token.
    pub query: serde_json::Map<String, serde_json::Value>,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    /// Peer address of the connection.
    pub ip: String,
}

/// The script's response, normalized by the prelude.
#[derive(Deserialize, Debug)]
pub struct Output {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

#[derive(Debug)]
pub enum Error {
    Timeout(Duration),
    Script(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout(limit) => write!(f, "script exceeded its {} ms time limit", limit.as_millis()),
            Self::Script(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for Error {}

/// Compiles `source` as a module without running it.
pub fn check_syntax(name: &str, source: &str) -> Result<(), String> {
    let rt = Runtime::new().map_err(|e| e.to_string())?;
    let ctx = Context::full(&rt).map_err(|e| e.to_string())?;
    ctx.with(|ctx| Module::declare(ctx.clone(), name, source).catch(&ctx).map(drop).map_err(|e| format!("{name}: {e}")))
}

pub fn execute(script: &Script, request: &Request, net: &Net, handle: &Handle) -> Result<Output, Error> {
    let limits = script.limits;
    let deadline = Instant::now() + limits.timeout;
    let rt = Runtime::new().map_err(|e| Error::Script(e.to_string()))?;
    rt.set_memory_limit(limits.memory_bytes);
    rt.set_max_stack_size(MAX_STACK_BYTES);
    let interrupted = Arc::new(AtomicBool::new(false));
    let flag = interrupted.clone();
    rt.set_interrupt_handler(Some(Box::new(move || {
        let over = Instant::now() >= deadline;
        if over {
            flag.store(true, Ordering::Relaxed);
        }
        over
    })));
    let ctx = Context::full(&rt).map_err(|e| Error::Script(e.to_string()))?;

    let host = Rc::new(Host {
        net: net.clone(),
        handle: handle.clone(),
        deadline,
        limits,
        allow_private: script.allow_private_network,
        fetches: Cell::new(0),
        route: script.name.clone(),
    });
    let request_json = serde_json::to_string(request).map_err(|e| Error::Script(e.to_string()))?;
    let result = ctx.with(|ctx| run(&ctx, script, &request_json, host));

    if interrupted.load(Ordering::Relaxed) {
        return Err(Error::Timeout(limits.timeout));
    }
    let output = result.map_err(Error::Script)?;
    serde_json::from_str(&output).map_err(|e| Error::Script(format!("internal error: unreadable script output: {e}")))
}

fn run<'js>(ctx: &Ctx<'js>, script: &Script, request_json: &str, host: Rc<Host>) -> Result<String, String> {
    let caught = |e: rquickjs::CaughtError<'js>| e.to_string();
    install_host(ctx, host).catch(ctx).map_err(caught)?;
    ctx.eval::<(), _>(PRELUDE).catch(ctx).map_err(caught)?;
    let globals = ctx.globals();
    let runner: Function = globals.get("__routehub_run").catch(ctx).map_err(caught)?;
    globals.remove("__routehub_run").catch(ctx).map_err(caught)?;

    let module =
        Module::declare(ctx.clone(), script.name.as_str(), script.source.as_str()).catch(ctx).map_err(caught)?;
    let (module, evaluated) = module.eval().catch(ctx).map_err(caught)?;
    settle::<()>(ctx, evaluated)?;
    let handler: Value = module.get("default").catch(ctx).map_err(caught)?;
    let response: Promise =
        runner.call((handler, request_json, script.secrets_json.as_str())).catch(ctx).map_err(caught)?;
    settle(ctx, response)
}

/// Runs the job queue until `promise` settles. Host calls are synchronous, so a promise
/// that is still pending once the queue is empty can never settle.
fn settle<'js, T: rquickjs::FromJs<'js>>(ctx: &Ctx<'js>, promise: Promise<'js>) -> Result<T, String> {
    match promise.finish::<T>() {
        Err(rquickjs::Error::WouldBlock) => Err("the script awaited a promise that never settles".to_owned()),
        result => result.catch(ctx).map_err(|e| e.to_string()),
    }
}

struct Host {
    net: Net,
    handle: Handle,
    deadline: Instant,
    limits: Limits,
    allow_private: bool,
    fetches: Cell<u32>,
    route: String,
}

impl Host {
    /// Counts one outbound request against `max_fetches` and returns the time left.
    fn begin_request(&self) -> Result<Duration, String> {
        let used = self.fetches.get();
        if used >= self.limits.max_fetches {
            return Err(format!("max_fetches ({}) exceeded", self.limits.max_fetches));
        }
        self.fetches.set(used + 1);
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("time limit exceeded".to_owned());
        }
        Ok(remaining)
    }

    fn block_on<T>(&self, remaining: Duration, request: impl Future<Output = Result<T, String>>) -> Result<T, String> {
        self.handle.block_on(async {
            tokio::time::timeout(remaining, request).await.unwrap_or_else(|_| Err("time limit exceeded".to_owned()))
        })
    }

    fn fetch(&self, request: &str) -> Result<String, String> {
        let request: net::FetchRequest =
            serde_json::from_str(request).map_err(|e| format!("invalid fetch arguments: {e}"))?;
        let remaining = self.begin_request()?;
        let client = self.net.client(self.allow_private, request.insecure);
        let response =
            self.block_on(remaining, net::fetch(client, request, self.allow_private, self.limits.max_fetch_bytes))?;
        serde_json::to_string(&response).map_err(|e| e.to_string())
    }

    fn dns(&self, request: &str) -> Result<String, String> {
        let request: net::DnsRequest =
            serde_json::from_str(request).map_err(|e| format!("invalid dns.resolve arguments: {e}"))?;
        let remaining = self.begin_request()?;
        let client = self.net.client(self.allow_private, request.insecure);
        let response = self.block_on(remaining, net::resolve(client, request, self.allow_private))?;
        serde_json::to_string(&response).map_err(|e| e.to_string())
    }
}

fn install_host<'js>(ctx: &Ctx<'js>, host: Rc<Host>) -> rquickjs::Result<()> {
    let bindings = Object::new(ctx.clone())?;

    let h = host.clone();
    let fetch = move |ctx: Ctx<'js>, request: String| -> rquickjs::Result<String> {
        h.fetch(&request).map_err(|e| Exception::throw_message(&ctx, &e))
    };
    bindings.set("fetch", Function::new(ctx.clone(), fetch)?)?;

    let h = host.clone();
    let dns = move |ctx: Ctx<'js>, request: String| -> rquickjs::Result<String> {
        h.dns(&request).map_err(|e| Exception::throw_message(&ctx, &e))
    };
    bindings.set("dns", Function::new(ctx.clone(), dns)?)?;

    let yaml_parse = |ctx: Ctx<'js>, text: String| -> rquickjs::Result<String> {
        yaml_to_json(&text).map_err(|e| Exception::throw_message(&ctx, &format!("YAML.parse: {e}")))
    };
    bindings.set("yamlParse", Function::new(ctx.clone(), yaml_parse)?)?;

    let yaml_stringify = |ctx: Ctx<'js>, json: String| -> rquickjs::Result<String> {
        json_to_yaml(&json).map_err(|e| Exception::throw_message(&ctx, &format!("YAML.stringify: {e}")))
    };
    bindings.set("yamlStringify", Function::new(ctx.clone(), yaml_stringify)?)?;

    let log = move |level: String, message: String| {
        let route = host.route.as_str();
        match level.as_str() {
            "error" => tracing::error!(target: "routehub::script", route, "{message}"),
            "warn" => tracing::warn!(target: "routehub::script", route, "{message}"),
            "debug" => tracing::debug!(target: "routehub::script", route, "{message}"),
            _ => tracing::info!(target: "routehub::script", route, "{message}"),
        }
    };
    bindings.set("log", Function::new(ctx.clone(), log)?)?;

    ctx.globals().set("__routehub", bindings)
}

fn yaml_to_json(text: &str) -> Result<String, String> {
    let mut value: serde_yaml_ng::Value = serde_yaml_ng::from_str(text).map_err(|e| e.to_string())?;
    value.apply_merge().map_err(|e| e.to_string())?;
    serde_json::to_string(&value).map_err(|e| e.to_string())
}

fn json_to_yaml(json: &str) -> Result<String, String> {
    let value: serde_json::Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    serde_yaml_ng::to_string(&value).map_err(|e| e.to_string())
}
