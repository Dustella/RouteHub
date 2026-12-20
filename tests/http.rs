use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use reqwest::header::{AUTHORIZATION, LOCATION};
use routehub::server;

struct Hub {
    base: String,
    config: PathBuf,
    app: Arc<server::App>,
    client: reqwest::Client,
    _dir: tempfile::TempDir,
}

impl Hub {
    async fn start(toml: &str, scripts: &[(&str, &str)]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        for (name, source) in scripts {
            std::fs::write(dir.path().join(name), source).unwrap();
        }
        let config_path = dir.path().join("routehub.toml");
        std::fs::write(&config_path, toml).unwrap();
        let app = Arc::new(server::App::load(config_path.clone()).unwrap());
        let base = serve(server::router(app.clone())).await;
        let client = reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).build().unwrap();
        Self { base, config: config_path, app, client, _dir: dir }
    }

    async fn get(&self, path: &str) -> reqwest::Response {
        self.client.get(format!("{}{path}", self.base)).send().await.unwrap()
    }

    async fn text(&self, path: &str) -> (StatusCode, String) {
        let response = self.get(path).await;
        (response.status(), response.text().await.unwrap())
    }
}

async fn json<T: serde::de::DeserializeOwned>(response: reqwest::Response) -> T {
    serde_json::from_str(&response.text().await.unwrap()).unwrap()
}

async fn serve(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });
    format!("http://{addr}")
}

#[tokio::test(flavor = "multi_thread")]
async fn redirects_and_token_protection() {
    let hub = Hub::start(
        r#"
        [[route]]
        path = "/gh"
        redirect = "https://github.com/Dustella"

        [[route]]
        path = "/repo/*"
        redirect = "https://github.com/Dustella/{rest}"
        status = 301
        keep_query = true
        token = "s3cret"
        "#,
        &[],
    )
    .await;

    let response = hub.get("/gh").await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(response.headers()[LOCATION], "https://github.com/Dustella");

    assert_eq!(hub.get("/repo/RouteHub/issues?q=1").await.status(), StatusCode::NOT_FOUND);
    assert_eq!(hub.get("/repo/RouteHub/issues?q=1&token=wrong").await.status(), StatusCode::NOT_FOUND);
    let response = hub.get("/repo/RouteHub/issues?q=1&token=s3cret").await;
    assert_eq!(response.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(response.headers()[LOCATION], "https://github.com/Dustella/RouteHub/issues?q=1");

    let response =
        hub.client.get(format!("{}/repo/x", hub.base)).header(AUTHORIZATION, "Bearer s3cret").send().await.unwrap();
    assert_eq!(response.headers()[LOCATION], "https://github.com/Dustella/x");

    assert_eq!(hub.get("/missing").await.status(), StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread")]
async fn script_receives_request_and_its_secrets() {
    let hub = Hub::start(
        r#"
        [[route]]
        path = "/echo/*"
        script = "echo.js"
        token = "t"
        secrets = { GREETING = "hello" }
        "#,
        &[(
            "echo.js",
            "export default async (req, ctx) => ({
                method: req.method, url: req.url, rest: req.rest, query: req.query,
                agent: req.headers.get('User-Agent'), body: req.body, greeting: ctx.secrets.GREETING,
            });",
        )],
    )
    .await;

    let response = hub
        .client
        .post(format!("{}/echo/a/b?x=1&token=t&x=2&y=%20", hub.base))
        .header("user-agent", "clash.meta")
        .body("payload")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "application/json");
    let body: serde_json::Value = json(response).await;
    assert_eq!(
        body,
        serde_json::json!({
            "method": "POST",
            "url": "/echo/a/b?x=1&x=2&y=%20",
            "rest": "a/b",
            "query": { "x": "1", "y": " " },
            "agent": "clash.meta",
            "body": "payload",
            "greeting": "hello",
        })
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn script_limits_are_enforced_and_the_server_survives() {
    let hub = Hub::start(
        r#"
        [limits]
        timeout_ms = 300
        memory_mb = 8

        [[route]]
        path = "/spin"
        script = "spin.js"
        [[route]]
        path = "/escape"
        script = "escape.js"
        [[route]]
        path = "/hog"
        script = "hog.js"
        [[route]]
        path = "/recurse"
        script = "recurse.js"
        [[route]]
        path = "/pending"
        script = "pending.js"
        [[route]]
        path = "/throws"
        script = "throws.js"
        [[route]]
        path = "/bad-status"
        script = "bad-status.js"
        [[route]]
        path = "/ok"
        script = "ok.js"
        limits = { timeout_ms = 5000 }
        "#,
        &[
            ("spin.js", "export default () => { for (;;) {} };"),
            ("escape.js", "export default () => { try { for (;;) {} } catch { return 'escaped'; } };"),
            ("hog.js", "export default () => { const a = []; for (;;) a.push('x'.repeat(4096)); };"),
            ("recurse.js", "const f = (n) => f(n + 1) + 1; export default () => f(0);"),
            ("pending.js", "export default () => new Promise(() => {});"),
            ("throws.js", "export default () => { throw new Error('boom'); };"),
            ("bad-status.js", "export default () => new Response('x', { status: 42 });"),
            ("ok.js", "export default () => Response.redirect('https://example.com/', 307);"),
        ],
    )
    .await;

    for path in ["/spin", "/escape"] {
        let started = Instant::now();
        let (status, body) = hub.text(path).await;
        assert_eq!((status, body.as_str()), (StatusCode::GATEWAY_TIMEOUT, "script timed out"), "{path}");
        assert!(started.elapsed() < Duration::from_secs(3), "{path} took {:?}", started.elapsed());
    }
    for path in ["/hog", "/recurse", "/pending", "/throws", "/bad-status"] {
        assert_eq!(hub.text(path).await, (StatusCode::INTERNAL_SERVER_ERROR, "script error".to_owned()), "{path}");
    }
    let response = hub.get("/ok").await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(response.headers()[LOCATION], "https://example.com/");
}

#[tokio::test(flavor = "multi_thread")]
async fn fetch_blocks_private_addresses_and_counts_requests() {
    let upstream = serve(
        Router::new()
            .route("/text", get(|| async { ([("x-up", "1")], "hi") }))
            .route("/big", get(|| async { "x".repeat(2048) })),
    )
    .await;
    let attempt = "export default async (req, ctx) => {
        const results = [];
        for (const url of ctx.secrets.URLS.split(' ')) {
            try {
                const r = await fetch(url);
                results.push(`${r.status} ${r.headers.get('X-Up')} ${(await r.text()).length}`);
            } catch (e) {
                results.push(e.message);
            }
        }
        return results;
    };";
    let hub = Hub::start(
        &format!(
            r#"
            [[route]]
            path = "/guarded"
            script = "attempt.js"
            secrets = {{ URLS = "{upstream}/text http://localhost:1/ file:///etc/passwd" }}

            [[route]]
            path = "/open"
            script = "attempt.js"
            allow_private_network = true
            limits = {{ max_fetches = 2, max_fetch_bytes = 1024 }}
            secrets = {{ URLS = "{upstream}/text {upstream}/big {upstream}/text" }}
            "#
        ),
        &[("attempt.js", attempt)],
    )
    .await;

    let guarded: Vec<String> = json(hub.get("/guarded").await).await;
    assert!(guarded[0].ends_with("is not a public address"), "{guarded:?}");
    assert!(guarded[1].contains("does not resolve to a public address"), "{guarded:?}");
    assert!(guarded[2].contains("unsupported URL scheme"), "{guarded:?}");

    let open: Vec<String> = json(hub.get("/open").await).await;
    assert_eq!(open[0], "200 1 2");
    assert_eq!(open[1], "response body exceeds 1024 bytes");
    assert_eq!(open[2], "max_fetches (2) exceeded");
}

/// A DoH endpoint answering `A 203.0.113.7` for `sailing.node` and REFUSED for anything else.
async fn fake_doh(body: Bytes) -> ([(&'static str, &'static str); 1], Vec<u8>) {
    let query = body.to_vec();
    let mut i = 12;
    let mut labels = Vec::new();
    while query[i] != 0 {
        let len = usize::from(query[i]);
        labels.push(String::from_utf8(query[i + 1..i + 1 + len].to_vec()).unwrap());
        i += len + 1;
    }
    let qtype = u16::from_be_bytes([query[i + 1], query[i + 2]]);
    let mut reply = query.clone();
    reply[2] |= 0x80;
    if labels.join(".") != "sailing.node" {
        reply[3] = (reply[3] & 0xf0) | 5;
    } else if qtype == 1 {
        reply[6..8].copy_from_slice(&1u16.to_be_bytes());
        reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 203, 0, 113, 7]);
    }
    ([("content-type", "application/dns-message")], reply)
}

#[tokio::test(flavor = "multi_thread")]
async fn sub_resolver_example_rewrites_servers_and_pins_names() {
    let doh = serve(Router::new().route("/dns-query", post(fake_doh))).await;
    let subscription = format!(
        r#"
dns:
  proxy-server-nameserver: ['{doh}/dns-query#skip-cert-verify=true', 'udp://ignored']
proxies:
  - {{ name: a, type: anytls, server: sailing.node, port: 1, password: p, sni: cdn.example }}
  - {{ name: b, type: trojan, server: sailing.node, port: 2, password: p }}
  - {{ name: c, type: vmess, server: sailing.node, port: 3, uuid: u, tls: true, network: ws, ws-opts: {{ path: /w }} }}
  - {{ name: d, type: ss, server: sailing.node, port: 4, cipher: aes-128-gcm, password: p }}
  - {{ name: e, type: trojan, server: other.example, port: 5, password: p }}
  - {{ name: f, type: vless, server: 9.9.9.9, port: 6, uuid: u }}
"#
    );
    let upstream = serve(Router::new().route(
        "/sub",
        get(move |headers: HeaderMap| {
            let subscription = subscription.clone();
            async move {
                if headers["user-agent"] != "ClashMetaForAndroid/2.11.2.Meta" {
                    return (StatusCode::FORBIDDEN, HeaderMap::new(), String::new());
                }
                let mut out = HeaderMap::new();
                out.insert("subscription-userinfo", "upload=1; download=2; total=3".parse().unwrap());
                (StatusCode::OK, out, subscription)
            }
        }),
    ))
    .await;
    let script =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/examples/scripts/sub-resolver.js")).unwrap();
    let hub = Hub::start(
        &format!(
            r#"
            [[route]]
            path = "/sub"
            script = "sub-resolver.js"
            allow_private_network = true
            secrets = {{ SUBSCRIPTION_URL = "{upstream}/sub" }}

            [[route]]
            path = "/broken"
            script = "sub-resolver.js"
            allow_private_network = true
            secrets = {{ SUBSCRIPTION_URL = "{upstream}/missing" }}
            "#
        ),
        &[("sub-resolver.js", script.as_str())],
    )
    .await;

    let response = hub
        .client
        .get(format!("{}/sub", hub.base))
        .header("user-agent", "ClashMetaForAndroid/2.11.2.Meta")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["subscription-userinfo"], "upload=1; download=2; total=3");
    let doc: serde_json::Value = serde_yaml_ng::from_str(&response.text().await.unwrap()).unwrap();
    assert!(doc.get("dns").is_none(), "only proxies are served");
    let proxies = doc["proxies"].as_array().unwrap();
    let field = |i: usize, key: &str| proxies[i].get(key).cloned();
    let s = |v: &str| Some(serde_json::Value::from(v));

    assert_eq!((field(0, "server"), field(0, "sni")), (s("203.0.113.7"), s("cdn.example")), "explicit sni kept");
    assert_eq!((field(1, "server"), field(1, "sni")), (s("203.0.113.7"), s("sailing.node")), "implicit sni pinned");
    assert_eq!(proxies[2]["ws-opts"], serde_json::json!({ "path": "/w", "headers": { "Host": "sailing.node" } }));
    assert_eq!(field(2, "servername"), None, "ws TLS SNI follows the pinned Host header");
    assert_eq!((field(3, "server"), field(3, "sni")), (s("203.0.113.7"), None), "ss only gets server replaced");
    assert_eq!((field(4, "server"), field(4, "sni")), (s("other.example"), None), "REFUSED names stay");
    assert_eq!(field(5, "server"), s("9.9.9.9"));

    let (status, body) = hub.text("/broken").await;
    assert_eq!((status, body.as_str()), (StatusCode::BAD_GATEWAY, "upstream returned HTTP 404"));
}

#[tokio::test(flavor = "multi_thread")]
async fn reloads_on_change_and_keeps_the_last_good_config() {
    let hub = Hub::start("[[route]]\npath = \"/a\"\nredirect = \"https://a.example/\"\n", &[]).await;
    tokio::spawn(server::watch(hub.app.clone()));
    tokio::time::sleep(Duration::from_millis(100)).await;

    std::fs::write(&hub.config, "[[route]]\npath = \"/b\"\nredirect = \"https://b.example/\"\n").unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while hub.get("/b").await.status() != StatusCode::FOUND {
        assert!(Instant::now() < deadline, "new route never appeared");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(hub.get("/a").await.status(), StatusCode::NOT_FOUND);

    std::fs::write(&hub.config, "[[route]]\npath = \"/c\"\nredirect = \"ftp://broken\"\n").unwrap();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(hub.get("/b").await.status(), StatusCode::FOUND, "a broken config must not replace a good one");
}

#[tokio::test(flavor = "multi_thread")]
async fn reload_endpoint_needs_the_admin_token_and_reports_errors() {
    let first = "[admin]\ntoken = \"adm\"\n[[route]]\npath = \"/a\"\nredirect = \"https://a.example/\"\n";
    let hub = Hub::start(first, &[]).await;
    let reload = |token: Option<&str>| {
        let mut request = hub.client.post(format!("{}/-/reload", hub.base));
        if let Some(token) = token {
            request = request.header(AUTHORIZATION, format!("Bearer {token}"));
        }
        async move {
            let response = request.send().await.unwrap();
            (response.status(), response.text().await.unwrap())
        }
    };

    assert_eq!(hub.text("/-/health").await, (StatusCode::OK, "ok\n".to_owned()));
    assert_eq!(hub.get("/-/reload").await.status(), StatusCode::NOT_FOUND, "reload is POST only");

    let second = format!("{first}[[route]]\npath = \"/b\"\nredirect = \"https://b.example/\"\n");
    std::fs::write(&hub.config, &second).unwrap();
    assert_eq!(reload(None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(reload(Some("wrong")).await.0, StatusCode::NOT_FOUND);
    assert_eq!(hub.get("/b").await.status(), StatusCode::NOT_FOUND, "nothing reloads without a valid token");
    assert_eq!(reload(Some("adm")).await, (StatusCode::OK, "reloaded 2 routes\n".to_owned()));
    assert_eq!(hub.get("/b").await.status(), StatusCode::FOUND);

    std::fs::write(&hub.config, format!("{second}[[route]]\npath = \"/c\"\nredirect = \"ftp://x\"\n")).unwrap();
    let (status, body) = reload(Some("adm")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body.contains("route /c") && body.contains("http(s) URL"), "{body}");
    assert_eq!(hub.get("/b").await.status(), StatusCode::FOUND, "the running config stays");

    let without_admin = Hub::start("[[route]]\npath = \"/a\"\nredirect = \"https://a.example/\"\n", &[]).await;
    let response = without_admin.client.post(format!("{}/-/reload", without_admin.base)).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND, "no admin token configured, no endpoint");
}
