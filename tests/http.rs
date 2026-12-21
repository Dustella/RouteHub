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

#[tokio::test]
async fn named_hosts_are_isolated_and_pastes_follow_file_replacement() {
    let original = "# 配置\r\nkey: 'value'\r\n\r\n";
    let hub = Hub::start(
        r#"
        [[route]]
        path = "/default"
        redirect = "/outside"
        [[route]]
        host = "Files.Example"
        path = "/app/config.yaml"
        paste = "raw.txt"
        title = "Example"
        language = "yaml"
        [[route]]
        host = "links.example"
        path = "/app/config.yaml"
        redirect = "/elsewhere"
        "#,
        &[("raw.txt", original), ("backup.txt", "private")],
    )
    .await;
    let url = format!("{}/app/config.yaml", hub.base);
    let host = "FILES.example.:443";
    let get = || hub.client.get(&url).header("host", host).header("accept", "text/html");
    let response = get().send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "text/plain; charset=utf-8");
    assert_eq!(response.headers()["x-content-type-options"], "nosniff");
    assert_eq!(response.headers()["cache-control"], "private, no-store");
    assert_eq!(response.bytes().await.unwrap().as_ref(), original.as_bytes());
    let head = hub.client.head(&url).header("host", host).send().await.unwrap();
    assert_eq!(head.headers()["content-length"], original.len().to_string());
    assert!(head.bytes().await.unwrap().is_empty());
    let put = hub.client.put(&url).header("host", host).body("change").send().await.unwrap();
    assert_eq!(put.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(put.headers()["allow"], "GET, HEAD");
    assert_eq!(
        hub.client.get(&url).header("host", "links.example").send().await.unwrap().headers()[LOCATION],
        "/elsewhere"
    );
    assert_eq!(hub.get("/app/config.yaml").await.status(), StatusCode::NOT_FOUND);
    assert_eq!(hub.get("/default").await.status(), StatusCode::FOUND);
    for path in ["/default", "/", "/backup.txt", "/app/config.yaml/more"] {
        let response = hub.client.get(format!("{}{path}", hub.base)).header("host", host).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
    let path = hub.config.with_file_name("raw.txt");
    let next = path.with_extension("next");
    std::fs::write(&next, b"updated without a trailing newline").unwrap();
    std::fs::rename(next, &path).unwrap();
    assert_eq!(get().send().await.unwrap().text().await.unwrap(), "updated without a trailing newline");
    std::fs::remove_file(&path).unwrap();
    assert_eq!(get().send().await.unwrap().status(), StatusCode::NOT_FOUND);
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("backup.txt", &path).unwrap();
        assert_eq!(get().send().await.unwrap().status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
}

#[tokio::test]
async fn basic_auth_challenges_before_serving_and_keeps_credentials_out_of_scripts() {
    use argon2::password_hash::{PasswordHasher, SaltString};
    use argon2::{Algorithm, Argon2, Params, Version};
    let salt = SaltString::encode_b64(b"test-only-salt").unwrap();
    let hasher = Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(64, 1, 1, None).unwrap());
    let hash = hasher.hash_password(b"pass:word", &salt).unwrap();
    let toml = format!(
        r#"
        [auth.personal]
        type = "basic"
        realm = "files.example"
        username = "reader"
        password_hash = "{hash}"
        [auth.links]
        type = "token"
        token = "link-key"
        [[route]]
        path = "/list"
        paste = "list.txt"
        auth = "personal"
        [[route]]
        path = "/script"
        script = "s.js"
        auth = "personal"
        [[route]]
        path = "/go"
        redirect = "/example"
        keep_query = true
        auth = "links"
    "#
    );
    let hub = Hub::start(
        &toml,
        &[("list.txt", "protected"), ("s.js", "export default req => req.headers.get('authorization') ?? 'removed';")],
    )
    .await;
    let get = |path: &str| hub.client.get(format!("{}{path}", hub.base));
    for request in [
        get("/list"),
        get("/list").header(AUTHORIZATION, "Basic !!!"),
        get("/list").basic_auth("reader", Some("wrong")),
        get("/list").basic_auth("other", Some("pass:word")),
        get("/list?token=link-key"),
        get("/script").bearer_auth("link-key"),
        hub.client.head(format!("{}/list", hub.base)),
    ] {
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers()["www-authenticate"], "Basic realm=\"files.example\", charset=\"UTF-8\"");
        assert!(response.bytes().await.unwrap().is_empty());
    }
    let read = |path: &str| get(path).basic_auth("reader", Some("pass:word"));
    assert_eq!(read("/list").send().await.unwrap().text().await.unwrap(), "protected");
    assert_eq!(read("/script").send().await.unwrap().text().await.unwrap(), "removed");
    assert_eq!(read("/go").send().await.unwrap().status(), StatusCode::NOT_FOUND);
    assert_eq!(hub.get("/go?token=link-key&x=1").await.headers()[LOCATION], "/example?x=1");
    std::fs::write(&hub.config, toml.replace(&hash.to_string(), "bad-hash")).unwrap();
    assert!(hub.app.reload().is_err());
    assert_eq!(hub.get("/list").await.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(read("/list").send().await.unwrap().text().await.unwrap(), "protected");
    std::fs::write(&hub.config, toml.replace("reader", "new-reader")).unwrap();
    hub.app.reload().unwrap();
    assert_eq!(read("/list").send().await.unwrap().status(), StatusCode::UNAUTHORIZED);
    assert_eq!(get("/list").basic_auth("new-reader", Some("pass:word")).send().await.unwrap().status(), StatusCode::OK);
}

const WRITER: &str = "test-write-key-only-for-temporary-pastes";

async fn paste_hub() -> Hub {
    use argon2::password_hash::{PasswordHasher, SaltString};
    use argon2::{Algorithm, Argon2, Params, Version};
    let salt = SaltString::encode_b64(b"test-only-salt").unwrap();
    let hasher = Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(64, 1, 1, None).unwrap());
    let hash = hasher.hash_password(b"secret", &salt).unwrap();
    let toml = format!(
        r#"
        [auth.read]
        type = "basic"
        realm = "files.example"
        username = "reader"
        password_hash = "{hash}"
        [pastes]
        host = "FILES.example"
        auth = "read"
        write_token = "{WRITER}"
        directory = "."
        [[route]]
        host = "files.example"
        path = "/app/config.yaml"
        paste = "config.yaml"
        language = "yaml"
        auth = "read"
        [[route]]
        path = "/"
        redirect = "https://example.org"
    "#
    );
    Hub::start(&toml, &[("config.yaml", "ports: [80]\r\n")]).await
}

#[tokio::test]
async fn private_library_requires_separate_write_authority_and_preserves_managed_files() {
    let hub = paste_hub().await;
    let api = "/-/api/pastes/app/config.yaml";
    let read = |path: &str| hub.client.get(format!("{}{path}", hub.base)).header("host", "files.example:8080");
    for path in ["/", "/-/view/app/config.yaml", "/-/pastes", "/-/api/pastes", api] {
        assert_eq!(read(path).send().await.unwrap().status(), StatusCode::UNAUTHORIZED);
    }
    assert_eq!(hub.get("/").await.status(), StatusCode::FOUND);
    assert_eq!(hub.get(api).await.status(), StatusCode::NOT_FOUND);
    let get = |path: &str| read(path).basic_auth("reader", Some("secret"));
    let list: serde_json::Value = json(get("/-/api/pastes").send().await.unwrap()).await;
    assert_eq!(list["items"][0]["path"], "/app/config.yaml");
    assert_eq!(list["items"][0]["managed"], true);
    assert!(list["items"][0].get("content").is_none());
    let doc: serde_json::Value = json(get(api).send().await.unwrap()).await;
    let tag = doc["etag"].as_str().unwrap();
    assert_eq!(doc["content"], "ports: [80]\r\n");
    let put = || hub.client.put(format!("{}{api}", hub.base)).header("host", "files.example").header("if-match", tag);
    let query = hub
        .client
        .put(format!("{}{api}?token={WRITER}", hub.base))
        .header("host", "files.example")
        .header("if-match", tag);
    for unauthorized in [put().basic_auth("reader", Some("secret")), query, put().bearer_auth("bad")] {
        assert_eq!(unauthorized.body("ports: [443]").send().await.unwrap().status(), StatusCode::FORBIDDEN);
    }
    let delete = hub
        .client
        .delete(format!("{}{api}", hub.base))
        .header("host", "files.example")
        .header("if-match", tag)
        .bearer_auth(WRITER);
    assert_eq!(delete.send().await.unwrap().status(), StatusCode::CONFLICT);
    assert_eq!(
        put().bearer_auth(WRITER).body("ports: [").send().await.unwrap().status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(get("/app/config.yaml").send().await.unwrap().text().await.unwrap(), "ports: [80]\r\n");
    assert_eq!(put().bearer_auth(WRITER).body("ports: [443]\r\n").send().await.unwrap().status(), StatusCode::OK);
    assert_eq!(get("/app/config.yaml").send().await.unwrap().text().await.unwrap(), "ports: [443]\r\n");
    let latest: serde_json::Value = json(get(api).send().await.unwrap()).await;
    let path = hub.config.with_file_name("config.yaml");
    let backup = std::fs::read_dir(hub.config.with_file_name("previous")).unwrap().next().unwrap().unwrap().path();
    assert_eq!(std::fs::read(backup).unwrap(), b"ports: [80]\r\n");
    std::fs::write(&path, "ports: [8443]").unwrap();
    let stale = hub
        .client
        .put(format!("{}{api}", hub.base))
        .header("host", "files.example")
        .header("if-match", latest["etag"].as_str().unwrap())
        .bearer_auth(WRITER)
        .body("ports: [8080]");
    assert_eq!(stale.send().await.unwrap().status(), StatusCode::PRECONDITION_FAILED);
    assert_eq!(std::fs::read_to_string(path).unwrap(), "ports: [8443]");
}

#[tokio::test]
async fn conditional_paste_writes_survive_reload_and_never_overwrite_a_competing_save() {
    let hub = paste_hub().await;
    let url = format!("{}/-/api/pastes/p/demo.rs", hub.base);
    let put = || hub.client.put(&url).header("host", "files.example").bearer_auth(WRITER);
    let create = || put().header("if-none-match", "*");
    let get = || hub.client.get(&url).header("host", "files.example").bearer_auth(WRITER);
    let delete =
        |tag: &str| hub.client.delete(&url).header("host", "files.example").bearer_auth(WRITER).header("if-match", tag);
    assert_eq!(put().body("first").send().await.unwrap().status(), StatusCode::PRECONDITION_REQUIRED);
    for invalid in [vec![0xff], Vec::new(), b" \n\t".to_vec()] {
        assert_eq!(create().body(invalid).send().await.unwrap().status(), StatusCode::UNPROCESSABLE_ENTITY);
    }
    assert_eq!(create().body(vec![b'x'; 1_048_577]).send().await.unwrap().status(), StatusCode::PAYLOAD_TOO_LARGE);
    let created = hub
        .client
        .put(format!("{url}?title=示例&language=rust"))
        .header("host", "files.example")
        .bearer_auth(WRITER)
        .header("if-none-match", "*")
        .body("fn main() {}\n")
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let tag = created.headers()["etag"].to_str().unwrap().to_owned();
    assert_eq!(create().body("duplicate").send().await.unwrap().status(), StatusCode::PRECONDITION_FAILED);
    hub.app.reload().unwrap();
    let doc: serde_json::Value = json(get().send().await.unwrap()).await;
    assert_eq!(doc["title"], "示例");
    assert_eq!(doc["language"], "rust");
    assert_eq!(doc["content"], "fn main() {}\n");
    let change = |body| put().header("if-match", tag.as_str()).body(body).send();
    let (a, b) = tokio::join!(change("one"), change("two"));
    let mut results = [a.unwrap().status(), b.unwrap().status()];
    results.sort();
    assert_eq!(results, [StatusCode::OK, StatusCode::PRECONDITION_FAILED]);
    assert_eq!(delete(&tag).send().await.unwrap().status(), StatusCode::PRECONDITION_FAILED);
    let doc: serde_json::Value = json(get().send().await.unwrap()).await;
    assert!(matches!(doc["content"].as_str(), Some("one" | "two")));
    assert_eq!(delete(doc["etag"].as_str().unwrap()).send().await.unwrap().status(), StatusCode::NO_CONTENT);
    hub.app.reload().unwrap();
    assert_eq!(get().send().await.unwrap().status(), StatusCode::NOT_FOUND);
    let backup = std::fs::read_dir(hub.config.with_file_name("previous")).unwrap().next().unwrap().unwrap().path();
    std::fs::copy(&backup, hub.config.with_file_name("records").join(backup.file_name().unwrap())).unwrap();
    let restored: serde_json::Value = json(get().send().await.unwrap()).await;
    assert_eq!(restored["content"], doc["content"]);
    assert_eq!(restored["title"], "示例");
}

#[tokio::test]
async fn dynamic_urls_are_distinct_and_stay_inside_the_paste_namespace() {
    let hub = paste_hub().await;
    for (name, data) in [("Readme", "alpha"), ("readme", "beta")] {
        let url = format!("{}/-/api/pastes/p/{name}", hub.base);
        let created = hub
            .client
            .put(url)
            .header("host", "files.example")
            .bearer_auth(WRITER)
            .header("if-none-match", "*")
            .body(data)
            .send()
            .await
            .unwrap();
        assert_eq!(created.status(), StatusCode::CREATED);
    }
    for (name, data) in [("Readme", "alpha"), ("readme", "beta")] {
        let url = format!("{}/-/api/pastes/p/{name}", hub.base);
        let item: serde_json::Value =
            json(hub.client.get(url).header("host", "files.example").bearer_auth(WRITER).send().await.unwrap()).await;
        assert_eq!(item["content"], data);
    }
    for key in ["/app/other.yaml", "/p/a/b", "/p/%2F", "/p/bad..txt", "/p/.hidden", "/p/-dir"] {
        let response = hub
            .client
            .put(format!("{}/-/api/pastes{key}", hub.base))
            .header("host", "files.example")
            .bearer_auth(WRITER)
            .header("if-none-match", "*")
            .body("invalid")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY, "{key}");
    }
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
