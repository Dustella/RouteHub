# RouteHub

A small HTTP server for short links and per-request JavaScript routes.

- **Redirect routes** answer `301`/`302`/`303`/`307`/`308` with a fixed or templated `Location`.
- **Script routes** run a JavaScript module in a fresh [QuickJS](https://github.com/quickjs-ng/quickjs) runtime for every request, with a time limit, a heap limit and a budget for outbound requests.

Routes live in one TOML file. RouteHub checks it, and every script it references, once a second and reloads when anything changed; `POST /-/reload` reloads on demand. A configuration that fails to load is logged and the previous one keeps serving.

## Build and run

```sh
cargo build --release
./target/release/routehub --config routehub.toml          # serve
./target/release/routehub --config routehub.toml --check  # validate config and compile scripts
```

Logging follows `RUST_LOG` (default `info`). Put RouteHub behind a reverse proxy for TLS.

### Docker

Version tags publish `ghcr.io/dustella/routehub:<version>` (`linux/amd64`). The image runs as UID 65532 and reads `/etc/routehub/routehub.toml`:

```sh
docker run --rm -p 127.0.0.1:8080:8080 -v "$PWD/config:/etc/routehub:ro" ghcr.io/dustella/routehub:0.1.0
```

Set `listen = "0.0.0.0:8080"` in that config. Mount the config **directory**, not the file: editors and deploy tools replace files by renaming, and a single-file bind mount keeps pointing at the old file.

## Configuration

```toml
listen = "127.0.0.1:8080"     # default
max_concurrent_scripts = 32   # further script runs answer 503

[limits]                      # defaults for every script route
timeout_ms = 10000            # wall clock for the whole run, outbound requests included
memory_mb = 32                # QuickJS heap
max_fetches = 32              # each fetch() and dns.resolve() counts once
max_fetch_bytes = 8388608     # body of one outbound response
max_request_bytes = 1048576   # incoming body handed to the script
max_response_bytes = 8388608  # body the script may return

[admin]
token = { env = "ROUTEHUB_ADMIN_TOKEN" }    # enables POST /-/reload

[[route]]
path = "/gh"
redirect = "https://github.com/Dustella"   # status defaults to 302

[[route]]
path = "/repo/*"                            # prefix route; the remainder is {rest}
redirect = "https://github.com/Dustella/{rest}"
status = 301
keep_query = true                           # append the incoming query string

[[route]]
path = "/sub/main"
script = "scripts/sub-resolver.js"          # relative to the config file
token = { env = "ROUTEHUB_SUB_TOKEN" }      # or a literal string
secrets = { SUBSCRIPTION_URL = { env = "MAIN_SUBSCRIPTION_URL" } }
allow_private_network = false               # default
limits = { timeout_ms = 20000 }             # overrides [limits] field by field
```

- **Matching**: an exact path wins over a `/*` prefix, and a longer prefix wins over a shorter one. Paths are matched as sent, percent-encoding included.
- **Tokens**: a route with `token` needs `?token=…` or `Authorization: Bearer …`. A missing or wrong token answers `404`, the same as a route that does not exist. The `token` parameter is removed before the query reaches the script or a `keep_query` redirect.
- **Secrets** are resolved at load time; a missing environment variable fails the load. A script only sees the secrets of its own route.

`listen` and `max_concurrent_scripts` are read once at startup; changing them needs a restart. Environment variables are read when the configuration loads, but the process environment itself only changes on restart.

### Built-in endpoints

Paths under `/-/` belong to RouteHub; routes cannot use them.

| Endpoint | Answer |
|---|---|
| `GET /-/health` | `200 ok` |
| `POST /-/reload` with `Authorization: Bearer <admin.token>` | `200 reloaded N routes`, or `422` with the load error while the previous configuration keeps serving |

Without `[admin]`, or with a missing or wrong token, `/-/reload` answers `404`.

## Scripts

A script is an ES module whose default export handles the request:

```js
export default async function (request, ctx) {
  const upstream = await fetch(ctx.secrets.SUBSCRIPTION_URL, {
    headers: { 'user-agent': request.headers.get('user-agent') ?? 'clash.meta' },
  });
  const doc = YAML.parse(await upstream.text());
  return new Response(YAML.stringify({ proxies: doc.proxies }), {
    headers: { 'content-type': 'text/yaml; charset=utf-8' },
  });
}
```

`request` has `method`, `url` (path and query), `path`, `rest` (what a `/*` route matched), `query` (first value per name), `headers` (a `Headers`), `body` (string or `null`) and `ip` (the peer address). `ctx.secrets` holds the route's secrets.

The handler may return:

| Value | Response |
|---|---|
| `new Response(body, { status, headers })` | as given |
| `Response.redirect(url, status = 302)` | redirect |
| `Response.json(value)` or any other object | JSON |
| a string | `text/plain` |
| `undefined` / `null` | `204` |

Globals besides the ECMAScript built-ins:

| API | Notes |
|---|---|
| `fetch(url, { method, headers, body, insecure })` | Returns a `Response` with `status`, `ok`, `headers`, `url`, `text()`, `json()`. `insecure: true` skips TLS certificate checks. Redirects are followed, up to 5. |
| `dns.resolve(name, { server, type, insecure })` | DNS-over-HTTPS (RFC 8484) through `server`; `type` is `'A'` (default) or `'AAAA'`. Returns `{ rcode: 'NOERROR', answers: ['1.2.3.4'] }`. |
| `YAML.parse(text)`, `YAML.stringify(value)` | Merge keys (`<<`) are applied on parse. |
| `Headers`, `Response` | Subsets of the Fetch API. |
| `console.log/info/warn/error/debug` | Go to the server log, tagged with the script name. |

Bodies are strings; binary bodies are not supported. There is no `setTimeout` and no module imports: a script is one file.

### Limits and isolation

- **Timeout**: `timeout_ms` covers the whole run. JavaScript is interrupted when it runs out, and a script cannot catch that interruption. A script that exceeds its time answers `504`; any other failure answers `500`, and the details go to the server log.
- **Memory**: `memory_mb` caps the QuickJS heap. Each request gets its own runtime, so no state survives between requests.
- **Private networks**: unless the route sets `allow_private_network = true`, outbound requests can only reach public addresses. Host names are checked after DNS resolution and the checked address is the one dialed. Redirect targets are checked as well. The blocked ranges cover loopback, RFC 1918, link-local, CGNAT, `198.18.0.0/15`, unique-local IPv6 and IPv4-mapped forms of all of these.
- **Outbound requests** do not use `HTTP(S)_PROXY`.

Scripts run inside the server process. The limits guard against buggy scripts, not hostile ones, so only deploy scripts you trust.

## Example: resolving a Clash subscription

[`examples/scripts/sub-resolver.js`](examples/scripts/sub-resolver.js) handles subscriptions whose proxies point at a domain that only the provider's own DNS-over-HTTPS server can resolve. The script works like this:

1. It fetches the subscription and forwards the client's `User-Agent`.
2. It resolves each proxy domain through the DoH servers listed in the subscription's `dns.proxy-server-nameserver` (or `-policy`).
3. It rewrites `server` to the resolved IP.
4. Wherever mihomo would have derived the SNI or a transport `Host` from `server`, it pins that field to the original domain.

The response keeps the `subscription-userinfo` header. Any failure answers `502`, so mihomo keeps its cached copy. [`examples/routehub.toml`](examples/routehub.toml) wires it up next to two redirects.

## License

MIT
