# RouteHub

A small HTTP server for short links, file-backed pastes and per-request JavaScript routes.

- **Paste routes** return the original file bytes on `GET` and the same headers on `HEAD`.
- **Host routing** keeps multiple domains on one listener separate. All route types support HTTP Basic authentication and access tokens.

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
docker run --rm -p 127.0.0.1:8080:8080 -v "$PWD/config:/etc/routehub:ro" ghcr.io/dustella/routehub:0.3.0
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

### Hosts, pastes and authentication

```toml
[auth.personal]
type = "basic"
realm = "files.example.org"
username = { env = "CONFIG_USERNAME" }
password_hash = { env = "CONFIG_PASSWORD_HASH" }

[[route]]
host = "files.example.org"
path = "/app/config.yaml"
paste = "pastes/app.yaml"
auth = "personal"
title = "App configuration"
language = "yaml"

[[route]]
host = "links.example.org"
path = "/app/config.yaml"
redirect = "https://example.org/setup"
```

A named host has its own exact and prefix routes. RouteHub matches DNS names case-insensitively and ignores a trailing dot and the incoming port. Configure the reverse proxy to preserve `Host`. A path missing on a named host returns `404`. Routes without `host` serve all remaining hosts, so existing single-site configurations work unchanged. Assign all routes a host to reject unknown hosts. The built-in `/-/` endpoints are global, so block public access to `/-/reload` at the proxy.

`paste` names a regular file relative to the TOML file or an absolute path in the container. Expose each file at an exact URL. RouteHub opens the file at config load to check access and again on each authorized `GET` or `HEAD`. Replace files atomically in a trusted directory. Updates take effect on the next request without a reload. A missing file returns `404` at request time. Directories and final symlinks are rejected. With no `[pastes]` section, keep this directory read-only. The editor and write API are disabled by default.

The response is `text/plain; charset=utf-8` with `nosniff` and `Cache-Control: private, no-store`. Line endings and all other bytes are preserved, even for browsers requesting HTML. Optional `title` and `language` metadata do not change the response.

Reference an `[auth.name]` policy with `auth = "name"` on any route. Use one authentication method per route. A route without `auth` or `token` is public.

- `type = "basic"` requires a realm, username and Argon2id v19 PHC `password_hash`. Generate it interactively with `caddy hash-password --algorithm argon2id` and preserve the literal `$` characters. Use HTTPS. Missing or incorrect credentials return `401` with a `WWW-Authenticate` challenge. Scripts do not receive the Basic credential. Two password checks may run concurrently. Excess requests receive `503`.
- `type = "token"` with `token = { env = "READ_TOKEN" }` shares the existing bearer/query-token behavior across routes, including `404` on failure. Inline route `token` is still supported.

### Private Paste library

Enable the editor on a dedicated hostname by adding this section to the example above. Use an existing directory writable by RouteHub. Give the service write access to the parent directories of managed files as well, so it can replace them atomically. Keep the configuration, scripts and credentials outside those writable directories. The Docker image runs as UID 65532.

```toml
[pastes]
host = "files.example.org"
auth = "personal"
write_token = { env = "PASTE_WRITE_TOKEN" }
directory = "/var/lib/routehub"
```

Open `/` or `/-/pastes` over HTTPS with the Basic credentials. `/-/view/app/config.yaml` previews the managed file, while `/app/config.yaml` still returns the original bytes. Only exact paste routes using the same Basic policy may share this host. New pastes have raw URLs under `/p/`. File paths on disk never appear in the API. Preview assets are embedded in the binary and need no external services.

Generate a separate write token with `openssl rand -hex 32`. It must have at least 32 visible ASCII characters and differ from admin and route tokens. Readers can view, copy and download. To save or delete, provide the write token in the page or send `Authorization: Bearer` to the API. Do not include it in a URL. The API also accepts the writer token for reads.

| Request | Effect |
| --- | --- |
| `GET /-/api/pastes` | Returns `items` with metadata and `max_bytes` |
| `GET /-/api/pastes/p/demo.yaml` | JSON metadata, `content` and a quoted `ETag` |
| `PUT /-/api/pastes/p/demo.yaml` with `If-None-Match: *` | Creates from the raw UTF-8 body, returns `201` and metadata |
| `PUT /-/api/pastes/p/demo.yaml` with `If-Match: "…"` | Saves a revision, returns `200` with the new `ETag` |
| `DELETE /-/api/pastes/p/demo.yaml` with `If-Match: "…"` | Removes a user-created paste, returns `204` |

Append the exact raw URL path to `/-/api/pastes` for each item. Managed files support content updates only. For new files, choose a slug with 1–64 ASCII letters, digits, hyphens or underscores starting with a letter or digit. An optional extension follows the same rules with a 16-character limit. `PUT` accepts optional `title` and `language` query parameters. Text must be nonempty and at most 1 MiB. Managed YAML must parse as a nonempty mapping or sequence. Application-specific validation is still the publisher's responsibility.

```sh
base=https://files.example.org/-/api/pastes/p/demo.yaml
api() { printf 'Authorization: Bearer %s\n' "$PASTE_WRITE_TOKEN" | curl -fsS -H @- "$@"; }
api -X PUT -H 'If-None-Match: *' --data-binary @demo.yaml "$base?language=yaml&title=Demo"
etag=$(api "$base" | jq -r .etag)
api -X PUT -H "If-Match: $etag" --data-binary @edited.yaml "$base"
```

Missing version conditions return `428`. On `412`, read the current revision and merge any changes before retrying. Run one writer process per data directory. Concurrent saves in that process are serialized. Coordinate manual file replacements with API writes.

Back up the entire data directory and managed files. New records live under `records/`. Each overwrite or deletion retains one private previous revision in `previous/`, keyed by the lowercase SHA-256 hex of the raw URL path including the leading slash. With writes paused, restore a `.json` file to `records/` under its original name or copy a `.txt` backup over its managed file while preserving permissions. Deletion is recoverable until the backup is overwritten or removed.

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
