// Runs before every script. Wraps the raw host bindings in `globalThis.__routehub`
// into the public API (fetch, Headers, Response, YAML, dns, console) and leaves
// `__routehub_run`, which the host takes and deletes before the script loads.
(() => {
  const host = globalThis.__routehub;
  delete globalThis.__routehub;

  // Header names are case-insensitive; repeated headers (e.g. set-cookie) stay separate entries.
  class Headers {
    #pairs = [];

    constructor(init) {
      if (init == null) return;
      const entries =
        init instanceof Headers || Array.isArray(init) || typeof init[Symbol.iterator] === 'function'
          ? init
          : Object.entries(init);
      for (const [name, value] of entries) this.append(name, value);
    }

    append(name, value) {
      this.#pairs.push([String(name).toLowerCase(), String(value)]);
    }

    set(name, value) {
      this.delete(name);
      this.append(name, value);
    }

    get(name) {
      const key = String(name).toLowerCase();
      const values = this.#pairs.filter(([k]) => k === key).map(([, v]) => v);
      return values.length ? values.join(', ') : null;
    }

    has(name) {
      const key = String(name).toLowerCase();
      return this.#pairs.some(([k]) => k === key);
    }

    delete(name) {
      const key = String(name).toLowerCase();
      this.#pairs = this.#pairs.filter(([k]) => k !== key);
    }

    forEach(callback, thisArg) {
      for (const [name, value] of this.#pairs) callback.call(thisArg, value, name, this);
    }

    *entries() {
      for (const [name, value] of this.#pairs) yield [name, value];
    }

    *keys() {
      for (const [name] of this.#pairs) yield name;
    }

    *values() {
      for (const [, value] of this.#pairs) yield value;
    }

    [Symbol.iterator]() {
      return this.entries();
    }
  }

  // Bodies are strings; binary bodies are not supported.
  class Response {
    #body;

    constructor(body = null, init = {}) {
      this.status = init.status ?? 200;
      this.statusText = init.statusText ?? '';
      this.headers = new Headers(init.headers);
      this.url = init.url ?? '';
      this.#body = body == null ? '' : String(body);
    }

    get ok() {
      return this.status >= 200 && this.status < 300;
    }

    async text() {
      return this.#body;
    }

    async json() {
      return JSON.parse(this.#body);
    }

    static redirect(url, status = 302) {
      return new Response(null, { status, headers: { location: String(url) } });
    }

    static json(data, init = {}) {
      const response = new Response(JSON.stringify(data), init);
      if (!response.headers.has('content-type')) response.headers.set('content-type', 'application/json');
      return response;
    }

    static [Symbol.for('routehub.serialize')](response) {
      return JSON.stringify({ status: response.status, headers: [...response.headers], body: response.#body });
    }
  }

  // `init.insecure: true` skips TLS certificate verification for this request.
  async function fetch(input, init = {}) {
    const raw = JSON.parse(
      host.fetch(
        JSON.stringify({
          url: String(input),
          method: init.method ?? 'GET',
          headers: [...new Headers(init.headers)],
          body: init.body == null ? null : String(init.body),
          insecure: init.insecure === true,
        }),
      ),
    );
    return new Response(raw.body, { status: raw.status, headers: raw.headers, url: raw.url });
  }

  const YAML = Object.freeze({
    parse: (text) => JSON.parse(host.yamlParse(String(text))),
    stringify: (value) => host.yamlStringify(JSON.stringify(value) ?? 'null'),
  });

  // Resolves through one DNS-over-HTTPS server (RFC 8484):
  // `await dns.resolve('example.com', { server: 'https://1.1.1.1/dns-query', type: 'AAAA' })`
  // returns `{ rcode: 'NOERROR', answers: ['2606:2800:...'] }`.
  const dns = Object.freeze({
    resolve: async (name, options = {}) =>
      JSON.parse(
        host.dns(
          JSON.stringify({
            name: String(name),
            server: String(options.server ?? ''),
            type: options.type ?? 'A',
            insecure: options.insecure === true,
          }),
        ),
      ),
  });

  const format = (args) =>
    args
      .map((arg) => {
        if (typeof arg === 'string') return arg;
        if (arg instanceof Error) return arg.stack ? `${arg}\n${arg.stack}` : String(arg);
        try {
          return JSON.stringify(arg) ?? String(arg);
        } catch {
          return String(arg);
        }
      })
      .join(' ');
  const console = Object.freeze({
    debug: (...args) => host.log('debug', format(args)),
    log: (...args) => host.log('info', format(args)),
    info: (...args) => host.log('info', format(args)),
    warn: (...args) => host.log('warn', format(args)),
    error: (...args) => host.log('error', format(args)),
  });

  Object.assign(globalThis, { Headers, Response, fetch, YAML, dns, console });

  globalThis.__routehub_run = async (handler, requestJson, secretsJson) => {
    if (typeof handler !== 'function') throw new TypeError('the script must `export default` a function');
    const raw = JSON.parse(requestJson);
    const request = Object.freeze({ ...raw, headers: new Headers(raw.headers) });
    const ctx = Object.freeze({ secrets: Object.freeze(JSON.parse(secretsJson)) });
    let response = await handler(request, ctx);
    if (!(response instanceof Response)) {
      if (response == null) response = new Response(null, { status: 204 });
      else if (typeof response === 'string') {
        response = new Response(response, { headers: { 'content-type': 'text/plain; charset=utf-8' } });
      } else response = Response.json(response);
    }
    return Response[Symbol.for('routehub.serialize')](response);
  };
})();
