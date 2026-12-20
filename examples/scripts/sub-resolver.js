// Clash/mihomo subscription resolver.
//
// Fetches the subscription in ctx.secrets.SUBSCRIPTION_URL (forwarding the caller's
// User-Agent), resolves every proxy `server` domain through the DoH servers the
// subscription itself declares (dns.proxy-server-nameserver-policy, else
// dns.proxy-server-nameserver), and replaces `server` with the resolved IP.
// Names mihomo would otherwise derive from `server` (TLS SNI, transport Host) are
// pinned to the original domain; explicit values are kept. Protocols without such
// fields (ss, socks5, ...) only get `server` replaced.
//
// Any failure answers 502, so mihomo keeps its cached provider file.

const SNI_FIELD = { trojan: 'sni', anytls: 'sni', hysteria: 'sni', hysteria2: 'sni', tuic: 'sni', http: 'sni' };
const PASS_HEADERS = ['subscription-userinfo', 'profile-update-interval', 'profile-web-page-url'];

const isIP = (host) => /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':');
const hasKey = (object, key) => Object.keys(object ?? {}).some((k) => k.toLowerCase() === key);

// Mirrors mihomo's fallbacks (adapter/outbound/{vmess,vless,trojan}.go).
function pinNames(proxy, domain) {
  const type = proxy.type;
  if (type === 'vmess' || type === 'vless') {
    const network = proxy.network ?? 'tcp';
    if (network === 'ws') {
      // TLS SNI falls back to the ws Host header, which falls back to `server`.
      // Non-TLS vless sends a random Host instead, so leave that alone.
      if (!hasKey(proxy['ws-opts']?.headers, 'host') && (type === 'vmess' || proxy.tls)) {
        proxy['ws-opts'] ??= {};
        proxy['ws-opts'].headers ??= {};
        proxy['ws-opts'].headers.Host = domain;
      }
      return;
    }
    if (network === 'http' && !hasKey(proxy['http-opts']?.headers, 'host')) {
      proxy['http-opts'] ??= {};
      proxy['http-opts'].headers ??= {};
      proxy['http-opts'].headers.Host = [domain];
    }
    // TLS SNI, gRPC authority and xhttp Host all fall back to servername, then `server`.
    if (!proxy.servername) proxy.servername = domain;
  } else if (SNI_FIELD[type] && !proxy[SNI_FIELD[type]]) {
    proxy[SNI_FIELD[type]] = domain;
  }
}

function dohServers(dnsConfig, domain) {
  let servers = dnsConfig['proxy-server-nameserver-policy']?.[domain] ?? dnsConfig['proxy-server-nameserver'] ?? [];
  if (typeof servers === 'string') servers = [servers];
  return servers.filter((server) => /^https?:\/\//.test(server));
}

// First A (else AAAA) record; null when every server answered without one.
// Throws when no server answered at all.
async function resolve(domain, servers) {
  let answered = false;
  const errors = [];
  for (const type of ['A', 'AAAA']) {
    for (const entry of servers) {
      // mihomo syntax: https://host[:port]/path[#param&param...]
      const hash = entry.indexOf('#');
      const server = hash < 0 ? entry : entry.slice(0, hash);
      const params = hash < 0 ? [] : entry.slice(hash + 1).split('&');
      try {
        const { answers } = await dns.resolve(domain, { server, type, insecure: params.includes('skip-cert-verify=true') });
        if (answers.length) return answers[0];
        answered = true;
      } catch (error) {
        errors.push(`${server}: ${error.message}`);
      }
    }
  }
  if (!answered) throw new Error(`no DoH server answered for ${domain}: ${errors.join('; ') || 'none declared'}`);
  return null;
}

async function convert(upstream) {
  const doc = YAML.parse(await upstream.text());
  if (!Array.isArray(doc?.proxies)) throw new Error('upstream is not a Clash config with a proxies list');
  const dnsConfig = doc.dns ?? {};
  if (!dnsConfig['proxy-server-nameserver'] && !dnsConfig['proxy-server-nameserver-policy']) {
    throw new Error('upstream declares no proxy-server-nameserver');
  }
  const resolved = new Map();
  for (const proxy of doc.proxies) {
    const server = proxy.server;
    if (typeof server !== 'string' || isIP(server)) continue;
    if (!resolved.has(server)) resolved.set(server, await resolve(server, dohServers(dnsConfig, server)));
    const ip = resolved.get(server);
    if (ip) {
      pinNames(proxy, server);
      proxy.server = ip;
    }
  }
  console.log('resolved', Object.fromEntries(resolved));
  return YAML.stringify({ proxies: doc.proxies });
}

export default async function (request, ctx) {
  try {
    const upstream = await fetch(ctx.secrets.SUBSCRIPTION_URL, {
      headers: { 'user-agent': request.headers.get('user-agent') ?? 'clash.meta' },
    });
    if (!upstream.ok) throw new Error(`upstream returned HTTP ${upstream.status}`);
    const headers = { 'content-type': 'text/yaml; charset=utf-8' };
    for (const name of PASS_HEADERS) {
      const value = upstream.headers.get(name);
      if (value) headers[name] = value;
    }
    return new Response(await convert(upstream), { headers });
  } catch (error) {
    console.warn(error.message);
    return new Response(error.message, { status: 502 });
  }
}
