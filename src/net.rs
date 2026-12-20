//! Outbound HTTP for scripts: `fetch`, DNS-over-HTTPS, and the private-network guard.
//!
//! Unless a route sets `allow_private_network`, requests may only reach public
//! addresses. Host names go through [`PublicResolver`], so the address that was
//! checked is the address that gets dialed (no DNS-rebinding window); IP literals,
//! including redirect targets, are checked before connecting.

use std::error::Error as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{ACCEPT, CONTENT_TYPE};
use reqwest::redirect::Policy;
use reqwest::{Client, Method};
use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::dns;

const USER_AGENT: &str = concat!("RouteHub/", env!("CARGO_PKG_VERSION"));
const MAX_REDIRECTS: usize = 5;
const MAX_DNS_MESSAGE: usize = 65_535;

/// One client per (`allow_private_network`, skip-TLS-verification) combination.
#[derive(Clone)]
pub struct Net {
    clients: Arc<[Client; 4]>,
}

impl Net {
    pub fn new() -> anyhow::Result<Self> {
        Ok(Self {
            clients: Arc::new([build(false, false)?, build(false, true)?, build(true, false)?, build(true, true)?]),
        })
    }

    pub fn client(&self, allow_private: bool, insecure: bool) -> &Client {
        &self.clients[usize::from(allow_private) << 1 | usize::from(insecure)]
    }
}

fn build(allow_private: bool, insecure: bool) -> anyhow::Result<Client> {
    let mut builder =
        Client::builder().no_proxy().user_agent(USER_AGENT).connect_timeout(Duration::from_secs(10)).redirect(
            Policy::custom(move |attempt| {
                if attempt.previous().len() >= MAX_REDIRECTS {
                    attempt.error("too many redirects")
                } else if !allow_private && literal_ip(attempt.url()).is_some_and(|ip| !is_public(ip)) {
                    attempt.error("redirect to a non-public address")
                } else {
                    attempt.follow()
                }
            }),
        );
    if !allow_private {
        builder = builder.dns_resolver(Arc::new(PublicResolver));
    }
    if insecure {
        builder = builder.tls_danger_accept_invalid_certs(true);
    }
    Ok(builder.build()?)
}

/// Resolves through the OS resolver and drops every non-public address.
struct PublicResolver;

impl reqwest::dns::Resolve for PublicResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let host = name.as_str();
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((host, 0)).await?.filter(|addr| is_public(addr.ip())).collect();
            if addrs.is_empty() {
                return Err(format!("{host} does not resolve to a public address").into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// Whether `ip` is a globally routable unicast address.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || a == 0
                || a >= 240
                || (a == 100 && (64..128).contains(&b)) // 100.64.0.0/10, carrier-grade NAT
                || (a == 198 && (18..20).contains(&b)) // 198.18.0.0/15, benchmarking and fake-ip DNS
                || (a == 192 && b == 0 && v4.octets()[2] == 0)) // 192.0.0.0/24, IETF protocol assignments
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public(v4.into());
            }
            let segments = v6.segments();
            if segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                // 64:ff9b::/96 NAT64 embeds the IPv4 destination in the last 32 bits.
                let [.., hi, lo] = segments;
                return is_public(Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo)).into());
            }
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segments[0] & 0xfe00) == 0xfc00 // fc00::/7, unique local
                || (segments[0] & 0xffc0) == 0xfe80 // fe80::/10, link local
                || (segments[0] == 0x2001 && segments[1] == 0x0db8)) // 2001:db8::/32, documentation
        }
    }
}

fn literal_ip(url: &Url) -> Option<IpAddr> {
    match url.host()? {
        Host::Ipv4(v4) => Some(v4.into()),
        Host::Ipv6(v6) => Some(v6.into()),
        Host::Domain(_) => None,
    }
}

fn check_url(raw: &str, allow_private: bool) -> Result<Url, String> {
    let url = Url::parse(raw).map_err(|e| format!("invalid URL: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!("unsupported URL scheme {:?}", url.scheme()));
    }
    if !allow_private && let Some(ip) = literal_ip(&url).filter(|ip| !is_public(*ip)) {
        return Err(format!("{ip} is not a public address"));
    }
    Ok(url)
}

/// Error text with its causes but without the URL, which may carry credentials.
fn describe(error: reqwest::Error) -> String {
    let error = error.without_url();
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    message
}

async fn read_limited(response: &mut reqwest::Response, max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(describe)? {
        if body.len() + chunk.len() > max_bytes {
            return Err(format!("response body exceeds {max_bytes} bytes"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[derive(Deserialize)]
pub struct FetchRequest {
    pub url: String,
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    pub insecure: bool,
}

#[derive(Serialize)]
pub struct FetchResponse {
    pub status: u16,
    /// Final URL after redirects.
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

pub async fn fetch(
    client: &Client,
    request: FetchRequest,
    allow_private: bool,
    max_bytes: usize,
) -> Result<FetchResponse, String> {
    let url = check_url(&request.url, allow_private)?;
    let method = Method::from_bytes(request.method.to_ascii_uppercase().as_bytes())
        .map_err(|_| format!("invalid method {:?}", request.method))?;
    let mut builder = client.request(method, url);
    for (name, value) in &request.headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    if let Some(body) = request.body {
        builder = builder.body(body);
    }
    let mut response = builder.send().await.map_err(describe)?;
    let status = response.status().as_u16();
    let url = response.url().to_string();
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| (name.as_str().to_owned(), String::from_utf8_lossy(value.as_bytes()).into_owned()))
        .collect();
    let body = read_limited(&mut response, max_bytes).await?;
    let body = String::from_utf8(body).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
    Ok(FetchResponse { status, url, headers, body })
}

#[derive(Deserialize)]
pub struct DnsRequest {
    pub name: String,
    pub server: String,
    #[serde(rename = "type")]
    pub record_type: String,
    pub insecure: bool,
}

#[derive(Serialize)]
pub struct DnsResponse {
    pub rcode: String,
    pub answers: Vec<String>,
}

pub async fn resolve(client: &Client, request: DnsRequest, allow_private: bool) -> Result<DnsResponse, String> {
    let qtype = match request.record_type.to_ascii_uppercase().as_str() {
        "A" => dns::TYPE_A,
        "AAAA" => dns::TYPE_AAAA,
        other => return Err(format!("unsupported record type {other:?}; use \"A\" or \"AAAA\"")),
    };
    let query = dns::encode_query(&request.name, qtype)?;
    let url = check_url(&request.server, allow_private)?;
    let mut response = client
        .post(url)
        .header(CONTENT_TYPE, "application/dns-message")
        .header(ACCEPT, "application/dns-message")
        .body(query)
        .send()
        .await
        .map_err(describe)?;
    if !response.status().is_success() {
        return Err(format!("DoH server returned HTTP {}", response.status().as_u16()));
    }
    let message = read_limited(&mut response, MAX_DNS_MESSAGE).await?;
    let (rcode, answers) = dns::decode_answers(&message, qtype)?;
    Ok(DnsResponse { rcode: dns::rcode_name(rcode), answers })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_addresses() {
        let public = ["1.1.1.1", "120.83.13.168", "2606:4700::1111", "::ffff:8.8.8.8", "64:ff9b::808:808"];
        let private = [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "198.18.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "::1",
            "::",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "64:ff9b::a00:1",
            "2001:db8::1",
        ];
        for ip in public {
            assert!(is_public(ip.parse().unwrap()), "{ip} should be public");
        }
        for ip in private {
            assert!(!is_public(ip.parse().unwrap()), "{ip} should not be public");
        }
    }

    #[test]
    fn rejects_private_literals_and_other_schemes() {
        assert!(check_url("http://127.0.0.1:8080/", false).unwrap_err().contains("not a public address"));
        assert!(check_url("http://[::1]/", false).is_err());
        assert!(check_url("http://0x7f000001/", false).is_err(), "WHATWG parses hex hosts as IPv4");
        assert!(check_url("file:///etc/passwd", true).unwrap_err().contains("scheme"));
        assert!(check_url("http://127.0.0.1/", true).is_ok());
        assert!(check_url("https://example.com/", false).is_ok(), "names are checked at resolution time");
    }
}
