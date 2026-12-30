//! An HTTPS client for links you don't fully control (a catalog, a plugin, a link pasted by a user): HTTPS only, public
//! addresses only (no localhost, no LAN, even through DNS), redirects only within the first host, no cookies, no proxy,
//! bounded size and time. Credentials never show in `Debug`, and errors leave the link out. `fetch` reads a whole
//! answer; `stream` reads a long one piece by piece as it comes (an AI's answer), with the same rules.

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

const MAX_BODY: usize = 2 << 20;
const MAX_SENT: usize = 1 << 20;
const MAX_HEADERS: usize = 32;
const MAX_REDIRECTS: usize = 5;
const TIMEOUT: Duration = Duration::from_secs(15);
/// With `slow_upload`, the sending included.
const MAX_WAIT: Duration = Duration::from_secs(120);
const MAX_STREAM: usize = 64 << 20;
const IDLE: Duration = Duration::from_secs(60);
/// How the words of a refusal begin, where `Error` tells its kind.
const NO_ANSWER: &str = "No answer within";
const NOTHING_NEW: &str = "Nothing new for";
const LARGE_REQUEST: &str = "Request body over";
const LARGE_ANSWER: &str = "Answer over";
const LARGE_STREAM: &str = "Stream over";
const METHODS: [&str; 6] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"];
/// Headers a caller can't set: the client's own, or ones that would carry an identity or smuggle a request.
const FORBIDDEN: [&str; 7] = [
    "cookie",
    "host",
    "connection",
    "content-length",
    "transfer-encoding",
    "proxy-authorization",
    "origin",
];

#[derive(Clone, Default)]
pub struct Request {
    pub url: String,
    /// `GET` when none.
    pub method: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

impl fmt::Debug for Request {
    // Header values and the link's query can hold a key: names, lengths and the link up to its query only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.headers.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("Request")
            .field(
                "url",
                &self.url.split(['?', '#']).next().unwrap_or_default(),
            )
            .field("method", &self.method)
            .field("headers", &names)
            .field("body", &self.body.as_ref().map(Vec::len))
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

impl fmt::Debug for Response {
    // A body can hold a token (a sign-in answer): its length only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.status)
            .field("content_type", &self.content_type)
            .field("body", &self.body.len())
            .finish()
    }
}

#[derive(Debug)]
pub enum Error {
    /// Refused by this client's rules, before or during the request. The words say which rule.
    Refused(String),
    /// The network, TLS or the timeout failed. The link is left out: its query may hold a key.
    Failed(reqwest::Error),
}

impl Error {
    /// Nothing came in time: no answer, or no new piece of a stream.
    pub fn is_timeout(&self) -> bool {
        match self {
            Error::Refused(why) => [NO_ANSWER, NOTHING_NEW]
                .iter()
                .any(|kind| why.starts_with(kind)),
            Error::Failed(error) => error.is_timeout(),
        }
    }

    /// The request, or its answer, is over the size this client takes.
    pub fn is_too_large(&self) -> bool {
        let kinds = [LARGE_REQUEST, LARGE_ANSWER, LARGE_STREAM];
        matches!(self, Error::Refused(why) if kinds.iter().any(|kind| why.starts_with(kind)))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Refused(why) => f.write_str(why),
            Error::Failed(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Refused(_) => None,
            Error::Failed(error) => Some(error),
        }
    }
}

impl From<reqwest::Error> for Error {
    fn from(error: reqwest::Error) -> Self {
        Error::Failed(error.without_url())
    }
}

fn refuse<T>(why: impl Into<String>) -> Result<T, Error> {
    Err(Error::Refused(why.into()))
}

/// Host of an `https://` link without a user name or password in it, lowercase. None for anything else.
pub fn https_host(url: &str) -> Option<String> {
    let u = reqwest::Url::parse(url).ok()?;
    (u.scheme() == "https" && u.username().is_empty() && u.password().is_none())
        .then(|| u.host_str().map(str::to_lowercase))
        .flatten()
}

/// Public internet address: not this computer, the LAN, link-local, multicast, documentation or reserved ranges, nor
/// an IPv6 address that carries one of those.
pub fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            // Also shared (100.64/10), "this network" (0/8), benchmarking (198.18/15), protocol (192.0.0/24) and reserved
            // (240/4) ranges.
            let other = a == 0
                || a >= 240
                || (a == 100 && (b & 0xC0) == 64)
                || (a == 198 && (b & 0xFE) == 18)
                || (a == 192 && b == 0 && c == 0);
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_broadcast()
                || v.is_documentation()
                || v.is_unspecified()
                || v.is_multicast()
                || other)
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            let internal = v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || (s[0] & 0xFE00) == 0xFC00
                || (s[0] & 0xFFC0) == 0xFE80
                || (s[0] & 0xFFC0) == 0xFEC0
                || (s[0] == 0x64 && s[1] == 0xff9b && s[2] == 1);
            !internal && carried_ipv4(s).is_none_or(|inner| public(IpAddr::V4(inner)))
        }
    }
}

/// The IPv4 address an IPv6 one stands for: mapped (`::ffff:`), compatible (`::`), NAT64 (`64:ff9b::`) or 6to4 (`2002:`).
fn carried_ipv4(s: [u16; 8]) -> Option<Ipv4Addr> {
    let address = |high: u16, low: u16| Ipv4Addr::from((u32::from(high) << 16) | u32::from(low));
    match s {
        [0, 0, 0, 0, 0, 0 | 0xffff, high, low] => Some(address(high, low)),
        [0x64, 0xff9b, 0, 0, 0, 0, high, low] => Some(address(high, low)),
        [0x2002, high, low, ..] => Some(address(high, low)),
        _ => None,
    }
}

/// DNS that only answers public addresses: a public name can't be pointed at the LAN.
struct PublicOnly;

impl Resolve for PublicOnly {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let found: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|a| public(a.ip()))
                .collect();
            if found.is_empty() {
                return Err(format!("{host} has no public address").into());
            }
            Ok(Box::new(found.into_iter()) as Addrs)
        })
    }
}

/// Build it once and reuse it: it keeps its connections open.
pub struct Client {
    inner: reqwest::Client,
    max_sent: usize,
    slow_upload: Option<u32>,
    max_body: usize,
    max_stream: usize,
    idle: Duration,
    /// Tests only: plain http and loopback, for a local server.
    loose: bool,
}

impl Client {
    /// Bodies up to 1 MB, answers up to 2 MB, 15 s per request, 5 redirects at most. A stream: 15 s to its status, then up to 60 s between
    /// two pieces and 64 MB in all.
    pub fn new() -> Result<Self, Error> {
        Self::build(false)
    }

    fn build(loose: bool) -> Result<Self, Error> {
        // no time for the whole here: a stream has none, `fetch` sets its own
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::custom(|attempt| {
                let first = attempt.previous().first().and_then(|u| u.host_str());
                if attempt.previous().len() >= MAX_REDIRECTS || attempt.url().host_str() != first {
                    attempt.stop()
                } else {
                    attempt.follow()
                }
            }))
            .user_agent(concat!(
                env!("CARGO_PKG_NAME"),
                "/",
                env!("CARGO_PKG_VERSION")
            ));
        if !loose {
            builder = builder.https_only(true).dns_resolver(Arc::new(PublicOnly));
        }
        Ok(Self {
            inner: builder.build()?,
            max_sent: MAX_SENT,
            slow_upload: None,
            max_body: MAX_BODY,
            max_stream: MAX_STREAM,
            idle: IDLE,
            loose,
        })
    }

    /// Send bodies up to `bytes` instead of 1 MB. The 15 s of a request, or to the status of a stream, count the sending.
    pub fn max_sent(mut self, bytes: usize) -> Self {
        self.max_sent = bytes;
        self
    }

    /// Wait longer for a request with a body: 15 s, and the time to send it at `bytes_per_second`, 2 minutes at most in
    /// all. For the slowest connection to count with: 1 Mbit/s is 125,000.
    pub fn slow_upload(mut self, bytes_per_second: u32) -> Self {
        self.slow_upload = Some(bytes_per_second);
        self
    }

    /// The longest wait for the whole answer of a `fetch`, or for the status of a stream.
    fn wait(&self, req: &Request) -> Duration {
        let Some(rate) = self.slow_upload else {
            return TIMEOUT;
        };
        let bytes = req.body.as_ref().map_or(0, Vec::len) as u64;
        let sending = Duration::from_secs(bytes.div_ceil(u64::from(rate.max(1))));
        MAX_WAIT.min(TIMEOUT.saturating_add(sending))
    }

    /// Accept answers up to `bytes` instead of 2 MB.
    pub fn max_body(mut self, bytes: usize) -> Self {
        self.max_body = bytes;
        self
    }

    /// Accept streams up to `bytes` in all instead of 64 MB.
    pub fn max_stream(mut self, bytes: usize) -> Self {
        self.max_stream = bytes;
        self
    }

    /// Wait up to `wait` between two pieces of a stream instead of 60 s.
    pub fn idle(mut self, wait: Duration) -> Self {
        self.idle = wait;
        self
    }

    /// The request, if it keeps to the rules. A redirect to another host is not followed: its answer (a 3xx) comes back.
    pub async fn fetch(&self, req: &Request) -> Result<Response, Error> {
        let mut resp = self.prepare(req)?.timeout(self.wait(req)).send().await?;
        let (status, content_type) = head(&resp);
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            body.extend_from_slice(&chunk);
            if body.len() > self.max_body {
                return refuse(format!("{LARGE_ANSWER} {} bytes", self.max_body));
            }
        }
        Ok(Response {
            status,
            content_type,
            body,
        })
    }

    /// The request, if it keeps to the rules, with its answer read as it comes: no time for the whole, only for the
    /// status and between two pieces. Dropping the `Stream` closes the connection.
    pub async fn stream(&self, req: &Request) -> Result<Stream, Error> {
        let wait = self.wait(req);
        let Ok(sent) = tokio::time::timeout(wait, self.prepare(req)?.send()).await else {
            return refuse(format!("{NO_ANSWER} {} s", wait.as_secs()));
        };
        let resp = sent?;
        let (status, content_type) = head(&resp);
        Ok(Stream {
            status,
            content_type,
            resp,
            read: 0,
            max: self.max_stream,
            idle: self.idle,
        })
    }

    /// The request built, once every rule is kept.
    fn prepare(&self, req: &Request) -> Result<reqwest::RequestBuilder, Error> {
        let Ok(url) = reqwest::Url::parse(&req.url) else {
            return refuse("Bad link");
        };
        let Some(host) = url.host_str().map(str::to_lowercase) else {
            return refuse("Bad link");
        };
        if !self.loose {
            if https_host(&req.url).is_none() {
                return refuse("Only https:// links, without a user name or password");
            }
            // An address written out is never looked up, so `PublicOnly` never sees it: checked here.
            if host
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .is_ok_and(|ip| !public(ip))
            {
                return refuse("Only public addresses");
            }
        }
        let method = req.method.as_deref().unwrap_or("GET").to_uppercase();
        if !METHODS.contains(&method.as_str()) {
            return refuse("Bad method");
        }
        if req.body.as_ref().is_some_and(|b| b.len() > self.max_sent) {
            return refuse(format!("{LARGE_REQUEST} {} bytes", self.max_sent));
        }
        if req.headers.len() > MAX_HEADERS {
            return refuse("Too many headers");
        }
        let Ok(method) = reqwest::Method::from_bytes(method.as_bytes()) else {
            return refuse("Bad method");
        };
        let mut r = self.inner.request(method, url);
        for (k, v) in &req.headers {
            let name = k.to_lowercase();
            if FORBIDDEN.contains(&name.as_str()) || name.starts_with("sec-") {
                return refuse(format!("Header not allowed: {k}"));
            }
            r = r.header(k.as_str(), v.as_str());
        }
        if let Some(b) = &req.body {
            r = r.body(b.clone());
        }
        Ok(r)
    }
}

fn head(resp: &reqwest::Response) -> (u16, Option<String>) {
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    (resp.status().as_u16(), content_type)
}

/// An answer being read. Its pieces are the bytes as they came, not lines: a line may arrive in two pieces.
pub struct Stream {
    pub status: u16,
    pub content_type: Option<String>,
    resp: reqwest::Response,
    read: usize,
    max: usize,
    idle: Duration,
}

impl Stream {
    /// The next piece, `None` at the end. Refused past the size of a stream or after the idle time with nothing new.
    pub async fn next(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let Ok(piece) = tokio::time::timeout(self.idle, self.resp.chunk()).await else {
            return refuse(format!("{NOTHING_NEW} {} s", self.idle.as_secs()));
        };
        let Some(piece) = piece? else {
            return Ok(None);
        };
        self.read += piece.len();
        if self.read > self.max {
            return refuse(format!("{LARGE_STREAM} {} bytes", self.max));
        }
        Ok(Some(piece.to_vec()))
    }
}

impl fmt::Debug for Stream {
    // A piece can hold a token: the status and the type only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Stream")
            .field("status", &self.status)
            .field("content_type", &self.content_type)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get(url: impl Into<String>) -> Request {
        Request {
            url: url.into(),
            ..Request::default()
        }
    }

    /// Every message of an error and its sources.
    fn chain(e: &Error) -> String {
        let mut out = format!("{e} {e:?}");
        let mut source = std::error::Error::source(e);
        while let Some(s) = source {
            out.push_str(&format!(" / {s}"));
            source = s.source();
        }
        out
    }

    #[test]
    fn only_https_hosts_and_public_addresses() {
        assert_eq!(
            https_host("https://API.example.com/x?y=1").as_deref(),
            Some("api.example.com")
        );
        assert!(https_host("http://api.example.com/").is_none());
        assert!(https_host("https://user:pw@api.example.com/").is_none());
        assert!(https_host("file:///C:/x").is_none());
        for ip in [
            "127.0.0.1",
            "10.0.0.2",
            "192.168.1.10",
            "172.16.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:192.168.0.1",
            "0.0.0.0",
            "198.18.0.1",
            "192.0.0.8",
            "240.0.0.1",
            "::c0a8:101",
            "64:ff9b::c0a8:101",
            "64:ff9b:1::1",
            "2002:c0a8:101::1",
            "fec0::1",
        ] {
            assert!(!public(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "8.8.8.8",
            "1.1.1.1",
            "2606:4700:4700::1111",
            "64:ff9b::808:808",
            "2002:808:808::1",
        ] {
            assert!(public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[tokio::test]
    async fn refused_before_any_request() {
        let client = Client::new().unwrap();
        for url in [
            "http://example.com/",
            "https://user:pw@example.com/",
            "ftp://example.com/",
            "not a link",
        ] {
            assert!(
                matches!(client.fetch(&get(url)).await, Err(Error::Refused(_))),
                "{url}"
            );
        }
        for url in [
            "https://127.0.0.1/",
            "https://192.168.1.1/admin",
            "https://[::1]/",
            "https://2130706433/",
            "https://[::ffff:10.0.0.1]/",
        ] {
            let e = client.fetch(&get(url)).await.unwrap_err().to_string();
            assert!(e.contains("public"), "{url}: {e}");
        }
        let big = Request {
            body: Some(vec![0; MAX_SENT + 1]),
            ..get("https://example.com/")
        };
        let trace = Request {
            method: Some("TRACE".into()),
            ..get("https://example.com/")
        };
        let many = Request {
            headers: vec![("x-a".into(), "1".into()); MAX_HEADERS + 1],
            ..get("https://example.com/")
        };
        for req in [big, trace, many] {
            assert!(
                matches!(client.fetch(&req).await, Err(Error::Refused(_))),
                "{req:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_name_that_points_inside_is_refused_and_the_error_holds_no_key() {
        let req = Request {
            headers: vec![("Authorization".into(), "Bearer SECRET-bearer".into())],
            ..get("https://localhost:9/v1?key=SECRET-query")
        };
        let e = Client::new().unwrap().fetch(&req).await.unwrap_err();
        let all = chain(&e);
        assert!(
            matches!(e, Error::Failed(_)) && all.contains("no public address"),
            "{all}"
        );
        assert!(
            !all.contains("SECRET") && !format!("{req:?}").contains("SECRET"),
            "{all} {req:?}"
        );
    }

    #[tokio::test]
    async fn fetches_and_refuses_big_answers_and_bad_headers() {
        let mut server = mockito::Server::new_async().await;
        let ok = server
            .mock("GET", "/v1")
            .with_header("content-type", "application/json")
            .with_body("{\"a\":1}")
            .create_async()
            .await;
        let big = server
            .mock("GET", "/big")
            .with_body(vec![b'x'; MAX_BODY + 10])
            .expect(2)
            .create_async()
            .await;
        let client = Client::build(true).unwrap();
        let r = client
            .fetch(&get(format!("{}/v1", server.url())))
            .await
            .unwrap();
        assert_eq!(
            (r.status, r.body.as_slice(), r.content_type.as_deref()),
            (200, b"{\"a\":1}".as_slice(), Some("application/json"))
        );
        assert!(matches!(
            client.fetch(&get(format!("{}/big", server.url()))).await,
            Err(Error::Refused(_))
        ));
        assert!(
            Client::build(true)
                .unwrap()
                .max_body(MAX_BODY + 10)
                .fetch(&get(format!("{}/big", server.url())))
                .await
                .is_ok()
        );
        for header in ["Cookie", "Host", "Transfer-Encoding", "Sec-Fetch-Site"] {
            let req = Request {
                headers: vec![(header.into(), "x".into())],
                ..get(format!("{}/v1", server.url()))
            };
            assert!(
                matches!(client.fetch(&req).await, Err(Error::Refused(_))),
                "{header}"
            );
        }
        ok.assert_async().await;
        big.assert_async().await;
    }

    /// A chat sends its whole past each time, the files it read included.
    #[tokio::test]
    async fn a_larger_body_is_sent_only_when_asked_and_up_to_its_limit() {
        const LARGER: usize = 4 << 20;
        let mut server = mockito::Server::new_async().await;
        let whole = server
            .mock("POST", "/chat")
            .match_request(|sent| sent.body().is_ok_and(|body| body.len() == LARGER))
            .expect(2)
            .create_async()
            .await;
        let link = format!("{}/chat", server.url());
        let post = |bytes: usize| Request {
            method: Some("POST".into()),
            body: Some(vec![b'x'; bytes]),
            ..get(link.clone())
        };
        let larger = Client::build(true).unwrap().max_sent(LARGER);
        assert_eq!(larger.fetch(&post(LARGER)).await.unwrap().status, 200);
        assert_eq!(larger.stream(&post(LARGER)).await.unwrap().status, 200);

        let over = larger.stream(&post(LARGER + 1)).await.err().unwrap();
        assert_eq!(over.to_string(), "Request body over 4194304 bytes");
        assert!(over.is_too_large() && !over.is_timeout());
        let usual = Client::build(true).unwrap();
        assert!(matches!(
            usual.fetch(&post(MAX_SENT + 1)).await,
            Err(Error::Refused(_))
        ));
        whole.assert_async().await;
    }

    #[test]
    fn the_wait_grows_with_the_body_only_when_asked() {
        let wait = |client: &Client, bytes| {
            let body = Some(vec![b'x'; bytes]);
            client.wait(&Request { body, ..get("") }).as_secs()
        };
        let usual = Client::new().unwrap();
        assert_eq!((wait(&usual, 0), wait(&usual, 8 << 20)), (15, 15));
        // 1 Mbit/s
        let slow = Client::new().unwrap().slow_upload(125_000);
        assert_eq!(slow.wait(&get("")), TIMEOUT);
        assert_eq!((wait(&slow, 1), wait(&slow, 8 << 20)), (16, 83));
        assert_eq!(wait(&slow, 32 << 20), 120);
        assert_eq!(wait(&Client::new().unwrap().slow_upload(0), 1 << 20), 120);
    }

    /// The clock of the test jumps to the end of each wait.
    #[tokio::test(start_paused = true)]
    async fn a_server_that_never_answers_is_a_timeout_after_the_whole_wait() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent = Request {
            method: Some("POST".into()),
            body: Some(vec![b'x'; 125_000]),
            ..get(format!("http://{}/", listener.local_addr().unwrap()))
        };
        let usual = Client::build(true).unwrap();
        let slow = Client::build(true).unwrap().slow_upload(12_500);
        for (client, wait) in [(usual, 15), (slow, 25)] {
            let started = tokio::time::Instant::now();
            let e = client.stream(&silent).await.err().unwrap();
            assert_eq!(e.to_string(), format!("No answer within {wait} s"));
            assert!(e.is_timeout() && !e.is_too_large());
            assert_eq!(started.elapsed().as_secs(), wait);

            let started = tokio::time::Instant::now();
            let e = client.fetch(&silent).await.unwrap_err();
            assert!(e.is_timeout(), "{e:?}");
            assert_eq!(started.elapsed().as_secs(), wait);
        }
    }

    #[tokio::test]
    async fn redirects_stay_on_the_first_host_and_never_carry_a_credential_away() {
        let mut server = mockito::Server::new_async().await;
        let port = server.socket_address().port();
        let hop = server
            .mock("GET", "/hop")
            .with_status(302)
            .with_header("location", "/v1")
            .create_async()
            .await;
        let v1 = server
            .mock("GET", "/v1")
            .with_body("here")
            .create_async()
            .await;
        // Same server, another host name: not followed.
        let away = server
            .mock("GET", "/away")
            .with_status(302)
            .with_header("location", &format!("http://localhost:{port}/landing"))
            .create_async()
            .await;
        let landing = server
            .mock("GET", "/landing")
            .expect(0)
            .create_async()
            .await;
        let endless = server
            .mock("GET", "/loop")
            .with_status(302)
            .with_header("location", "/loop")
            .expect_at_most(MAX_REDIRECTS + 1)
            .create_async()
            .await;
        let client = Client::build(true).unwrap();
        assert_eq!(
            client
                .fetch(&get(format!("{}/hop", server.url())))
                .await
                .unwrap()
                .body,
            b"here"
        );
        let with_key = Request {
            headers: vec![("Authorization".into(), "Bearer SECRET".into())],
            ..get(format!("{}/away", server.url()))
        };
        assert_eq!(client.fetch(&with_key).await.unwrap().status, 302);
        assert_eq!(
            client
                .fetch(&get(format!("{}/loop", server.url())))
                .await
                .unwrap()
                .status,
            302
        );
        for mock in [hop, v1, away, landing, endless] {
            mock.assert_async().await;
        }
    }

    #[test]
    fn a_response_body_never_shows_in_debug() {
        let r = Response {
            status: 200,
            content_type: None,
            body: b"{\"access_token\":\"SECRET\"}".to_vec(),
        };
        assert!(!format!("{r:?}").contains("SECRET"));
    }

    /// A local server that answers one request with `pieces`, each after its wait, as a chunked stream.
    async fn slow_server(pieces: Vec<(Duration, Vec<u8>)>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut asked = vec![0; 4096];
            let _ = socket.read(&mut asked).await;
            let head = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n";
            socket.write_all(head.as_bytes()).await.unwrap();
            for (wait, piece) in pieces {
                tokio::time::sleep(wait).await;
                let chunk = [
                    format!("{:x}\r\n", piece.len()).into_bytes(),
                    piece,
                    b"\r\n".to_vec(),
                ]
                .concat();
                // the client may have gone: a refused stream closes its end
                if socket.write_all(&chunk).await.is_err() {
                    return;
                }
            }
            let _ = socket.write_all(b"0\r\n\r\n").await;
        });
        format!("http://{address}/stream")
    }

    async fn read_all(stream: &mut Stream) -> Result<Vec<u8>, Error> {
        let mut all = vec![];
        while let Some(piece) = stream.next().await? {
            all.extend(piece);
        }
        Ok(all)
    }

    /// The plan's test: a stream longer than `fetch`'s 15 s and 2 MB reads to the end.
    #[tokio::test]
    async fn a_stream_past_the_time_and_size_of_a_fetch_reads_to_the_end() {
        let piece = vec![b'x'; 512 * 1024];
        let pieces = vec![(Duration::from_millis(2700), piece); 6];
        let url = slow_server(pieces).await;
        let client = Client::build(true).unwrap();
        let started = std::time::Instant::now();
        let mut stream = client.stream(&get(url)).await.unwrap();
        assert_eq!(stream.status, 200);
        assert_eq!(stream.content_type.as_deref(), Some("text/event-stream"));
        let all = read_all(&mut stream).await.unwrap();
        assert_eq!(all.len(), 6 * 512 * 1024);
        assert!(all.len() > MAX_BODY && started.elapsed() > TIMEOUT);
    }

    #[tokio::test]
    async fn a_stream_that_stops_coming_or_grows_too_big_is_refused() {
        let url = slow_server(vec![(Duration::from_millis(900), b"late".to_vec())]).await;
        let client = Client::build(true)
            .unwrap()
            .idle(Duration::from_millis(200));
        let mut stream = client.stream(&get(url)).await.unwrap();
        let e = read_all(&mut stream).await.unwrap_err();
        assert!(
            matches!(&e, Error::Refused(why) if why.starts_with("Nothing new")) && e.is_timeout(),
            "{e}"
        );
        let url = slow_server(vec![(Duration::ZERO, vec![b'x'; 20])]).await;
        let client = Client::build(true).unwrap().max_stream(10);
        let mut stream = client.stream(&get(url)).await.unwrap();
        let e = read_all(&mut stream).await.unwrap_err();
        assert!(
            matches!(&e, Error::Refused(why) if why.starts_with("Stream over")) && e.is_too_large(),
            "{e}"
        );
    }

    /// A stream keeps every rule of `fetch`, and its `Debug` shows no piece.
    #[tokio::test]
    async fn a_stream_keeps_the_rules_of_a_fetch() {
        let client = Client::new().unwrap();
        for url in [
            "http://example.com/",
            "https://127.0.0.1/",
            "https://user:pw@example.com/",
        ] {
            assert!(
                matches!(client.stream(&get(url)).await, Err(Error::Refused(_))),
                "{url}"
            );
        }
        let url = slow_server(vec![(Duration::ZERO, b"SECRET-token".to_vec())]).await;
        let stream = Client::build(true)
            .unwrap()
            .stream(&get(url))
            .await
            .unwrap();
        assert!(!format!("{stream:?}").contains("SECRET"));
    }
}
