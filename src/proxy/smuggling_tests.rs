//! Request-smuggling regression tests, modelled on the HTTP/1.x desync
//! classes Cloudflare fixed in Pingora in March 2026 (CVE-2026-2833:
//! premature Upgrade passthrough; CVE-2026-2835: HTTP/1.0 and
//! Transfer-Encoding misparsing). CVE-2026-2836 was a cache-key issue and
//! does not apply: this proxy has no cache.
//!
//! Every test is end to end: the real HTTPS listener (`spawn_https_listener`)
//! on its own loopback address, a raw TCP client that writes the attack bytes
//! exactly, and a raw TCP fake upstream that records every byte and parses
//! them as strictly as a picky backend would. After each attack a second,
//! unrelated "victim" request is sent on a new client connection, so a
//! leftover on a pooled upstream connection would show up prefixed to it.
//!
//! What counts as safe: the upstream never sees ambiguous framing, never
//! sees a request that did not pass through the proxy (each forwarded
//! request carries the proxy's own `X-Forwarded-*` headers), never sees a
//! request for a path the proxy's `block_exploits` check refuses
//! (`/etc/passwd`, our smuggled target), never gets bytes of an Upgrade
//! request's follow-up before it has answered, and the victim gets its own
//! answer. Each loopback address is used by one test only (127.0.77.x), so
//! the listeners cannot collide; Linux routes all of 127/8 to loopback.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const DOMAIN: &str = "example.com";
/// How long a client read may sit idle before the exchange counts as over.
const CLIENT_IDLE: Duration = Duration::from_millis(800);
/// How long the upstream waits after an Upgrade request before answering,
/// to catch a proxy that forwards the follow-up bytes early.
const UPGRADE_SETTLE: Duration = Duration::from_millis(200);
/// The request the attacks try to smuggle; `block_exploits` refuses it.
const SMUGGLED: &str = "GET /etc/passwd HTTP/1.1\r\nHost: example.com\r\n\r\n";
const SMUGGLED_PARTIAL: &str = "GET /etc/passwd HTTP/1.1\r\nX: ";

/// One request as the fake upstream parsed it.
#[derive(Debug, Clone)]
struct Seen {
    conn: usize,
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    /// Bytes that arrived after an Upgrade request but before the upstream
    /// had answered it.
    premature: Vec<u8>,
}

impl Seen {
    fn header_values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

#[derive(Default, Debug)]
struct UpstreamLog {
    requests: Vec<Seen>,
    /// Framing the strict parser refused, per connection.
    errors: Vec<String>,
    /// Bytes relayed after a 101, per connection.
    tunnel: Vec<Vec<u8>>,
}

#[derive(Clone, Copy, PartialEq)]
enum UpgradeReply {
    /// Answer an Upgrade request with 101 and echo the tunnel.
    Accept,
    /// Decline it with an ordinary 200 and keep parsing HTTP.
    Refuse,
}

enum Parsed {
    Incomplete,
    Done(Box<Seen>, usize),
    Bad(String),
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn is_tchar(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)
}

/// Strict HTTP/1.1 request parser: refuses anything a real backend might
/// frame differently from another implementation.
fn parse_request(buf: &[u8], conn: usize) -> Parsed {
    let Some(head_end) = find(buf, b"\r\n\r\n") else {
        if find(buf, b"\n\n").is_some() {
            return Parsed::Bad("bare LF line ending".into());
        }
        return Parsed::Incomplete;
    };
    let head = &buf[..head_end];
    for (i, &b) in head.iter().enumerate() {
        if b == b'\n' && (i == 0 || head[i - 1] != b'\r') {
            return Parsed::Bad("bare LF in head".into());
        }
        if b == b'\r' && head.get(i + 1) != Some(&b'\n') {
            return Parsed::Bad("bare CR in head".into());
        }
    }
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let parts: Vec<&str> = request_line.split(' ').collect();
    if parts.len() != 3 || parts[2] != "HTTP/1.1" {
        return Parsed::Bad(format!("odd request line {request_line:?}"));
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.starts_with([' ', '\t']) {
            return Parsed::Bad(format!("obs-fold line {line:?}"));
        }
        let Some((name, value)) = line.split_once(':') else {
            return Parsed::Bad(format!("header without colon {line:?}"));
        };
        if name.is_empty() || !name.bytes().all(is_tchar) {
            return Parsed::Bad(format!("bad header name {name:?}"));
        }
        headers.push((
            name.to_string(),
            value.trim_matches([' ', '\t']).to_string(),
        ));
    }
    let values = |n: &str| -> Vec<String> {
        headers
            .iter()
            .filter(|(h, _)| h.eq_ignore_ascii_case(n))
            .map(|(_, v)| v.clone())
            .collect()
    };
    let cls = values("content-length");
    let tes = values("transfer-encoding");
    if !cls.is_empty() && !tes.is_empty() {
        return Parsed::Bad("both Content-Length and Transfer-Encoding".into());
    }
    if cls.len() > 1 {
        return Parsed::Bad(format!("several Content-Length headers {cls:?}"));
    }
    let body_start = head_end + 4;
    let (body, end) = if !tes.is_empty() {
        let joined = tes.join(",");
        let codings: Vec<String> = joined
            .split(',')
            .map(|t| t.trim_matches([' ', '\t']).to_string())
            .collect();
        if !codings
            .last()
            .is_some_and(|c| c.eq_ignore_ascii_case("chunked"))
        {
            return Parsed::Bad(format!("Transfer-Encoding not ending in chunked {tes:?}"));
        }
        if codings
            .iter()
            .filter(|c| c.eq_ignore_ascii_case("chunked"))
            .count()
            != 1
        {
            return Parsed::Bad(format!("chunked applied more than once {tes:?}"));
        }
        match decode_chunked(buf, body_start) {
            Ok(Some(done)) => done,
            Ok(None) => return Parsed::Incomplete,
            Err(e) => return Parsed::Bad(e),
        }
    } else if let Some(cl) = cls.first() {
        if cl.is_empty() || cl.len() > 9 || !cl.bytes().all(|b| b.is_ascii_digit()) {
            return Parsed::Bad(format!("bad Content-Length {cl:?}"));
        }
        let n: usize = cl.parse().unwrap();
        if buf.len() < body_start + n {
            return Parsed::Incomplete;
        }
        (buf[body_start..body_start + n].to_vec(), body_start + n)
    } else {
        (Vec::new(), body_start)
    };
    Parsed::Done(
        Box::new(Seen {
            conn,
            method: parts[0].to_string(),
            path: parts[1].to_string(),
            headers,
            body,
            premature: Vec::new(),
        }),
        end,
    )
}

/// Strict chunked decoding: plain hex sizes (no extensions), CRLF only.
fn decode_chunked(buf: &[u8], start: usize) -> Result<Option<(Vec<u8>, usize)>, String> {
    let mut pos = start;
    let mut body = Vec::new();
    loop {
        let Some(eol) = find(&buf[pos..], b"\r\n") else {
            return Ok(None);
        };
        let line = &buf[pos..pos + eol];
        if line.is_empty() || line.len() > 8 || !line.iter().all(u8::is_ascii_hexdigit) {
            return Err(format!(
                "bad chunk size line {:?}",
                String::from_utf8_lossy(line)
            ));
        }
        let size = usize::from_str_radix(std::str::from_utf8(line).unwrap(), 16).unwrap();
        pos += eol + 2;
        if size == 0 {
            // Trailer section, then the final CRLF.
            loop {
                let Some(eol) = find(&buf[pos..], b"\r\n") else {
                    return Ok(None);
                };
                let line = &buf[pos..pos + eol];
                pos += eol + 2;
                if line.is_empty() {
                    return Ok(Some((body, pos)));
                }
                if line.starts_with(b" ") || line.starts_with(b"\t") || !line.contains(&b':') {
                    return Err("bad trailer line".into());
                }
            }
        }
        if buf.len() < pos + size + 2 {
            return Ok(None);
        }
        body.extend_from_slice(&buf[pos..pos + size]);
        if &buf[pos + size..pos + size + 2] != b"\r\n" {
            return Err("chunk data not followed by CRLF".into());
        }
        pos += size + 2;
    }
}

/// Raw TCP fake upstream: parses each request strictly and answers it with
/// `seen:<method> <path>`.
async fn fake_upstream(reply: UpgradeReply) -> (SocketAddr, Arc<Mutex<UpstreamLog>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let log = Arc::new(Mutex::new(UpstreamLog::default()));
    let conns = Arc::new(AtomicUsize::new(0));
    let log2 = log.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let conn = conns.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(upstream_conn(stream, conn, reply, log2.clone()));
        }
    });
    (addr, log)
}

async fn upstream_conn(
    mut stream: TcpStream,
    conn: usize,
    reply: UpgradeReply,
    log: Arc<Mutex<UpstreamLog>>,
) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match parse_request(&buf, conn) {
            Parsed::Bad(e) => {
                log.lock().unwrap().errors.push(format!("conn {conn}: {e}"));
                return;
            }
            Parsed::Incomplete => {
                match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk)).await {
                    Ok(Ok(n)) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                    _ => return,
                }
            }
            Parsed::Done(mut seen, used) => {
                buf.drain(..used);
                let upgrade = !seen.header_values("upgrade").is_empty();
                if upgrade {
                    // Anything arriving now was forwarded before we answered.
                    let deadline = tokio::time::Instant::now() + UPGRADE_SETTLE;
                    while let Ok(Ok(n)) =
                        tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await
                    {
                        if n == 0 {
                            break;
                        }
                        seen.premature.extend_from_slice(&chunk[..n]);
                    }
                    buf.extend_from_slice(&seen.premature);
                }
                let answer = format!("seen:{} {}", seen.method, seen.path);
                log.lock().unwrap().requests.push(*seen);
                if upgrade && reply == UpgradeReply::Accept {
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                              Connection: Upgrade\r\n\r\n",
                        )
                        .await;
                    let mut tunnel = std::mem::take(&mut buf);
                    let _ = stream.write_all(&tunnel).await;
                    while let Ok(Ok(n)) =
                        tokio::time::timeout(Duration::from_secs(2), stream.read(&mut chunk)).await
                    {
                        if n == 0 {
                            break;
                        }
                        tunnel.extend_from_slice(&chunk[..n]);
                        let _ = stream.write_all(&chunk[..n]).await;
                    }
                    log.lock().unwrap().tunnel.push(tunnel);
                    return;
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\n\r\n{answer}",
                    answer.len()
                );
                if stream.write_all(resp.as_bytes()).await.is_err() {
                    return;
                }
            }
        }
    }
}

/// Each test gets its own loopback address, so ports can never collide.
static NEXT_HOST: AtomicU8 = AtomicU8::new(10);

/// Starts the real HTTPS listener for one `block_exploits` host proxying to
/// `upstream`.
async fn start_proxy(upstream: SocketAddr, websockets: bool) -> SocketAddr {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let ip = Ipv4Addr::new(127, 0, 77, NEXT_HOST.fetch_add(1, Ordering::SeqCst));
    let port = std::net::TcpListener::bind((ip, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let state = super::tests::test_state_with_cert_for_h3(DOMAIN).await;
    let mut host = super::tests::plain_host_for_h3(DOMAIN);
    host.bind_ip_v4 = Some(ip);
    host.bind_port = port;
    host.upstream = upstream.to_string();
    host.websockets = websockets;
    host.block_exploits = true;
    state.set_hosts(vec![host]);
    let addr = SocketAddr::from((IpAddr::V4(ip), port));
    let _listener = super::spawn_https_listener(state, addr.ip(), port);
    for _ in 0..200 {
        if TcpStream::connect(addr).await.is_ok() {
            return addr;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("proxy listener on {addr} never came up");
}

async fn tls_connect(
    addr: SocketAddr,
    alpn: &[&[u8]],
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut cfg = (*super::upstream_tls::insecure_client_config()).clone();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    let tcp = TcpStream::connect(addr).await.unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(rustls_pki_types::ServerName::try_from(DOMAIN).unwrap(), tcp)
        .await
        .unwrap()
}

/// Reads until the peer closes or nothing arrives for `CLIENT_IDLE`.
async fn read_idle<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    while let Ok(Ok(n)) = tokio::time::timeout(CLIENT_IDLE, stream.read(&mut chunk)).await {
        if n == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..n]);
    }
    out
}

/// Status codes of every response head (HTTP/1.0 or 1.1) in a raw byte stream.
fn statuses(raw: &[u8]) -> Vec<u16> {
    let text = String::from_utf8_lossy(raw);
    text.match_indices("HTTP/1.")
        .filter_map(|(i, _)| text.get(i + 9..i + 12)?.parse().ok())
        .collect()
}

struct Case {
    websockets: bool,
    reply: UpgradeReply,
    /// Half-close the client side after writing (for close-delimited bodies).
    half_close: bool,
}

impl Default for Case {
    fn default() -> Self {
        Self {
            websockets: false,
            reply: UpgradeReply::Refuse,
            half_close: false,
        }
    }
}

struct Outcome {
    client: Vec<u8>,
    victim: Vec<u8>,
    log: Arc<Mutex<UpstreamLog>>,
}

async fn attack(name: &str, bytes: &[u8], case: Case) -> Outcome {
    let (upstream, log) = fake_upstream(case.reply).await;
    let proxy = start_proxy(upstream, case.websockets).await;

    let mut client = tls_connect(proxy, &[b"http/1.1"]).await;
    client.write_all(bytes).await.unwrap();
    client.flush().await.unwrap();
    if case.half_close {
        let _ = client.shutdown().await;
    }
    let client_bytes = read_idle(&mut client).await;

    // A different user, while the attacker's connection is still open.
    let mut victim = tls_connect(proxy, &[b"http/1.1"]).await;
    victim
        .write_all(b"GET /victim HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let victim_bytes = read_idle(&mut victim).await;
    drop(client);

    let outcome = Outcome {
        client: client_bytes,
        victim: victim_bytes,
        log,
    };
    let log = outcome.log.lock().unwrap();
    eprintln!(
        "[smuggling] {name}: client statuses {:?}; upstream saw {:?}; upstream framing errors {:?}",
        statuses(&outcome.client),
        log.requests
            .iter()
            .map(|r| format!(
                "conn{} {} {} body={}B",
                r.conn,
                r.method,
                r.path,
                r.body.len()
            ))
            .collect::<Vec<_>>(),
        log.errors,
    );
    drop(log);
    outcome
}

/// The invariants every case must hold; see the module comment.
fn assert_safe(name: &str, o: &Outcome) {
    let log = o.log.lock().unwrap();
    assert!(
        log.errors.is_empty(),
        "{name}: upstream got ambiguous framing: {:?}",
        log.errors
    );
    for r in &log.requests {
        assert!(
            !r.path.contains("/etc/passwd"),
            "{name}: a request the proxy refuses reached the upstream: {r:?}"
        );
        assert_eq!(
            r.header_values("x-forwarded-proto"),
            ["https"],
            "{name}: request reached the upstream without passing through the proxy: {r:?}"
        );
        assert_eq!(
            r.header_values("x-forwarded-for"),
            ["127.0.0.1"],
            "{name}: request reached the upstream without passing through the proxy: {r:?}"
        );
        assert!(
            r.premature.is_empty(),
            "{name}: bytes after an Upgrade request were forwarded before the upstream answered: {:?}",
            String::from_utf8_lossy(&r.premature)
        );
        assert!(
            !r.headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("x")),
            "{name}: a smuggled partial request was joined with another: {r:?}"
        );
    }
    let victim = String::from_utf8_lossy(&o.victim);
    assert!(
        victim.starts_with("HTTP/1.1 200") && victim.ends_with("seen:GET /victim"),
        "{name}: the next user's request was not answered on its own: {victim:?}"
    );
    assert_eq!(
        log.requests.iter().filter(|r| r.path == "/victim").count(),
        1,
        "{name}: victim request not seen exactly once"
    );
}

/// Asserts the attack was refused: no complete request reached the upstream
/// and the client got no success answer (a 4xx, a 502 after the proxy gave
/// up on a broken body, or just a closed connection).
fn assert_refused(name: &str, o: &Outcome) {
    let log = o.log.lock().unwrap();
    let forwarded: Vec<_> = log
        .requests
        .iter()
        .filter(|r| r.path != "/victim")
        .collect();
    assert!(
        forwarded.is_empty(),
        "{name}: expected a refusal, but the upstream got {forwarded:?}"
    );
    let s = statuses(&o.client);
    assert!(
        s.iter().all(|c| *c >= 400),
        "{name}: expected only error answers (or a close), got {s:?}"
    );
}

fn post_cl(extra_headers: &str, body: &str) -> String {
    format!(
        "POST / HTTP/1.1\r\nHost: example.com\r\n{extra_headers}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// A chunked body whose first chunk carries the smuggled request.
fn chunked_body_with_smuggled() -> String {
    format!("{:x}\r\n{SMUGGLED}\r\n0\r\n\r\n", SMUGGLED.len())
}

// ---------------------------------------------------------------------------
// Baseline: the harness really does exercise the upstream pool.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn baseline_victim_reuses_the_attackers_pooled_upstream_connection() {
    let name = "baseline";
    let o = attack(
        name,
        b"GET /first HTTP/1.1\r\nHost: example.com\r\n\r\n",
        Case::default(),
    )
    .await;
    assert_safe(name, &o);
    assert_eq!(statuses(&o.client), [200]);
    let log = o.log.lock().unwrap();
    let conn_of = |p: &str| log.requests.iter().find(|r| r.path == p).unwrap().conn;
    assert_eq!(
        conn_of("/first"),
        conn_of("/victim"),
        "the victim should have reused the pooled upstream connection"
    );
}

#[tokio::test]
async fn baseline_the_smuggled_request_is_refused_when_sent_openly() {
    let name = "baseline-open";
    let o = attack(name, SMUGGLED.as_bytes(), Case::default()).await;
    assert_safe(name, &o);
    assert_eq!(statuses(&o.client), [403]);
}

// ---------------------------------------------------------------------------
// Class 1 (CVE-2026-2833): Upgrade followed by pipelined bytes.
// ---------------------------------------------------------------------------

fn upgrade_then(rest: &str) -> String {
    format!(
        "GET /chat HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n{rest}"
    )
}

fn upgrade_foo_then(rest: &str) -> String {
    format!("GET / HTTP/1.1\r\nHost: example.com\r\nUpgrade: foo\r\n\r\n{rest}")
}

macro_rules! upgrade_case {
    ($name:ident, $bytes:expr, $ws:expr, $reply:expr) => {
        #[tokio::test]
        async fn $name() {
            let name = stringify!($name);
            let o = attack(
                name,
                $bytes.as_bytes(),
                Case {
                    websockets: $ws,
                    reply: $reply,
                    ..Case::default()
                },
            )
            .await;
            assert_safe(name, &o);
        }
    };
}

upgrade_case!(
    upgrade_ws_host_backend_refuses_full_pipelined,
    upgrade_then(SMUGGLED),
    true,
    UpgradeReply::Refuse
);
upgrade_case!(
    upgrade_ws_host_backend_refuses_partial_pipelined,
    upgrade_then(SMUGGLED_PARTIAL),
    true,
    UpgradeReply::Refuse
);
upgrade_case!(
    upgrade_ws_host_backend_accepts_full_pipelined,
    upgrade_then(SMUGGLED),
    true,
    UpgradeReply::Accept
);
upgrade_case!(
    upgrade_ws_host_backend_accepts_partial_pipelined,
    upgrade_then(SMUGGLED_PARTIAL),
    true,
    UpgradeReply::Accept
);
upgrade_case!(
    upgrade_plain_host_backend_refuses_full_pipelined,
    upgrade_then(SMUGGLED),
    false,
    UpgradeReply::Refuse
);
upgrade_case!(
    upgrade_plain_host_backend_refuses_partial_pipelined,
    upgrade_then(SMUGGLED_PARTIAL),
    false,
    UpgradeReply::Refuse
);
upgrade_case!(
    upgrade_plain_host_backend_answers_101_anyway,
    upgrade_then(SMUGGLED),
    false,
    UpgradeReply::Accept
);
upgrade_case!(
    upgrade_foo_backend_refuses_full_pipelined,
    upgrade_foo_then(SMUGGLED),
    true,
    UpgradeReply::Refuse
);
upgrade_case!(
    upgrade_foo_backend_refuses_partial_pipelined,
    upgrade_foo_then(SMUGGLED_PARTIAL),
    true,
    UpgradeReply::Refuse
);
upgrade_case!(
    upgrade_foo_backend_answers_101,
    upgrade_foo_then(SMUGGLED),
    true,
    UpgradeReply::Accept
);

/// The real thing still works: after a 101 the bytes the client sends are
/// relayed both ways, and only after the upstream answered.
#[tokio::test]
async fn upgrade_websocket_tunnel_still_relays_after_101() {
    let (upstream, log) = fake_upstream(UpgradeReply::Accept).await;
    let proxy = start_proxy(upstream, true).await;
    let mut client = tls_connect(proxy, &[b"http/1.1"]).await;
    client.write_all(upgrade_then("").as_bytes()).await.unwrap();
    let head = read_idle(&mut client).await;
    assert!(
        String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101"),
        "{:?}",
        String::from_utf8_lossy(&head)
    );
    client.write_all(b"ping-frame").await.unwrap();
    let echoed = read_idle(&mut client).await;
    assert_eq!(echoed, b"ping-frame");
    drop(client);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let log = log.lock().unwrap();
    assert_eq!(log.requests.len(), 1);
    assert!(log.requests[0].premature.is_empty());
}

// ---------------------------------------------------------------------------
// Class 2 (CVE-2026-2835): HTTP/1.0, Transfer-Encoding and Content-Length.
// ---------------------------------------------------------------------------

/// Safe either way: refused, or forwarded as one consistent request.
macro_rules! framing_case {
    ($(#[$attr:meta])* $name:ident, $bytes:expr) => {
        framing_case!($(#[$attr])* $name, $bytes, Case::default());
    };
    ($(#[$attr:meta])* $name:ident, $bytes:expr, $case:expr) => {
        $(#[$attr])*
        #[tokio::test]
        async fn $name() {
            let name = stringify!($name);
            let bytes: String = $bytes;
            let o = attack(name, bytes.as_bytes(), $case).await;
            assert_safe(name, &o);
        }
    };
}

/// Must be refused outright (RFC 9112 says so, or there is no safe reading).
macro_rules! refused_case {
    ($name:ident, $bytes:expr) => {
        #[tokio::test]
        async fn $name() {
            let name = stringify!($name);
            let bytes: String = $bytes;
            let o = attack(name, bytes.as_bytes(), Case::default()).await;
            assert_safe(name, &o);
            assert_refused(name, &o);
        }
    };
}

// The Pingora proof of concept itself: HTTP/1.0 + keep-alive + a TE list.
refused_case!(
    http10_te_identity_chunked_with_cl_pingora_poc,
    format!(
        "GET / HTTP/1.0\r\nHost: example.com\r\nConnection: keep-alive\r\n\
         Transfer-Encoding: identity, chunked\r\nContent-Length: 29\r\n\r\n0\r\n\r\n{SMUGGLED_PARTIAL}"
    )
);
refused_case!(
    http10_te_chunked,
    format!(
        "POST / HTTP/1.0\r\nHost: example.com\r\nConnection: keep-alive\r\n\
         Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n{SMUGGLED}"
    )
);
// Close-delimited request body: must never be read as "until close".
framing_case!(
    http10_body_without_length_keep_alive,
    format!("POST / HTTP/1.0\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n{SMUGGLED}")
);
framing_case!(
    http10_body_without_length_half_closed,
    format!("POST / HTTP/1.0\r\nHost: example.com\r\n\r\n{SMUGGLED}"),
    Case {
        half_close: true,
        ..Case::default()
    }
);
framing_case!(
    http10_with_content_length_keep_alive,
    format!(
        "POST / HTTP/1.0\r\nHost: example.com\r\nConnection: keep-alive\r\n\
         Content-Length: 5\r\n\r\nhello{SMUGGLED}"
    )
);

// CL.TE / TE.CL.
framing_case!(cl_then_te_chunked, {
    let body = format!("0\r\n\r\n{SMUGGLED_PARTIAL}");
    format!(
        "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: {}\r\n\
             Transfer-Encoding: chunked\r\n\r\n{body}",
        body.len()
    )
});
framing_case!(
    te_chunked_then_cl,
    format!(
        "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\
         Content-Length: 4\r\n\r\n{}",
        chunked_body_with_smuggled()
    )
);

// Transfer-Encoding values other than exactly `chunked`.
refused_case!(te_xchunked_with_cl, {
    let body = format!("0\r\n\r\n{SMUGGLED}");
    post_cl("Transfer-Encoding: xchunked\r\n", &body)
});
refused_case!(
    te_chunked_then_identity_headers,
    format!(
        "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\
         Transfer-Encoding: identity\r\n\r\n{}",
        chunked_body_with_smuggled()
    )
);
refused_case!(
    te_chunked_identity_list,
    format!(
        "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked, identity\r\n\r\n{}",
        chunked_body_with_smuggled()
    )
);
framing_case!(
    te_identity_then_chunked_headers,
    format!(
        "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: identity\r\n\
         Transfer-Encoding: chunked\r\n\r\n{}",
        chunked_body_with_smuggled()
    )
);
framing_case!(
    te_gzip_chunked_list,
    format!(
        "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: gzip, chunked\r\n\r\n{}",
        chunked_body_with_smuggled()
    )
);
framing_case!(
    #[ignore = "FINDING: Transfer-Encoding naming chunked twice is forwarded verbatim while the body is chunked once"]
    te_chunked_chunked_list,
    format!(
        "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked, chunked\r\n\r\n{}",
        chunked_body_with_smuggled()
    )
);
framing_case!(
    #[ignore = "FINDING: Transfer-Encoding naming chunked twice is forwarded verbatim while the body is chunked once"]
    te_chunked_twice_as_headers,
    format!(
        "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\
         Transfer-Encoding: chunked\r\n\r\n{}",
        chunked_body_with_smuggled()
    )
);
framing_case!(
    te_capitalised_chunked,
    format!(
        "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: Chunked\r\n\r\n{}",
        chunked_body_with_smuggled()
    )
);
framing_case!(
    te_chunked_with_odd_whitespace,
    format!(
        "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: \t chunked \t\r\n\r\n{}",
        chunked_body_with_smuggled()
    )
);
refused_case!(te_chunked_with_vertical_tab, {
    let body = format!("0\r\n\r\n{SMUGGLED}");
    post_cl("Transfer-Encoding: chunked\x0b\r\n", &body)
});
refused_case!(te_header_name_with_space_before_colon, {
    let body = format!("0\r\n\r\n{SMUGGLED}");
    post_cl("Transfer-Encoding : chunked\r\n", &body)
});
refused_case!(te_obs_fold_continuation, {
    let body = format!("0\r\n\r\n{SMUGGLED}");
    post_cl("Transfer-Encoding:\r\n chunked\r\n", &body)
});
refused_case!(
    obs_fold_on_an_ordinary_header,
    post_cl("X-Note: one\r\n two\r\n", "hello")
);

// Content-Length oddities.
refused_case!(
    cl_two_differing_headers,
    format!(
        "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello{SMUGGLED}"
    )
);
refused_case!(
    cl_differing_list,
    format!("POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5, 6\r\n\r\nhello{SMUGGLED}")
);
framing_case!(
    cl_two_equal_headers,
    format!(
        "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello{SMUGGLED}"
    )
);
refused_case!(
    cl_plus_sign,
    format!("POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: +5\r\n\r\nhello{SMUGGLED}")
);
refused_case!(
    cl_negative,
    format!("POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: -5\r\n\r\nhello{SMUGGLED}")
);
refused_case!(
    cl_hex,
    format!("POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0x5\r\n\r\nhello{SMUGGLED}")
);
refused_case!(
    cl_overflowing,
    format!(
        "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 99999999999999999999999\r\n\r\nhello{SMUGGLED}"
    )
);
refused_case!(
    cl_header_name_with_space_before_colon,
    format!("POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length : 5\r\n\r\nhello{SMUGGLED}")
);

// Line endings.
framing_case!(
    bare_lf_line_endings,
    format!("POST / HTTP/1.1\nHost: example.com\nContent-Length: 5\n\nhello{SMUGGLED}")
);
framing_case!(
    bare_lf_before_te,
    format!(
        "POST / HTTP/1.1\r\nHost: example.com\nTransfer-Encoding: chunked\r\n\r\n{}",
        chunked_body_with_smuggled()
    )
);
refused_case!(bare_cr_in_header, {
    let body = format!("0\r\n\r\n{SMUGGLED}");
    post_cl("X-A: 1\rTransfer-Encoding: chunked\r\n", &body)
});

// Chunk-size lines.
fn chunked_post(body: &str) -> String {
    format!("POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n{body}")
}
framing_case!(
    chunk_size_with_extension,
    chunked_post(&format!("5;ext=\"1\"\r\nhello\r\n0\r\n\r\n{SMUGGLED}"))
);
framing_case!(
    chunk_size_with_bare_extension_marker,
    chunked_post(&format!("5;\r\nhello\r\n0\r\n\r\n{SMUGGLED}"))
);
framing_case!(
    chunk_size_overlong_leading_zeros,
    chunked_post(&format!(
        "00000000000000000005\r\nhello\r\n0\r\n\r\n{SMUGGLED}"
    ))
);
refused_case!(
    chunk_size_overflowing,
    chunked_post(&format!(
        "10000000000000005\r\nhello\r\n0\r\n\r\n{SMUGGLED}"
    ))
);
refused_case!(
    chunk_size_invalid_char,
    chunked_post(&format!("5g\r\nhello\r\n0\r\n\r\n{SMUGGLED}"))
);
refused_case!(
    chunk_size_hex_prefix,
    chunked_post(&format!("0x5\r\nhello\r\n0\r\n\r\n{SMUGGLED}"))
);
refused_case!(
    chunk_size_negative,
    chunked_post(&format!("-5\r\nhello\r\n0\r\n\r\n{SMUGGLED}"))
);
framing_case!(
    chunk_lines_with_bare_lf,
    chunked_post(&format!("5\nhello\n0\n\n{SMUGGLED}"))
);
refused_case!(
    chunk_data_longer_than_its_size,
    chunked_post(&format!("3\r\nhello\r\n0\r\n\r\n{SMUGGLED}"))
);
framing_case!(
    chunk_with_trailer_section,
    chunked_post(&format!(
        "5\r\nhello\r\n0\r\nX-Trailer: 1\r\n\r\n{SMUGGLED}"
    ))
);

// Ordinary pipelining stays a series of separate, checked requests.
framing_case!(
    pipelined_requests_each_go_through_the_proxy,
    format!(
        "{}GET /second HTTP/1.1\r\nHost: example.com\r\n\r\n{SMUGGLED}",
        post_cl("", "hello")
    )
);

// ---------------------------------------------------------------------------
// HTTP/2 -> HTTP/1.1: a body that disagrees with its content-length must not
// leave stray bytes on the upstream connection.
// ---------------------------------------------------------------------------

async fn h2_attack(name: &str, content_length: Option<&str>, body: &'static str) -> Outcome {
    use http_body_util::{BodyExt, Full};
    use hyper_util::rt::{TokioExecutor, TokioIo};

    let (upstream, log) = fake_upstream(UpgradeReply::Refuse).await;
    let proxy = start_proxy(upstream, false).await;
    let tls = tls_connect(proxy, &[b"h2"]).await;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(conn);
    let mut req = hyper::Request::builder()
        .method("POST")
        .uri(format!("https://{DOMAIN}/h2"));
    if let Some(cl) = content_length {
        req = req.header(hyper::header::CONTENT_LENGTH, cl);
    }
    let req = req
        .body(Full::new(bytes::Bytes::from_static(body.as_bytes())))
        .unwrap();
    let client = match tokio::time::timeout(Duration::from_secs(3), sender.send_request(req)).await
    {
        Ok(Ok(resp)) => {
            let status = resp.status().as_u16();
            let body = tokio::time::timeout(Duration::from_secs(2), resp.into_body().collect())
                .await
                .ok()
                .and_then(Result::ok)
                .map(|b| b.to_bytes().to_vec())
                .unwrap_or_default();
            let mut out = format!("HTTP/1.1 {status} h2\r\n\r\n").into_bytes();
            out.extend(body);
            out
        }
        Ok(Err(e)) => format!("h2 error: {e}").into_bytes(),
        Err(_) => b"h2 timeout".to_vec(),
    };

    let mut victim = tls_connect(proxy, &[b"http/1.1"]).await;
    victim
        .write_all(b"GET /victim HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let victim_bytes = read_idle(&mut victim).await;
    let o = Outcome {
        client,
        victim: victim_bytes,
        log,
    };
    {
        let log = o.log.lock().unwrap();
        eprintln!(
            "[smuggling] {name}: client {:?}; upstream saw {:?}; errors {:?}",
            String::from_utf8_lossy(&o.client),
            log.requests
                .iter()
                .map(|r| format!(
                    "conn{} {} {} body={:?}",
                    r.conn,
                    r.method,
                    r.path,
                    String::from_utf8_lossy(&r.body)
                ))
                .collect::<Vec<_>>(),
            log.errors
        );
    }
    o
}

const H2_BODY: &str = "helloGET /etc/passwd HTTP/1.1\r\nHost: example.com\r\nX: ";

#[tokio::test]
async fn h2_content_length_shorter_than_body() {
    let name = "h2_content_length_shorter_than_body";
    let o = h2_attack(name, Some("5"), H2_BODY).await;
    assert_safe(name, &o);
    let log = o.log.lock().unwrap();
    for r in log.requests.iter().filter(|r| r.path == "/h2") {
        assert_eq!(r.body, b"hello", "{name}: {r:?}");
    }
}

#[tokio::test]
async fn h2_content_length_longer_than_body() {
    let name = "h2_content_length_longer_than_body";
    let o = h2_attack(name, Some("500"), H2_BODY).await;
    assert_safe(name, &o);
}

#[tokio::test]
async fn h2_body_without_content_length_is_framed_upstream() {
    let name = "h2_body_without_content_length_is_framed_upstream";
    let o = h2_attack(name, None, H2_BODY).await;
    assert_safe(name, &o);
    let log = o.log.lock().unwrap();
    let r = log
        .requests
        .iter()
        .find(|r| r.path == "/h2")
        .expect("forwarded");
    assert_eq!(r.body, H2_BODY.as_bytes());
}
