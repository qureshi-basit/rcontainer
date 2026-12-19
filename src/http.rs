//! A minimal std-only HTTP/1.1 client for the registry v2 API (M2).
//!
//! The message layer (`write_request`, `read_response`) works over any `Read`/`Write`
//! stream. `get` runs it over a plain `TcpStream` for `http://` (e.g. `localhost:5000`)
//! and over a rustls stream, verified against Mozilla's root store, for `https://`.
//! Every request sends `Connection: close`, so there is no keep-alive state to track.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

/// Cap on the status line plus headers: a hostile server cannot make us buffer forever.
const MAX_HEAD: u64 = 64 * 1024;

/// Name-resolution and per-address connect timeout, and the longest a read or write may sit
/// idle.
const IO_TIMEOUT: Duration = Duration::from_secs(30);

/// An `http(s)://host[:port]/path?query` URL, split the way a request needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    pub https: bool,
    pub host: String,
    pub port: u16,
    /// Path plus query, always starting with `/`.
    pub target: String,
}

impl Url {
    /// An IPv6 host is written in brackets (`http://[::1]:5000/`) and stored without them.
    ///
    /// shortcut: no userinfo, fragments or IPv6 zone ids; registries don't need them.
    pub fn parse(s: &str) -> Result<Self, String> {
        let err = |why: &str| format!("bad URL {s:?}: {why}");
        let (https, rest) = if let Some(r) = s.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = s.strip_prefix("http://") {
            (false, r)
        } else {
            return Err(err("must start with http:// or https://"));
        };
        let split = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, target) = rest.split_at(split);
        let target = match target {
            "" => "/".to_string(),
            t if t.starts_with('?') => format!("/{t}"),
            t => t.to_string(),
        };
        // An IPv6 literal's own colons would otherwise be read as the port separator.
        let (host, port) = match authority.strip_prefix('[') {
            Some(v6) => {
                let (h, rest) = v6.split_once(']').ok_or_else(|| err("unclosed '['"))?;
                h.parse::<Ipv6Addr>().map_err(|_| err("bad IPv6 host"))?;
                let port = match rest {
                    "" => None,
                    r => Some(r.strip_prefix(':').ok_or_else(|| err("junk after ']'"))?),
                };
                (h, port)
            }
            None => {
                let (h, p) = match authority.rsplit_once(':') {
                    Some((h, p)) => (h, Some(p)),
                    None => (authority, None),
                };
                let host_ok = |c: char| c.is_ascii_alphanumeric() || c == '.' || c == '-';
                if h.is_empty() || !h.chars().all(host_ok) {
                    return Err(err("bad host"));
                }
                (h, p)
            }
        };
        let port = match port {
            Some(p) => p.parse().map_err(|_| err("bad port"))?,
            None => {
                if https {
                    443
                } else {
                    80
                }
            }
        };
        // The target goes on the request line verbatim; no whitespace or control bytes.
        if target.bytes().any(|b| b <= b' ' || b == 0x7f) || target.contains('#') {
            return Err(err("bad path"));
        }
        Ok(Url {
            https,
            host: host.to_string(),
            port,
            target,
        })
    }

    /// `host:port`, with an IPv6 host put back in brackets, for building another URL.
    pub fn host_port(&self) -> String {
        format!("{}:{}", self.bracketed_host(), self.port)
    }

    fn bracketed_host(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        }
    }

    /// `Host` header value: the port is left out when it is the scheme default.
    fn host_header(&self) -> String {
        if self.port == if self.https { 443 } else { 80 } {
            self.bracketed_host()
        } else {
            self.host_port()
        }
    }
}

/// A fully read response. Header names keep the server's case; look them up with `header`.
#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    /// First header named `name`, compared case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        header(&self.headers, name)
    }
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Writes a request for `url` with extra `headers` (e.g. `Accept`, `Authorization`): a `GET`,
/// or a `POST` carrying `body` when there is one.
pub fn write_request(
    mut w: impl Write,
    url: &Url,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> io::Result<()> {
    let method = if body.is_some() { "POST" } else { "GET" };
    let mut req = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: rcontainer/{}\r\nConnection: close\r\n",
        url.target,
        url.host_header(),
        env!("CARGO_PKG_VERSION")
    );
    for (name, value) in headers {
        // A CR or LF here would let a value (say, a token from the registry) inject headers.
        if [name, value].iter().any(|s| s.contains(['\r', '\n'])) {
            return Err(invalid(format!("header {name:?} contains CR/LF")));
        }
        req.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some(body) = body {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    w.write_all(req.as_bytes())?;
    w.write_all(body.unwrap_or_default())?;
    w.flush()
}

/// Reads one response: status line, headers, then a `chunked`, `Content-Length` or
/// read-to-EOF body.
///
/// A 2xx body longer than `max_body` bytes is an error, raised before the excess is read, so
/// the server can't make us buffer more than the caller expects. Other statuses only carry
/// error text or redirect notes, so their bodies are capped at `MAX_HEAD`.
pub fn read_response(r: impl BufRead, max_body: u64) -> io::Result<Response> {
    let mut body = Vec::new();
    let mut resp = read_response_to(r, max_body, &mut body)?;
    if (200..300).contains(&resp.status) {
        resp.body = body;
    }
    Ok(resp)
}

/// Like [`read_response`], but a 2xx body is copied into `sink` as it arrives (and
/// `Response::body` stays empty), so a large blob never has to fit in memory. Other statuses'
/// small bodies are still buffered in `Response::body`. On a truncated or oversized body,
/// `sink` may already hold part of it.
pub fn read_response_to(
    r: impl BufRead,
    max_body: u64,
    sink: &mut dyn Write,
) -> io::Result<Response> {
    let mut head = r.take(MAX_HEAD);
    let status_line = read_line(&mut head)?;
    let mut parts = status_line.splitn(3, ' ');
    let (version, code) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if !version.starts_with("HTTP/1.") || code.len() != 3 {
        return Err(invalid(format!("bad status line {status_line:?}")));
    }
    let status: u16 = code
        .parse()
        .map_err(|_| invalid(format!("bad status code {code:?}")))?;

    let mut headers = Vec::new();
    loop {
        let line = read_line(&mut head)?;
        if line.is_empty() {
            break;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| invalid(format!("bad header line {line:?}")))?;
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }
    let mut r = head.into_inner();
    let mut resp = Response {
        status,
        headers,
        body: Vec::new(),
    };

    // RFC 9112 §6.3: these never have a body; Transfer-Encoding beats Content-Length.
    if (100..200).contains(&status) || status == 204 || status == 304 {
        return Ok(resp);
    }
    let (max, out): (u64, &mut dyn Write) = if (200..300).contains(&status) {
        (max_body, sink)
    } else {
        (MAX_HEAD, &mut resp.body)
    };
    if let Some(te) = header(&resp.headers, "Transfer-Encoding") {
        if !te.eq_ignore_ascii_case("chunked") {
            return Err(invalid(format!("unsupported Transfer-Encoding {te:?}")));
        }
        read_chunked(&mut r, max, out)?;
    } else if let Some(len) = header(&resp.headers, "Content-Length") {
        let len: u64 = len
            .parse()
            .map_err(|_| invalid(format!("bad Content-Length {len:?}")))?;
        if len > max {
            return Err(too_big(max));
        }
        if io::copy(&mut r.take(len), out)? != len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "body shorter than Content-Length",
            ));
        }
    } else {
        // One byte past the limit tells "exactly max" from "more than max".
        if io::copy(&mut r.take(max.saturating_add(1)), out)? > max {
            return Err(too_big(max));
        }
    }
    Ok(resp)
}

fn too_big(max: u64) -> io::Error {
    invalid(format!("response body larger than {max} bytes"))
}

/// Sends `GET url` and reads the whole response: plain TCP for `http://`, TLS for
/// `https://` with the server certificate checked against Mozilla's roots and `url.host`.
///
/// No redirects are followed, so callers see 3xx responses themselves. `max_body` bounds a
/// 2xx body as in [`read_response`].
pub fn get(url: &Url, headers: &[(&str, &str)], max_body: u64) -> io::Result<Response> {
    let mut body = Vec::new();
    let mut resp = request_to(url, headers, None, max_body, &mut body)?;
    if (200..300).contains(&resp.status) {
        resp.body = body;
    }
    Ok(resp)
}

/// Like [`get`], but a 2xx body streams into `sink` as in [`read_response_to`], and a
/// `request_body` makes it a `POST`.
pub fn request_to(
    url: &Url,
    headers: &[(&str, &str)],
    request_body: Option<&[u8]>,
    max_body: u64,
    sink: &mut dyn Write,
) -> io::Result<Response> {
    static WEB_PKI: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    let tls = WEB_PKI.get_or_init(|| {
        tls_config(RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        })
    });
    request_with(url, headers, request_body, max_body, tls, sink)
}

/// TLS 1.2/1.3 client settings trusting only `roots`.
fn tls_config(roots: RootCertStore) -> Arc<ClientConfig> {
    // Name the provider instead of relying on the process default, which panics at
    // runtime if another crate ever enables a second one.
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports TLS 1.2 and 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config)
}

/// Resolves `host:port` within `timeout`, so a dead DNS server fails the pull instead of
/// hanging it.
fn resolve(host: &str, port: u16, timeout: Duration) -> io::Result<Vec<SocketAddr>> {
    resolve_with(host, port, timeout, |h, p| {
        (h, p).to_socket_addrs().map(Iterator::collect)
    })
}

/// Runs the blocking `lookup` on a helper thread and waits at most `timeout` for it.
///
/// std's resolver (`getaddrinfo`) cannot be cancelled, so on timeout the helper thread is
/// left to finish on its own; its late answer is dropped with the channel.
fn resolve_with<F>(
    host: &str,
    port: u16,
    timeout: Duration,
    lookup: F,
) -> io::Result<Vec<SocketAddr>>
where
    F: FnOnce(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + 'static,
{
    let (tx, rx) = mpsc::channel();
    let name = host.to_string();
    thread::Builder::new()
        .name("rcontainer-resolve".into())
        .spawn(move || {
            // The receiver is gone if we already timed out; nothing to do then.
            let _ = tx.send(lookup(&name, port));
        })?;
    match rx.recv_timeout(timeout) {
        Ok(result) => result.map_err(|e| io::Error::new(e.kind(), format!("resolve {host}: {e}"))),
        Err(RecvTimeoutError::Timeout) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "resolve {host}: no answer within {}s",
                timeout.as_secs_f32()
            ),
        )),
        Err(RecvTimeoutError::Disconnected) => Err(io::Error::other(format!(
            "resolve {host}: resolver thread died"
        ))),
    }
}

/// Connects to the first reachable address of `url`, with bounded name resolution, connect
/// and idle read/write timeouts, so a blackholed registry fails instead of hanging the pull.
fn connect(url: &Url) -> io::Result<TcpStream> {
    let addrs = resolve(&url.host, url.port, IO_TIMEOUT)?;
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{}: no addresses", url.host),
        ));
    }
    let tcp = race(interleave(addrs), ATTEMPT_DELAY, IO_TIMEOUT)?;
    tcp.set_read_timeout(Some(IO_TIMEOUT))?;
    tcp.set_write_timeout(Some(IO_TIMEOUT))?;
    Ok(tcp)
}

/// How long one connection attempt runs alone before the next address joins the race
/// (RFC 8305 §5 recommends 250 ms).
const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// Orders addresses IPv6/IPv4 alternately, starting with the resolver's first family
/// (RFC 8305 §4), so a broken family costs one attempt delay, not one per address in it.
fn interleave(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let first_v6 = addrs.first().is_some_and(SocketAddr::is_ipv6);
    let (first, other): (Vec<_>, Vec<_>) = addrs.into_iter().partition(|a| a.is_ipv6() == first_v6);
    let (mut first, mut other) = (first.into_iter(), other.into_iter());
    let mut out = Vec::new();
    loop {
        match (first.next(), other.next()) {
            (None, None) => return out,
            (a, b) => out.extend(a.into_iter().chain(b)),
        }
    }
}

/// Happy Eyeballs (RFC 8305): starts a connect to each address in turn, `delay` apart (sooner
/// if an earlier attempt fails), and returns the first that succeeds. Trying addresses one by
/// one, each with the full `timeout`, made a host whose IPv6 route is dead spend 30 s per
/// blackholed address on every request.
///
/// Losing attempts finish on their own threads; a late winner is dropped with the channel.
fn race(addrs: Vec<SocketAddr>, delay: Duration, timeout: Duration) -> io::Result<TcpStream> {
    let (tx, rx) = mpsc::channel();
    let mut last = None;
    let mut settle = |(addr, result): (SocketAddr, io::Result<TcpStream>)| match result {
        Ok(tcp) => Some(tcp),
        Err(e) => {
            last = Some(io::Error::new(e.kind(), format!("connect {addr}: {e}")));
            None
        }
    };
    for addr in addrs {
        let tx = tx.clone();
        thread::Builder::new()
            .name("rcontainer-connect".into())
            .spawn(move || {
                // The receiver is gone once another attempt has won; nothing to do then.
                let _ = tx.send((addr, TcpStream::connect_timeout(&addr, timeout)));
            })?;
        // Give this attempt its head start, cut short if any attempt finishes first.
        if let Ok(done) = rx.recv_timeout(delay) {
            if let Some(tcp) = settle(done) {
                return Ok(tcp);
            }
        }
    }
    // Every attempt thread sends exactly once, so this ends when the last one finishes.
    drop(tx);
    for done in rx {
        if let Some(tcp) = settle(done) {
            return Ok(tcp);
        }
    }
    Err(last.unwrap_or_else(|| io::Error::other("connect: no attempt finished")))
}

fn request_with(
    url: &Url,
    headers: &[(&str, &str)],
    request_body: Option<&[u8]>,
    max_body: u64,
    tls: &Arc<ClientConfig>,
    sink: &mut dyn Write,
) -> io::Result<Response> {
    let tcp = connect(url)?;
    if !url.https {
        write_request(&tcp, url, headers, request_body)?;
        return read_response_to(BufReader::new(tcp), max_body, sink);
    }
    // An IP-literal host is checked against the certificate's IP SANs, a name against DNS SANs.
    let name = ServerName::try_from(url.host.clone())
        .map_err(|e| invalid(format!("TLS server name {:?}: {e}", url.host)))?;
    let conn = ClientConnection::new(Arc::clone(tls), name).map_err(io::Error::other)?;
    // The handshake runs on first write; a bad certificate surfaces there as InvalidData.
    let mut stream = StreamOwned::new(conn, tcp);
    write_request(&mut stream, url, headers, request_body)?;
    read_response_to(BufReader::new(stream), max_body, sink)
}

/// Decodes a `chunked` body (`<hex size>[;ext]\r\n<data>\r\n` ... `0\r\n<trailers>\r\n`)
/// into `out`.
fn read_chunked(r: &mut impl BufRead, max: u64, out: &mut dyn Write) -> io::Result<()> {
    let mut total = 0;
    loop {
        let line = read_line(&mut r.take(MAX_HEAD))?;
        let size = line.split(';').next().unwrap_or("").trim();
        let size = u64::from_str_radix(size, 16)
            .map_err(|_| invalid(format!("bad chunk size {line:?}")))?;
        if size > max - total {
            return Err(too_big(max));
        }
        if size == 0 {
            // Trailers are ignored; read up to the blank line that ends the message.
            while !read_line(&mut r.take(MAX_HEAD))?.is_empty() {}
            return Ok(());
        }
        let got = io::copy(&mut r.take(size), out)?;
        total += got;
        // Not InvalidData: a dropped connection is worth retrying, a malformed body isn't.
        if got != size {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed mid-chunk",
            ));
        }
        if !read_line(&mut r.take(2))?.is_empty() {
            return Err(invalid("malformed chunk".into()));
        }
    }
}

/// Reads one CRLF- (or bare LF-) terminated line as UTF-8, without the terminator.
fn read_line(r: &mut impl BufRead) -> io::Result<String> {
    let mut line = String::new();
    if r.read_line(&mut line)? == 0 || !line.ends_with('\n') {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "connection closed mid-line (or line too long)",
        ));
    }
    line.pop();
    if line.ends_with('\r') {
        line.pop();
    }
    Ok(line)
}

fn invalid(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::time::Instant;

    #[test]
    fn resolve_gives_up_on_a_hung_resolver() {
        let start = Instant::now();
        let err = resolve_with("stuck.example", 443, Duration::from_millis(50), |_, _| {
            thread::sleep(Duration::from_secs(5));
            Ok(Vec::new())
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(err.to_string().contains("stuck.example"), "{err}");
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn resolve_passes_through_answers_and_errors() {
        let addr: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let ok = resolve_with("r", 5000, Duration::from_secs(5), move |h, p| {
            assert_eq!((h, p), ("r", 5000));
            Ok(vec![addr])
        });
        assert_eq!(ok.unwrap(), vec![addr]);

        let err = resolve_with("nx.invalid", 80, Duration::from_secs(5), |_, _| {
            Err(io::Error::new(io::ErrorKind::NotFound, "no such host"))
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(err.to_string().contains("resolve nx.invalid"), "{err}");

        let err = resolve_with("boom", 80, Duration::from_secs(5), |_, _| {
            panic!("resolver bug")
        })
        .unwrap_err();
        assert!(err.to_string().contains("thread died"), "{err}");
    }

    #[test]
    fn resolve_returns_ip_literals_without_network() {
        let addrs = resolve("127.0.0.1", 5000, IO_TIMEOUT).unwrap();
        assert_eq!(addrs, vec!["127.0.0.1:5000".parse().unwrap()]);
    }

    #[test]
    fn interleave_alternates_families_starting_with_the_first() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let (v6a, v6b, v6c) = (
            a("[2001:db8::1]:443"),
            a("[2001:db8::2]:443"),
            a("[2001:db8::3]:443"),
        );
        let (v4a, v4b) = (a("192.0.2.1:443"), a("192.0.2.2:443"));
        assert_eq!(
            interleave(vec![v6a, v6b, v6c, v4a, v4b]),
            vec![v6a, v4a, v6b, v4b, v6c]
        );
        assert_eq!(
            interleave(vec![v4a, v6a, v4b, v6b]),
            vec![v4a, v6a, v4b, v6b]
        );
        assert_eq!(interleave(vec![v4b, v4a]), vec![v4b, v4a]);
        assert_eq!(interleave(Vec::new()), Vec::<SocketAddr>::new());
    }

    #[test]
    fn race_does_not_wait_out_a_blackholed_address() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let live = listener.local_addr().unwrap();
        // TEST-NET-1 (RFC 5737) is never routed: the SYN is dropped, or fails at once
        // offline. Either way the race must not sit out its 30 s timeout.
        let dead: SocketAddr = "192.0.2.1:9".parse().unwrap();
        let start = Instant::now();
        let tcp = race(vec![dead, live], Duration::from_millis(50), IO_TIMEOUT).unwrap();
        assert_eq!(tcp.peer_addr().unwrap(), live);
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
    }

    #[test]
    fn race_reports_the_last_failure_when_every_address_refuses() {
        // Bind then drop two listeners so their ports refuse connections.
        let closed = || {
            TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
        };
        let (a, b) = (closed(), closed());
        let err = race(vec![a, b], Duration::from_millis(50), IO_TIMEOUT).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
        assert!(err.to_string().starts_with("connect 127.0.0.1:"), "{err}");
    }

    fn read(raw: &str) -> io::Result<Response> {
        read_response(raw.as_bytes(), u64::MAX)
    }

    #[test]
    fn bounds_bodies_before_buffering_them() {
        let read = |raw: &str, max| read_response(raw.as_bytes(), max);
        let too_big = |r: io::Result<Response>| r.unwrap_err().to_string().contains("larger than");
        // Exactly at the limit is fine, in every framing.
        let fits = [
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhe\r\n3\r\nllo\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\n\r\nhello",
        ];
        for raw in fits {
            assert_eq!(read(raw, 5).unwrap().body, b"hello", "{raw:?}");
            assert!(too_big(read(raw, 4)), "{raw:?}");
        }
        // A huge Content-Length fails up front, not after reading (here: hitting EOF).
        assert!(too_big(read(
            "HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\nx",
            1 << 20
        )));
        // A chunk size near u64::MAX can't overflow the running total.
        assert!(too_big(read(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\nffffffffffffffff\r\n",
            10
        )));
        // Error and redirect bodies are capped at MAX_HEAD whatever the caller allows.
        let big_302 = format!(
            "HTTP/1.1 302 Found\r\nLocation: /x\r\n\r\n{}",
            "a".repeat(MAX_HEAD as usize + 1)
        );
        assert!(too_big(read(&big_302, u64::MAX)));
        // ...and stay readable when they are small, even if a 2xx body may not be.
        let small_401 = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(read(small_401, 0).unwrap().body, b"{}");
    }

    #[test]
    fn parses_urls() {
        let u = Url::parse("https://auth.docker.io/token?service=x&scope=y").unwrap();
        assert_eq!(
            u,
            Url {
                https: true,
                host: "auth.docker.io".into(),
                port: 443,
                target: "/token?service=x&scope=y".into()
            }
        );
        assert_eq!(u.host_header(), "auth.docker.io");

        let u = Url::parse("http://localhost:5000").unwrap();
        assert_eq!((u.port, u.target.as_str()), (5000, "/"));
        assert_eq!(u.host_header(), "localhost:5000");
        assert_eq!(Url::parse("http://h?q=1").unwrap().target, "/?q=1");

        for bad in [
            "ftp://h/",
            "http:///x",
            "http://h:99999/",
            "http://user@h/",
            "http://h/a b",
            "http://h/a\r\nX: y",
            "http://::1/",
            "http://[::1/",
            "http://[::1]x/",
            "http://[::1]:/",
            "http://[localhost]/",
            "http://[fe80::1%eth0]/",
        ] {
            assert!(Url::parse(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn parses_bracketed_ipv6_hosts() {
        let u = Url::parse("http://[::1]:5000/v2/").unwrap();
        assert_eq!(
            (u.host.as_str(), u.port, u.target.as_str()),
            ("::1", 5000, "/v2/")
        );
        assert_eq!(u.host_header(), "[::1]:5000");
        assert_eq!(u.host_port(), "[::1]:5000");

        let u = Url::parse("https://[2001:db8::1]?q").unwrap();
        assert_eq!((u.host.as_str(), u.port), ("2001:db8::1", 443));
        assert_eq!(u.host_header(), "[2001:db8::1]");
        assert_eq!(Url::parse("http://h:8080/").unwrap().host_port(), "h:8080");
    }

    #[test]
    fn get_over_ipv6_loopback() {
        let Ok(listener) = TcpListener::bind("[::1]:0") else {
            eprintln!("skipping: no IPv6 loopback on this host");
            return;
        };
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || serve_once(&listener.accept()?.0));

        let url = Url::parse(&format!("http://[::1]:{port}/v2/")).unwrap();
        let resp = get(&url, &[], 2).unwrap();
        assert_eq!((resp.status, resp.body.as_slice()), (200, &b"{}"[..]));
        let req = server.join().unwrap().unwrap();
        assert!(req.starts_with(&format!("GET /v2/ HTTP/1.1\r\nHost: [::1]:{port}\r\n")));
    }

    #[test]
    fn writes_request_and_rejects_header_injection() {
        let url = Url::parse("http://localhost:5000/v2/app/manifests/1.0").unwrap();
        let mut out = Vec::new();
        write_request(&mut out, &url, &[("Accept", "a/b, c/d")], None).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.starts_with("GET /v2/app/manifests/1.0 HTTP/1.1\r\nHost: localhost:5000\r\n"));
        assert!(out.ends_with("\r\nConnection: close\r\nAccept: a/b, c/d\r\n\r\n"));

        let mut out = Vec::new();
        write_request(&mut out, &url, &[], Some(b"a=1&b=2")).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.starts_with("POST /v2/app/manifests/1.0 HTTP/1.1\r\n"));
        assert!(
            out.ends_with("\r\nContent-Length: 7\r\n\r\na=1&b=2"),
            "{out:?}"
        );

        let evil = [("Authorization", "Bearer x\r\nX-Evil: 1")];
        assert!(write_request(io::sink(), &url, &evil, None).is_err());
    }

    #[test]
    fn content_length_body_and_headers() {
        let r = read(
            "HTTP/1.1 401 Unauthorized\r\nwww-authenticate:  Bearer realm=\"https://a/t\"\r\n\
             Content-Length: 5\r\n\r\nhello",
        )
        .unwrap();
        assert_eq!(r.status, 401);
        assert_eq!(
            r.header("WWW-Authenticate"),
            Some("Bearer realm=\"https://a/t\"")
        );
        assert_eq!(r.body, b"hello");
        // Bytes past Content-Length belong to nobody and are not read.
        let r = read("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhello").unwrap();
        assert_eq!(r.body, b"he");
    }

    #[test]
    fn chunked_body_with_extensions_and_trailers() {
        let r = read(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\nContent-Length: 999\r\n\r\n\
             5;name=x\r\nhello\r\nA\r\n, world!!!\r\n0\r\nX-Trailer: 1\r\n\r\n",
        )
        .unwrap();
        assert_eq!(r.body, b"hello, world!!!");
    }

    #[test]
    fn eof_body_and_bodiless_statuses() {
        let r = read("HTTP/1.0 200 OK\n\nall of it").unwrap();
        assert_eq!(r.body, b"all of it");
        let r = read("HTTP/1.1 304 Not Modified\r\nContent-Length: 10\r\n\r\n").unwrap();
        assert!(r.body.is_empty());
    }

    #[test]
    fn rejects_malformed_responses() {
        for bad in [
            "",
            "HTTP/2 200 OK\r\n\r\n",
            "HTTP/1.1 20 OK\r\n\r\n",
            "HTTP/1.1 200 OK\r\nno colon\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhi\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhiXX0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 1", // headers never end
        ] {
            assert!(read(bad).is_err(), "accepted {bad:?}");
        }
        // A dropped connection is told apart from bad bytes, so `registry` can retry it.
        for cut in [
            "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhi",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi",
        ] {
            let kind = read(cut).unwrap_err().kind();
            assert_eq!(kind, io::ErrorKind::UnexpectedEof, "{cut:?}");
        }
        // An endless header section stops at MAX_HEAD instead of eating memory.
        let endless = format!("HTTP/1.1 200 OK\r\nX: {}", "a".repeat(MAX_HEAD as usize));
        assert!(read(&endless).is_err());
    }

    /// Reads one request head from `s`, answers `200 {}` and returns the request.
    fn serve_once(mut s: impl Read + Write) -> io::Result<String> {
        let mut req = String::new();
        let mut reader = BufReader::new(&mut s);
        while reader.read_line(&mut req)? > 2 {}
        drop(reader);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")?;
        s.flush()?;
        Ok(req)
    }

    #[test]
    fn get_over_loopback() {
        // A one-shot server on 127.0.0.1: real sockets, no network access needed.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || serve_once(&listener.accept()?.0));

        let url = Url::parse(&format!("http://127.0.0.1:{port}/v2/")).unwrap();
        let resp = get(&url, &[("Accept", "application/json")], 2).unwrap();
        assert_eq!((resp.status, resp.body.as_slice()), (200, &b"{}"[..]));
        let req = server.join().unwrap().unwrap();
        assert!(req.starts_with(&format!("GET /v2/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n")));
        assert!(req.contains("Accept: application/json\r\n"));
    }

    /// A one-shot TLS server on 127.0.0.1 presenting a fresh self-signed `localhost` cert.
    /// Returns the port, the cert (to trust it or not) and the server thread.
    fn tls_server() -> (
        u16,
        rustls::pki_types::CertificateDer<'static>,
        thread::JoinHandle<io::Result<String>>,
    ) {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(["localhost".to_string()]).unwrap();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(signing_key.serialize_der().into());
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let conn = rustls::ServerConnection::new(Arc::new(config)).map_err(io::Error::other)?;
            let mut tls = StreamOwned::new(conn, listener.accept()?.0);
            let req = serve_once(&mut tls)?;
            tls.conn.send_close_notify();
            tls.flush()?;
            Ok(req)
        });
        (port, cert.der().clone(), server)
    }

    #[test]
    fn read_response_to_streams_only_success_bodies() {
        for framing in [
            "Content-Length: 5\r\n\r\nhello",
            "Transfer-Encoding: chunked\r\n\r\n2\r\nhe\r\n3\r\nllo\r\n0\r\n\r\n",
            "\r\nhello",
        ] {
            let mut sink = Vec::new();
            let raw = format!("HTTP/1.1 200 OK\r\n{framing}");
            let resp = read_response_to(raw.as_bytes(), 5, &mut sink).unwrap();
            assert_eq!((sink.as_slice(), resp.body.len()), (&b"hello"[..], 0));

            // Error text stays in the response, out of the caller's file.
            let mut sink = Vec::new();
            let raw = format!("HTTP/1.1 404 Not Found\r\n{framing}");
            let resp = read_response_to(raw.as_bytes(), 5, &mut sink).unwrap();
            assert_eq!((sink.len(), resp.body.as_slice()), (0, &b"hello"[..]));

            let raw = format!("HTTP/1.1 200 OK\r\n{framing}");
            let err = read_response_to(raw.as_bytes(), 4, &mut io::sink()).unwrap_err();
            assert!(err.to_string().contains("larger than 4"), "{err}");
        }
    }

    #[test]
    fn https_get_with_trusted_cert() {
        let (port, cert, server) = tls_server();
        let mut roots = RootCertStore::empty();
        roots.add(cert).unwrap();

        let url = Url::parse(&format!("https://localhost:{port}/v2/")).unwrap();
        let mut body = Vec::new();
        let resp = request_with(
            &url,
            &[("Accept", "application/json")],
            None,
            2,
            &tls_config(roots),
            &mut body,
        )
        .unwrap();
        assert_eq!((resp.status, body.as_slice()), (200, &b"{}"[..]));
        let req = server.join().unwrap().unwrap();
        assert!(req.starts_with(&format!("GET /v2/ HTTP/1.1\r\nHost: localhost:{port}\r\n")));
    }

    #[test]
    fn https_rejects_untrusted_or_misnamed_certs() {
        // The real `get` trusts only Mozilla's roots, so a self-signed cert fails.
        let (port, _, server) = tls_server();
        let url = Url::parse(&format!("https://localhost:{port}/")).unwrap();
        let err = get(&url, &[], 2).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("UnknownIssuer"), "{err}");
        assert!(server.join().unwrap().is_err(), "server saw no request");

        // A trusted cert for `localhost` is still refused when we dialled 127.0.0.1.
        let (port, cert, server) = tls_server();
        let mut roots = RootCertStore::empty();
        roots.add(cert).unwrap();
        let url = Url::parse(&format!("https://127.0.0.1:{port}/")).unwrap();
        let err =
            request_with(&url, &[], None, 2, &tls_config(roots), &mut io::sink()).unwrap_err();
        assert!(err.to_string().contains("not valid for name"), "{err}");
        assert!(server.join().unwrap().is_err());
    }
}
