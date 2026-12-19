//! Registry v2 fetch flow (M2): tag -> (index ->) image manifest -> verified blobs.
//!
//! Requests go through a transport function (`http::request_to` by default), so the whole flow,
//! including the anonymous token dance and blob redirects, is tested without a network.

use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use crate::auth::{BearerChallenge, Challenge, Login};
use crate::digest::{self, Digest};
use crate::gzip;
use crate::http::{self, Response, Url};
use crate::json::Value;
use crate::manifest::{self, Descriptor, Manifest};
use crate::reference::Reference;
use crate::unpack::unpack;

/// Sends one request with the given headers: a `GET`, or a `POST` of the body when there is
/// one. A 2xx body streams into the writer, refused once it runs past the given byte count;
/// any other status's body is returned in the response (see [`http::read_response_to`]).
pub trait Transport:
    FnMut(&Url, &[(&str, &str)], Option<&[u8]>, u64, &mut dyn Write) -> io::Result<Response>
{
}
impl<F> Transport for F where
    F: FnMut(&Url, &[(&str, &str)], Option<&[u8]>, u64, &mut dyn Write) -> io::Result<Response>
{
}

/// The real transport, `http::request_to`.
pub type HttpTransport =
    fn(&Url, &[(&str, &str)], Option<&[u8]>, u64, &mut dyn Write) -> io::Result<Response>;

/// Blob `GET`s usually redirect once to a CDN; more than this is a loop.
const MAX_REDIRECTS: usize = 5;

/// Largest manifest, index or token response we buffer. Real ones are a few KiB; a blob's
/// limit is instead its descriptor's `size`.
const MAX_DOCUMENT: u64 = 4 << 20;

/// Pauses before the second and third (last) attempt at a download that failed in transit.
const RETRY_DELAYS: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(4)];

/// A pull session for one image reference. Holds the `Authorization` value once a 401 has
/// said which scheme the registry wants.
pub struct Registry<T> {
    reference: Reference,
    /// `scheme://host[:port]` of the v2 API.
    base: String,
    transport: T,
    /// `Bearer <token>` or `Basic <credentials>`, sent with every API request once set.
    authorization: Option<String>,
    /// The saved login: for the token endpoint, or for the registry itself when it asks for
    /// `Basic` (see [`crate::auth::docker_config_auth`]).
    credentials: Option<Login>,
    /// `RETRY_DELAYS`, except in tests, which don't wait.
    retry_delays: [Duration; 2],
}

impl Registry<HttpTransport> {
    /// A session that talks to the real registry with `http::request_to`.
    pub fn new(reference: Reference) -> Self {
        Self::with_transport(reference, http::request_to)
    }
}

impl<T: Transport> Registry<T> {
    pub fn with_transport(reference: Reference, transport: T) -> Self {
        let host = reference.api_host();
        // Docker's rule: only loopback registries are spoken to over plain HTTP by default.
        // `Url` splits `[::1]:5000` correctly; an unparsable host just isn't loopback.
        let loopback = Url::parse(&format!("http://{host}")).is_ok_and(|u| is_loopback(&u));
        let scheme = if loopback { "http" } else { "https" };
        Registry {
            base: format!("{scheme}://{host}"),
            reference,
            transport,
            authorization: None,
            credentials: None,
            retry_delays: RETRY_DELAYS,
        }
    }

    /// Logs in with this saved login so private repositories can be pulled: at the token
    /// endpoint, or (a password only) at the registry itself if it only speaks `Basic`.
    pub fn with_credentials(mut self, login: Option<Login>) -> Self {
        self.credentials = login;
        self
    }

    /// Resolves the reference to its config descriptor and its layers (bottom first) for
    /// `linux` on this CPU, going through the index when the tag points at one.
    pub fn resolve(&mut self) -> io::Result<(Descriptor, Vec<Descriptor>)> {
        let tag_or_digest = self.reference.manifest_reference().to_string();
        let mut manifest = self.manifest(&tag_or_digest)?;
        if let Manifest::Index(_) = manifest {
            let arch = manifest::host_architecture();
            let platform = manifest
                .select("linux", arch, manifest::host_variant())
                .ok_or_else(|| invalid(format!("{}: no linux/{arch} image", self.reference)))?;
            let digest = platform.digest.clone();
            manifest = self.manifest(&digest)?;
        }
        match manifest {
            Manifest::Image { config, layers } => Ok((config, layers)),
            Manifest::Index(_) => Err(invalid("index points at another index".into())),
        }
    }

    /// Downloads a blob (config or layer) into memory, retrying transient failures; see
    /// [`Registry::blob_to`].
    pub fn blob(&mut self, d: &Descriptor) -> io::Result<Vec<u8>> {
        self.retrying(|reg| {
            let mut body = Vec::new();
            reg.blob_to(d, &mut body)?;
            Ok(body)
        })
    }

    /// Runs `attempt` up to three times, pausing in between, while it fails with an
    /// [`is_transient`] error. A failed download may have written part of a body, so each
    /// attempt must start with an empty sink of its own.
    fn retrying<R>(
        &mut self,
        mut attempt: impl FnMut(&mut Self) -> io::Result<R>,
    ) -> io::Result<R> {
        for delay in self.retry_delays {
            match attempt(self) {
                Err(e) if is_transient(&e) => thread::sleep(delay),
                done => return done,
            }
        }
        let attempts = self.retry_delays.len() + 1;
        attempt(self).map_err(|e| {
            io::Error::new(e.kind(), format!("{e} (attempt {attempts} of {attempts})"))
        })
    }

    /// Streams a blob into `out`, hashing it on the way, then checks its size and digest.
    /// A body longer than the descriptor's `size` is refused before the excess is read.
    ///
    /// On error `out` may hold some or all of the bytes, unverified: callers must discard it.
    /// That is also why this makes a single attempt: it can't rewind `out` to retry.
    pub fn blob_to(&mut self, d: &Descriptor, out: &mut impl Write) -> io::Result<()> {
        let path = format!("/v2/{}/blobs/{}", self.reference.repository, d.digest);
        let mut hashing = Hashing::new(out, &d.digest)?;
        self.get(&path, "*/*", d.size, &mut hashing)
            .map_err(|e| io::Error::new(e.kind(), format!("blob {}: {e}", d.digest)))?;
        // `get` refused anything longer, so this body was cut short. One sent without a length
        // or chunks to check against just looks finished when the connection drops.
        if hashing.len != d.size {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "blob {}: got {} bytes, descriptor says {}",
                    d.digest, hashing.len, d.size
                ),
            ));
        }
        digest::verify_hash(&d.digest, hashing.hash).map_err(invalid)
    }

    /// Pulls the image onto `rootfs`: each layer, bottom first, is downloaded, verified,
    /// decompressed and unpacked over the ones below it. Returns the verified image config
    /// blob and how many layers it applied.
    ///
    /// Two checks guard each layer: the compressed blob must match its manifest digest
    /// before a byte reaches the gzip parser, and the decompressed tar must match the
    /// config's `rootfs.diff_ids` entry before a byte reaches the rootfs.
    ///
    /// Neither form of a layer is held in memory: the compressed blob is hashed as it
    /// downloads to `<rootfs>.layer.blob`, and the decompressed tar as it is written to
    /// `<rootfs>.layer.tar`. Both sit beside the rootfs (not in `/tmp`, which is often
    /// RAM-backed) and are removed afterwards.
    ///
    /// A download that fails in transit restarts from its first byte, up to three attempts.
    pub fn pull(&mut self, rootfs: &Path) -> io::Result<(Vec<u8>, usize)> {
        let (config_desc, layers) = self.resolve()?;
        let config = self.blob(&config_desc)?;
        let diff_ids = diff_ids(&config)?;
        if diff_ids.len() != layers.len() {
            return Err(invalid(format!(
                "config lists {} diff_ids for {} layers",
                diff_ids.len(),
                layers.len()
            )));
        }
        let staged_blob = Staged(staging_path(rootfs, "blob"));
        let staged_tar = Staged(staging_path(rootfs, "tar"));
        for (layer, diff_id) in layers.iter().zip(&diff_ids) {
            let blob = self.retrying(|reg| {
                // Reopened each time: the digest covers one attempt's bytes, so it would pass
                // even if they were appended to a failed attempt's.
                let mut blob = staged_blob.create()?;
                reg.blob_to(layer, &mut blob)?;
                blob.rewind()?;
                Ok(blob)
            })?;
            let mut tar = staged_tar.create()?;
            let mut hashing = Hashing::new(&mut tar, diff_id)?;
            decompress(&layer.media_type, blob, &mut hashing)?;
            digest::verify_hash(diff_id, hashing.hash)
                .map_err(|e| invalid(format!("layer {} diff_id: {e}", layer.digest)))?;
            tar.rewind()?;
            unpack(BufReader::new(tar), rootfs)?;
        }
        Ok((config, layers.len()))
    }

    /// Fetches and parses a manifest by tag or digest; a digest is checked against the body.
    fn manifest(&mut self, tag_or_digest: &str) -> io::Result<Manifest> {
        let path = format!(
            "/v2/{}/manifests/{tag_or_digest}",
            self.reference.repository
        );
        let body = self.document(&path, manifest::ACCEPT)?;
        // Tags can't contain ':', digests always do.
        if tag_or_digest.contains(':') {
            digest::verify(tag_or_digest, &body).map_err(invalid)?;
        }
        let body =
            std::str::from_utf8(&body).map_err(|_| invalid("manifest is not UTF-8".into()))?;
        Manifest::parse(body).map_err(invalid)
    }

    /// `GET`s a small API document (manifest, index) into memory, capped at `MAX_DOCUMENT`,
    /// retrying transient failures.
    fn document(&mut self, path: &str, accept: &str) -> io::Result<Vec<u8>> {
        self.retrying(|reg| {
            let mut body = Vec::new();
            reg.get(path, accept, MAX_DOCUMENT, &mut body)?;
            Ok(body)
        })
    }

    /// `GET`s an API path, streaming a 200 body into `sink`. On a 401, logs in the way the
    /// challenge asks (a pull token for `Bearer`, the saved credentials for `Basic`) and
    /// retries once (a 401 writes nothing to `sink`).
    ///
    /// A 401 while holding a token means it expired (Docker Hub's last 300 s, shorter than a
    /// big pull), so it is replaced. One retry per request: a registry that keeps refusing
    /// (a wrong password, say) fails here instead of looping.
    fn get(
        &mut self,
        path: &str,
        accept: &str,
        max_body: u64,
        sink: &mut dyn Write,
    ) -> io::Result<()> {
        let url = format!("{}{path}", self.base);
        let auth = self.authorization.clone();
        let mut resp = self.send(&url, accept, auth.as_deref(), None, max_body, sink)?;
        if resp.status == 401 {
            // Repeated headers mean the same as one comma-joined list (RFC 7230 §3.2.2), and a
            // registry may send `Basic` and `Bearer` challenges separately.
            let challenges: Vec<&str> = resp
                .headers
                .iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case("WWW-Authenticate"))
                .map(|(_, v)| v.as_str())
                .collect();
            if challenges.is_empty() {
                return Err(invalid(format!("GET {url}: 401 without WWW-Authenticate")));
            }
            let auth = match Challenge::parse(&challenges.join(", ")).map_err(invalid)? {
                Challenge::Bearer(c) => format!("Bearer {}", self.fetch_token(&c)?),
                Challenge::Basic => self.basic(&url)?.ok_or_else(|| {
                    let why = match self.credentials {
                        // An OAuth refresh token is only good at a token endpoint.
                        Some(Login::IdentityToken(_)) => "the saved login is an identity token",
                        _ => "run `docker login`",
                    };
                    io::Error::other(format!(
                        "GET {url}: registry wants a password (HTTP Basic); {why}"
                    ))
                })?,
            };
            resp = self.send(&url, accept, Some(&auth), None, max_body, sink)?;
            self.authorization = Some(auth);
        }
        // Another 2xx (say 206) may already have streamed into `sink`; the caller discards it.
        if resp.status != 200 {
            return Err(http_error(&format!("GET {url}"), resp.status));
        }
        Ok(())
    }

    /// `Basic <credentials>` for a request to `url`, or `None` without a saved password.
    fn basic(&self, url: &str) -> io::Result<Option<String>> {
        let Some(Login::Basic(c)) = &self.credentials else {
            return Ok(None);
        };
        require_private(url)?;
        Ok(Some(format!("Basic {c}")))
    }

    /// Gets a pull token from the challenge's realm: anonymous, logged in with a saved
    /// password (`GET` with `Basic`), or by trading a saved identity token for one (OAuth2
    /// `POST`). A stale token is never sent here.
    fn fetch_token(&mut self, challenge: &BearerChallenge) -> io::Result<String> {
        let mut body = Vec::new();
        let (url, resp) = if let Some(Login::IdentityToken(token)) = &self.credentials {
            let url = challenge.realm.clone();
            require_private(&url)?;
            let form = challenge.refresh_form(&self.reference, token);
            let resp = self.send(
                &url,
                "application/json",
                None,
                Some(form.as_bytes()),
                MAX_DOCUMENT,
                &mut body,
            )?;
            (url, resp)
        } else {
            let url = challenge.token_url(&self.reference);
            let basic = self.basic(&url)?;
            let resp = self.send(
                &url,
                "application/json",
                basic.as_deref(),
                None,
                MAX_DOCUMENT,
                &mut body,
            )?;
            (url, resp)
        };
        if resp.status != 200 {
            return Err(http_error(&format!("token {url}"), resp.status));
        }
        let doc = std::str::from_utf8(&body)
            .map_err(|_| invalid("token response is not UTF-8".into()))
            .and_then(|s| Value::parse(s).map_err(invalid))?;
        // Docker's token spec allows either name.
        ["token", "access_token"]
            .iter()
            .find_map(|k| doc.get(k).and_then(Value::as_str))
            .map(str::to_string)
            .ok_or_else(|| invalid("token response has no token".into()))
    }

    /// One request, following redirects. `auth` (an `Authorization` value) is only sent to
    /// the first URL's origin: a CDN that a blob redirects to must not see it (S3 even
    /// rejects the extra header).
    ///
    /// A `form` body makes it a form `POST`, which is never redirected: the body holds a
    /// secret, and 301-303 would turn it into a bodiless `GET` anyway.
    fn send(
        &mut self,
        url: &str,
        accept: &str,
        auth: Option<&str>,
        form: Option<&[u8]>,
        max_body: u64,
        sink: &mut dyn Write,
    ) -> io::Result<Response> {
        let mut url = Url::parse(url).map_err(invalid)?;
        let origin = (url.https, url.host.clone(), url.port);
        for _ in 0..=MAX_REDIRECTS {
            let same_origin = (url.https, &url.host, url.port) == (origin.0, &origin.1, origin.2);
            let mut headers = vec![("Accept", accept)];
            if let Some(auth) = auth.filter(|_| same_origin) {
                headers.push(("Authorization", auth));
            }
            if form.is_some() {
                headers.push(("Content-Type", "application/x-www-form-urlencoded"));
            }
            // Only a 2xx body reaches `sink`, so redirects leave it untouched.
            let resp = (self.transport)(&url, &headers, form, max_body, sink)?;
            if !matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
                return Ok(resp);
            }
            if form.is_some() {
                return Err(invalid(format!("POST {url:?} was redirected")));
            }
            let location = resp
                .header("Location")
                .ok_or_else(|| invalid(format!("HTTP {} without Location", resp.status)))?;
            let next = if location.starts_with('/') {
                let scheme = if url.https { "https" } else { "http" };
                Url::parse(&format!("{scheme}://{}{location}", url.host_port()))
            } else {
                Url::parse(location)
            }
            .map_err(invalid)?;
            if url.https && !next.https {
                return Err(invalid(format!(
                    "refusing https -> http redirect to {location}"
                )));
            }
            url = next;
        }
        Err(invalid(format!("more than {MAX_REDIRECTS} redirects")))
    }
}

/// The error for an unexpected status. Server-side failures get a kind that [`is_transient`]
/// recognises. 429 doesn't: Docker Hub's pull limit lasts hours, not seconds.
fn http_error(what: &str, status: u16) -> io::Error {
    let kind = match status {
        500 | 502 | 503 | 504 => io::ErrorKind::ResourceBusy,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, format!("{what}: HTTP {status}"))
}

/// Whether the same request may well succeed in a moment: the connection broke or stalled, or
/// the server failed. Wrong content (`InvalidData`, which includes bad certificates), a
/// refused connection and other statuses would most likely just repeat.
fn is_transient(e: &io::Error) -> bool {
    use io::ErrorKind::*;
    matches!(
        e.kind(),
        ConnectionReset
            | ConnectionAborted
            | BrokenPipe
            | UnexpectedEof
            | TimedOut
            | WouldBlock // a socket read timeout on Linux
            | ResourceBusy // a 5xx, see `http_error`
    )
}

/// Refuses `url` when it is plain http to a non-loopback host: a password or identity token
/// must not cross the network in clear, wherever the registry points us.
fn require_private(url: &str) -> io::Result<()> {
    let parsed = Url::parse(url).map_err(invalid)?;
    if !parsed.https && !is_loopback(&parsed) {
        return Err(invalid(format!(
            "refusing to send credentials over plain http to {url}"
        )));
    }
    Ok(())
}

fn is_loopback(url: &Url) -> bool {
    url.host == "localhost" || url.host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Where `pull` stages a layer: `<rootfs>.layer.<ext>`, on the same disk as the rootfs.
fn staging_path(rootfs: &Path, ext: &str) -> PathBuf {
    let mut name = rootfs.as_os_str().to_owned();
    name.push(format!(".layer.{ext}"));
    PathBuf::from(name)
}

/// A staged layer file, removed when dropped, so a failed pull doesn't leave it behind.
struct Staged(PathBuf);

impl Staged {
    /// Opens the file empty, for writing and then reading back.
    fn create(&self) -> io::Result<File> {
        File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&self.0)
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        // Missing is fine: the image may have had no layers.
        let _ = fs::remove_file(&self.0);
    }
}

/// A writer that hashes (with `expected`'s algorithm) and counts everything it passes on to
/// `out`.
struct Hashing<W> {
    out: W,
    hash: Digest,
    len: u64,
}

impl<W> Hashing<W> {
    fn new(out: W, expected: &str) -> io::Result<Self> {
        Ok(Hashing {
            out,
            hash: Digest::for_digest(expected).map_err(invalid)?,
            len: 0,
        })
    }
}

impl<W: Write> Write for Hashing<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.out.write(buf)?;
        self.hash.update(&buf[..n]);
        self.len += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// Writes a layer blob to `out` as a tar stream according to its media type: OCI `...tar`
/// and `...tar+gzip`, and Docker's `...diff.tar.gzip`. zstd layers are refused for now.
fn decompress(media_type: &str, mut blob: impl Read, out: &mut impl Write) -> io::Result<()> {
    if media_type.ends_with("+gzip") || media_type.ends_with(".tar.gzip") {
        gzip::gunzip_to(blob, out).map(drop)
    } else if media_type.ends_with(".tar") {
        io::copy(&mut blob, out).map(drop)
    } else {
        Err(invalid(format!(
            "unsupported layer media type {media_type}"
        )))
    }
}

/// The uncompressed layer digests, bottom first, from an image config's `rootfs` object.
fn diff_ids(config: &[u8]) -> io::Result<Vec<String>> {
    let doc = std::str::from_utf8(config)
        .map_err(|_| invalid("image config is not UTF-8".into()))
        .and_then(|s| Value::parse(s).map_err(invalid))?;
    let rootfs = doc
        .get("rootfs")
        .ok_or_else(|| invalid("image config has no rootfs".into()))?;
    if rootfs.get("type").and_then(Value::as_str) != Some("layers") {
        return Err(invalid("image config rootfs.type is not \"layers\"".into()));
    }
    rootfs
        .get("diff_ids")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("image config has no rootfs.diff_ids".into()))?
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_string)
                .ok_or_else(|| invalid("diff_id is not a string".into()))
        })
        .collect()
}

fn invalid(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    /// (url, Authorization header) of every request the fake transport saw.
    type Log = Rc<RefCell<Vec<(String, Option<String>)>>>;

    fn resp(status: u16, headers: &[(&str, &str)], body: &[u8]) -> io::Result<Response> {
        Ok(Response {
            status,
            headers: headers
                .iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect(),
            body: body.to_vec(),
        })
    }

    fn url_string(u: &Url) -> String {
        let scheme = if u.https { "https" } else { "http" };
        format!("{scheme}://{}{}", u.host_port(), u.target)
    }

    /// A registry whose routes answer from `route(url, authorization)`, logging each request.
    /// Answers go over the wire format and back through `http::read_response_to`, so body limits
    /// apply as they would on a socket.
    fn fake(
        reference: &str,
        log: &Log,
        route: impl Fn(&str, Option<&str>) -> io::Result<Response>,
    ) -> Registry<impl Transport> {
        let seen = log.clone();
        let transport = move |url: &Url,
                              headers: &[(&str, &str)],
                              _: Option<&[u8]>,
                              max,
                              sink: &mut dyn Write| {
            let auth = headers
                .iter()
                .find(|(n, _)| *n == "Authorization")
                .map(|(_, v)| v.to_string());
            let url = url_string(url);
            let r = route(&url, auth.as_deref()).and_then(|r| {
                let mut raw = format!("HTTP/1.1 {} X\r\n", r.status);
                for (name, value) in &r.headers {
                    raw.push_str(&format!("{name}: {value}\r\n"));
                }
                raw.push_str(&format!("Content-Length: {}\r\n\r\n", r.body.len()));
                let raw = [raw.as_bytes(), &r.body].concat();
                http::read_response_to(&raw[..], max, sink)
            });
            seen.borrow_mut().push((url, auth));
            r
        };
        let reference = Reference::parse(reference).unwrap();
        Registry {
            retry_delays: [Duration::ZERO; 2],
            ..Registry::with_transport(reference, transport)
        }
    }

    fn descriptor_json(media_type: &str, body: &[u8]) -> String {
        format!(
            r#"{{"mediaType": "{media_type}", "digest": "{}", "size": {}}}"#,
            digest::sha256_digest(body),
            body.len()
        )
    }

    #[test]
    fn picks_scheme_from_host() {
        let base = |r: &str| Registry::new(Reference::parse(r).unwrap()).base;
        assert_eq!(base("alpine"), "https://registry-1.docker.io");
        assert_eq!(base("localhost:5000/app"), "http://localhost:5000");
        assert_eq!(base("127.0.0.1:5000/app"), "http://127.0.0.1:5000");
        assert_eq!(base("ghcr.io/o/app"), "https://ghcr.io");
        assert_eq!(base("localhost.evil.com/app"), "https://localhost.evil.com");
        assert_eq!(base("[::1]:5000/app"), "http://[::1]:5000");
        assert_eq!(base("[::1]/app"), "http://[::1]");
        assert_eq!(base("[2001:db8::1]:5000/app"), "https://[2001:db8::1]:5000");
    }

    #[test]
    fn anonymous_pull_through_index_token_and_cdn_redirect() {
        let layer = b"pretend this is a tar.gz layer".to_vec();
        let config = br#"{"architecture":"amd64"}"#.to_vec();
        let image = format!(
            r#"{{"schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {},
                "layers": [{}]}}"#,
            descriptor_json("application/vnd.oci.image.config.v1+json", &config),
            descriptor_json("application/vnd.oci.image.layer.v1.tar+gzip", &layer),
        );
        let index = format!(
            r#"{{"schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": [{{"mediaType": "application/vnd.oci.image.manifest.v1+json",
                  "digest": "{}", "size": {},
                  "platform": {{"os": "linux", "architecture": "{}"}}}}]}}"#,
            digest::sha256_digest(image.as_bytes()),
            image.len(),
            manifest::host_architecture(),
        );
        let image_digest = digest::sha256_digest(image.as_bytes());
        let layer_digest = digest::sha256_digest(&layer);

        let api = "https://registry-1.docker.io:443/v2/library/alpine";
        let log = Log::default();
        let mut reg = fake("alpine:3.21", &log, |url, auth| {
            let authed = auth == Some("Bearer t0k");
            if url.starts_with("https://auth.docker.io:443/token?") {
                return resp(200, &[], br#"{"token": "t0k", "expires_in": 300}"#);
            }
            if url.starts_with(api) && !authed {
                let challenge =
                    r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io""#;
                return resp(401, &[("WWW-Authenticate", challenge)], b"");
            }
            if url == format!("{api}/manifests/3.21") {
                resp(200, &[], index.as_bytes())
            } else if url == format!("{api}/manifests/{image_digest}") {
                resp(200, &[], image.as_bytes())
            } else if url == format!("{api}/blobs/{layer_digest}") {
                resp(307, &[("Location", "https://cdn.example/blob?sig=1")], b"")
            } else if url == "https://cdn.example:443/blob?sig=1" {
                resp(200, &[], &layer)
            } else {
                resp(404, &[], b"")
            }
        });

        let (config_desc, layers) = reg.resolve().unwrap();
        assert_eq!(config_desc.size, config.len() as u64);
        assert_eq!(layers.len(), 1);
        assert_eq!(reg.blob(&layers[0]).unwrap(), layer);

        let log = log.borrow();
        let urls: Vec<_> = log.iter().map(|(u, _)| u.as_str()).collect();
        assert_eq!(
            urls,
            [
                &format!("{api}/manifests/3.21") as &str,
                "https://auth.docker.io:443/token?service=registry.docker.io&scope=repository%3Alibrary%2Falpine%3Apull",
                &format!("{api}/manifests/3.21"),
                &format!("{api}/manifests/{image_digest}"),
                &format!("{api}/blobs/{layer_digest}"),
                "https://cdn.example:443/blob?sig=1",
            ]
        );
        // The token goes to the registry, never to the token server or the CDN.
        let auths: Vec<_> = log.iter().map(|(_, a)| a.is_some()).collect();
        assert_eq!(auths, [false, false, true, true, true, false]);
    }

    #[test]
    fn replaces_an_expired_token_and_retries_once() {
        let path = "/v2/library/alpine/manifests/3.21";
        // The token the registry accepts right now: the auth server's latest, or none once
        // the test "expires" it. `refuse` makes the registry turn every token down.
        let valid = Rc::new(RefCell::new(None::<String>));
        let refuse = Rc::new(RefCell::new(false));
        let issued = Rc::new(RefCell::new(0));
        let log = Log::default();
        let (v, r, n) = (valid.clone(), refuse.clone(), issued.clone());
        let mut reg = fake("alpine:3.21", &log, move |url, auth| {
            if url.starts_with("https://auth.docker.io:443/token?") {
                *n.borrow_mut() += 1;
                let token = format!("t{}", n.borrow());
                *v.borrow_mut() = Some(format!("Bearer {token}"));
                return resp(200, &[], format!(r#"{{"token": "{token}"}}"#).as_bytes());
            }
            if !*r.borrow() && auth.is_some() && auth == v.borrow().as_deref() {
                return resp(200, &[], b"ok");
            }
            let challenge =
                r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io""#;
            resp(401, &[("WWW-Authenticate", challenge)], b"")
        });

        assert_eq!(reg.document(path, "*/*").unwrap(), b"ok");
        assert_eq!(reg.authorization.as_deref(), Some("Bearer t1"));

        *valid.borrow_mut() = None; // t1 expires mid-pull
        assert_eq!(reg.document(path, "*/*").unwrap(), b"ok");
        assert_eq!(reg.authorization.as_deref(), Some("Bearer t2"));

        *refuse.borrow_mut() = true;
        let err = reg.document(path, "*/*").unwrap_err().to_string();
        assert!(err.ends_with("HTTP 401"), "{err}");
        assert_eq!(*issued.borrow(), 3, "one fresh token per request, no loop");

        // No token, stale or fresh, is ever sent to the token server.
        let log = log.borrow();
        let to_auth = log.iter().filter(|(u, _)| u.contains("auth.docker.io"));
        assert!(to_auth.clone().all(|(_, a)| a.is_none()));
        assert_eq!(to_auth.count(), 3);
    }

    /// A local registry serving a two-layer image (gzip base, plain-tar upper) whose config
    /// claims `diff_ids` for the uncompressed layers. Returns it with the config blob.
    fn two_layer_registry(diff_ids: [&str; 2]) -> (Registry<impl Transport>, Vec<u8>) {
        let [base, upper] = layer_blobs();
        let config = format!(
            r#"{{"architecture": "amd64", "os": "linux",
                "rootfs": {{"type": "layers", "diff_ids": ["{}", "{}"]}}}}"#,
            diff_ids[0], diff_ids[1]
        )
        .into_bytes();
        let image = format!(
            r#"{{"schemaVersion": 2, "config": {}, "layers": [{}, {}]}}"#,
            descriptor_json("application/vnd.oci.image.config.v1+json", &config),
            descriptor_json("application/vnd.docker.image.rootfs.diff.tar.gzip", &base),
            descriptor_json("application/vnd.oci.image.layer.v1.tar", &upper),
        );
        let blobs = [config.clone(), base, upper];
        let reg = fake("localhost:5000/app:1", &Log::default(), move |url, _| {
            if url.ends_with("/manifests/1") {
                return resp(200, &[], image.as_bytes());
            }
            match blobs
                .iter()
                .find(|b| url.ends_with(&digest::sha256_digest(b)))
            {
                Some(b) => resp(200, &[], b),
                None => resp(404, &[], b""),
            }
        });
        (reg, config)
    }

    /// The layer blobs `two_layer_registry` serves: a gzipped base, and a plain tar that
    /// whites out one base file and adds another.
    fn layer_blobs() -> [Vec<u8>; 2] {
        let base = include_bytes!("../testdata/fixture-0.1.0.tar.gz").to_vec();
        let upper = crate::unpack::tests::Tar::default()
            .file("fixture-0.1.0/src/.wh.lib.rs", "")
            .file("etc/motd", "pulled\n")
            .bytes();
        [base, upper]
    }

    /// The true diff_ids of `layer_blobs`: digests of the uncompressed tars.
    fn true_diff_ids() -> [String; 2] {
        let [base, upper] = layer_blobs();
        [
            digest::sha256_digest(&gzip::gunzip(base.as_slice()).unwrap()),
            digest::sha256_digest(&upper),
        ]
    }

    #[test]
    fn pull_checks_diff_ids_before_touching_the_rootfs() {
        use crate::unpack::tests::TempDir;

        let ids = true_diff_ids();
        // The compressed blob is the one the manifest names, but the config says it should
        // decompress to something else: a mismatched or tampered config.
        let (mut reg, _) = two_layer_registry([&ids[1], &ids[1]]);
        let tmp = TempDir::new("pull-diffid");
        let err = reg.pull(&tmp.0).unwrap_err();
        assert!(err.to_string().contains("diff_id"), "{err}");
        assert_eq!(std::fs::read_dir(&tmp.0).unwrap().count(), 0);
        assert_no_staged_files(&tmp.0);
    }

    fn assert_no_staged_files(rootfs: &Path) {
        for ext in ["blob", "tar"] {
            let path = staging_path(rootfs, ext);
            assert!(!path.exists(), "{} left behind", path.display());
        }
    }

    #[test]
    fn pull_refuses_a_tampered_layer_blob() {
        use crate::unpack::tests::TempDir;

        // The manifest names the real blobs, but the registry serves a different base layer.
        let ids = true_diff_ids();
        let (reg, _) = two_layer_registry([&ids[0], &ids[1]]);
        let [base, _] = layer_blobs();
        let base_digest = digest::sha256_digest(&base);
        let mut forged = base.clone();
        *forged.last_mut().unwrap() ^= 1;
        let mut transport = reg.transport;
        let mut reg = Registry::with_transport(
            reg.reference,
            move |url: &Url, h: &[(&str, &str)], form: Option<&[u8]>, max, sink: &mut dyn Write| {
                if url.target.ends_with(&base_digest) {
                    sink.write_all(&forged)?;
                    return resp(200, &[], b"");
                }
                transport(url, h, form, max, sink)
            },
        );
        let tmp = TempDir::new("pull-tampered");
        let err = reg.pull(&tmp.0).unwrap_err();
        assert!(err.to_string().contains("digest mismatch"), "{err}");
        assert_eq!(std::fs::read_dir(&tmp.0).unwrap().count(), 0);
        assert_no_staged_files(&tmp.0);
    }

    #[test]
    fn pull_restarts_downloads_that_break_in_transit() {
        use crate::unpack::tests::TempDir;

        let ids = true_diff_ids();
        let (reg, config) = two_layer_registry([&ids[0], &ids[1]]);
        let [base, upper] = layer_blobs();
        let base_digest = digest::sha256_digest(&base);
        let upper_digest = digest::sha256_digest(&upper);
        let mut transport = reg.transport;
        let mut calls = 0;
        // Every odd request fails, each URL in its own way; its retry then succeeds.
        let flaky =
            move |url: &Url, h: &[(&str, &str)], form: Option<&[u8]>, max, sink: &mut dyn Write| {
                calls += 1;
                if calls % 2 == 0 {
                    return transport(url, h, form, max, sink);
                }
                if url.target.ends_with(&base_digest) {
                    // Half the layer reaches the staging file before the connection drops.
                    sink.write_all(&base[..base.len() / 2])?;
                    return Err(io::ErrorKind::ConnectionReset.into());
                }
                if url.target.ends_with(&upper_digest) {
                    // A read-to-EOF body cut short: the transport sees nothing wrong.
                    sink.write_all(&upper[..upper.len() / 2])?;
                    return resp(200, &[], b"");
                }
                resp(503, &[], b"")
            };
        let mut reg = Registry {
            retry_delays: [Duration::ZERO; 2],
            ..Registry::with_transport(reg.reference, flaky)
        };
        let tmp = TempDir::new("pull-flaky");
        assert_eq!(reg.pull(&tmp.0).unwrap(), (config, 2));
        assert_no_staged_files(&tmp.0);
        assert_eq!(
            std::fs::read_to_string(tmp.0.join("etc/motd")).unwrap(),
            "pulled\n"
        );
    }

    #[test]
    fn retries_only_transient_failures_and_not_forever() {
        // How many requests one `document` call makes when every one fails the same way.
        let attempts = |fail: fn() -> io::Result<Response>| {
            let log = Log::default();
            let mut reg = fake("localhost:5000/app", &log, move |_, _| fail());
            let err = reg.document("/v2/x", "*/*").unwrap_err().to_string();
            let n = log.borrow().len();
            assert_eq!(err.contains("(attempt 3 of 3)"), n == 3, "{err}");
            n
        };
        assert_eq!(attempts(|| resp(503, &[], b"")), 3);
        assert_eq!(attempts(|| Err(io::ErrorKind::TimedOut.into())), 3);
        assert_eq!(attempts(|| Err(io::ErrorKind::WouldBlock.into())), 3);

        assert_eq!(attempts(|| resp(404, &[], b"")), 1);
        assert_eq!(attempts(|| resp(429, &[], b"")), 1);
        assert_eq!(attempts(|| Err(io::ErrorKind::ConnectionRefused.into())), 1);
        assert_eq!(attempts(|| Err(io::ErrorKind::InvalidData.into())), 1);
    }

    #[test]
    fn diff_ids_requires_a_layers_rootfs() {
        let ok = br#"{"rootfs": {"type": "layers", "diff_ids": ["sha256:a", "sha256:b"]}}"#;
        assert_eq!(diff_ids(ok).unwrap(), ["sha256:a", "sha256:b"]);
        for bad in [
            &br#"{}"#[..],
            br#"{"rootfs": {"diff_ids": []}}"#,
            br#"{"rootfs": {"type": "layers"}}"#,
            br#"{"rootfs": {"type": "layers", "diff_ids": [1]}}"#,
            b"\xff",
        ] {
            assert_eq!(
                diff_ids(bad).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn pull_unpacks_gzip_and_plain_layers_in_order() {
        use crate::unpack::tests::TempDir;

        let ids = true_diff_ids();
        let (mut reg, config) = two_layer_registry([&ids[0], &ids[1]]);
        let tmp = TempDir::new("pull");
        assert_eq!(reg.pull(&tmp.0).unwrap(), (config, 2));
        assert_no_staged_files(&tmp.0);
        let pkg = tmp.0.join("fixture-0.1.0");
        assert!(pkg.join("Cargo.toml").is_file(), "base layer unpacked");
        assert!(
            !pkg.join("src/lib.rs").exists(),
            "upper layer whited it out"
        );
        assert_eq!(
            std::fs::read_to_string(tmp.0.join("etc/motd")).unwrap(),
            "pulled\n"
        );
    }

    #[test]
    fn decompress_picks_codec_from_media_type() {
        let run = |media_type: &str, blob: &[u8]| {
            let mut out = Vec::new();
            decompress(media_type, blob, &mut out).map(|()| out)
        };
        let tar = b"raw tar";
        let plain = run("application/vnd.oci.image.layer.v1.tar", tar);
        assert_eq!(plain.unwrap(), tar);
        let err = run("application/vnd.oci.image.layer.v1.tar+zstd", tar).unwrap_err();
        assert!(err.to_string().contains("unsupported"));
        // Not gzip despite the media type: gunzip's own header check catches it.
        assert!(run("application/vnd.oci.image.layer.v1.tar+gzip", b"x").is_err());
    }

    #[test]
    fn rejects_tampered_content() {
        let good = b"layer".to_vec();
        let desc = Descriptor {
            media_type: "application/vnd.oci.image.layer.v1.tar".into(),
            digest: digest::sha256_digest(&good),
            size: good.len() as u64,
        };
        let pinned = format!("localhost:5000/app@{}", desc.digest);
        // No auth on a local registry: every path answers 200 with the wrong bytes.
        let mut reg = fake(&pinned, &Log::default(), |_, _| resp(200, &[], b"LAYER"));
        assert_eq!(
            reg.blob(&desc).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        // A manifest fetched by digest must hash to that digest.
        assert!(reg.resolve().unwrap_err().to_string().contains("digest"));
    }

    #[test]
    fn verifies_sha512_blobs() {
        let mut hash = Digest::for_digest(&format!("sha512:{}", "0".repeat(128))).unwrap();
        hash.update(b"layer");
        let desc = Descriptor {
            media_type: "application/vnd.oci.image.layer.v1.tar".into(),
            digest: hash.finish_digest(),
            size: 5,
        };
        let mut reg = fake("localhost:5000/app", &Log::default(), |_, _| {
            resp(200, &[], b"layer")
        });
        assert_eq!(reg.blob(&desc).unwrap(), b"layer");
        let mut reg = fake("localhost:5000/app", &Log::default(), |_, _| {
            resp(200, &[], b"LAYER")
        });
        let err = reg.blob(&desc).unwrap_err();
        assert!(err.to_string().contains("mismatch"), "{err}");
    }

    #[test]
    fn refuses_bodies_larger_than_expected() {
        let desc = Descriptor {
            media_type: "application/vnd.oci.image.layer.v1.tar".into(),
            digest: digest::sha256_digest(b"layer"),
            size: 5,
        };
        // A blob may not run past its descriptor's size, even after a redirect.
        let mut reg = fake("localhost:5000/app", &Log::default(), |url, _| {
            if url.contains("/blobs/") {
                return resp(307, &[("Location", "/cdn")], b"");
            }
            resp(200, &[], b"layer plus a lot more")
        });
        let err = reg.blob(&desc).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("larger than 5 bytes"), "{err}");
        assert!(err.to_string().contains(&desc.digest), "{err}");

        // Manifests are capped at MAX_DOCUMENT.
        let huge = vec![b' '; MAX_DOCUMENT as usize + 1];
        let mut reg = fake("localhost:5000/app", &Log::default(), |_, _| {
            resp(200, &[], &huge)
        });
        let err = reg.resolve().unwrap_err();
        assert!(err.to_string().contains("larger than"), "{err}");
    }

    #[test]
    fn pulls_from_an_ipv6_loopback_registry() {
        let desc = Descriptor {
            media_type: "application/vnd.oci.image.layer.v1.tar".into(),
            digest: digest::sha256_digest(b"layer"),
            size: 5,
        };
        let log = Log::default();
        // A relative redirect must keep the brackets, or `::1` reads as host plus port.
        let mut reg = fake("[::1]:5000/app", &log, |url, _| {
            if url.contains("/blobs/") {
                return resp(307, &[("Location", "/cdn/layer")], b"");
            }
            resp(200, &[], b"layer")
        });
        assert_eq!(reg.blob(&desc).unwrap(), b"layer");
        let urls: Vec<_> = log.borrow().iter().map(|(u, _)| u.clone()).collect();
        assert_eq!(
            urls,
            [
                format!("http://[::1]:5000/v2/app/blobs/{}", desc.digest),
                "http://[::1]:5000/cdn/layer".to_string(),
            ]
        );
    }

    #[test]
    fn surfaces_http_errors_and_bad_redirects() {
        let mut reg = fake("localhost:5000/app:1", &Log::default(), |_, _| {
            resp(404, &[], b"")
        });
        assert!(reg.resolve().unwrap_err().to_string().contains("HTTP 404"));

        // Still 401 after a token: give up instead of looping.
        let log = Log::default();
        let mut reg = fake("ghcr.io/o/app", &log, |url, _| {
            if url.starts_with("https://ghcr.io:443/token") {
                return resp(200, &[], br#"{"access_token": "x"}"#);
            }
            resp(
                401,
                &[(
                    "WWW-Authenticate",
                    r#"Bearer realm="https://ghcr.io/token""#,
                )],
                b"",
            )
        });
        assert!(reg.resolve().unwrap_err().to_string().contains("HTTP 401"));
        assert_eq!(log.borrow().len(), 3);

        let mut reg = fake("ghcr.io/o/app", &Log::default(), |_, _| {
            resp(302, &[("Location", "http://plain.example/x")], b"")
        });
        assert!(reg
            .resolve()
            .unwrap_err()
            .to_string()
            .contains("https -> http"));

        let log = Log::default();
        let mut reg = fake("localhost:5000/app", &log, |_, _| {
            resp(302, &[("Location", "/again")], b"")
        });
        assert!(reg.resolve().unwrap_err().to_string().contains("redirects"));
        assert_eq!(log.borrow().len(), MAX_REDIRECTS + 1);
    }

    #[test]
    fn logs_in_to_the_token_endpoint_with_saved_credentials() {
        // "u:p" in base64, as `docker login` saves it.
        let creds = Some(Login::Basic("dTpw".into()));
        let log = Log::default();
        let mut reg = fake("registry.example/private/app", &log, |url, auth| {
            if url.starts_with("https://auth.example:443/token?") {
                return match auth {
                    Some("Basic dTpw") => resp(200, &[], br#"{"token": "priv"}"#),
                    _ => resp(401, &[], b""),
                };
            }
            match auth {
                Some("Bearer priv") => resp(200, &[], b"ok"),
                _ => resp(
                    401,
                    &[(
                        "WWW-Authenticate",
                        r#"Bearer realm="https://auth.example/token""#,
                    )],
                    b"",
                ),
            }
        })
        .with_credentials(creds.clone());
        assert_eq!(reg.document("/v2/x", "*/*").unwrap(), b"ok");
        let auths: Vec<_> = log.borrow().iter().map(|(_, a)| a.clone()).collect();
        assert_eq!(
            auths,
            [None, Some("Basic dTpw".into()), Some("Bearer priv".into())]
        );

        // Without them the token server refuses, as it would for a private repo.
        let mut reg = Registry::with_transport(reg.reference, reg.transport);
        assert!(reg.document("/v2/x", "*/*").is_err());

        // A plain-http realm on another host never sees the password...
        let challenge = (
            "WWW-Authenticate",
            r#"Bearer realm="http://auth.example/t""#,
        );
        let log = Log::default();
        let mut reg = fake("registry.example/app", &log, |_, _| {
            resp(401, &[challenge], b"")
        })
        .with_credentials(creds.clone());
        let err = reg.document("/v2/x", "*/*").unwrap_err().to_string();
        assert!(err.contains("plain http"), "{err}");
        assert_eq!(log.borrow().len(), 1, "no token request was sent");

        // ...but a local registry's own token server over http is fine.
        let mut reg = fake("localhost:5000/app", &Log::default(), |url, auth| {
            if url.starts_with("http://localhost:5000/token") {
                return resp(200, &[], br#"{"token": "t"}"#);
            }
            if auth == Some("Bearer t") {
                return resp(200, &[], b"ok");
            }
            let challenge = r#"Bearer realm="http://localhost:5000/token""#;
            resp(401, &[("WWW-Authenticate", challenge)], b"")
        })
        .with_credentials(creds);
        assert_eq!(reg.document("/v2/x", "*/*").unwrap(), b"ok");
    }

    #[test]
    fn logs_in_to_a_basic_only_registry() {
        // `registry:2` with htpasswd: no token server, the login goes to the registry itself.
        let basic_registry = |url: &str, auth: Option<&str>| {
            assert!(!url.contains("token"), "no token request: {url}");
            match auth {
                Some("Basic dTpw") => resp(200, &[], b"ok"),
                _ => resp(401, &[("WWW-Authenticate", r#"Basic realm="R""#)], b""),
            }
        };
        let log = Log::default();
        let login = Some(Login::Basic("dTpw".into()));
        let mut reg =
            fake("registry.example/app", &log, basic_registry).with_credentials(login.clone());
        assert_eq!(reg.document("/v2/a", "*/*").unwrap(), b"ok");
        // The next request sends the login up front instead of waiting for another 401.
        assert_eq!(reg.document("/v2/b", "*/*").unwrap(), b"ok");
        let auths: Vec<_> = log.borrow().iter().map(|(_, a)| a.clone()).collect();
        let basic = Some("Basic dTpw".to_string());
        assert_eq!(auths, [None, basic.clone(), basic]);

        // No saved login: say what to do instead of a bare 401.
        let mut reg = fake("registry.example/app", &Log::default(), basic_registry);
        let err = reg.document("/v2/a", "*/*").unwrap_err().to_string();
        assert!(err.contains("docker login"), "{err}");

        // A wrong password is retried once, not forever.
        let log = Log::default();
        let mut reg = fake("registry.example/app", &log, basic_registry)
            .with_credentials(Some(Login::Basic("bm86cGU=".into())));
        let err = reg.document("/v2/a", "*/*").unwrap_err().to_string();
        assert!(err.ends_with("HTTP 401"), "{err}");
        assert_eq!(log.borrow().len(), 2);

        // A loopback registry may take the login over plain http.
        let log = Log::default();
        let mut reg = fake("localhost:5000/app", &log, basic_registry).with_credentials(login);
        assert_eq!(reg.document("/v2/a", "*/*").unwrap(), b"ok");
        assert!(log.borrow()[1].0.starts_with("http://localhost:5000/"));

        // An identity token is never sent as a password; say why the registry refuses.
        let token = Some(Login::IdentityToken("refresh".into()));
        let mut reg =
            fake("registry.example/app", &Log::default(), basic_registry).with_credentials(token);
        let err = reg.document("/v2/a", "*/*").unwrap_err().to_string();
        assert!(err.contains("identity token"), "{err}");
    }

    #[test]
    fn trades_an_identity_token_for_a_pull_token() {
        // (method, url, Authorization, body) of each request.
        type Seen = Vec<(&'static str, String, Option<String>, Option<String>)>;
        let seen: Rc<RefCell<Seen>> = Rc::default();
        let log = seen.clone();
        let challenge = r#"Bearer realm="https://auth.example/token",service="reg""#;
        let transport = move |url: &Url,
                              h: &[(&str, &str)],
                              form: Option<&[u8]>,
                              _: u64,
                              sink: &mut dyn Write| {
            let header = |name| {
                h.iter()
                    .find(|(n, _)| *n == name)
                    .map(|(_, v)| v.to_string())
            };
            let form = form.map(|f| String::from_utf8(f.to_vec()).unwrap());
            let method = if form.is_some() { "POST" } else { "GET" };
            let auth = header("Authorization");
            log.borrow_mut()
                .push((method, url_string(url), auth.clone(), form.clone()));
            if url.host == "auth.example" {
                assert_eq!(
                    header("Content-Type").as_deref(),
                    Some("application/x-www-form-urlencoded")
                );
                return match form.as_deref() {
                    Some(f) if f.ends_with("&refresh_token=refresh") => {
                        sink.write_all(br#"{"access_token": "priv", "expires_in": 300}"#)?;
                        resp(200, &[], b"")
                    }
                    _ => resp(401, &[], b""),
                };
            }
            match auth.as_deref() {
                Some("Bearer priv") => {
                    sink.write_all(b"ok")?;
                    resp(200, &[], b"")
                }
                _ => resp(401, &[("WWW-Authenticate", challenge)], b""),
            }
        };
        let image = Reference::parse("registry.example/private/app").unwrap();
        let mut reg = Registry::with_transport(image, transport)
            .with_credentials(Some(Login::IdentityToken("refresh".into())));
        assert_eq!(reg.document("/v2/x", "*/*").unwrap(), b"ok");
        let form = "grant_type=refresh_token&service=reg&client_id=rcontainer\
                    &scope=repository%3Aprivate%2Fapp%3Apull&refresh_token=refresh";
        let api = "https://registry.example:443/v2/x".to_string();
        assert_eq!(
            *seen.borrow(),
            [
                ("GET", api.clone(), None, None),
                // The token goes in the body only, to the realm itself: no query, no header.
                (
                    "POST",
                    "https://auth.example:443/token".into(),
                    None,
                    Some(form.into())
                ),
                ("GET", api, Some("Bearer priv".into()), None),
            ]
        );
    }

    #[test]
    fn identity_tokens_stay_off_plain_http_and_redirects() {
        let token = || Some(Login::IdentityToken("refresh".into()));
        let realm = |realm: &'static str| {
            move |url: &str, _: Option<&str>| {
                if url.contains("/token") {
                    return resp(307, &[("Location", "https://elsewhere/t")], b"");
                }
                resp(401, &[("WWW-Authenticate", realm)], b"")
            }
        };
        let log = Log::default();
        let mut reg = fake(
            "registry.example/app",
            &log,
            realm(r#"Bearer realm="http://auth.example/token""#),
        )
        .with_credentials(token());
        let err = reg.document("/v2/x", "*/*").unwrap_err().to_string();
        assert!(err.contains("plain http"), "{err}");
        assert_eq!(log.borrow().len(), 1, "no token request was sent");

        let log = Log::default();
        let mut reg = fake(
            "registry.example/app",
            &log,
            realm(r#"Bearer realm="https://auth.example/token""#),
        )
        .with_credentials(token());
        let err = reg.document("/v2/x", "*/*").unwrap_err().to_string();
        assert!(err.contains("redirected"), "{err}");
        assert_eq!(log.borrow().len(), 2, "the redirect was not followed");
    }

    #[test]
    fn finds_bearer_among_separate_challenge_headers() {
        // A registry fronted by a proxy may send `Basic` and `Bearer` as separate headers.
        let mut reg = fake("registry.example/app", &Log::default(), |url, auth| {
            if url.starts_with("https://registry.example:443/token?") {
                return resp(200, &[], br#"{"token": "t"}"#);
            }
            if auth == Some("Bearer t") {
                return resp(200, &[], b"ok");
            }
            let basic = ("WWW-Authenticate", r#"Basic realm="proxy""#);
            let bearer = (
                "www-authenticate",
                r#"Bearer realm="https://registry.example/token""#,
            );
            resp(401, &[basic, bearer], b"")
        });
        assert_eq!(reg.document("/v2/app/tags/list", "*/*").unwrap(), b"ok");

        let mut reg = fake("registry.example/app", &Log::default(), |_, _| {
            resp(401, &[], b"")
        });
        let err = reg.document("/v2/", "*/*").unwrap_err().to_string();
        assert!(err.contains("without WWW-Authenticate"), "{err}");
    }
}
