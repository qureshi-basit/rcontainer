//! Registry v2 token auth: the `WWW-Authenticate: Bearer ...` challenge a registry sends
//! with a 401, and the token URL to fetch an anonymous pull token from (M2).
//!
//! Flow: `GET /v2/<repo>/manifests/<ref>` -> 401 + challenge -> `GET <token_url>` ->
//! `{"token": ...}` -> retry with `Authorization: Bearer <token>`.

use crate::json::Value;
use crate::reference::{Reference, DEFAULT_REGISTRY};

/// A saved registry login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Login {
    /// Base64 `user:password`, which is already what follows `Authorization: Basic `.
    Basic(String),
    /// An OAuth2 refresh token (`docker login` against an OAuth identity provider). It is
    /// exchanged for a pull token at the token endpoint and never sent to the registry.
    IdentityToken(String),
}

/// The login `docker login` saved for `registry` in Docker's `config.json`: the
/// `auths.<registry>.identitytoken` if there is one, else the base64 `user:password` from
/// `auths.<registry>.auth`. `None` when the file has no entry for it.
///
/// Keys may be URLs (`https://index.docker.io/v1/` is Docker Hub's); like Docker, only their
/// host part is compared.
///
/// Logins kept in a credential helper are read by [`docker_credential_helper`] and
/// [`credential_helper_get`]; this only reads inline entries.
pub fn docker_config_auth(config: &str, registry: &str) -> Result<Option<Login>, String> {
    let doc = Value::parse(config)?;
    let Some(Value::Object(auths)) = doc.get("auths") else {
        return Ok(None);
    };
    for (key, entry) in auths {
        if config_host(key) != registry {
            continue;
        }
        // Docker writes `auth` as `user:` beside an identity token; the token is the login.
        let token = entry.get("identitytoken").and_then(Value::as_str);
        if let Some(token) = token.filter(|t| !t.is_empty()) {
            return Ok(Some(Login::IdentityToken(token.to_string())));
        }
        // A login kept in a credential helper leaves an empty `auth` behind.
        let auth = entry.get("auth").and_then(Value::as_str).unwrap_or("");
        if auth.is_empty() {
            continue;
        }
        // It goes into a header verbatim, so it must be plain base64.
        if !auth
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
        {
            return Err(format!("auths.{key}.auth is not base64"));
        }
        return Ok(Some(Login::Basic(auth.to_string())));
    }
    Ok(None)
}

/// The registry host a `config.json` key names. Keys may be URLs
/// (`https://index.docker.io/v1/` is Docker Hub's); like Docker, only the host is compared.
fn config_host(key: &str) -> &str {
    let host = key
        .strip_prefix("https://")
        .or_else(|| key.strip_prefix("http://"))
        .unwrap_or(key);
    match host.split('/').next().unwrap_or(host) {
        "index.docker.io" | "registry-1.docker.io" => DEFAULT_REGISTRY,
        h => h,
    }
}

/// The credential helper Docker's `config.json` keeps `registry`'s login in: its
/// `credHelpers` entry, else the `credsStore` default. The program to run is
/// `docker-credential-<name>`; names that could make that a path are refused.
pub fn docker_credential_helper(config: &str, registry: &str) -> Result<Option<String>, String> {
    let doc = Value::parse(config)?;
    let per_host = match doc.get("credHelpers") {
        Some(Value::Object(helpers)) => helpers
            .iter()
            .find(|(key, _)| config_host(key) == registry)
            .map(|(_, name)| name),
        _ => None,
    };
    let Some(name) = per_host.or(doc.get("credsStore")).and_then(Value::as_str) else {
        return Ok(None);
    };
    if name.is_empty() {
        return Ok(None);
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        || name.starts_with('.')
    {
        return Err(format!(
            "credential helper name {name:?} is not a plain name"
        ));
    }
    Ok(Some(name.to_string()))
}

/// What to ask a credential helper for: Docker stores Docker Hub's login under its v1 index
/// URL and every other registry's under its host.
pub fn helper_server_url(registry: &str) -> &str {
    if registry == DEFAULT_REGISTRY {
        "https://index.docker.io/v1/"
    } else {
        registry
    }
}

/// Runs `<program> get` with `server_url` on stdin (the docker-credential-helpers protocol)
/// and returns the login. `Ok(None)` when the helper has no login for it. A missing program
/// is an `io::ErrorKind::NotFound` error, so callers can fall back to pulling anonymously.
pub fn credential_helper_get(
    program: &std::ffi::OsStr,
    server_url: &str,
) -> std::io::Result<Option<Login>> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut child = Command::new(program)
        .arg("get")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let written = child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(server_url.as_bytes());
    let out = child.wait_with_output()?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let name = program.to_string_lossy();
    if !out.status.success() {
        // The helpers' shared "not found" message (credentials.ErrCredentialsNotFound).
        if stdout.contains("credentials not found") {
            return Ok(None);
        }
        return Err(std::io::Error::other(format!(
            "{name} get failed ({}): {}",
            out.status,
            stdout.trim()
        )));
    }
    match written {
        // It answered and exited without reading the URL; the answer is what counts.
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
        r => r?,
    }
    helper_output_auth(&stdout).map_err(|e| std::io::Error::other(format!("{name} get: {e}")))
}

/// Turns a helper's `{"Username": ..., "Secret": ...}` reply into a login: base64
/// `user:secret`, or an identity token when the username is Docker's `<token>` marker.
fn helper_output_auth(output: &str) -> Result<Option<Login>, String> {
    let doc = Value::parse(output.trim())?;
    let field = |k| {
        doc.get(k)
            .and_then(Value::as_str)
            .ok_or(format!("no {k} string in the reply"))
    };
    let (user, secret) = (field("Username")?, field("Secret")?);
    Ok(match (user, secret) {
        (_, "") => None,
        ("<token>", token) => Some(Login::IdentityToken(token.to_string())),
        (user, secret) => Some(Login::Basic(base64(format!("{user}:{secret}").as_bytes()))),
    })
}

/// Standard, padded base64 (RFC 4648 §4).
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
        for i in 0..4 {
            out.push(if i <= chunk.len() {
                ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    out
}

/// A parsed `Bearer` challenge. Other auth-params (e.g. `scope`, `error`) are ignored: we
/// always ask for the pull scope of the reference we are fetching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BearerChallenge {
    /// Token endpoint, e.g. `https://auth.docker.io/token`.
    pub realm: String,
    /// Audience the token is for, e.g. `registry.docker.io`.
    pub service: Option<String>,
}

/// The auth scheme a registry's 401 asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Challenge {
    /// Get a token from the realm, then send `Authorization: Bearer <token>`.
    Bearer(BearerChallenge),
    /// Send `Authorization: Basic <user:password>` to the registry itself (`registry:2` with
    /// htpasswd). Its `realm` only names the login prompt, so it is not kept.
    Basic,
}

impl Challenge {
    /// Parses a `WWW-Authenticate` header value (RFC 7235). `Bearer` wins wherever it appears
    /// in the list; otherwise `Basic`; any other scheme alone is an error.
    ///
    /// The value may list several challenges (`Basic realm="x", Bearer realm="y"`). A new
    /// challenge starts wherever a token is *not* followed by `=`, since commas separate both
    /// challenges and the `name=value` auth-params inside one.
    ///
    /// shortcut: token68 credentials (`Negotiate abc==`) in a non-Bearer challenge are not
    /// understood; registries send auth-params, so handle token68 if one ever doesn't.
    pub fn parse(header: &str) -> Result<Self, String> {
        let err = |why: &str| format!("bad WWW-Authenticate {header:?}: {why}");
        let mut rest = header;
        let mut basic = false;
        loop {
            rest = rest.trim_start_matches([' ', '\t', ',']);
            if rest.is_empty() {
                return if basic {
                    Ok(Challenge::Basic)
                } else {
                    Err(err("no Bearer or Basic challenge"))
                };
            }
            let end = rest.find([' ', '\t', ',']).unwrap_or(rest.len());
            let scheme = &rest[..end];
            // An auth-scheme is an RFC 7230 token; anything else means we lost the thread.
            if !scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            {
                return Err(err(&format!("bad auth scheme {scheme:?}")));
            }
            let (params, after) = parse_params(&rest[end..]).map_err(|e| err(&e))?;
            rest = after;
            if scheme.eq_ignore_ascii_case("bearer") {
                return BearerChallenge::from_params(params)
                    .map(Challenge::Bearer)
                    .map_err(err);
            }
            basic |= scheme.eq_ignore_ascii_case("basic");
        }
    }
}

impl BearerChallenge {
    fn from_params(params: Params) -> Result<Self, &'static str> {
        let (mut realm, mut service) = (None, None);
        for (name, value) in params {
            match name.to_ascii_lowercase().as_str() {
                "realm" => realm = Some(value),
                "service" => service = Some(value),
                _ => {}
            }
        }
        let realm = realm.ok_or("missing realm")?;
        // The registry picks where we send the token request; never let it pick a non-HTTP URL.
        if !(realm.starts_with("https://") || realm.starts_with("http://")) {
            return Err("realm must be an http(s) URL");
        }
        Ok(BearerChallenge { realm, service })
    }

    /// URL that returns an anonymous token allowed to pull `reference`'s repository.
    pub fn token_url(&self, reference: &Reference) -> String {
        let scope = format!("repository:{}:pull", reference.repository);
        let mut query = Vec::new();
        if let Some(service) = &self.service {
            query.push(format!("service={}", encode(service)));
        }
        query.push(format!("scope={}", encode(&scope)));
        let sep = if self.realm.contains('?') { '&' } else { '?' };
        format!("{}{sep}{}", self.realm, query.join("&"))
    }

    /// `application/x-www-form-urlencoded` body that trades an identity (refresh) token for a
    /// pull token: `POST` it to `realm` (the distribution spec's OAuth2 token endpoint).
    pub fn refresh_form(&self, reference: &Reference, refresh_token: &str) -> String {
        let scope = format!("repository:{}:pull", reference.repository);
        let mut form = vec![("grant_type", "refresh_token")];
        if let Some(service) = &self.service {
            form.push(("service", service));
        }
        // The spec requires a client_id; it only identifies the client in the server's logs.
        form.extend([
            ("client_id", "rcontainer"),
            ("scope", &scope),
            ("refresh_token", refresh_token),
        ]);
        form.iter()
            .map(|(k, v)| format!("{k}={}", encode(v)))
            .collect::<Vec<_>>()
            .join("&")
    }
}

/// One challenge's auth-params as `(name, value)`, names in the server's case.
type Params = Vec<(String, String)>;

/// Reads one challenge's `name=value` auth-params and returns them with the remainder, which
/// starts at the next challenge's scheme (or is empty).
fn parse_params(mut rest: &str) -> Result<(Params, &str), String> {
    let mut params = Vec::new();
    loop {
        let start = rest.trim_start_matches([' ', '\t', ',']);
        let end = start.find([' ', '\t', ',', '=']).unwrap_or(start.len());
        let Some(value) = start[end..]
            .trim_start_matches([' ', '\t'])
            .strip_prefix('=')
        else {
            return Ok((params, rest));
        };
        let (value, after) = parse_value(value.trim_start())?;
        params.push((start[..end].to_string(), value));
        rest = after;
    }
}

/// Reads one auth-param value (token or quoted-string) and returns it with the remainder.
fn parse_value(s: &str) -> Result<(String, &str), String> {
    let Some(quoted) = s.strip_prefix('"') else {
        let end = s.find([',', ' ', '\t']).unwrap_or(s.len());
        return Ok((s[..end].to_string(), &s[end..]));
    };
    let mut value = String::new();
    let mut chars = quoted.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Ok((value, &quoted[i + 1..])),
            '\\' => value.push(chars.next().ok_or("dangling escape")?.1),
            c => value.push(c),
        }
    }
    Err("unterminated quoted string".into())
}

/// Percent-encodes everything but RFC 3986 unreserved characters.
fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> BearerChallenge {
        match Challenge::parse(s) {
            Ok(Challenge::Bearer(c)) => c,
            other => panic!("{s:?}: {other:?}"),
        }
    }

    #[test]
    fn docker_hub_challenge_to_token_url() {
        // The shape Docker Hub sends with a 401 for an anonymous manifest request.
        let c = parse(
            r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull""#,
        );
        assert_eq!(c.realm, "https://auth.docker.io/token");
        assert_eq!(c.service.as_deref(), Some("registry.docker.io"));
        assert_eq!(
            c.token_url(&Reference::parse("alpine").unwrap()),
            "https://auth.docker.io/token?service=registry.docker.io&scope=repository%3Alibrary%2Falpine%3Apull"
        );
    }

    #[test]
    fn quoted_commas_escapes_and_case() {
        // A comma inside quotes must not end the value; names and scheme are case-insensitive.
        let c = parse(
            r#"bearer  SCOPE="repository:a/b:pull,push" , Realm = "https://r.example/t\"x\"",service=ghcr.io"#,
        );
        assert_eq!(c.realm, r#"https://r.example/t"x""#);
        assert_eq!(c.service.as_deref(), Some("ghcr.io"));
    }

    #[test]
    fn realm_with_query_and_no_service() {
        let c = parse(r#"Bearer realm="https://ghcr.io/token?x=1""#);
        assert_eq!(c.service, None);
        assert_eq!(
            c.token_url(&Reference::parse("ghcr.io/owner/app:1.0").unwrap()),
            "https://ghcr.io/token?x=1&scope=repository%3Aowner%2Fapp%3Apull"
        );
    }

    #[test]
    fn picks_bearer_from_a_challenge_list() {
        // Basic first, with a quoted comma that must not split the list, then Bearer.
        let c = parse(
            r#"Basic realm="a, b",charset="UTF-8", Bearer realm="https://r/t",service=s, Foo x=1"#,
        );
        assert_eq!(c.realm, "https://r/t");
        assert_eq!(c.service.as_deref(), Some("s"));
        // Bearer first: a later challenge's params must not leak into it.
        let c = parse(r#"Bearer realm="https://r/t", Basic realm="https://evil/", service=x"#);
        assert_eq!(c.service, None);
        // An unknown scheme with no params before Bearer.
        assert_eq!(
            parse(r#"Foo, Bearer realm="https://r/t""#).realm,
            "https://r/t"
        );
    }

    #[test]
    fn reads_docker_login_credentials() {
        let config = r#"{
            "auths": {
                "https://index.docker.io/v1/": {"auth": "aHViOnB3"},
                "ghcr.io": {"auth": "Z2g6cHc="},
                "localhost:5000": {"auth": "bG9jYWw6cHc="},
                "quay.io": {"auth": ""}
            },
            "credsStore": "desktop"
        }"#;
        let auth = |r: &str| match docker_config_auth(config, r).unwrap() {
            Some(Login::Basic(b)) => Some(b),
            other => other.map(|l| panic!("{l:?}")),
        };
        assert_eq!(auth(DEFAULT_REGISTRY).as_deref(), Some("aHViOnB3"));
        assert_eq!(auth("ghcr.io").as_deref(), Some("Z2g6cHc="));
        assert_eq!(auth("localhost:5000").as_deref(), Some("bG9jYWw6cHc="));
        // Helper-kept login, unknown host, a host that only starts the same.
        assert_eq!(auth("quay.io"), None);
        assert_eq!(auth("gcr.io"), None);
        assert_eq!(auth("localhost"), None);
        assert_eq!(docker_config_auth("{}", "ghcr.io").unwrap(), None);
        assert_eq!(
            docker_config_auth(r#"{"auths": []}"#, "ghcr.io").unwrap(),
            None
        );

        // Never put anything but base64 into the header.
        let bad = r#"{"auths": {"ghcr.io": {"auth": "eDp5\r\nX-Evil: 1"}}}"#;
        assert!(docker_config_auth(bad, "ghcr.io").is_err());
        assert!(docker_config_auth("not json", "ghcr.io").is_err());
    }

    #[test]
    fn identity_tokens_beat_the_user_only_auth_beside_them() {
        let config = r#"{"auths": {
            "ghcr.io": {"auth": "dTo=", "identitytoken": "refresh/abc"},
            "quay.io": {"auth": "dTpw", "identitytoken": ""}
        }}"#;
        assert_eq!(
            docker_config_auth(config, "ghcr.io").unwrap(),
            Some(Login::IdentityToken("refresh/abc".into()))
        );
        assert_eq!(
            docker_config_auth(config, "quay.io").unwrap(),
            Some(Login::Basic("dTpw".into()))
        );
    }

    #[test]
    fn refresh_form_encodes_every_field() {
        let image = Reference::parse("ghcr.io/a/b:1").unwrap();
        let c = parse(r#"Bearer realm="https://ghcr.io/token",service="ghcr.io""#);
        assert_eq!(
            c.refresh_form(&image, "r&t=1 +"),
            "grant_type=refresh_token&service=ghcr.io&client_id=rcontainer\
             &scope=repository%3Aa%2Fb%3Apull&refresh_token=r%26t%3D1%20%2B"
        );
        let no_service = parse(r#"Bearer realm="https://r/t""#);
        assert!(!no_service.refresh_form(&image, "x").contains("service="));
    }

    #[test]
    fn picks_the_credential_helper() {
        let config = r#"{
            "credsStore": "desktop",
            "credHelpers": {"gcr.io": "gcloud", "https://index.docker.io/v1/": "pass"}
        }"#;
        let helper = |r: &str| docker_credential_helper(config, r).unwrap();
        assert_eq!(helper("gcr.io").as_deref(), Some("gcloud"));
        assert_eq!(helper(DEFAULT_REGISTRY).as_deref(), Some("pass"));
        assert_eq!(helper("ghcr.io").as_deref(), Some("desktop"));
        let none = |c: &str| docker_credential_helper(c, "ghcr.io").unwrap();
        assert_eq!(none(r#"{"auths": {}}"#), None);
        assert_eq!(none(r#"{"credsStore": ""}"#), None);
        // Only a name: `docker-credential-<name>` must not become a path.
        for bad in ["../../bin/sh", "a/b", ".hidden", "x y"] {
            let config = format!(r#"{{"credsStore": "{bad}"}}"#);
            assert!(
                docker_credential_helper(&config, "ghcr.io").is_err(),
                "{bad}"
            );
        }
        assert_eq!(
            helper_server_url(DEFAULT_REGISTRY),
            "https://index.docker.io/v1/"
        );
        assert_eq!(helper_server_url("localhost:5000"), "localhost:5000");
    }

    #[test]
    fn base64_matches_rfc4648_vectors() {
        let vectors = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (plain, encoded) in vectors {
            assert_eq!(base64(plain.as_bytes()), encoded);
        }
        assert_eq!(base64(&[0xfb, 0xff]), "+/8=");
    }

    #[test]
    fn runs_a_credential_helper() {
        use crate::unpack::tests::TempDir;
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new("cred-helper");
        // A fake helper: echoes the server URL it was asked for back as the username.
        let script = |name: &str, body: &str| {
            let path = tmp.0.join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            path
        };
        let ok = script(
            "ok",
            r#"[ "$1" = get ] || exit 3
read url; printf '{"ServerURL":"%s","Username":"%s","Secret":"pw"}' "$url" "$url""#,
        );
        let got = credential_helper_get(ok.as_os_str(), "ghcr.io").unwrap();
        assert_eq!(got, Some(Login::Basic(base64(b"ghcr.io:pw"))));

        let missing = script(
            "missing",
            "echo 'credentials not found in native keychain'; exit 1",
        );
        assert_eq!(
            credential_helper_get(missing.as_os_str(), "x").unwrap(),
            None
        );
        let token = script(
            "token",
            r#"echo '{"ServerURL":"x","Username":"<token>","Secret":"refresh"}'"#,
        );
        assert_eq!(
            credential_helper_get(token.as_os_str(), "x").unwrap(),
            Some(Login::IdentityToken("refresh".into()))
        );
        // That helper never reads stdin. Overfilling the pipe (64 KiB) makes the EPIPE certain
        // instead of a race with its exit; its answer still counts.
        assert!(
            credential_helper_get(token.as_os_str(), &"x".repeat(1 << 20))
                .unwrap()
                .is_some()
        );

        let broken = script("broken", "echo 'keychain locked'; exit 1");
        let err = credential_helper_get(broken.as_os_str(), "x").unwrap_err();
        assert!(err.to_string().contains("keychain locked"), "{err}");
        let garbage = script("garbage", "echo nope");
        assert!(credential_helper_get(garbage.as_os_str(), "x").is_err());

        let absent = tmp.0.join("docker-credential-absent");
        let err = credential_helper_get(absent.as_os_str(), "x").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn basic_only_when_there_is_no_bearer() {
        // What `registry:2` with htpasswd sends, alone or next to a scheme we don't speak.
        for basic in [
            r#"Basic realm="Registry Realm""#,
            r#"basic realm="registry", Digest realm="x", nonce="y""#,
            r#"Digest realm="x", Basic realm="y""#,
        ] {
            assert_eq!(Challenge::parse(basic), Ok(Challenge::Basic), "{basic:?}");
        }
    }

    #[test]
    fn rejects_malformed() {
        for bad in [
            "",
            r#"Digest realm="x", nonce="y""#,
            "Negotiate",
            r#"Basic realm="unterminated, Bearer realm="https://a/t""#,
            "Bearer",
            r#"Bearer service="x""#,
            r#"Bearer realm="https://a/t"#,
            r#"Bearer realm="https://a/t\"#,
            "Bearer realm",
            r#"Bearer realm="file:///etc/passwd""#,
        ] {
            assert!(Challenge::parse(bad).is_err(), "accepted {bad:?}");
        }
    }
}
