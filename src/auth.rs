//! Registry v2 token auth: the `WWW-Authenticate: Bearer ...` challenge a registry sends
//! with a 401, and the token URL to fetch an anonymous pull token from (M2).
//!
//! Flow: `GET /v2/<repo>/manifests/<ref>` -> 401 + challenge -> `GET <token_url>` ->
//! `{"token": ...}` -> retry with `Authorization: Bearer <token>`.

use crate::json::Value;
use crate::reference::{Reference, DEFAULT_REGISTRY};

/// The credentials `docker login` saved for `registry` in Docker's `config.json`: the base64
/// `user:password` from `auths.<registry>.auth`, which is already what follows
/// `Authorization: Basic `. `None` when the file has no entry for it.
///
/// Keys may be URLs (`https://index.docker.io/v1/` is Docker Hub's); like Docker, only their
/// host part is compared.
///
/// shortcut: only inline `auth` entries; logins kept in `credsStore`/`credHelpers` (an OS
/// keychain) or as an `identitytoken` (OAuth refresh) pull anonymously. Run the helper
/// binaries if users need those.
pub fn docker_config_auth(config: &str, registry: &str) -> Result<Option<String>, String> {
    let doc = Value::parse(config)?;
    let Some(Value::Object(auths)) = doc.get("auths") else {
        return Ok(None);
    };
    for (key, entry) in auths {
        let host = key
            .strip_prefix("https://")
            .or_else(|| key.strip_prefix("http://"))
            .unwrap_or(key);
        let host = host.split('/').next().unwrap_or(host);
        let host = match host {
            "index.docker.io" | "registry-1.docker.io" => DEFAULT_REGISTRY,
            h => h,
        };
        // A login kept in a credential helper leaves an empty `auth` behind.
        let auth = entry.get("auth").and_then(Value::as_str).unwrap_or("");
        if host != registry || auth.is_empty() {
            continue;
        }
        // It goes into a header verbatim, so it must be plain base64.
        if !auth
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
        {
            return Err(format!("auths.{key}.auth is not base64"));
        }
        return Ok(Some(auth.to_string()));
    }
    Ok(None)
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
        let auth = |r: &str| docker_config_auth(config, r).unwrap();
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
