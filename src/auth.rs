//! Registry v2 token auth: the `WWW-Authenticate: Bearer ...` challenge a registry sends
//! with a 401, and the token URL to fetch an anonymous pull token from (M2).
//!
//! Flow: `GET /v2/<repo>/manifests/<ref>` -> 401 + challenge -> `GET <token_url>` ->
//! `{"token": ...}` -> retry with `Authorization: Bearer <token>`.

use crate::reference::Reference;

/// A parsed `Bearer` challenge. Other auth-params (e.g. `scope`, `error`) are ignored: we
/// always ask for the pull scope of the reference we are fetching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BearerChallenge {
    /// Token endpoint, e.g. `https://auth.docker.io/token`.
    pub realm: String,
    /// Audience the token is for, e.g. `registry.docker.io`.
    pub service: Option<String>,
}

impl BearerChallenge {
    /// Parses a `WWW-Authenticate` header value (RFC 7235 auth-params).
    ///
    /// shortcut: expects a single challenge; a header listing several (`Basic ..., Bearer ...`)
    /// is rejected. Split on schemes if a registry ever sends that.
    pub fn parse(header: &str) -> Result<Self, String> {
        let err = |why: &str| format!("bad WWW-Authenticate {header:?}: {why}");
        let header = header.trim();
        let (scheme, mut rest) = header.split_once([' ', '\t']).unwrap_or((header, ""));
        if !scheme.eq_ignore_ascii_case("bearer") {
            return Err(err("not a Bearer challenge"));
        }

        let (mut realm, mut service) = (None, None);
        loop {
            rest = rest.trim_start_matches([' ', '\t', ',']);
            if rest.is_empty() {
                break;
            }
            let (name, after) = rest
                .split_once('=')
                .ok_or_else(|| err("expected name=value"))?;
            let (value, after) = parse_value(after.trim_start()).map_err(|e| err(&e))?;
            match name.trim().to_ascii_lowercase().as_str() {
                "realm" => realm = Some(value),
                "service" => service = Some(value),
                _ => {}
            }
            rest = after;
        }

        let realm = realm.ok_or_else(|| err("missing realm"))?;
        // The registry picks where we send the token request; never let it pick a non-HTTP URL.
        if !(realm.starts_with("https://") || realm.starts_with("http://")) {
            return Err(err("realm must be an http(s) URL"));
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
        BearerChallenge::parse(s).unwrap_or_else(|e| panic!("{e}"))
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
    fn rejects_malformed() {
        for bad in [
            "",
            r#"Basic realm="registry""#,
            "Bearer",
            r#"Bearer service="x""#,
            r#"Bearer realm="https://a/t"#,
            r#"Bearer realm="https://a/t\"#,
            "Bearer realm",
            r#"Bearer realm="file:///etc/passwd""#,
        ] {
            assert!(BearerChallenge::parse(bad).is_err(), "accepted {bad:?}");
        }
    }
}
