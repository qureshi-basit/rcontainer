//! Docker-style image references: `[registry/]repository[:tag][@digest]`.
//!
//! Short names are normalised the way the Docker CLI does it, so `alpine` means
//! `docker.io/library/alpine:latest`. This is the input to the registry v2 client (M2).

use std::fmt;

/// Registry used when a reference does not name one.
pub const DEFAULT_REGISTRY: &str = "docker.io";
const DEFAULT_TAG: &str = "latest";

/// A parsed, normalised image reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    /// Registry host, optionally with a port, e.g. `docker.io` or `localhost:5000`.
    pub registry: String,
    /// Repository path, e.g. `library/alpine`.
    pub repository: String,
    pub tag: Option<String>,
    /// Content digest, e.g. `sha256:<64 hex>`.
    pub digest: Option<String>,
}

impl Reference {
    /// Parses and normalises `s`.
    pub fn parse(s: &str) -> Result<Self, String> {
        let err = |why: &str| format!("invalid image reference {s:?}: {why}");

        let (name_tag, digest) = match s.split_once('@') {
            Some((n, d)) => {
                validate_digest(d).map_err(|e| err(&e))?;
                (n, Some(d.to_string()))
            }
            None => (s, None),
        };

        // A ':' is a tag separator only after the last '/'; earlier ones are a registry port.
        let last_slash = name_tag.rfind('/').map_or(0, |i| i + 1);
        let (name, tag) = match name_tag[last_slash..].rfind(':') {
            Some(i) => {
                let (n, t) = name_tag.split_at(last_slash + i);
                let t = &t[1..];
                validate_tag(t).map_err(|e| err(&e))?;
                (n, Some(t.to_string()))
            }
            None => (name_tag, None),
        };

        // The first component is a registry only if it looks like a host: Docker's rule.
        let (registry, repository) = match name.split_once('/') {
            Some((host, rest)) if host.contains(['.', ':']) || host == "localhost" => {
                (host.to_string(), rest.to_string())
            }
            _ => (DEFAULT_REGISTRY.to_string(), name.to_string()),
        };
        let registry = if registry == "index.docker.io" {
            DEFAULT_REGISTRY.to_string()
        } else {
            registry
        };
        validate_repository(&repository).map_err(|e| err(&e))?;
        let repository = if registry == DEFAULT_REGISTRY && !repository.contains('/') {
            format!("library/{repository}")
        } else {
            repository
        };

        Ok(Reference {
            registry,
            repository,
            tag,
            digest,
        })
    }

    /// What to put in `/v2/<repository>/manifests/<reference>`: the digest if pinned,
    /// else the tag, else `latest`.
    pub fn manifest_reference(&self) -> &str {
        self.digest
            .as_deref()
            .or(self.tag.as_deref())
            .unwrap_or(DEFAULT_TAG)
    }

    /// Host serving the registry v2 API. Docker Hub's API does not live on `docker.io`.
    pub fn api_host(&self) -> &str {
        if self.registry == DEFAULT_REGISTRY {
            "registry-1.docker.io"
        } else {
            &self.registry
        }
    }
}

impl fmt::Display for Reference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.registry, self.repository)?;
        match (&self.tag, &self.digest) {
            (Some(t), _) => write!(f, ":{t}")?,
            (None, None) => write!(f, ":{DEFAULT_TAG}")?,
            (None, Some(_)) => {}
        }
        if let Some(d) = &self.digest {
            write!(f, "@{d}")?;
        }
        Ok(())
    }
}

/// shortcut: allows `a..b` and `a-_b`, which the distribution grammar rejects; tighten if a
/// registry ever disagrees with us about a name.
fn validate_repository(repo: &str) -> Result<(), String> {
    if repo.is_empty() {
        return Err("empty repository".into());
    }
    let alnum = |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    for part in repo.split('/') {
        let ok_chars = part
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b));
        if !ok_chars || !alnum(part.as_bytes().first()) || !alnum(part.as_bytes().last()) {
            return Err(format!(
                "repository component {part:?} must be lowercase alphanumerics separated by '.', '_' or '-'"
            ));
        }
    }
    Ok(())
}

fn validate_tag(tag: &str) -> Result<(), String> {
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let ok = (1..=128).contains(&tag.len())
        && word(tag.as_bytes()[0])
        && tag.bytes().all(|b| word(b) || b == b'.' || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(format!("bad tag {tag:?}"))
    }
}

/// shortcut: only sha256/sha512, the algorithms OCI registries actually serve.
pub(crate) fn validate_digest(digest: &str) -> Result<(), String> {
    let (hex, len) = match digest.split_once(':') {
        Some(("sha256", hex)) => (hex, 64),
        Some(("sha512", hex)) => (hex, 128),
        _ => return Err(format!("unsupported digest {digest:?}")),
    };
    if hex.len() == len
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err(format!(
            "digest {digest:?} must be {len} lowercase hex chars"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "sha256:a3ed95caeb02ffe68cdd9fd84406680ae93d633cb16422d00e8a7c22955b46d4";

    fn p(s: &str) -> Reference {
        Reference::parse(s).unwrap_or_else(|e| panic!("{e}"))
    }

    fn parts(r: &Reference) -> (&str, &str, Option<&str>, Option<&str>) {
        (
            &r.registry,
            &r.repository,
            r.tag.as_deref(),
            r.digest.as_deref(),
        )
    }

    #[test]
    fn short_name_goes_to_docker_hub_library() {
        let r = p("alpine");
        assert_eq!(parts(&r), ("docker.io", "library/alpine", None, None));
        assert_eq!(r.manifest_reference(), "latest");
        assert_eq!(r.api_host(), "registry-1.docker.io");
        assert_eq!(r.to_string(), "docker.io/library/alpine:latest");
    }

    #[test]
    fn tags_and_user_repos() {
        assert_eq!(
            parts(&p("alpine:3.19")),
            ("docker.io", "library/alpine", Some("3.19"), None)
        );
        assert_eq!(
            parts(&p("someuser/app:v1")),
            ("docker.io", "someuser/app", Some("v1"), None)
        );
        assert_eq!(
            parts(&p("index.docker.io/library/busybox")),
            ("docker.io", "library/busybox", None, None)
        );
    }

    #[test]
    fn explicit_registries() {
        let r = p("ghcr.io/owner/app:1.0");
        assert_eq!(parts(&r), ("ghcr.io", "owner/app", Some("1.0"), None));
        assert_eq!(r.api_host(), "ghcr.io");
        // Port colon is not a tag, and non-Hub registries get no `library/` prefix.
        assert_eq!(
            parts(&p("localhost:5000/app")),
            ("localhost:5000", "app", None, None)
        );
        assert_eq!(
            parts(&p("localhost/app:dev")),
            ("localhost", "app", Some("dev"), None)
        );
        assert_eq!(
            parts(&p("registry:5000/a/b/c")),
            ("registry:5000", "a/b/c", None, None)
        );
    }

    #[test]
    fn digests_pin_the_manifest() {
        let r = p(&format!("alpine@{SHA}"));
        assert_eq!(parts(&r), ("docker.io", "library/alpine", None, Some(SHA)));
        assert_eq!(r.manifest_reference(), SHA);
        assert_eq!(r.to_string(), format!("docker.io/library/alpine@{SHA}"));

        let r = p(&format!("localhost:5000/app:v2@{SHA}"));
        assert_eq!(r.manifest_reference(), SHA);
        assert_eq!(r.to_string(), format!("localhost:5000/app:v2@{SHA}"));
    }

    #[test]
    fn display_round_trips() {
        for s in ["ghcr.io/owner/app:1.0", "docker.io/library/alpine:3.19"] {
            assert_eq!(p(s).to_string(), s);
            assert_eq!(p(&p(s).to_string()), p(s));
        }
    }

    #[test]
    fn rejects_malformed() {
        for bad in [
            "",
            "Alpine",
            "alpine:",
            ":tag",
            "a//b",
            "ghcr.io/",
            "-app",
            "app-",
            "alpine:-bad",
            "alpine@sha256:abc",
            "alpine@md5:d41d8cd98f00b204e9800998ecf8427e",
            &format!("alpine@sha256:{}", SHA[7..].to_uppercase()),
            &format!("alpine:{}", "t".repeat(129)),
        ] {
            assert!(Reference::parse(bad).is_err(), "accepted {bad:?}");
        }
    }
}
