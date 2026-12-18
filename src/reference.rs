//! Docker-style image references: `[registry/]repository[:tag][@digest]`.
//!
//! Short names are normalised the way the Docker CLI does it, so `alpine` means
//! `docker.io/library/alpine:latest`. This is the input to the registry v2 client (M2).

use std::fmt;
use std::net::Ipv6Addr;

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

        if name.len() > NAME_MAX {
            return Err(err(&format!("name is longer than {NAME_MAX} bytes")));
        }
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
        validate_registry(&registry).map_err(|e| err(&e))?;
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

/// The distribution spec's cap on `[registry/]repository`, as written by the user.
const NAME_MAX: usize = 255;

/// `path-component := [a-z0-9]+ (separator [a-z0-9]+)*`, where
/// `separator := [_.] | __ | [-]+` (distribution/reference grammar).
fn validate_repository(repo: &str) -> Result<(), String> {
    if repo.is_empty() {
        return Err("empty repository".into());
    }
    let alnum = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    for part in repo.split('/') {
        let b = part.as_bytes();
        let ends_ok = b.first().is_some_and(alnum) && b.last().is_some_and(alnum);
        // Splitting on alphanumerics leaves the separator runs (and empty slices between letters).
        let seps_ok = b
            .split(alnum)
            .all(|sep| matches!(sep, b"." | b"_" | b"__") || sep.iter().all(|&c| c == b'-'));
        if !ends_ok || !seps_ok {
            return Err(format!(
                "repository component {part:?} must be lowercase alphanumerics joined by \
                 '.', '_', '__' or dashes"
            ));
        }
    }
    Ok(())
}

/// `domain := (label ('.' label)* | '[' ipv6 ']') (':' port)?`,
/// `label := [a-zA-Z0-9] ([a-zA-Z0-9-]* [a-zA-Z0-9])?`.
/// The registry becomes the host of every request URL, so nothing else may get through.
fn validate_registry(registry: &str) -> Result<(), String> {
    let bad = || format!("bad registry host {registry:?}");
    let label_ok = |l: &str| {
        let b = l.as_bytes();
        b.first().is_some_and(u8::is_ascii_alphanumeric)
            && b.last().is_some_and(u8::is_ascii_alphanumeric)
            && b.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'-')
    };
    let (host_ok, port) = match registry.strip_prefix('[') {
        // An IPv6 literal's colons are not port separators. Parsing it as an address keeps
        // anything but hex digits, ':' and '.' out of the brackets (no `%zone`, no names).
        Some(v6) => {
            let (h, rest) = v6.split_once(']').ok_or_else(bad)?;
            let port = match rest {
                "" => None,
                r => Some(r.strip_prefix(':').ok_or_else(bad)?),
            };
            (h.parse::<Ipv6Addr>().is_ok(), port)
        }
        None => {
            let (h, p) = match registry.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (registry, None),
            };
            (h.split('.').all(label_ok), p)
        }
    };
    // `u16::from_str` accepts a leading '+', so check the digits first.
    let port_ok = port.is_none_or(|p| {
        p.bytes().all(|c| c.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|n| n != 0)
    });
    if host_ok && port_ok {
        Ok(())
    } else {
        Err(bad())
    }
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

    #[test]
    fn repository_separators_follow_the_distribution_grammar() {
        for good in ["a.b", "a_b", "a__b", "a-b", "a---b", "a.b_c-d/e__f", "0x/1"] {
            assert_eq!(p(&format!("ghcr.io/{good}")).repository, good);
        }
        for bad in [
            "a..b", "a-_b", "a_-b", "a___b", "a._b", "a.-b", "a/.b", "a/b_",
        ] {
            assert!(Reference::parse(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn registry_must_be_a_host_and_optional_port() {
        for good in [
            "my-reg.example.com:443",
            "10.0.0.1:5000",
            "Reg.IO",
            "localhost:1",
            "[::1]",
            "[::1]:5000",
            "[2001:db8::7]:443",
            "[::ffff:10.0.0.1]:5000",
        ] {
            assert_eq!(p(&format!("{good}/app")).registry, good);
        }
        let r = p("[::1]:5000/team/app:v1");
        assert_eq!(parts(&r), ("[::1]:5000", "team/app", Some("v1"), None));
        assert_eq!(r.to_string(), "[::1]:5000/team/app:v1");
        for bad in [
            "bad_host.io/app",
            "-host.io/app",
            "host-.io/app",
            "host..io/app",
            "ho st.io/app",
            "a?b.io/app",
            "host.io:/app",
            "host.io:0/app",
            "host.io:65536/app",
            "host.io:+80/app",
            "host.io:80:80/app",
            "::1/app",
            "[::1/app",
            "[::1]5000/app",
            "[::1]:/app",
            "[::1]:0/app",
            "[::g]/app",
            "[fe80::1%eth0]:5000/app",
            "[localhost]:5000/app",
        ] {
            assert!(Reference::parse(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn caps_the_name_at_255_bytes() {
        let at = format!("ghcr.io/{}", "a".repeat(NAME_MAX - "ghcr.io/".len()));
        assert!(Reference::parse(&format!("{at}:tag")).is_ok());
        assert!(Reference::parse(&format!("{at}a")).is_err());
    }
}
