//! Registry v2 manifests (M2): what `GET /v2/<repo>/manifests/<ref>` returns.
//!
//! A tag usually points at an *index* (one manifest per platform); we pick ours and fetch
//! that *image manifest*, which lists the config blob and the layer blobs to unpack in order.
//! Both OCI and Docker v2 media types are accepted; they have the same shape.

use crate::json::Value;
use crate::reference::validate_digest;

const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
const DOCKER_LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";

/// `Accept` header for manifest requests. Without it, some registries fall back to the
/// legacy schema 1 format, which we do not parse.
pub const ACCEPT: &str = "application/vnd.oci.image.index.v1+json, \
    application/vnd.docker.distribution.manifest.list.v2+json, \
    application/vnd.oci.image.manifest.v1+json, \
    application/vnd.docker.distribution.manifest.v2+json";

/// A content-addressed pointer to a blob or manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Descriptor {
    pub media_type: String,
    /// Validated `sha256:`/`sha512:` digest, safe to use in a URL path or file name.
    pub digest: String,
    pub size: u64,
}

/// One per-platform entry of an index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexEntry {
    /// OCI names: `linux`, and `amd64`/`arm64`/... (empty if the entry has no platform).
    pub os: String,
    pub architecture: String,
    pub manifest: Descriptor,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Manifest {
    Index(Vec<IndexEntry>),
    Image {
        config: Descriptor,
        /// Bottom layer first: unpack in this order.
        layers: Vec<Descriptor>,
    },
}

impl Manifest {
    /// Parses a manifest or index body. The kind comes from its `mediaType`, or from its
    /// shape (`manifests` vs `layers`) when the field is absent, as OCI allows.
    pub fn parse(body: &str) -> Result<Self, String> {
        let doc = Value::parse(body)?;
        if doc.get("schemaVersion").and_then(Value::as_u64) != Some(2) {
            return Err("manifest: only schemaVersion 2 is supported".into());
        }
        let is_index = match doc.get("mediaType").map(Value::as_str) {
            Some(Some(OCI_INDEX | DOCKER_LIST)) => true,
            Some(Some(OCI_MANIFEST | DOCKER_MANIFEST)) => false,
            Some(other) => return Err(format!("manifest: unsupported mediaType {other:?}")),
            None => doc.get("manifests").is_some(),
        };

        if is_index {
            let entries = array(&doc, "manifests")?
                .iter()
                .map(|m| {
                    let platform = m.get("platform");
                    let field = |k| {
                        platform
                            .and_then(|p| p.get(k))
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string()
                    };
                    Ok(IndexEntry {
                        os: field("os"),
                        architecture: field("architecture"),
                        manifest: descriptor(m)?,
                    })
                })
                .collect::<Result<_, String>>()?;
            Ok(Manifest::Index(entries))
        } else {
            let config = descriptor(doc.get("config").ok_or("manifest: missing config")?)?;
            let layers = array(&doc, "layers")?
                .iter()
                .map(descriptor)
                .collect::<Result<_, _>>()?;
            Ok(Manifest::Image { config, layers })
        }
    }

    /// The index entry for `os`/`architecture` (OCI names); `None` for an image manifest.
    ///
    /// shortcut: ignores `variant`, so on 32-bit arm the first `arm` entry wins (often v6,
    /// which a v7 CPU also runs). Match the variant if we ever target arm.
    pub fn select(&self, os: &str, architecture: &str) -> Option<&Descriptor> {
        match self {
            Manifest::Index(entries) => entries
                .iter()
                .find(|e| e.os == os && e.architecture == architecture)
                .map(|e| &e.manifest),
            Manifest::Image { .. } => None,
        }
    }
}

/// The OCI `architecture` name for the CPU this binary was built for.
pub fn host_architecture() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        "powerpc64" => "ppc64le",
        other => other, // arm, riscv64, s390x, mips64 already match
    }
}

fn array<'a>(doc: &'a Value, key: &str) -> Result<&'a [Value], String> {
    doc.get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("manifest: missing {key} array"))
}

fn descriptor(v: &Value) -> Result<Descriptor, String> {
    let str_field = |k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("manifest: descriptor missing {k}"))
    };
    let digest = str_field("digest")?;
    validate_digest(digest).map_err(|e| format!("manifest: {e}"))?;
    Ok(Descriptor {
        media_type: str_field("mediaType")?.to_string(),
        digest: digest.to_string(),
        size: v
            .get("size")
            .and_then(Value::as_u64)
            .ok_or("manifest: descriptor missing size")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(c: char) -> String {
        format!("sha256:{}", c.to_string().repeat(64))
    }

    #[test]
    fn index_selects_platform() {
        // Shape of Docker Hub's `alpine:latest`: per-platform manifests plus a buildkit
        // attestation entry whose platform is unknown/unknown.
        let body = format!(
            r#"{{
              "schemaVersion": 2,
              "mediaType": "{OCI_INDEX}",
              "manifests": [
                {{"mediaType": "{OCI_MANIFEST}", "digest": "{a}", "size": 1022,
                  "platform": {{"architecture": "amd64", "os": "linux"}}}},
                {{"mediaType": "{OCI_MANIFEST}", "digest": "{b}", "size": 1025,
                  "platform": {{"architecture": "arm64", "os": "linux", "variant": "v8"}}}},
                {{"mediaType": "{OCI_MANIFEST}", "digest": "{c}", "size": 566,
                  "annotations": {{"vnd.docker.reference.type": "attestation-manifest"}},
                  "platform": {{"architecture": "unknown", "os": "unknown"}}}}
              ]
            }}"#,
            a = digest('a'),
            b = digest('b'),
            c = digest('c'),
        );
        let m = Manifest::parse(&body).unwrap();
        let arm = m.select("linux", "arm64").unwrap();
        assert_eq!(
            (arm.digest.as_str(), arm.size),
            (digest('b').as_str(), 1025)
        );
        assert_eq!(m.select("linux", "amd64").unwrap().digest, digest('a'));
        assert_eq!(m.select("linux", "s390x"), None);
    }

    #[test]
    fn docker_image_manifest_lists_layers_in_order() {
        let body = format!(
            r#"{{"schemaVersion": 2, "mediaType": "{DOCKER_MANIFEST}",
              "config": {{"mediaType": "application/vnd.docker.container.image.v1+json",
                          "size": 1472, "digest": "{c}"}},
              "layers": [
                {{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                  "size": 3623807, "digest": "{l1}"}},
                {{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                  "size": 9007199254740993, "digest": "{l2}"}}
              ]}}"#,
            c = digest('c'),
            l1 = digest('1'),
            l2 = digest('2'),
        );
        let Manifest::Image { config, layers } = Manifest::parse(&body).unwrap() else {
            panic!("expected an image manifest");
        };
        assert_eq!(config.digest, digest('c'));
        let got: Vec<_> = layers.iter().map(|l| (l.digest.clone(), l.size)).collect();
        assert_eq!(
            got,
            [
                (digest('1'), 3_623_807),
                (digest('2'), 9_007_199_254_740_993)
            ]
        );
        assert_eq!(
            Manifest::parse(&body).unwrap().select("linux", "amd64"),
            None
        );
    }

    #[test]
    fn kind_from_shape_without_media_type() {
        let d = digest('d');
        let index = format!(
            r#"{{"schemaVersion":2,"manifests":[{{"mediaType":"x","digest":"{d}","size":1}}]}}"#
        );
        let Manifest::Index(entries) = Manifest::parse(&index).unwrap() else {
            panic!("expected an index");
        };
        assert_eq!(
            (entries[0].os.as_str(), entries[0].architecture.as_str()),
            ("", "")
        );

        let image = format!(
            r#"{{"schemaVersion":2,"config":{{"mediaType":"x","digest":"{d}","size":1}},"layers":[]}}"#
        );
        assert!(matches!(
            Manifest::parse(&image),
            Ok(Manifest::Image { .. })
        ));
    }

    #[test]
    fn rejects_bad_manifests() {
        let d = digest('d');
        let layer = |digest: &str, size: &str| {
            format!(
                r#"{{"schemaVersion":2,"config":{{"mediaType":"x","digest":"{d}","size":1}},
                     "layers":[{{"mediaType":"x","digest":"{digest}","size":{size}}}]}}"#
            )
        };
        for bad in [
            "[]".to_string(),
            r#"{"schemaVersion":1,"fsLayers":[]}"#.to_string(),
            r#"{"schemaVersion":2,"mediaType":"text/html","layers":[]}"#.to_string(),
            r#"{"schemaVersion":2,"layers":[]}"#.to_string(), // no config
            layer("sha256:../../etc/passwd", "1"),
            layer("md5:abc", "1"),
            layer(&d, "-1"),
            layer(&d, "1.5"),
            layer(&d, r#""1""#),
        ] {
            assert!(Manifest::parse(&bad).is_err(), "accepted {bad}");
        }
    }

    #[test]
    fn host_architecture_uses_oci_names() {
        let arch = host_architecture();
        assert!(!["x86_64", "aarch64"].contains(&arch), "{arch}");
    }
}
