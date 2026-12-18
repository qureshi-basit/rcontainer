//! OCI layer entries (M2): what unpacking must do with each path in a layer tarball.
//!
//! Layers are applied in order onto one rootfs directory. A layer deletes a file or directory
//! from a lower layer by shipping an empty `.wh.<name>` next to it, and hides everything lower
//! layers put in a directory with `<dir>/.wh..wh..opq` (OCI image-spec, "Whiteouts").

use std::path::{Component, Path, PathBuf};

const WHITEOUT_PREFIX: &str = ".wh.";
/// Names starting with this are AUFS bookkeeping; the opaque marker is the only one with meaning.
const WHITEOUT_META_PREFIX: &str = ".wh..wh.";
const OPAQUE_MARKER: &str = ".wh..wh..opq";

/// One tar entry, classified. Paths are relative to the rootfs and contain only normal
/// components, so `rootfs.join(path)` never leaves the rootfs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// Extract the entry here. An empty path is the rootfs directory itself.
    Extract(PathBuf),
    /// Remove this path (file or whole directory) inherited from lower layers.
    Whiteout(PathBuf),
    /// Remove everything lower layers put inside this directory, but keep the directory.
    Opaque(PathBuf),
    /// Other `.wh..wh.*` names (e.g. AUFS's `.wh..wh.plnk`): metadata, not content.
    Ignore,
}

impl Entry {
    /// Classifies the path of a layer tar entry.
    pub fn classify(tar_path: &str) -> Result<Self, String> {
        let err = |why: &str| format!("bad layer entry {tar_path:?}: {why}");

        let mut path = PathBuf::new();
        for component in Path::new(tar_path).components() {
            match component {
                // Layers are rooted at the rootfs: `/etc`, `./etc` and `etc` mean the same.
                Component::RootDir | Component::CurDir => {}
                Component::Normal(name) => path.push(name),
                // `..` would let a hostile layer write outside the rootfs (tar path traversal).
                Component::ParentDir | Component::Prefix(_) => {
                    return Err(err("path escapes the rootfs"))
                }
            }
        }

        // The input is a &str, so the file name is always valid UTF-8.
        let name = match path.file_name().and_then(|n| n.to_str()) {
            Some(name) => name.to_owned(),
            None => return Ok(Entry::Extract(path)),
        };
        if name == OPAQUE_MARKER {
            path.pop();
            return Ok(Entry::Opaque(path));
        }
        if name.starts_with(WHITEOUT_META_PREFIX) {
            return Ok(Entry::Ignore);
        }
        if let Some(target) = name.strip_prefix(WHITEOUT_PREFIX) {
            if matches!(target, "" | "." | "..") {
                return Err(err("whiteout names no file"));
            }
            path.set_file_name(target);
            return Ok(Entry::Whiteout(path));
        }
        Ok(Entry::Extract(path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classify(s: &str) -> Entry {
        Entry::classify(s).unwrap_or_else(|e| panic!("{e}"))
    }

    fn extract(p: &str) -> Entry {
        Entry::Extract(PathBuf::from(p))
    }

    #[test]
    fn regular_paths_are_normalised_relative_to_rootfs() {
        for p in [
            "etc/passwd",
            "./etc/passwd",
            "/etc/passwd",
            "etc//passwd",
            "etc/./passwd",
        ] {
            assert_eq!(classify(p), extract("etc/passwd"), "{p:?}");
        }
        assert_eq!(classify("usr/bin/"), extract("usr/bin"));
        // The layer's root directory entry.
        assert_eq!(classify("./"), extract(""));
        // Ordinary dotfiles that merely look similar are content.
        assert_eq!(classify("home/u/.whatever"), extract("home/u/.whatever"));
        assert_eq!(classify("home/u/.wh"), extract("home/u/.wh"));
    }

    #[test]
    fn whiteouts_and_opaque_dirs() {
        assert_eq!(
            classify("./etc/.wh.motd"),
            Entry::Whiteout(PathBuf::from("etc/motd"))
        );
        assert_eq!(classify(".wh.tmp"), Entry::Whiteout(PathBuf::from("tmp")));
        // A whiteout of a name that itself starts with a dot.
        assert_eq!(
            classify("root/.wh..cache"),
            Entry::Whiteout(PathBuf::from("root/.cache"))
        );
        assert_eq!(
            classify("var/cache/apk/.wh..wh..opq"),
            Entry::Opaque(PathBuf::from("var/cache/apk"))
        );
        assert_eq!(classify("/.wh..wh..opq"), Entry::Opaque(PathBuf::new()));
        assert_eq!(classify(".wh..wh.plnk"), Entry::Ignore);
        assert_eq!(classify("a/.wh..wh.aufs"), Entry::Ignore);
    }

    #[test]
    fn rejects_traversal_and_empty_whiteouts() {
        for bad in [
            "../etc/passwd",
            "./../x",
            "a/../../x",
            "/..",
            "etc/.wh.",
            ".wh..",
            "etc/.wh...",
        ] {
            assert!(Entry::classify(bad).is_err(), "accepted {bad:?}");
        }
    }
}
