//! End-to-end pulls from a real registry (Docker Hub), the last M2 check.
//!
//! Ignored by default because they need the network. Run them with
//! `cargo test --test live_registry -- --ignored`. They go through the same library path as
//! `rcontainer pull`: token dance, index -> linux/<host arch> manifest, CDN redirects over
//! TLS, digest + diff_id checks, gunzip and unpack. No root needed.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use rcontainer::json::Value;
use rcontainer::reference::Reference;
use rcontainer::registry::Registry;

#[test]
#[ignore = "needs network access to registry-1.docker.io"]
fn pulls_alpine_from_docker_hub() {
    pull_and_check("alpine:3.21", "alpine", |rootfs, config, layers| {
        assert_eq!(layers, 1, "alpine is a single-layer image");
        check_alpine_base(rootfs, config);
    });
}

/// A stack of layers on top of alpine. Rootless, this is the case where upper layers write
/// into directories that lower layers created, and replace files lower layers shipped.
#[test]
#[ignore = "needs network access to registry-1.docker.io"]
fn pulls_multi_layer_python_from_docker_hub() {
    pull_and_check(
        "python:3.13-alpine3.21",
        "python",
        |rootfs, config, layers| {
            assert!(
                layers > 1,
                "python:3.13-alpine has several layers, got {layers}"
            );
            check_alpine_base(rootfs, config);

            // Added by an upper layer, and reached through a relative symlink.
            let python = fs::read_link(rootfs.join("usr/local/bin/python3")).unwrap();
            assert_eq!(python, Path::new("python3.13"));
            assert_executable(&rootfs.join("usr/local/bin/python3.13"));
            assert!(rootfs.join("usr/local/lib/python3.13/os.py").is_file());
        },
    );
}

/// Pull `image` into a fresh temp dir, run `check`, and remove the dir whether or not the
/// pull or the checks pass.
fn pull_and_check(image: &str, tag: &str, check: impl FnOnce(&Path, &Value, usize)) {
    let rootfs = std::env::temp_dir().join(format!("rcontainer-live-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&rootfs);
    fs::create_dir_all(&rootfs).unwrap();

    let pulled = Registry::new(Reference::parse(image).unwrap()).pull(&rootfs);
    let checked = pulled.map(|(config, layers)| {
        // The checks only read the rootfs, so a panic can't leave shared state half-updated.
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let config = Value::parse(std::str::from_utf8(&config).unwrap()).unwrap();
            check(&rootfs, &config, layers)
        }))
    });
    // Rootless cleanup: an image may keep read-only dirs, which block `remove_dir_all`.
    let _ = std::process::Command::new("chmod")
        .arg("-R")
        .arg("u+rwx")
        .arg(&rootfs)
        .status();
    let _ = fs::remove_dir_all(&rootfs);
    if let Err(panic) = checked.unwrap_or_else(|e| panic!("pull {image}: {e}")) {
        std::panic::resume_unwind(panic);
    }
}

fn check_alpine_base(rootfs: &Path, config: &Value) {
    assert_eq!(config.get("os").and_then(Value::as_str), Some("linux"));

    let release = fs::read_to_string(rootfs.join("etc/alpine-release")).unwrap();
    assert!(release.starts_with("3.21."), "alpine-release: {release:?}");

    // Busybox applets are symlinks, so this exercises symlink entries too.
    let sh = fs::read_link(rootfs.join("bin/sh")).unwrap();
    assert_eq!(sh, Path::new("/bin/busybox"));
    assert_executable(&rootfs.join("bin/busybox"));
}

fn assert_executable(path: &Path) {
    let mode = fs::metadata(path).unwrap().permissions().mode();
    assert_eq!(
        mode & 0o111,
        0o111,
        "{} is executable: {mode:o}",
        path.display()
    );
}
