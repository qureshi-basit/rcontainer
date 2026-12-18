//! End-to-end pull from a real registry (Docker Hub), the last M2 check.
//!
//! Ignored by default because it needs the network. Run it with
//! `cargo test --test live_registry -- --ignored`. It goes through the same library path as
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
    let rootfs = std::env::temp_dir().join(format!("rcontainer-live-{}", std::process::id()));
    let _ = fs::remove_dir_all(&rootfs);
    fs::create_dir_all(&rootfs).unwrap();

    let image = Reference::parse("alpine:3.21").unwrap();
    let pulled = Registry::new(image).pull(&rootfs);
    // Catch the assertion so the rootfs is removed whether or not the checks pass.
    let checked =
        pulled.map(|(config, layers)| std::panic::catch_unwind(|| check(&rootfs, &config, layers)));
    let _ = fs::remove_dir_all(&rootfs);
    if let Err(panic) = checked.expect("pull alpine:3.21") {
        std::panic::resume_unwind(panic);
    }
}

fn check(rootfs: &Path, config: &[u8], layers: usize) {
    assert_eq!(layers, 1, "alpine is a single-layer image");
    let config = Value::parse(std::str::from_utf8(config).unwrap()).unwrap();
    assert_eq!(config.get("os").and_then(Value::as_str), Some("linux"));

    let release = fs::read_to_string(rootfs.join("etc/alpine-release")).unwrap();
    assert!(release.starts_with("3.21."), "alpine-release: {release:?}");

    // Busybox applets are symlinks, so this exercises symlink entries too.
    let sh = fs::read_link(rootfs.join("bin/sh")).unwrap();
    assert_eq!(sh, Path::new("/bin/busybox"));
    let mode = fs::metadata(rootfs.join("bin/busybox"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o111, 0o111, "busybox is executable: {mode:o}");
}
