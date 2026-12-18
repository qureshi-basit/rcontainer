# rcontainer

[![CI](https://github.com/qureshi-basit/rcontainer/actions/workflows/ci.yml/badge.svg)](https://github.com/qureshi-basit/rcontainer/actions/workflows/ci.yml)

An open-source, Docker-style container runtime for Linux, written in Rust.
Dual-licensed under MIT or Apache-2.0 (see `LICENSE-MIT`, `LICENSE-APACHE`).

## What works today

- `rcontainer run <rootfs> <cmd> [args...]` parses its arguments and runs `cmd`:
  - in new **UTS, PID and mount** namespaces (`unshare(2)`),
  - with hostname `rcontainer`, `chroot` into `<rootfs>`, cwd `/`,
  - with `/proc` mounted inside the rootfs when the rootfs has a `/proc` dir (best effort),
  - as root, or rootless via a **user namespace** mapping your uid/gid to 0 (needs
    unprivileged user namespaces enabled on the host).
- The container's exit code is passed through.
- `rcontainer pull <image> <dir>` resolves `image` (`linux/<host arch>` from an index),
  downloads each layer, checks its digest, gunzips it and unpacks it (whiteouts applied)
  into `<dir>`, which must be missing or empty. Only loopback registries are reachable
  for now (plain HTTP, e.g. a local `registry:2` at `localhost:5000/...`): Docker Hub and
  other `https://` registries fail until TLS lands. Tested against a scripted fake
  registry, not yet against a live one. The image config (`Cmd`, `Env`) isn't saved yet.
- Unit tests cover argument parsing, the `Spec` struct, image-reference parsing,
  registry auth-challenge parsing, JSON and image index/manifest parsing, layer
  whiteout/path classification, SHA-256 blob digests (FIPS 180-4 vectors and `sha256sum`),
  HTTP/1.1 request/response handling (including a `GET` against a loopback server), the
  registry pull flow against a scripted fake registry (token, index, redirects, and a
  two-layer gzip + plain-tar pull with a whiteout), gzip/DEFLATE
  decoding (checked against a `.tar.gz` written by `cargo package`) and unpacking
  layer tarballs into a temp directory. They do not
  need root, network access or namespaces, and run in CI on every push.

What it does **not** do yet: no pulls from https registries (TLS), no image config, no
cgroups/resource limits, no overlayfs (writes go straight into the rootfs), no
networking namespace, no `pivot_root` (chroot only, so not a hard security boundary),
no OCI spec. Linux only.

Quick try (as root, with an Alpine minirootfs unpacked into `./alpine`):

    cargo build
    sudo ./target/debug/rcontainer run ./alpine /bin/sh -c 'hostname; echo pid=$$'

Or pull the rootfs (no root needed) from a local registry you pushed an image to:

    ./target/debug/rcontainer pull localhost:5000/alpine:3.21 ./alpine

## Scope

A small, readable runtime that grows into something OCI-runtime-spec compatible: pull an
image, unpack it, run it isolated with limits and networking.

## Architecture

- `src/main.rs` — CLI parsing (`parse_args` -> `Cli::Run(Spec)` or `Cli::Pull`); `pull`
  calls `Registry::pull`, and `run`:
  1. `unshare(CLONE_NEWUTS | CLONE_NEWPID | CLONE_NEWNS [| CLONE_NEWUSER])` in our process,
  2. write uid/gid maps when rootless, make `/` mount propagation private,
  3. spawn the command; in the child (`pre_exec`) set hostname, `chroot`, `chdir("/")`,
     mount `proc`. The child is PID 1 of the new PID namespace.
- `src/lib.rs` — pure, root-free logic, unit-tested on its own:
  - `reference` — parses Docker-style image references (`alpine` ->
    `docker.io/library/alpine:latest`; `localhost:5000/app@sha256:...`).
  - `auth` — parses a registry's `WWW-Authenticate: Bearer realm=...,service=...` challenge
    and builds the anonymous pull-token URL for a `Reference`.
  - `layer` — classifies each layer-tarball path as extract, whiteout (`.wh.<name>`) or
    opaque directory (`.wh..wh..opq`), normalised relative to the rootfs, rejecting `..`
    traversal.
  - `unpack` — reads an uncompressed layer tar stream (ustar, GNU long names, PAX `path`/
    `linkpath`/`size`) onto a rootfs directory: files, dirs, symlinks, hard links and modes,
    with whiteouts and opaque dirs applied only to lower layers. Refuses to write through a
    symlink. Not yet: ownership, mtimes, xattrs, device nodes.
  - `gzip` — `gunzip` decodes gzip/DEFLATE (stored, fixed and dynamic Huffman blocks,
    concatenated members) and checks CRC-32 and length, so `tar+gzip` layers can be passed to
    `unpack`. Buffers the whole layer in memory for now.
  - `digest` — std-only SHA-256 (`Sha256` is an `io::Write`, so a blob can be hashed as it
    streams) and `verify(digest, bytes)`, which checks a downloaded blob against its
    descriptor's `sha256:` digest. sha512 digests are refused for now.
  - `http` — std-only HTTP/1.1 client: `Url` parsing, `GET` requests (CR/LF in header values
    refused), responses with `Content-Length`, `chunked` or read-to-EOF bodies, and a 64 KiB cap
    on the header section. `get` speaks plain `http://` over `TcpStream` (enough for a local
    `registry:2`). `https://` is refused until a TLS transport lands, and redirects aren't
    followed yet.
  - `registry` — the v2 fetch flow for one `Reference`: `resolve` gets the manifest (anonymous
    Bearer token on the first 401), picks `linux/<host arch>` from an index and returns the
    config and layer descriptors; `blob` downloads one and checks its size and digest; `pull`
    applies every layer to a rootfs (gzip or plain tar by media type, zstd refused). Follows
    redirects (at most 5, never https -> http) and sends the token only to the registry host,
    not to the CDN a blob redirects to. Loopback registries use `http://`, everything else
    `https://` (so for now only a local `registry:2` is reachable for real).
  - `json` — a strict std-only JSON reader (`Value` tree, exact integer sizes, nesting limit).
  - `manifest` — parses an OCI/Docker v2 image index (pick an `os`/`architecture`) or image
    manifest (config + ordered layer descriptors), validating every digest.
- No crates: the few syscalls are declared in an `extern "C"` block against the libc std
  already links.

## Milestones

- **M1 — run in namespaces + chroot (done)**
- M2 — OCI image pull/unpack (registry v2 API, layer tarballs, whiteouts) (in progress:
  image-reference parsing, Bearer-challenge/token-URL parsing, layer whiteout
  classification, layer-tar unpacking, gzip decoding, index/manifest parsing, sha256
  blob verification, a plain-HTTP/1.1 client and the registry fetch flow (token, index,
  verified blobs) and the `pull` command (plain-HTTP registries only) done; TLS and
  saving the image config next)
- M3 — cgroups v2 limits (memory, cpu, pids)
- M4 — overlayfs rootfs + `pivot_root`; networking (net namespace, veth pair, bridge, NAT)
- M5 — OCI runtime-spec compliance (`config.json`, `create/start/state/kill/delete`)
