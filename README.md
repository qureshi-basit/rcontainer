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
  downloads the image config and each layer, checks every blob's digest, gunzips each layer,
  checks the result against the config's `rootfs.diff_ids` and unpacks it (whiteouts
  applied) into `<dir>/rootfs`, then saves the config as `<dir>/image.json`. `<dir>` must
  be missing or empty. A download that breaks in transit (connection dropped or timed out,
  HTTP 500/502/503/504) is restarted, up to three attempts; other errors, including 429
  rate limits, fail at once. Loopback registries (e.g. a local
  `registry:2` at `localhost:5000/...`, `127.0.0.1:5000/...` or `[::1]:5000/...`) are
  reached over plain HTTP, all others over HTTPS
  (rustls, certificates checked against Mozilla's roots). The flow is tested against a
  scripted fake registry and TLS against a loopback rustls server. An opt-in end-to-end
  test (`cargo test --test live_registry -- --ignored`) pulls `alpine:3.21` and the
  multi-layer `python:3.13-alpine3.21` from Docker Hub rootlessly and checks the results.
  Both passed locally on 2026-12-18 (about 19 s together, last run after compressed blobs
  began streaming to disk too). CI runs them too, but no CI
  pass has been seen from here yet.
  `run` doesn't read `image.json` (`Cmd`, `Env`) yet.
  Private images: if `docker login` saved a password for the registry in
  `$DOCKER_CONFIG/config.json` (default `~/.docker/config.json`, an `auths.<host>.auth`
  entry), `pull` sends it to the registry's token endpoint, or, when the registry only
  asks for HTTP `Basic` (`registry:2` with htpasswd), to the registry itself. It is never
  sent over plain HTTP, except to a loopback host. Logins kept in a credential helper
  (`credHelpers.<host>`, else `credsStore`) are read by running
  `docker-credential-<name> get`; if that program isn't installed, `pull` warns and stays
  anonymous. An OAuth identity token (an `auths.<host>.identitytoken` entry, or a helper
  reply with username `<token>`) is traded for a pull token with an OAuth2 `refresh_token`
  `POST` to the token endpoint. It is never sent to the registry itself, never over plain
  HTTP to a non-loopback host, and never along a redirect.
  Tested against a fake registry and fake helper scripts only, not a real private
  repository, a real htpasswd `registry:2`, a real helper or a real OAuth token server.
- Unit tests cover argument parsing, the `Spec` struct, image-reference parsing,
  registry auth-challenge parsing, Docker credential-helper lookup (fake helper scripts), JSON and image index/manifest parsing, layer
  whiteout/path classification, SHA-256 and SHA-512 blob digests (FIPS 180-4 vectors, and
  `sha256sum` for SHA-256),
  HTTP/1.1 request/response handling (including `GET`s against loopback HTTP (IPv4 and
  `[::1]`) and HTTPS servers, refusing untrusted or misnamed certificates, giving up on a hung name
  lookup, and connecting past a blackholed address without waiting out its timeout), the
  registry pull flow against a scripted fake registry (token, logged-in token, identity-token exchange, `Basic`-only login, expired-token refresh, index, redirects, and a
  two-layer gzip + plain-tar pull with a whiteout, and a `diff_id` mismatch caught before
  anything is written, and downloads that break partway being restarted), gzip/DEFLATE
  decoding (checked against a `.tar.gz` written by `cargo package`, and a ~300 KB stream of
  full-32 KiB back-references decoded through the streaming window, and input fed one byte
  per `read`) and unpacking
  layer tarballs into a temp directory (including file, directory and symlink mtimes, and
  owners: our own ids applied with setuid kept, others' ids skipped without root, and `user.*`
  xattrs, including binary values, with root-only ones skipped without root; FIFOs, and
  device nodes, which are made as root and skipped otherwise; and later layers changing a
  lower layer's read-only directory without root). They do not
  need root, network access or namespaces, and run in CI on every push and pull request,
  alongside `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check`; any of
  them failing fails the build.

What it does **not** do yet: no use of the image config by `run`, no cgroups/resource limits, no overlayfs (writes go straight into the rootfs), no
networking namespace, no `pivot_root` (chroot only, so not a hard security boundary),
no OCI spec. Linux only.

Quick try (as root, with an Alpine minirootfs unpacked into `./alpine`):

    cargo build
    sudo ./target/debug/rcontainer run ./alpine /bin/sh -c 'hostname; echo pid=$$'

Or pull the rootfs (no root needed) from a local registry you pushed an image to:

    ./target/debug/rcontainer pull localhost:5000/alpine:3.21 ./alpine
    sudo ./target/debug/rcontainer run ./alpine/rootfs /bin/sh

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
    `docker.io/library/alpine:latest`; `localhost:5000/app@sha256:...`), checking names
    against the distribution grammar: `host[:port]` registries (bracketed IPv6 hosts like
    `[::1]:5000` too), `.`/`_`/`__`/dash-run
    separators in repository components, and a 255-byte name limit.
  - `auth` — reads a registry's `WWW-Authenticate` header(s) into a `Challenge`: the
    `Bearer realm=...,service=...` one if present, else `Basic`. It also builds the
    pull-token URL for a `Reference`; `docker_config_auth` reads the base64 login that
    `docker login` saved for a registry in Docker's `config.json`, and
    `docker_credential_helper`/`credential_helper_get` ask the credential helper it names.
  - `layer` — classifies each layer-tarball path as extract, whiteout (`.wh.<name>`) or
    opaque directory (`.wh..wh..opq`), normalised relative to the rootfs, rejecting `..`
    traversal.
  - `unpack` — reads an uncompressed layer tar stream (ustar, GNU long names, PAX `path`/
    `linkpath`/`size`, and PAX global headers as defaults for every later entry, capped at
    1 MiB in total) onto a rootfs directory: files, dirs, symlinks, hard links and modes,
    with whiteouts and opaque dirs applied only to lower layers. Refuses to write through a
    symlink. File, directory and symlink mtimes are restored (header or PAX `mtime`; symlinks
    via `utimensat(AT_SYMLINK_NOFOLLOW)`). Owners (header or PAX `uid`/`gid`) are restored
    with std's `fchown`/`lchown` before the mode is set, so setuid bits survive. Without root
    the kernel refuses other users' ids, and entries stay owned by the user unpacking them, as
    with `tar`. Xattrs (PAX `SCHILY.xattr.*`, e.g. `security.capability`) are set with
    `lsetxattr` after the chown, which would clear file capabilities; ones the kernel refuses
    without root, or the filesystem doesn't support, are skipped. FIFOs are made with
    `mknod`; device nodes too when we have CAP_MKNOD (root), and are skipped without it.
    A lower layer's read-only directory (e.g. `0o555`) is made writable while a later layer
    adds, replaces or whites out entries inside it, then gets its mode back, so rootless
    pulls don't fail with `EACCES` where root would pass.
  - `gzip` — `gunzip_to` decodes gzip/DEFLATE (stored, fixed and dynamic Huffman blocks,
    concatenated members) into any `io::Write`, keeping only DEFLATE's 32 KiB window of
    output in memory, and checks CRC-32 and length. The compressed input is any `io::Read`,
    read through an 8 KiB buffer, so neither side has to fit in memory.
  - `digest` — std-only SHA-256 and SHA-512, the two algorithms the OCI image spec
    registers. `Digest::for_digest` picks the one a `sha256:`/`sha512:` digest names and is an
    `io::Write`, so a blob can be hashed as it streams; `verify(digest, bytes)` checks a
    downloaded blob against its descriptor's digest.
  - `http` — std-only HTTP/1.1 client: `Url` parsing (bracketed IPv6 hosts included), `GET`
    requests (CR/LF in header values
    refused), responses with `Content-Length`, `chunked` or read-to-EOF bodies, and a 64 KiB cap
    on the header section. Bodies are capped too, before they are buffered: a 2xx body by the
    caller's limit (a blob's descriptor `size`, 4 MiB for manifests and tokens), any other
    status's body by 64 KiB. `get_to`/`read_response_to` stream a 2xx body into any
    `io::Write` instead of buffering it (`get`/`read_response` buffer it, for small documents).
    `get` speaks plain `http://` over `TcpStream` and `https://` over
    rustls (TLS 1.2/1.3, Mozilla roots via `webpki-roots`, host name checked), with 30 s
    name-resolution (lookup on a helper thread), connect and idle read/write timeouts.
    Connects with Happy Eyeballs (RFC 8305): addresses alternate IPv6/IPv4 and a new attempt
    starts every 250 ms until one connects, so a dead IPv6 route doesn't cost 30 s per
    address. It doesn't follow redirects; `registry` does.
  - `registry` — the v2 fetch flow for one `Reference`: `resolve` gets the manifest (Bearer
    token on a 401, anonymous or logged in with `with_credentials`, replaced with a fresh one if it expires mid-pull, one retry per
    request), picks `linux/<host arch>` from an index and returns the
    config and layer descriptors; `blob_to` streams one into any writer, hashing it on the
    way, and checks its size and digest (`blob` collects it in memory); `pull`
    fetches the config, then applies every layer to a rootfs (gzip or plain tar by media type,
    zstd refused) once its uncompressed bytes match the config's `diff_id`. The compressed
    blob and the uncompressed tar are each hashed while they stream to a staging file
    (`<rootfs>.layer.blob` and `<rootfs>.layer.tar`, beside the rootfs, removed afterwards),
    so memory use doesn't grow with layer size. Documents and blobs that fail in transit are
    fetched again from the first byte (three attempts, 1 s and 4 s apart). Follows
    redirects (at most 5, never https -> http) and sends the token only to the registry host,
    not to the CDN a blob redirects to. Loopback registries use `http://`, everything else
    `https://`.
  - `json` — a strict std-only JSON reader (`Value` tree, exact integer sizes, nesting limit).
  - `manifest` — parses an OCI/Docker v2 image index (pick an `os`/`architecture`) or image
    manifest (config + ordered layer descriptors), validating every digest.
- One crate family, for TLS only: `rustls` (aws-lc-rs provider) and `webpki-roots`;
  `rcgen` is a dev-dependency that mints throwaway test certificates. Everything else is
  std, and the few syscalls are declared in small `extern "C"` blocks (`main.rs`, and
  `utimensat` and `lsetxattr` in `unpack`) against the libc std already links.

## Milestones

- **M1 — run in namespaces + chroot (done)**
- M2 — OCI image pull/unpack (registry v2 API, layer tarballs, whiteouts) (in progress:
  image-reference parsing, Bearer-challenge/token-URL parsing, layer whiteout
  classification, layer-tar unpacking, gzip decoding, index/manifest parsing, sha256
  blob verification, an HTTP/1.1 client with TLS (rustls), the registry fetch flow
  (token, index, verified blobs), the `pull` command, and saving the image config with
  `diff_id` checks, restoring file/dir/symlink mtimes, owners and xattrs, FIFOs and device
  nodes, a DNS-lookup timeout, Happy Eyeballs connects, refreshing expired pull tokens, and
  rootless writes into lower layers' read-only directories, streaming each decompressed
  layer to a staging file instead of memory, and picking the right `arm/v5|v6|v7` image
  for a 32-bit arm host (unit-tested only; no arm hardware here), and finding the Bearer
  challenge when a registry sends several (`Basic` and `Bearer`), and capping every response
  body before it is buffered (blobs at their descriptor size), and checking image names
  against the distribution grammar (registry host, repository separators, length), and
  decoding gzip from any `io::Read` instead of an in-memory slice, and streaming each
  compressed layer blob to a staging file instead of memory, and verifying `sha512:` blob,
  manifest and `diff_id` digests as well as `sha256:` (unit-tested; no public registry seen
  serving sha512), and applying PAX global (`g`) headers to every later layer entry, and
  pulling from bracketed IPv6 registry hosts (`[::1]:5000/app`, plain HTTP on loopback),
  and pulling private images with `docker login`'s saved credentials, including from
  registries that only ask for HTTP `Basic` (both fake-registry tested), and reading logins
  from Docker credential helpers (tested with fake helper scripts), and trading OAuth
  identity tokens for pull tokens (fake token server only), and restarting downloads that
  break in transit (fake registry only), done;
  the opt-in live Docker Hub
  pull tests (single-layer `alpine:3.21` and multi-layer `python:3.13-alpine3.21`) pass
  locally without root and are wired into CI, which now also fails on clippy warnings and
  unformatted code; M2 closes once a CI run on `main` is seen green)
- M3 — cgroups v2 limits (memory, cpu, pids)
- M4 — overlayfs rootfs + `pivot_root`; networking (net namespace, veth pair, bridge, NAT)
- M5 — OCI runtime-spec compliance (`config.json`, `create/start/state/kill/delete`)
