# Build log

## 2026-12-18 — M2: parse Docker-style image references

**What changed**
- New `src/reference.rs`: `Reference::parse` turns `[registry/]repo[:tag][@digest]` into a
  normalised `{registry, repository, tag, digest}`. It applies Docker's defaults (`docker.io`,
  `library/`, `latest`) and validates names, tags and sha256/sha512 digests.
- `manifest_reference()` (digest > tag > `latest`) and `api_host()` (`docker.io` ->
  `registry-1.docker.io`) return exactly what the registry v2 client will need for
  `GET https://<host>/v2/<repo>/manifests/<ref>`.
- New `src/lib.rs` to hold M2's pure logic so it is unit-tested without root. 6 new tests.
  Still no crates.
- README: M1 no longer says "not yet compiled" (CI builds and tests it); M2 is marked in
  progress. `cargo fmt` also reformatted the existing `main.rs` (whitespace only).

**Why this step**
Every later M2 piece (auth token, manifest fetch, layer download, unpack) starts from "which
registry, which repo, which manifest". Getting that right first, as pure tested code, means
the network code never has to guess.

**Gotcha worth sharing**
In `localhost:5000/app` the colon is a port, but in `alpine:3.19` it is a tag. Docker only
treats a `:` as a tag separator if it comes *after the last `/`*. And the first path
component counts as a registry only if it contains `.` or `:` or is exactly `localhost`, so
`myregistry/app` is not a registry at all: it means the Docker Hub user `myregistry`. On top
of that, Docker Hub's API isn't served from `docker.io`; it lives at `registry-1.docker.io`.

**Next step**
Registry v2 client: get an anonymous bearer token (`WWW-Authenticate` challenge) and fetch
the manifest/index for a `Reference`. That needs HTTPS. Writing TLS by hand is unreasonable,
so this will be the first dependency (likely a small blocking client such as `ureq` with
rustls), recorded here when it lands.

## 2026-12-18 — M2: parse registry Bearer challenges into token URLs

**What changed**
- New `src/auth.rs`: `BearerChallenge::parse` reads a `WWW-Authenticate` header (RFC 7235
  auth-params: quoted strings with `\` escapes, case-insensitive scheme and names, optional
  whitespace) into `{realm, service}`.
- `token_url(&Reference)` builds the anonymous pull-token request, e.g.
  `https://auth.docker.io/token?service=registry.docker.io&scope=repository%3Alibrary%2Falpine%3Apull`,
  appending with `&` if the realm already has a query.
- The realm must be `http(s)://`: the registry chooses where we send the next request, so a
  hostile one should not be able to point us at `file://` or similar. 4 new tests, still no crates.

**Why this step**
Docker Hub and most public registries (GHCR, Quay) answer an anonymous manifest request with a 401 and
this challenge. Parsing it is the last piece of the token flow that can be pure and tested
offline, so the HTTP step that comes next only has to move bytes.

**Gotcha worth sharing**
You can't split a `WWW-Authenticate` header on commas. The scope value itself can hold one
(`scope="repository:app:pull,push"`), so a naive `split(',')` turns one parameter into two
broken ones. Quoted strings also allow `\"` escapes. A small char-by-char reader for
quoted-strings ends up shorter than the regex that would try to handle both cases.

**Next step**
Add the HTTPS client (the first dependency) and fetch the manifest for a `Reference`: try
the request, parse the 401 challenge with `BearerChallenge`, fetch the token from
`token_url`, then retry with `Authorization: Bearer <token>`.

## 2026-12-18 — M2: classify layer entries (whiteouts, opaque dirs, traversal)

**What changed**
- New `src/layer.rs`: `layer::Entry::classify(tar_path)` maps a layer tarball path to
  `Extract(path)`, `Whiteout(path)` (`.wh.<name>`: delete `<name>` from lower layers),
  `Opaque(dir)` (`.wh..wh..opq`: hide everything lower layers put in `dir`) or `Ignore`
  (other `.wh..wh.*` AUFS bookkeeping such as `.wh..wh.plnk`).
- Paths are normalised relative to the rootfs (`/etc`, `./etc`, `etc//` are the same), and
  any `..` component is rejected, so `rootfs.join(path)` cannot leave the rootfs.
- 3 new tests. Still no crates.

**Why this step**
The previous entry planned the HTTPS client next. It needs the first crate, and this build
machine has no cached crates, so a reliable fmt/clippy/test run wasn't guaranteed. Whiteouts
are named in the M2 milestone and pure, so they can be done and tested offline. The unpacker
will run classification on every entry of every layer, and it is also where the security
check belongs.

**Gotcha worth sharing**
A layer tarball is untrusted input that decides where files land on your disk. An entry
named `../../etc/cron.d/x` is a textbook "tar slip". In Rust, `Path::components()` already
does the hard part: it folds `//`, interior `./` and trailing `/`, and gives `..` its own
`ParentDir` variant. Rebuilding the path from `Normal` components only (and erroring on
`ParentDir`) is a shorter and stricter guard than string checks like `contains("..")`, which
also reject a legitimate file named `a..b`.

**Next step**
Still the HTTPS client (first dependency) to fetch manifest and blobs. After that comes
unpacking a gzip'd layer tar into a directory using `Entry::classify`. Opaque dirs must only
clear *lower*-layer content, so the unpacker has to apply them before the same layer's own
entries.

## 2026-12-18 — M2: unpack layer tarballs with whiteouts

**What changed**
- New `src/unpack.rs`: `unpack(reader, rootfs)` reads an uncompressed layer tar stream with
  std only: ustar headers (checksum verified, `prefix` field), GNU `L`/`K` long names, PAX
  `path`/`linkpath`/`size`, and GNU base-256 sizes. It creates files, dirs, symlinks and hard
  links with their modes, replacing what lower layers left and merging into existing dirs.
- Every path goes through `layer::Entry::classify`. Whiteouts and opaque dirs only remove
  lower-layer content: the unpacker tracks what this layer wrote, so the result doesn't
  depend on where the marker sits in the tar.
- Directory modes are applied last, so a `0555` dir can still be filled when unpacking
  rootless. Ownership, mtimes, xattrs and device nodes are skipped for now (they need root).
- 6 new tests build tarballs in memory and unpack into a temp dir: no root, no fixtures. Still
  no crates.

**Why this step**
The cargo registry cache on this machine is still empty, so the HTTPS client (first crate)
couldn't be built offline. Unpacking is the other half of M2 and needs no crates. Once the
blob fetch lands, a gzip decoder wrapped around the HTTP body feeds straight into `unpack`.

**Gotcha worth sharing**
Rejecting `..` in tar paths is not enough. A layer can ship `evil -> /` as a symlink and then
a file `evil/etc/cron.d/x`. That path is perfectly "relative", but the kernel follows the
symlink and writes to the host. Lower layers can plant the link too, and `File::create` on a
path that is already a symlink writes through it. So the unpacker `lstat`s every existing
ancestor and refuses any symlink. It also removes the old entry before creating the new one,
rather than opening it.

**Next step**
Fetch blobs: add the HTTPS client (first crate) plus a gzip decoder. Then `pull` = manifest
-> layers -> `unpack` each in order into one rootfs that `rcontainer run` can use.

## 2026-12-18 — M2: decode gzip layers (DEFLATE with std only)

**What changed**
- New `src/gzip.rs`: `gunzip(reader)` handles the gzip header (FEXTRA/FNAME/FCOMMENT/FHCRC),
  all three DEFLATE block types (stored, fixed and dynamic Huffman) and concatenated members.
  It checks each member's CRC-32 and length. About 250 lines without tests, std only.
- Rejects bad input instead of guessing: bad magic, reserved flags, over-subscribed Huffman
  tables, invalid symbols, back-references that reach before the start of the data,
  truncation, and CRC or length mismatches.
- `testdata/fixture-0.1.0.tar.gz` (826 bytes) comes from `cargo package` on a throwaway
  crate, so the dynamic-Huffman path is tested against an encoder I didn't write
  (flate2/miniz). A new `unpack` test runs it through `gunzip` and then `unpack`. 6 new
  tests, 28 in total.

**Why this step**
Registry layers are `tar+gzip`, so `unpack` couldn't read a real layer without this. The
cargo registry cache on this machine is still empty, so `flate2` couldn't be built offline.
DEFLATE decoding is small and fully specified (RFC 1951), so writing it is reasonable,
unlike TLS.

**Gotcha worth sharing**
Testing a decompressor needs compressed input from an encoder you didn't write. If you
round-trip through your own encoder, both halves can share the same misreading of the spec.
`cargo package` is such an encoder, and every Rust toolchain has it: it writes a real
`.tar.gz` (gzip'd by flate2) of any crate you point it at. Also, DEFLATE packs header
fields LSB-first but Huffman codes MSB-first. The first byte of `gzip("hello")`, `0xcb`,
gives BFINAL=1, BTYPE=01, and then the bits `10011` that start the code for `h`.

**Next step**
Parse the image index/manifest JSON (pick `linux/amd64`, list layer digests and media types),
then the HTTPS client to fetch them. `gunzip` buffers whole layers in memory. A streaming
reader with a 32 KiB window is the upgrade if big images need it.

## 2026-12-18 — M2: parse image indexes and manifests

**What changed**
- New `src/json.rs`: a strict RFC 8259 reader into a `Value` tree (about 230 lines without
  tests, std only). It handles escapes and UTF-16 surrogate pairs, rejects leading zeros,
  trailing commas, raw control characters and lone surrogates, and caps nesting at 64 so a
  hostile registry can't overflow the stack.
- New `src/manifest.rs`: `Manifest::parse` reads an OCI or Docker v2 index (per-platform
  entries; `select("linux", "arm64")`) or an image manifest (config + layers, bottom first).
  The kind comes from `mediaType`, or from the document's shape when OCI leaves that out.
  Schema 1 and unknown media types are rejected.
- Every descriptor digest goes through the same `validate_digest` as image references. The
  digest will become a URL path and a file name, so `sha256:../../etc/passwd` fails here.
- `manifest::ACCEPT` (the header the fetch must send) and `host_architecture()` (Rust's
  `x86_64` is OCI's `amd64`). 9 new tests, 37 in total. Still no crates.

**Why this step**
The previous entry named this as next. It connects a `Reference` to the blobs `gunzip` and
`unpack` already handle. Only the HTTP transport is still missing. The cargo registry cache
is still empty here, so `serde_json` couldn't be built offline. A read-only JSON parser is
small and fully specified, so writing one is reasonable.

**Gotcha worth sharing**
Store JSON numbers as their literal text, not as `f64`. A layer `size` is a `u64`, and an
`f64` silently rounds anything above 2^53: `9007199254740993` comes back as `...992`, and a
size check against the downloaded blob would then fail for no visible reason. Keeping the
text and calling `str::parse::<u64>()` when it's needed is exact. It also rejects `-1`,
`1.5` and `1e3` as sizes without any extra code.

**Next step**
The HTTPS client (the first crate) and `rcontainer pull <ref> <dir>`: fetch the index with
`ACCEPT`, pick `linux`/`host_architecture()`, fetch the manifest, then for each layer
download the blob, check its sha256, `gunzip` it and `unpack` it. Verifying the sha256
needs a hash, either written by hand like DEFLATE or taken from a crate.

## 2026-12-18 — M2: verify blob digests with std-only SHA-256

**What changed**
- New `src/digest.rs`: a streaming FIPS 180-4 SHA-256 (`Sha256::update`/`finish`, about 120
  lines without tests). It implements `io::Write`, so `io::copy(&mut body, &mut hasher)`
  hashes a blob while it downloads.
- `verify(expected, bytes)` runs the digest through the same `validate_digest` as references
  and manifests, then compares. It refuses `sha512:` digests outright instead of passing them
  unchecked.
- 4 new tests, 41 in total: the FIPS vectors (empty, `abc`, the 56-byte two-block case, a
  million `a`s), every split point of a 200-byte stream, and the gzip fixture checked against
  the system `sha256sum`. Still no crates.

**Why this step**
The previous entry said `pull` needs a hash to check each blob. Without it, a registry or
proxy could serve any bytes and `gunzip`/`unpack` would trust them. The cargo registry cache
here is still empty, so the `sha2` crate couldn't be built offline. SHA-256 is short and
fully specified, with official test vectors, so writing it is reasonable.

**Gotcha worth sharing**
The SHA-256 bug that's easy to miss is in the padding, not the rounds. After the `0x80` byte
you need 8 bytes for the length. If more than 55 bytes are already in the last block, they
don't fit, and the padding spills into a whole extra block. The NIST 56-byte vector
(`abcdbcdecdef...nopq`) exists to catch exactly this, and `"abc"` alone won't. A test that
splits one input at every offset and checks the streaming hash against the one-shot hash
catches the matching bug in buffering.

**Next step**
The HTTPS client (first crate) and `rcontainer pull <ref> <dir>`: index -> manifest -> for each
layer, download into a `Sha256`, `verify`, `gunzip`, `unpack`.

## 2026-12-18 — M2: std-only HTTP/1.1 client for the registry API

**What changed**
- New `src/http.rs` (about 220 lines without tests, std only): `Url::parse` splits
  `http(s)://host[:port]/path?query`, `write_request` writes a `GET` with `Host`, `User-Agent`,
  `Connection: close` and caller headers, and `read_response` reads the status, headers and a
  `chunked`, `Content-Length` or read-to-EOF body.
- The message layer works over any `Read`/`Write`, so a TLS stream can be dropped in later.
  `get` uses a plain `TcpStream` for now, which is enough for a local `registry:2` on
  `http://localhost:5000`. `https://` returns `ErrorKind::Unsupported` instead of silently
  falling back to plain text.
- Hostile-server guards: the header section is capped at 64 KiB, CR/LF in header values is
  refused (the bearer token comes from the registry), and an unknown `Transfer-Encoding` or a
  short body is an error. `Transfer-Encoding` wins over `Content-Length`, and 1xx/204/304 have
  no body (RFC 9112 §6.3).
- 7 new tests, 48 in total. One is a real `GET` against a one-shot `TcpListener` on
  `127.0.0.1:0`, so it uses actual sockets with no network access. Still no crates.

**Why this step**
Every remaining M2 piece is a request: `/v2/` ping, the 401 challenge, the token, the manifest
and the blobs. The cargo registry cache on this machine is still empty, so `ureq`/`rustls`
can't be built offline. HTTP/1.1 framing is small and fully specified, but TLS isn't, so
I split the two. The registry flow can now be written and tested against plain HTTP, and TLS
becomes a transport swap rather than a rewrite.

**Gotcha worth sharing**
Never size a buffer from `Content-Length`. The server picks that number, so
`Vec::with_capacity(len)` or `vec![0; len]` with `Content-Length: 99999999999` doesn't return
an error: allocation failure aborts the whole Rust process. `reader.take(len).read_to_end(&mut
body)` grows the buffer only as bytes actually arrive. Comparing `body.len()` to `len`
afterwards still catches a server that hangs up early.

**Next step**
The registry fetch flow on top of `http::get`: `GET` the manifest with `manifest::ACCEPT`. On a
401, parse `WWW-Authenticate` with `BearerChallenge`, fetch `token_url`, read `token` from the
JSON and retry with `Authorization: Bearer`. Test it with a loopback fake registry. Then
`pull`, and TLS as the first crate once one can be built.

## 2026-12-18 — M2: registry fetch flow (token, index, verified blobs)

**What changed**
- New `src/registry.rs`: `Registry::resolve` fetches the manifest for a reference, does the
  anonymous token dance on the first 401 (`BearerChallenge` -> `token_url` -> `token` or
  `access_token`), picks `linux/<host arch>` from an index, fetches that manifest by digest
  and checks the body hashes to it. `Registry::blob` downloads a config or layer and checks
  its size and SHA-256.
- Redirects are followed (at most 5, relative or absolute `Location`, never https -> http).
  The bearer token only goes to the registry's own scheme/host/port.
- The transport is any `FnMut(&Url, headers) -> io::Result<Response>` (`http::get` by
  default), so 4 new tests drive the whole flow against a scripted fake registry: a Docker
  Hub-shaped 401 -> token -> index -> manifest -> 307 to a CDN -> blob, plus tampered blobs
  and manifests, a 404, a 401 that persists after the token, a downgrade redirect and a
  redirect loop. 52 tests in total, still no crates.

**Why this step**
It ties the six earlier pieces (reference, auth, http, json, manifest, digest) into the
sequence `pull` needs, and it's the last M2 piece that doesn't touch the filesystem or the
CLI. Because the transport is a parameter, the logic is tested now, before TLS exists.

**Gotcha worth sharing**
Blob downloads redirect. Docker Hub answers `GET /v2/<repo>/blobs/<digest>` with a 307 to a
signed CDN/S3 URL. If you forward your `Authorization: Bearer` header there, S3 rejects the
request (the URL signature is already the auth), and you've also handed your registry token
to another host. So the token is attached per hop, only while the hop's scheme, host and
port match the registry's, not once per logical request.

**Next step**
`rcontainer pull <image> <dir>`: `resolve`, then `blob` + `gunzip` + `unpack` each layer in
order into the directory, so `run` can use the result. That works against a local
`registry:2` over plain HTTP; Docker Hub needs the TLS transport after it.

## 2026-12-18 — M2: `rcontainer pull <image> <dir>`

**What changed**
- `Registry::pull(rootfs)`: `resolve`, then for each layer bottom-up `blob` (size + digest
  check) -> decompress by media type -> `unpack`. OCI `...tar` and `...tar+gzip` and Docker's
  `...diff.tar.gzip` are handled; `+zstd` is refused with a clear error.
- New CLI subcommand `rcontainer pull <image> <dir>` (`parse_args` now returns a `Cli` enum).
  It refuses a non-empty `<dir>` so layers never land on unrelated files, and a malformed
  reference reports the parser's reason rather than the usage line.
- 5 new tests (56 in total): a two-layer pull through the fake registry (the `cargo package`
  `.tar.gz` fixture as a gzip'd base, then a plain-tar layer that whites out one of its
  files), codec selection, and CLI parsing / the non-empty-dir guard. The in-memory `Tar`
  builder from the unpack tests is now `pub(crate)` so registry tests reuse it.

**Why this step**
Every M2 building block already existed as a library; this is the step that makes them a
feature someone can run, and it gives `run` a way to get a rootfs other than unpacking a
tarball by hand. It also exercises gzip, tar, whiteouts and digests together for the first
time.

**Gotcha worth sharing**
The manifest's layer digest is the hash of the *compressed* blob, not of the tar inside it.
That's the useful order: you can verify every byte before handing it to a gzip decoder and
a tar parser, the two pieces of code most likely to have bugs a hostile blob could poke
at. The uncompressed tar hash (`diff_ids`) lives in the image config, which a pull that
only wants a rootfs never needs to download.

**Not tested**
No live registry was used: the network path is covered by the fake transport, and a real
pull only reaches loopback registries until TLS exists.

**Next step**
A TLS transport for `https://` registries (Docker Hub, ghcr.io), the last M2 gap; after
that, save the image config so `run` can default to its `Cmd`/`Env`.

## 2026-12-18 — M2: HTTPS for registries (rustls)

**What changed**
- `http::get` now speaks `https://` over a rustls stream: TLS 1.2/1.3, server certificates
  checked against Mozilla's root store (`webpki-roots`, compiled in) and against the host
  name (an IP-literal host is matched against IP SANs, not DNS SANs). The message layer
  is unchanged; it already ran over any `Read`/`Write`.
- Connections now have a 30 s connect timeout per resolved address and 30 s idle read/write
  timeouts, so a blackholed registry errors out instead of hanging `pull` forever.
- First dependencies: `rustls` (aws-lc-rs provider, `tls12` + `std`), `webpki-roots`, and
  `rcgen` as a dev-dependency. Writing TLS 1.3 plus X.509 path validation by hand would be
  a large, security-critical project of its own; everything else in M2 stays std-only.
- 2 new tests (58 in total): a `GET` to a loopback rustls server whose fresh self-signed
  `localhost` cert is trusted, and two refusals: the same kind of cert under the real
  Mozilla roots (`UnknownIssuer`), and a trusted `localhost` cert reached as `127.0.0.1`.
  `rcgen` mints the certificate per run, so no private key is checked in.

**Why this step**
Every registry except a local `registry:2` is HTTPS-only, so this was the gap between
`pull` working in tests and pulling `alpine` from Docker Hub. It was the last missing
transport piece of M2.

**Gotcha worth sharing**
I started on rustls's `ring` provider for the lighter build, and `clippy -D warnings`
failed immediately: as of rustls 0.23.48, `rustls::crypto::ring::default_provider()` is
`#[deprecated]` with the note "no support for post-quantum algorithms". The aws-lc-rs
provider offers the hybrid X25519MLKEM768 key exchange first by default; ring has no
ML-KEM. So the "lightweight" choice is now also the one without a post-quantum key
exchange. I switched to aws-lc-rs and named the provider explicitly
(`builder_with_provider`) instead of using `ClientConfig::builder()`. That builder panics
at runtime when it can't pick exactly one provider, which can happen once a second
provider feature gets enabled somewhere in the dependency graph.

**Not tested**
A live pull. `rcontainer pull alpine:3.21` from this build sandbox hung until the outer
150 s timeout, with no error. I couldn't check whether outbound connections are blocked
here (several Docker Hub addresses at 30 s each would fit), so a live Docker Hub pull is
still unverified.

**Next step**
Run `rcontainer pull alpine:3.21` on a machine with network access to confirm the live
path, then save the image config (`Cmd`, `Env`, `WorkingDir`) next to the rootfs so `run`
can default to it.

## 2026-12-18 — M2: save the image config and check layer diff_ids

**What changed**
- `Registry::pull` now downloads the image config blob (size + digest checked like any blob),
  reads `rootfs.diff_ids` from it, and checks each layer *after* decompression against its
  `diff_id` before unpacking. It returns the config bytes along with the layer count.
- `rcontainer pull <image> <dir>` now writes `<dir>/rootfs/` and `<dir>/image.json`. The
  config stays outside the rootfs so the container can't see or change it, and it is
  written last, so a present `image.json` means the pull finished.
- 2 new tests (60 in total): a config whose `diff_id` doesn't match the decompressed layer
  is refused with the rootfs still empty, and malformed `rootfs` objects are rejected. The
  two-layer pull test now serves a real config.

**Why this step**
`run` needs the image's `Cmd`, `Env` and `WorkingDir`, and those live only in the config.
Fetching it also closes a gap: until now nothing checked what the gzip decoder *produced*.

**Gotcha worth sharing**
An OCI image has two digests per layer. The manifest's `digest` covers the compressed blob,
and the config's `diff_id` covers the uncompressed tar. Only the first one stops a bad
download. The second is what the image ID is actually built from, and it is the only check
that covers the decompressor's output. A registry can recompress a layer (a different gzip
level gives different bytes and a different blob digest) and the image is still the same
image, because the diff_ids didn't change. Checking only the blob digest trusts that your
gunzip is correct. Checking the diff_id proves it, on every pull.

**Not tested**
A live registry pull, same as before.

**Next step**
Run `rcontainer pull alpine:3.21` on a machine with network access to confirm the live
path, and close M2 if it works. M5 can then turn `image.json`'s `Cmd`/`Env`/`WorkingDir`
into `run` defaults.

## 2026-12-18 — M2: restore file and directory mtimes when unpacking layers

**What changed**
- `unpack` reads the tar header's `mtime` field (and a PAX `mtime` record, which overrides
  it) and sets it on every regular file it writes, with std's `File::set_modified`.
- Directory mtimes are set at the end of the layer, together with directory modes, so
  writing a directory's children afterwards doesn't overwrite them. The time goes on before
  the mode, so a `0o000` directory can still be opened to set it.
- Values `SystemTime` can't represent (huge GNU base-256 numbers) are rejected rather than
  panicking. A pre-1970 PAX time falls back to the header field. Symlink mtimes are not set:
  std has no `lutimes`, and it isn't worth a syscall yet.
- 1 new test (61 in total): a read-only directory, a file written inside it afterwards, and
  a PAX `mtime=3000.5` overriding the header all come out with the expected times and mode.

**Why this step**
The live-registry check from the last entry couldn't run here (the sandbox wouldn't run the
binary), so I took the next unpacker gap instead. Without it, every file in a pulled rootfs
was stamped with the time of the pull, which makes it differ from what `docker pull`
produces.

**Gotcha worth sharing**
Timestamps feel cosmetic until Python sees them. A timestamp-based `.pyc` stores its source
file's mtime and size, and the import system compares them with `stat()` on every import.
Unpack an image without restoring mtimes and every shipped `.pyc` looks stale, so Python
recompiles each module on every start. On a read-only rootfs it can't even save the result,
and the only symptom is a slower start. The second trap is ordering: creating a file inside
a directory changes the directory's mtime, so directory times have to be set after
everything inside them is written, not when the directory entry shows up in the tar.

**Not tested**
A live registry pull, same as before.

**Next step**
Run `rcontainer pull alpine:3.21` against a live registry (somewhere the binary is allowed
to reach the network) and close M2 if it works.

## 2026-12-18 — M2: restore symlink mtimes when unpacking layers

**What changed**
- `unpack` now sets each symlink's own mtime with `utimensat(AT_FDCWD, path, times,
  AT_SYMLINK_NOFOLLOW)`, with atime left as `UTIME_OMIT`, the same as files.
- That is the library's first `unsafe`: one `extern "C"` declaration and one call, in
  `set_symlink_mtime`, with a `SAFETY` comment. No new crate.
- The mtime test now adds a symlink and a dangling symlink. Both get their tar times, and
  the file the symlink points to keeps its own (61 tests in total).

**Why this step**
The live-registry check is still the last open M2 item, but this sandbox again wouldn't run
the built binary, so I closed the last mtime gap the README listed instead.

**Gotcha worth sharing**
You can't set a symlink's time with std alone. `File::set_modified` needs an open file, and
`File::open` on a symlink follows it, so you end up stamping the target, or getting `ENOENT`
when the link is dangling (common in images, e.g. links to `/proc/self/...`). The kernel has
had a call for this since 2.6.22: `utimensat` with `AT_SYMLINK_NOFOLLOW`. To leave atime
alone, pass `UTIME_OMIT` as its nanoseconds rather than a made-up time. The test uses a
dangling link on purpose: if the code ever follows links again, it fails loudly with
`ENOENT` instead of silently stamping the wrong file.

**Not tested**
A live registry pull, same as before. `Timespec` uses `long` fields, which matches glibc and
64-bit musl; 32-bit musl (64-bit `time_t`) isn't a target.

**Next step**
Run `rcontainer pull alpine:3.21` against a live registry (somewhere the binary is allowed
to reach the network) and close M2 if it works.

## 2026-12-18 — M2: opt-in live Docker Hub pull test, run in CI

**What changed**
- New integration test `tests/live_registry.rs` pulls `alpine:3.21` from Docker Hub through
  `Registry::pull`, the same path `rcontainer pull` uses (token, index, CDN redirect over TLS,
  digest and `diff_id` checks, gunzip, unpack). It checks the config's `os`,
  `etc/alpine-release`, the `bin/sh -> /bin/busybox` symlink and busybox's exec bits.
- It is `#[ignore]`d, so plain `cargo test` still needs no network (61 passed, 1 ignored).
- CI runs it as its own step (`cargo test --test live_registry -- --ignored`), capped at
  5 minutes, so the live check happens on every push on a runner that has network access.

**Why this step**
The live pull is the last open M2 item, and three sessions in a row couldn't do it by hand
because this sandbox won't run the built binary. Writing it as a test moves the check to a
place that can run it (CI) and keeps it running after M2 closes.

**Gotcha worth sharing**
A binary you can't run is often a library you can test. `rcontainer pull` is a thin wrapper
over `Registry::pull`, so the end-to-end check didn't need the binary, just an integration
test. Mark it `#[ignore = "needs network ..."]`, not `#[cfg(feature)]`: it still compiles
(and clippy still checks it) on every build, it can't rot unnoticed, and
`cargo test -- --ignored` picks it up without a feature flag.

**Not tested**
The live test itself did not finish here: it ran for 15 minutes with no output and I stopped
it. The client's connect and read timeouts are 30 s, so the most likely cause is this
sandbox's network, where name resolution has no timeout (an existing, documented shortcut).
That is a guess I didn't confirm. M2 stays open until the CI step passes.

**Next step**
Check the CI result of the live step. If it passes, mark M2 done. If it fails, the error
message names the failing request. Either way, a resolver timeout (resolve on a helper
thread with a deadline) would turn a silent DNS hang into an error.

## 2026-12-18 — M2: time out hung DNS lookups

**What changed**
- `http::connect` now resolves the registry host through `resolve`, which runs std's blocking
  `to_socket_addrs` on a named helper thread and waits on an `mpsc` channel with
  `recv_timeout(30 s)`. A hung lookup becomes a `TimedOut` error that names the host.
- Lookup errors now say which host failed (`resolve nx.invalid: ...`), and a panicking resolver
  thread becomes an error instead of a hang.
- 3 new unit tests via an injectable `resolve_with` (hung lookup gives up within the
  deadline, answers and errors pass through, IP literals resolve with no network). No new
  crates.

**Why this step**
Running the opt-in live test (`cargo test --test live_registry -- --ignored`) on this machine
hung with no output until a 5-minute `timeout` killed it. Connect, read and write were already
bounded, so name resolution was the one wait left without a deadline. I couldn't run network
diagnostics here, so I haven't confirmed DNS was the cause. This change makes sure that path
ends in an error.

**Gotcha worth sharing**
You can't cancel `getaddrinfo`. std's `ToSocketAddrs` blocks with no timeout parameter, and
there's no portable way to interrupt it. The usual fix is to run the lookup on its own thread
and stop waiting for it: `recv_timeout` on a channel, and when time runs out, return the error
and leave the thread to finish by itself. Its late `send` fails quietly because the receiver
has already been dropped. The cost is one leaked thread per hung lookup, which is fine for a
CLI that is about to exit with an error.

**Next step**
Run the live test again where the network is reachable (CI). It should now either pass or fail
with an error naming the request that stalled. If it passes, mark M2 done.

## 2026-12-18 — M2: restore file owners when unpacking layers

**What changed**
- `unpack` now reads each entry's uid/gid from the tar header (octal or GNU base-256) or a
  PAX `uid`/`gid` record, and applies it with std's `fchown` (files) and `lchown` (dirs,
  symlinks). No new crates and no `unsafe`: std has had both since Rust 1.73.
- The chown runs before the chmod, so setuid/setgid bits in the layer survive.
- Without root, a chown to someone else's id fails with EPERM (or EINVAL for an id a user
  namespace doesn't map). That is treated as done, like `tar` without root, and the entry
  stays owned by the user unpacking it. Any other chown error is still returned. Ids that
  don't fit in 32 bits are rejected.
- New unit test (`Tar` test builder gains `.owner(uid, gid)`): our own ids are applied and a
  0o4755 file keeps its setuid bit; someone else's ids (header and PAX) unpack without error
  and are checked as applied when the test runs as root, or as our own when it doesn't.

**Why this step**
CI's live pull is the last open M2 item, and I couldn't read its result from this session.
Of the documented unpacker gaps, ownership is the one real images depend on when a root
`run` uses the rootfs: service users own their data and cache dirs, and until now every file
came out owned by whoever ran `pull`.

**Gotcha worth sharing**
Order matters: `chown` clears setuid and setgid bits on regular files, and on Linux it does
so even when the "new" owner is the file's current owner. Unpack with chmod-then-chown and
every `su`/`passwd`/`ping` in the image quietly loses its setuid bit. I checked the test
catches it by swapping the two lines: the mode came back 0o755, not 0o4755.

**Next step**
Read the CI result of the live Docker Hub pull. If it passed, mark M2 done. If not, fix what
its error names. The remaining unpacker gaps (xattrs such as `security.capability`, device
nodes) only matter once unpacking runs as root.

## 2026-12-18 — M2: restore xattrs when unpacking layers

**What changed**
- `unpack` reads PAX `SCHILY.xattr.<name>` records (what Go's `archive/tar`, and so Docker,
  writes) as raw bytes, and sets them on files, dirs and symlinks with `lsetxattr`, declared
  in a small `extern "C"` block like `utimensat`. Hard links share their target's inode, so
  they need nothing.
- Xattrs go on after the chown and before the chmod. EPERM (`security.*`/`trusted.*` without
  root, `user.*` on a symlink) and EOPNOTSUPP are skipped, like a chown we may not make. Any
  other error is returned, naming the attribute and the path.
- New unit test: `user.*` xattrs on a read-only dir and file (with a value containing `=`,
  `\n`, NUL and non-UTF-8 bytes), no leak to the next entry, `trusted.*` applied only as
  root, a refused symlink xattr, and a NUL in the name rejected. I checked it fails when the
  file's `set_xattrs` call is removed. No new crates.

**Why this step**
I still can't read CI's live pull result from this session, so M2 can't be closed here.
Xattrs were the documented unpacker gap that changes what an image *does*. Some distro images
give tools like `ping` a file capability (`security.capability`) instead of the setuid bit,
and without it those tools lose their privilege once a root `run` uses the rootfs.

**Gotcha worth sharing**
`chown` clears `security.capability` as well as setuid bits. Set xattrs and then chown, and
every file capability in the image quietly disappears. The order has to be
chown -> xattrs -> chmod. Directories have a second trap. We defer a dir's chmod until after
its children are written, and its xattrs have to go before that deferred chmod too: setting a
`user.*` xattr needs write permission on the inode (xattr(7)), which a `0o555` dir doesn't
give its non-root owner.

**Not tested**
`security.capability` itself: setting it needs CAP_SETFCAP, and tests don't run as root. Its
place after the chown is checked by reading the code, not by a test.

**Next step**
Read the CI result of the live Docker Hub pull. If it passed, mark M2 done. If not, fix what
its error names. Device nodes stay skipped until unpacking runs as root.

## 2026-12-18 — M2: FIFOs and device nodes when unpacking layers

**What changed**
- `unpack` now creates tar entry types `6` (FIFO), `3` (char device) and `4` (block device)
  with `mknod`, declared in a small `extern "C"` block like `utimensat` and `lsetxattr`. The
  header's devmajor/devminor fields are read for device entries only, and packed into a
  `dev_t` by a `makedev` that matches glibc's.
- A device node the kernel refuses (EPERM: no CAP_MKNOD, so not root or in a user namespace)
  is skipped, like an owner we can't set. FIFOs need no privilege, so their errors are returned.
- Nodes get the same chown -> xattrs -> chmod order as files. Their mtime is set through
  `utimensat` on the path (`set_symlink_mtime` is now `set_mtime`), never by opening them.
- New unit test: a FIFO with its mode, owner and mtime, two device nodes checked only when
  they exist, and `makedev(1, 3)` compared with the `st_rdev` of the host's own `/dev/null`,
  so the encoding is checked against the kernel without root. No new crates.

**Why this step**
I still can't read CI's live pull result from this session, so M2 can't be closed here. The
old code said FIFOs and device nodes were skipped "since mknod needs root". That was only
half true, and FIFOs (which some images ship under `/run` or `/var`) were silently missing
from every rootless pull. This closes the last documented unpacker gap.

**Gotcha worth sharing**
`mknod(2)` only needs CAP_MKNOD for device nodes. A FIFO (or a plain file, or a socket) is
fine for anyone, so "mknod needs root" is a myth. A second trap: you can't restore a FIFO's
mtime the usual way. std's `File::set_modified` needs an open file, and `open()` on a FIFO
blocks until a writer shows up, so the unpacker would hang forever on the first named pipe.
Opening a device node can also have side effects (a tape device rewinds). `utimensat` on the
path does neither.

**Not tested**
Creating device nodes: that needs root, and tests don't run as root. The test checks them
only when they were made. The `dev_t` encoding is checked against `/dev/null` without root.

**Next step**
Read the CI result of the live Docker Hub pull. If it passed, mark M2 done. If not, fix what
its error names.

## 2026-12-18 — M2: Happy Eyeballs connects (the live pull "hang" was IPv6)

**What changed**
- `http::connect` now orders resolved addresses IPv6/IPv4 alternately, starting with the
  resolver's first family (`interleave`, RFC 8305 §4). It races them (`race`): a new attempt
  starts every 250 ms, or sooner when one fails, and the first to connect wins. Each attempt
  keeps the 30 s connect timeout. Losing attempts finish on their own threads, and a late
  winner is dropped with the channel.
- 3 new unit tests: interleave order (v6-first, v4-first, one family, empty), a race that
  reaches a loopback listener past a TEST-NET-1 blackhole in under 5 s, and a race where every
  address refuses, which returns the last `ConnectionRefused`. No root, no network, no new
  crates.
- The opt-in live test (`cargo test --test live_registry -- --ignored`) now passes on this
  machine in 9.2 s. Before the change, the same run hadn't finished after 15 minutes.

**Why this step**
The next step on record was "get the live pull to pass, then close M2". Running it again on
this machine, the test sat at 0% CPU. `ss -tnp` showed its only socket in `SYN-SENT` to an
IPv6 address of Docker Hub. The host has an IPv6 address but no working IPv6 route. The old
connect loop tried each address in resolver order with the full 30 s timeout, and the
resolver puts IPv6 first. That cost 30 s for every IPv6 address on every request (token,
index, manifest, config, layer, CDN redirect). The earlier entry that added a DNS timeout
blamed DNS for this "hang", but that was never confirmed, and this run shows it was the
connects.

**Gotcha worth sharing**
`TcpStream::connect(host)` and a hand-written "try each address with a timeout" loop are
both serial. On a machine with half-working IPv6, which is common on home networks and VPNs,
a serial loop doesn't fail. It just gets slow: N blackholed addresses × the connect timeout,
on every request. That looks like a hang. `curl` and browsers hide this with Happy Eyeballs.
A small std-only version is a channel plus one thread per attempt: `recv_timeout(250ms)`
between starts, then return the first `Ok` that arrives. Also: take the socket state from
`ss` before you guess. "Hung with no output" had already been blamed on DNS once.

**Not tested**
A real dual-stack host where IPv6 works and IPv4 is broken. The interleave test checks that
order, and the race doesn't depend on which family is broken. Whether the live test passes
in CI hasn't been seen from this session.

**Next step**
Check the CI result of the live pull. If it passes, mark M2 done and start M3 (cgroups v2).

## 2026-12-18 — M2: refresh expired pull tokens

**What changed**
- `Registry::get` used to fetch a token only on the *first* 401 (`self.token.is_none()`). Now
  any 401 gets a fresh token and one retry, so a token that expires partway through a pull is
  replaced instead of failing the pull with `HTTP 401`. It still retries only once per
  request, so a registry that keeps refusing gives an error instead of a loop.
- The stale token is cleared before the token request. `send` attaches the current token to
  any request on the same origin as the URL it was given, so without the clear the old
  registry token would have been sent to the auth server.
- New unit test `replaces_an_expired_token_and_retries_once`: a fake registry accepts only the
  newest token. The test expires `t1` between requests, then makes the registry refuse
  everything. It checks the token is replaced (`t2`), exactly one token fetch happens per
  request, and the token server never receives an `Authorization` header. Removing the clear
  line makes the test fail, which was checked.

**Why this step**
M2's only open item is seeing the live pull pass in CI, and that result isn't visible from
this session. Reading the fetch flow for what a *slow* pull would hit turned up this bug.
Docker Hub's anonymous tokens come with `"expires_in": 300`, and a large image on a slow
link takes longer than five minutes to download. Every later blob request would get a 401,
and the old code treated "already have a token" as "give up".

**Gotcha worth sharing**
"Fetch a token on the first 401" is the usual first version of a registry client, and it passes
every quick test because a test pull finishes in seconds. The token's lifetime is a
*time* limit, so the bug only shows up on big images or slow links. Fixing it has a catch of
its own: if your request helper attaches the current token to any request on the same origin
as its URL, a naive refresh sends the expired registry token to the auth server.
Clear it first.

**Not tested**
A real token expiring against Docker Hub. The fake registry models expiry as "this token is no
longer accepted", which is what the registry's 401 + `WWW-Authenticate` response looks like.

**Next step**
Check the CI result of the live pull. If it passes, mark M2 done and start M3 (cgroups v2).

## 2026-12-18 — M2: rootless layers can change read-only lower directories

**What changed**
- `unpack` applies a directory's mode at the end of its own layer, so a `0o555` directory is
  read-only for every layer after it. Without root, a later layer that added a file there,
  replaced one, or whited one out failed with `EACCES` (root bypasses the mode, so a root
  pull worked). Now `unlock` adds `u+rwx` to each existing directory on the path before the
  change, records the old mode, and puts it back after the layer. Deepest directories are
  restored first, and a directory the layer lists itself keeps the layer's mode.
- `remove_all` used `fs::remove_dir_all`, which can't empty a read-only subdirectory without
  root. It now walks the tree itself and makes each directory writable before emptying it.
  Whiting out a lower `0o555` tree works now too.
- New test `later_layers_change_read_only_lower_dirs` (add, replace, whiteout, whiteout of a
  read-only subtree, opaque dir, modes restored). It failed with `PermissionDenied` before
  the fix (run as uid 1000) and passes after. The test `TempDir` now cleans up with
  `remove_all`, so two tests no longer need their manual `chmod 755` before drop.

**Why this step**
M2's only open item is the live pull passing in CI, and that result isn't visible from this
session. Pulls are meant to work without root, so I went looking for places where a root pull
and a rootless pull behave differently. Directory modes are one: the unpacker already deferred
them *within* a layer, but nothing handled them *across* layers.

**Gotcha worth sharing**
Deferring `chmod` on directories until the end of the tar stream is the standard trick for
read-only dirs. It only covers one archive, though. Container images are a stack of archives
unpacked onto the same tree, so layer 1's deferred `0o555` is already in place when layer 2
starts. As root you never notice, because root ignores directory write bits. Rootless, the
first upper layer that touches `/proc`, `/sys` or any `dr-xr-xr-x` directory fails. Test
multi-layer unpacking as an ordinary user, not just one archive at a time.

**Not tested**
A real image whose upper layer writes into a read-only lower directory; the live alpine pull
has a single layer.

**Next step**
Check the CI result of the live pull. If it passes, mark M2 done and start M3 (cgroups v2).

## 2026-12-18 — M2: blocked on reading the CI result (no code change)

**What changed**
- No code. At `18efe79`, `cargo test --test live_registry -- --ignored` (the real `alpine:3.21`
  pull from Docker Hub, run as uid 1000) passed again locally in 8.8 s, so the three later
  network fixes (Happy Eyeballs, token refresh, rootless read-only dirs) leave the live path working.
- This session could not read CI: `gh run list` and an unauthenticated `curl` to the GitHub
  Actions API were both denied. Running the built binary for a multi-layer test pull
  (`python:3.13-alpine`) also needed an approval this session doesn't have.

**Why this step**
M2's only open item is "the live pull passes in CI". I reviewed every remaining `shortcut:` in
the source (arm `variant`, sha512 blobs, multi-challenge `WWW-Authenticate`, global PAX
headers, in-memory gzip). None blocks pulling a real linux/amd64 or arm64 image, and the
in-memory gzip is deliberate: the layer's `diff_id` is checked before any byte reaches the
filesystem. Streaming it would need a staging design, not a small step. Adding code just to
have a commit would be churn, so this records the evidence and stops.

**Gotcha worth sharing**
A milestone whose exit criterion is an external signal ("passes in CI") can't be closed by a
process that can't see that signal, however much code it writes. Write the exit criterion as
something the builder can observe, or give it read access to the signal.

**Next step**
A human checks the latest CI run on `main`. If the live pull step is green, mark M2 done in the
README and start M3 (cgroups v2). Also still open: a rootless pull of a multi-layer image such
as `python:3.13-alpine`.

## 2026-12-18 — M2: live multi-layer pull test (python on alpine)

**What changed**
- New opt-in live test `pulls_multi_layer_python_from_docker_hub` pulls
  `python:3.13-alpine3.21` (several layers on an alpine base) from Docker Hub without root.
  It checks the alpine base files, the `python3 -> python3.13` symlink an upper layer adds,
  the executable bit on the interpreter, and that the stdlib (`os.py`) is in place.
- The alpine test and the new one share a `pull_and_check` helper. It always cleans up the
  temp rootfs, even when the pull or a check fails, and runs `chmod -R u+rwx` first so
  read-only directories from the image can't block `remove_dir_all`.
- The CI step already runs every ignored live test; only its name changed.
- `cargo test --test live_registry -- --ignored`: both pulls passed locally as an ordinary
  user (no root), about 21 s in total. fmt, clippy `-D warnings` and the 72 unit tests pass.

**Why this step**
M2's exit check (the live pull passing in CI) still can't be read from this session: `gh` is
denied. The last entry listed one open item that could be checked here: a rootless pull of a
multi-layer image. That is the real-world case for the cross-layer work (read-only lower
directories, files replaced by later layers), which the single-layer alpine pull never
touched.

**Gotcha worth sharing**
`std::panic::catch_unwind(|| check(...))` stops compiling as soon as `check` becomes a generic
`impl FnOnce` argument. The compiler can't prove that an arbitrary closure is `UnwindSafe`, so
the bound fails. Wrapping the closure in `AssertUnwindSafe` is fine here because the checks
only read the filesystem; a panic partway through can't leave shared state half-updated.

**Next step**
A human checks the latest CI run on `main`. If the live pull step is green, mark M2 done and
start M3 (cgroups v2).

## 2026-12-18 — M2: make CI's clippy and fmt gates actually fail the build

**What changed**
- CI's clippy step now runs `cargo clippy --all-targets -- -D warnings`. Before, warnings
  were printed and the step still passed.
- CI's `cargo fmt --check` step lost its `continue-on-error: true`, so unformatted code now
  fails the job instead of being ignored.
- Before changing CI, I ran the same commands locally on this branch: `cargo fmt --check` is
  clean, clippy `-D warnings` finds nothing, and `cargo test` passes (72 tests, plus the 2
  ignored live tests). The stricter CI shouldn't turn `main` red.
- No Rust code changed. README now says which gates CI enforces.

**Why this step**
M2's only open item is a green CI run on `main`, and `gh` is still denied in this session, so
I can't read it. I can make sure that a green run, when someone does look, means what the
BUILDLOG claims. Every entry says "fmt, clippy `-D warnings` and tests pass", but CI enforced
only the tests, so a green badge proved less than it appeared to. The remaining `shortcut:`
notes (arm `variant`, sha512, multi-challenge auth, global PAX headers) still don't affect
amd64/arm64 pulls from the big registries, so I left them alone.

**Gotcha worth sharing**
`cargo clippy` exits 0 on warnings. Only `-D warnings` (or `[lints]` set to `deny`) turns a
warning into a failing exit code. And `continue-on-error: true` on a step reports the run as
green even when that step failed. Check your CI's exit codes, not just the badge.

**Next step**
A human checks the latest CI run on `main`, now with all gates enforced. If it's green, mark
M2 done in the README and start M3 (cgroups v2).

## 2026-12-18 — M2: stream decompressed layers to disk instead of memory

**What changed**
- `gzip::gunzip_to(&[u8], &mut impl Write)` decodes through a `Window` that keeps the last
  32 KiB of output (DEFLATE's maximum back-reference distance) and writes older bytes out in
  ~96 KiB chunks. CRC-32 is now updated incrementally as bytes leave the window. `gunzip`
  (into a `Vec`) is a three-line wrapper over it.
- `Registry::pull` no longer holds each decompressed tar in a `Vec`. It writes the tar to
  `<rootfs>.layer.tar` through a `Hashing` writer, checks the SHA-256 against the config's
  `diff_id`, and only then rewinds and unpacks from the file. A `Drop` guard removes the
  staging file on success and on every error path. The tests now assert it is gone.
- New test: a small fixed-Huffman encoder in the test module builds a ~300 KB member whose
  1 000 matches each copy from exactly 32 768 bytes back, so every copy reads bytes that are
  only still in memory because the window kept them. A second member that tries to reach
  back into the first is rejected.
- fmt, clippy `-D warnings` and 73 unit tests pass. The live Docker Hub pulls (`alpine:3.21`
  and multi-layer `python:3.13-alpine3.21`) passed again, without root, in 19.6 s.

**Why this step**
M2's exit check (a green CI run on `main`) still can't be read from this session. Of the
remaining `shortcut:` notes, the in-memory gzip was the only one that could make a real
`linux/amd64` pull fail: a 1 GB layer that unpacks to 3 GB needed ~4 GB of RAM. Earlier
entries kept it on purpose, because the `diff_id` must be checked before any byte reaches the
rootfs. Staging the tar in a file next to the rootfs keeps that guarantee and drops peak
memory to about one compressed layer. Staging goes beside the rootfs, not in `/tmp`, because
`/tmp` is often tmpfs, which would put the bytes back in RAM.

**Gotcha worth sharing**
A streaming DEFLATE decoder can't keep "bytes since the member started" as its only check
on back-references. After a flush, the buffer holds only the window, and at a gzip member
boundary it is empty while the previous member's bytes are already gone. The guard has to be
two separate facts: `distance <= bytes produced in this member` (the format rule) and
`distance <= 32 KiB <= bytes kept` (the memory rule). In the old all-in-memory decoder, one
subtraction (`out.len() - begin`) covered both, so the second rule was easy to miss.

**Next step**
A human checks the latest CI run on `main`. If it's green, mark M2 done and start M3
(cgroups v2). The compressed blob is still held in memory; streaming the download itself to
disk is the follow-up if compressed layers ever outgrow RAM.

## 2026-12-18 — M2: pick the right arm variant from an image index

**What changed**
- `IndexEntry` now keeps `platform.variant`, and `Manifest::select` takes the host's variant.
  On 32-bit `arm`, it picks the highest variant the host can run (a v7 CPU runs v5, v6 and
  v7), falls back to an entry with no variant, and never picks a newer variant or one it
  can't parse. On every other architecture the variant is ignored, so amd64 and arm64
  pulls choose the same manifest as before.
- `manifest::host_variant()` reads the build target's `v6`/`v7`/`v8` target features at
  compile time and returns `""` off arm. `Registry::resolve` passes it to `select`.
- New test `arm_picks_the_highest_variant_the_cpu_runs` covers v8/v7/v6 hosts, an unknown
  host variant (keeps the old first-match behaviour), unmarked fallback entries, a garbage
  variant, no compatible entry, and ties. fmt, clippy `-D warnings` and 74 tests pass. I
  have no arm hardware or cross target here, so the arm branch of `host_variant` is not
  exercised on a real arm build.

**Why this step**
M2's exit check (a green CI run on `main`) still can't be read from this session: `gh` is
denied again. Of the remaining `shortcut:` notes, this was the only one that could pull a
wrong image, not just reject an exotic one: the old code took the first `arm` entry, and a
v6 CPU (Raspberry Pi Zero/1) handed a v7 image fails on its first v7 instruction. Streaming
the compressed download to disk would need the HTTP `Transport` to return a body reader,
which is too big for one step.

**Gotcha worth sharing**
`Iterator::max_by_key` returns the *last* of several equal maxima, not the first. When
"first listed wins" is the tie-break you want (it matches what a registry's index order
means), reverse the iterator before `max_by_key`, or the last v6 entry beats the first one.

**Next step**
A human checks the latest CI run on `main`. If it's green, mark M2 done and start M3
(cgroups v2).

## 2026-12-18 — M2: find the Bearer challenge among several

**What changed**
- `BearerChallenge::parse` now walks a list of challenges (`Basic realm="a, b", Bearer
  realm=...`) and returns the `Bearer` one, instead of rejecting anything that doesn't start
  with `Bearer`. Params of a later challenge can't leak into the Bearer one.
- `Registry::get` joins every `WWW-Authenticate` header on a 401 before parsing, so a
  registry (or a proxy in front of it) that sends `Basic` and `Bearer` as separate headers
  works. Before, only the first header was read, and if that was `Basic` the pull failed.
- New tests: challenge lists in either order, quoted commas, a scheme with no params, a list
  with no Bearer, and a fake registry that sends two headers. fmt, clippy `-D warnings` and
  76 unit tests pass.

**Why this step**
M2's exit check (a green CI run on `main`) still can't be read from this session. Of the
remaining `shortcut:` notes, this was the one most likely to stop a real pull: self-hosted
registries behind nginx or an enterprise proxy commonly add a `Basic` challenge, and the old
parser failed on the first header it saw. sha512 blobs and global PAX headers don't occur in
the registries we target.

**Gotcha worth sharing**
In `WWW-Authenticate`, the comma separates two different things: auth-params inside one
challenge, and whole challenges. `Basic realm="x", Bearer realm="y"` and `Bearer realm="y",
service="z"` look alike to a comma split. What tells them apart is that every auth-param is
`name=value`, so a token *not* followed by `=` starts a new challenge. And per RFC 7230
§3.2.2, two `WWW-Authenticate` headers mean the same as one comma-joined header, so the client
can join them and run a single parser.

**Next step**
A human checks the latest CI run on `main`. If it's green, mark M2 done and start M3
(cgroups v2).

## 2026-12-18 — M2: cap response bodies before buffering them

**What changed**
- `http::read_response` (and so `http::get`) takes a `max_body`. A 2xx body over it is an
  error raised before the excess is read: a too-big `Content-Length` fails up front, a chunk
  that would cross the limit fails before it is read, and a read-to-EOF body is read to at
  most one byte past the limit. Bodies of every other status are capped at 64 KiB.
- The registry passes the limit through its `Transport`: a blob may not exceed its
  descriptor's `size`, and manifests, indexes and token responses are capped at 4 MiB.
  Before, `blob` compared the length only after the whole body was in memory, so a broken or
  hostile registry (or CDN) could stream until the process ran out of RAM.
- The test fake registry now encodes each reply as raw HTTP and parses it back with
  `read_response`, so the registry tests run the real body-limit code. New tests cover each
  framing at and one byte past the limit, a huge `Content-Length`, a chunk size near
  `u64::MAX`, oversized and small error bodies, a blob after a redirect, and a 4 MiB + 1
  manifest. fmt, clippy `-D warnings` and 78 tests pass. The live Docker Hub pulls
  (`alpine:3.21`, multi-layer `python:3.13-alpine3.21`) pass again without root.

**Why this step**
M2's exit check (a green CI run on `main`) still can't be read from this session (`gh` is
denied). Of the open gaps, this one was at a trust boundary: the descriptor size we already
trusted (it comes from a digest-verified manifest) wasn't used to bound the download it
describes. Streaming blobs to disk is still the bigger follow-up, and it can keep these limits.

**Gotcha worth sharing**
Apply the caller's limit only to 2xx bodies. Blob `GET`s usually answer `307` first, and Go's
`http.Redirect`, which the reference registry uses, writes an HTML body that holds the whole
signed CDN URL. That body can be hundreds of bytes, while the empty layer many images carry
is a 32-byte gzip blob. With one limit for every response, the redirect itself would fail
the pull. Also, check a chunk with `size > max - len`, not `len + size > max`. The chunk size
comes from the server, and `ffffffffffffffff` makes the addition wrap.

**Next step**
A human checks the latest CI run on `main`. If it's green, mark M2 done and start M3
(cgroups v2).

## 2026-12-18 — M2: check image names against the distribution grammar

**What changed**
- `validate_repository` now follows distribution/reference's `path-component` rule exactly:
  alphanumeric runs joined by `.`, `_`, `__` or any run of `-`. Before, any mix of `._-` in the
  middle was accepted, so `a..b`, `a-_b` and `a___b` parsed and only failed later at the registry.
- New `validate_registry`: the registry part must be dot-separated host labels
  (`[A-Za-z0-9]`, inner `-`) with an optional port of 1-65535. Before, anything that contained a
  `.` or `:` was taken as the host, so `a?b.io/app` or `ho st.io/app` went into the request URL.
  Bracketed IPv6 hosts are refused up front because `http::Url` can't parse them.
- Names longer than 255 bytes (`[registry/]repository`, as typed) are rejected, the spec's limit.
- Three new tests cover separators, hosts and ports, and the length limit at and one past 255.
  fmt, clippy `-D warnings` and 81 tests pass.

**Why this step**
M2's exit check (a green CI run on `main`) still can't be read from this session (`gh` is
denied). This was the last `shortcut:` at a user-input trust boundary: the registry string from
the command line became a URL host with no check of its own.

**Gotcha worth sharing**
`"+80".parse::<u16>()` is `Ok(80)`: Rust's integer `FromStr` accepts a leading `+`. A port
check that relies on `parse` alone lets `host:+80` through. Check that every byte is an ASCII
digit first. Also, `<[u8]>::split(is_alnum)` is a neat way to validate a separator grammar: it
returns exactly the runs *between* alphanumerics, so each slice must be empty or one allowed
separator.

**Next step**
A human checks the latest CI run on `main`. If it's green, mark M2 done and start M3
(cgroups v2).

## 2026-12-18 — M2: decode gzip from any reader, not an in-memory slice

**What changed**
- `gzip::gunzip_to` now takes `impl Read` instead of `&[u8]`, wrapped in a `BufReader`. The bit
  reader pulls bytes through `fill_buf`/`consume`; stored blocks are copied a buffer at a time.
- `gunzip` no longer copies its whole input into a `Vec` first.
- Header FNAME/FCOMMENT fields are skipped byte by byte instead of searched for in a slice, so
  a hostile multi-GB file name costs no memory.
- New test feeds a dynamic, a 20 KB stored and a fixed member through a reader that returns
  one byte per `read`, plus truncation and trailing-junk cases. fmt, clippy `-D warnings` and
  82 tests pass.

**Why this step**
M2's exit check (a green CI run on `main`) still can't be read from this session (`gh` is
denied). This was the last memory `shortcut:` on the layer path: decompressed output already
streamed to disk, but the compressed input had to be one slice. Now the decoder can sit
directly on a socket, which is what a streaming blob download needs.

**Gotcha worth sharing**
Moving a decoder from `&[u8]` to a reader changes how it knows it's done. With a slice,
"another gzip member follows?" was `pos == data.len()`. With a reader it's
`input.fill_buf()?.is_empty()`, and that only works because the bit reader never reads ahead:
it holds fewer than 8 bits between calls, so when the last block ends the stream sits exactly
on the trailer. A bit reader that prefetched 4 or 8 bytes for speed would swallow the CRC
before the trailer check ran.

**Next step**
A human checks the latest CI run on `main`. If it's green, mark M2 done and start M3
(cgroups v2). Otherwise: stream blob bodies from `http` through SHA-256 into `gunzip_to`,
so a pull no longer holds one compressed layer in memory.

## 2026-12-18 — M2: stream layer blobs to disk instead of memory

**What changed**
- `http::read_response_to` / `http::get_to` copy a 2xx body into any `&mut dyn Write` as it
  arrives, in all three framings (`Content-Length`, `chunked`, read-to-EOF), with the same
  size cap. Error and redirect bodies stay buffered in `Response::body`. `get`/`read_response`
  are now thin buffering wrappers.
- The registry `Transport` takes that sink. `Registry::blob_to` streams a blob through a
  hashing, counting writer and checks size and digest at the end; `blob` wraps it for the
  config.
- `pull` downloads each compressed layer to `<rootfs>.layer.blob`, verifies it, then gunzips
  from the file into `<rootfs>.layer.tar`. Both staging files are removed on success and failure.
- New tests: the streaming split in every framing, and a pull whose base layer is forged
  (same size, one flipped bit) failing on the digest with an empty rootfs and no staging files
  left. fmt, clippy `-D warnings` and 84 tests pass; the opt-in live Docker Hub pulls
  (`alpine:3.21`, `python:3.13-alpine3.21`) pass rootless in about 19 s.

**Why this step**
It was the next step the last entry named, and the last place a pull's memory use grew with
layer size. A multi-GB layer used to need multi-GB of RAM just for the compressed bytes.

**Gotcha worth sharing**
The obvious design is a single pipe: socket -> SHA-256 -> gunzip -> tar, with nothing on disk.
I didn't build it, because the digest is only known after the last byte arrives, and by then a
hand-written DEFLATE decoder would already have parsed every byte the registry (or a CDN in
front of it) chose to send. Staging the compressed blob costs one extra disk write per layer,
and in exchange the decompressor only ever sees bytes that match the manifest's digest. The
existing `diff_id` check works the same way one level down: the tar parser only sees output
whose hash already matched.

**Next step**
A human checks the latest CI run on `main`. If it's green, mark M2 done and start M3
(cgroups v2: create a cgroup and set `memory.max` for `run`).

## 2026-12-18 — M2: verify sha512 digests too

**What changed**
- `src/digest.rs`: a std-only streaming SHA-512 (`Sha512`) beside `Sha256`, checked against
  the FIPS 180-4 vectors (empty, `abc`, the 112-byte two-block message, one million `a`s) and
  against itself for every split point of a 256-byte input.
- New `Digest` enum: `Digest::for_digest("sha512:...")` validates the digest and returns a
  hasher for the algorithm it names. `verify`/`verify_hash` use it, so `sha512:` digests are
  checked instead of refused.
- `registry`'s streaming `Hashing` writer now takes the expected digest and hashes with its
  algorithm, so blobs, digest-pinned manifests and `diff_id`s can all be `sha512:`. A
  fake-registry test pulls a sha512-addressed blob and rejects a tampered one.

**Why this step**
Closing M2 waits on a human reading CI, which this run can't do. The OCI image spec registers
two digest algorithms, `sha256` and `sha512`, and the reference parser already accepted both.
So an image someone pushed with sha512 parsed fine and then failed at verification with "only
sha256 is supported". That was the last place `pull` refused something the spec allows.

**Gotcha worth sharing**
SHA-512 is SHA-256 with 64-bit words, but the length field is not just "twice as wide" in
the obvious place. The padding target moves from byte 56 of a 64-byte block to byte 112 of a
128-byte block, and the length is 128 bits, not 64. The test that catches a mistake here is
the 112-byte FIPS message. Its padding can't fit in the first block, so a wrong cutoff fails
only that vector while `abc` and the empty string still pass.

**Next step**
A human checks the latest CI run on `main`. If it's green, mark M2 done and start M3
(cgroups v2: create a cgroup and set `memory.max` for `run`).

## 2026-12-18 — M2: apply PAX global headers when unpacking layers

**What changed**
- `unpack` now parses PAX global (`g`) headers instead of skipping them. Their records
  (`mtime`, `uid`, `gid`, `path`, `linkpath`, `size`, `SCHILY.xattr.*`) are defaults for
  every later entry. An entry's own `x` records still win, and a later `g` replaces an earlier
  value for the same key.
- New `Pending::or(&global)` merges the two. Global xattrs are set first, so an entry's own
  value for the same name is written last and wins.
- All `g` payloads in a layer are capped at 1 MiB in total. Each `g` was already capped on
  its own, but the global set is cloned for every entry, so many small `g` headers could
  otherwise grow it without bound.
- New test `global_pax_records_apply_to_every_later_entry`: an entry before any `g` keeps its
  header mtime, files and dirs after it take the global mtime, `x` overrides `g` for its own
  entry only, a second `g` replaces the first, an unknown `comment` key is ignored, and two
  half-MiB globals are refused. fmt, clippy `-D warnings` and 84 unit tests pass.

**Why this step**
Closing M2 still waits on a human reading CI, which this run can't do (`gh` is denied). Of the
`shortcut:` notes left in the source, this was the only one where `pull` gave a wrong result
without an error: a layer whose writer put shared metadata in a global header unpacked with
the per-entry header values instead. The other notes (token68 auth, URL userinfo, IPv6
literals) fail with an error.

**Gotcha worth sharing**
The common `g` header in the wild is the `pax_global_header` that `git archive` writes. It
holds only `comment=<commit id>`, so a reader that skips `g` gets lucky. Readers differ here:
Go's `archive/tar` returns a global header as its own entry and doesn't merge it, while
POSIX, GNU tar and Python's `tarfile` apply it to every later member. Docker writes layers
with Go, so its own layers never depend on this. A layer built by other tools can. When I
went to cap the payload, I found the per-header 1 MiB limit wasn't enough. Globals pile up
and are copied for every entry, so the limit has to be on the total.

**Next step**
A human checks the latest CI run on `main`. If it's green, mark M2 done and start M3
(cgroups v2: create a cgroup and set `memory.max` for `run`).

## 2026-12-18 — M2: pull from bracketed IPv6 registry hosts

**What changed**
- `reference`: a registry may be a bracketed IPv6 literal with an optional port
  (`[::1]:5000/app`), as the distribution grammar allows. The inside of the brackets must parse
  as an `Ipv6Addr`, so zone ids (`%eth0`), names and stray characters are still refused.
- `http::Url` parses `http://[::1]:5000/...`. It stores the host without brackets, which is the
  form socket lookup and rustls `ServerName` want, and puts them back for the `Host` header and
  the new `Url::host_port()`.
- `registry`: the loopback check now goes through `Url`, so `[::1]` gets plain HTTP like
  `localhost` and `127.0.0.1`. Relative redirects rebuild their URL with `host_port()`.
- Tests: URL and reference grammar cases, a real `GET` over a `[::1]` socket (it skips if the
  host has no IPv6 loopback), and a fake-registry blob fetch through a relative redirect on
  `[::1]:5000`. fmt, clippy `-D warnings` and 87 unit tests pass.

**Why this step**
Closing M2 still waits on a human reading CI, which this run can't do. Of the `shortcut:` notes
left, this one blocked a real setup: a local `registry:2` reached over `::1`. The reference
parser refused the name before any request was made.

**Gotcha worth sharing**
IPv6 brackets belong to URL syntax, not to the address, and code that formats `host:port` by
hand drops them. The old loopback check did `host.split(':').next()`, which turns `[::1]:5000`
into `[`. That is not loopback, so a local registry would have been sent over HTTPS. The
relative-redirect path had the same mistake: `format!("{host}:{port}")` with host `::1` gives
`::1:5000`, which no URL parser reads back as host `::1`, port 5000. Keep the bare address in the
struct, and add the brackets in exactly one function whenever it goes back into text.

**Next step**
A human checks the latest CI run on `main`. If it's green, mark M2 done and start M3
(cgroups v2: create a cgroup and set `memory.max` for `run`).

## 2026-12-18 — M2: pull private images with `docker login` credentials

**What changed**
- New `auth::docker_config_auth(config_json, registry)`: finds the `auths.<host>.auth` entry
  that `docker login` writes to Docker's `config.json` and returns it. Keys are compared by
  host, as Docker does, so `https://index.docker.io/v1/` matches `docker.io`. Empty entries
  (logins kept in a credential helper) are skipped. A value that isn't plain base64 is an
  error, because it goes into a header verbatim.
- `Registry::with_credentials`: `fetch_token` sends `Authorization: Basic <auth>` to the
  token endpoint. It refuses when the realm is plain `http://` on a non-loopback host, so
  the password never crosses the network in clear. `send` now takes the `Authorization`
  value per call (still only sent to the first URL's origin), which also removed the old
  "clear the stale token before fetching a new one" workaround.
- `rcontainer pull` reads `$DOCKER_CONFIG/config.json` (default `~/.docker/config.json`). A
  missing file means an anonymous pull, as before.
- New tests: config parsing (Docker Hub's URL key, ports, helper-kept logins, a CR/LF
  injection attempt), and a fake registry whose token server only answers the right `Basic`
  login, a plain-http realm that must not get the password, and a loopback one that may.
  fmt, clippy `-D warnings` and 89 unit tests pass. No real private repository was pulled.

**Why this step**
Closing M2 still waits on a human reading CI (`gh` is denied here). The README's "not yet"
list named private-registry logins as the biggest gap left in `pull`: any private repository
on Docker Hub, ghcr.io or GitLab failed with a 401 from the token server. Reusing `docker
login`'s file means there's no new CLI flag or password prompt to design.

**Gotcha worth sharing**
The `auth` field in `~/.docker/config.json` is `base64("user:password")`, which is exactly
what HTTP Basic auth puts after `Basic `. So a client can forward it without a base64
decoder, but it still has to check the alphabet: a hand-edited value with `\r\n` in it would
otherwise become a header injection. The other trap is where the password goes. With Bearer
auth the registry names the token server (`realm=`), so a compromised or misconfigured
registry can point it at any URL. Docker sends the login to whatever realm it is given, so
a client should at least refuse when that realm is plain HTTP.

**Next step**
A human checks the latest CI run on `main`. If it's green, mark M2 done and start M3
(cgroups v2: create a cgroup and set `memory.max` for `run`). Open M2 follow-ups: registries
that only send a `Basic` challenge (`registry:2` with htpasswd), and Docker credential helpers.

## 2026-12-18 — M2: log in to registries that only speak HTTP `Basic`

**What changed**
- `auth::Challenge::parse` replaces `BearerChallenge::parse`. It returns `Challenge::Bearer`
  when any challenge in the list is Bearer, else `Challenge::Basic`; other schemes alone are an
  error. Scheme names must now be RFC 7230 tokens, so a broken quoted string can't leave
  `https://a/t"` behind to be read as a scheme.
- `Registry` keeps one `authorization` value (`Bearer <token>` or `Basic <creds>`) instead of a
  bare token. On a `Basic` 401 it sends `docker login`'s saved credentials to the registry
  itself, and keeps sending them up front on later requests. Without credentials it says to run
  `docker login` instead of failing with a bare `HTTP 401`.
- The "no plain HTTP to a non-loopback host" check moved into one `basic()` helper, which both
  the token-endpoint login and the new direct login use.
- New tests: Basic-only parsing (alone, mixed case, next to `Digest`), and a fake `registry:2`
  with htpasswd covering login, reusing it, no login, a wrong password retried once, and
  loopback over plain HTTP. fmt, clippy `-D warnings` and 91 unit tests pass. No real htpasswd
  registry was pulled from.

**Why this step**
M2 still closes only when a human sees CI green on `main`. The last entry left two `pull`
follow-ups. This is the one that blocks the most common self-hosted setup: the `registry:2`
image with `REGISTRY_AUTH=htpasswd` has no token server and only sends
`WWW-Authenticate: Basic`, so every pull from it died at the challenge parser.

**Gotcha worth sharing**
Widening a parser can turn bad input into accepted input. `Basic realm="unterminated, Bearer
realm="https://a/t"` used to fail only because no Bearer challenge was found. Once a lone
`Basic` became valid, the same bytes parsed fine: the quoted string closes early, and the
leftover `https://a/t"` gets read as a new scheme name. The existing "rejects malformed" test
caught it. The fix is to check what a scheme name may contain (an RFC 7230 `token`) instead of
relying on a later step to fail. When you add an accepted case, rerun the old reject list
before assuming it still means what it did.

**Next step**
A human checks the latest CI run on `main`. If it's green, mark M2 done and start M3
(cgroups v2: create a cgroup and set `memory.max` for `run`). Open M2 follow-up: Docker
credential helpers (`credsStore`/`credHelpers`).

## 2026-12-18 — M2: read logins from Docker credential helpers

**What changed**
- `auth::docker_credential_helper` finds the helper `config.json` names for a registry
  (`credHelpers.<host>` first, then `credsStore`). Names that could turn
  `docker-credential-<name>` into a path (`/`, leading `.`, spaces) are refused.
- `auth::credential_helper_get` runs `docker-credential-<name> get`, writes the server URL to
  its stdin (`https://index.docker.io/v1/` for Docker Hub, the host otherwise) and turns the
  `{"Username","Secret"}` reply into base64 `user:secret` with a small std-only RFC 4648
  encoder. The helpers' "credentials not found" reply means no login; a `<token>` username
  (an OAuth identity token) pulls anonymously for now.
- `pull` asks the helper first, then falls back to inline `auths` entries. A helper that isn't
  installed gets a warning and an anonymous pull, as before; any other helper failure stops
  the pull.
- New tests: helper selection and name checks, the RFC 4648 base64 vectors, and fake helper
  shell scripts in a temp dir (success, not found, identity token, failure, bad JSON, missing
  binary). fmt, clippy `-D warnings` and 94 unit tests pass. No real helper (`desktop`,
  `pass`, `secretservice`) was run.

**Why this step**
M2 still waits on a human seeing CI green on `main`, and the last entry left credential
helpers as the open `pull` follow-up. Docker Desktop and most Linux desktop setups write
`"credsStore"` on the first `docker login`, so the inline `auth` support only reached
people with no helper at all.

**Gotcha worth sharing**
A credential helper is a plain program you talk to over stdin and stdout, and its "not found"
answer isn't an exit code or a JSON field. Each helper prints the same sentence,
`credentials not found in native keychain`, and exits 1. Telling "no login saved" apart from
"keychain locked" means matching that string. Also, Docker Hub's login is stored under
`https://index.docker.io/v1/`, not `docker.io`, so asking for the host you pull from finds
nothing.

**Next step**
A human checks the latest CI run on `main`. If it's green, mark M2 done and start M3
(cgroups v2: create a cgroup and set `memory.max` for `run`). Smaller M2 leftover:
exchanging `identitytoken`s for registry tokens.

## 2026-12-18 — M2: trade OAuth identity tokens for pull tokens

**What changed**
- `auth::Login` is either `Basic(base64 user:password)` or `IdentityToken(refresh token)`.
  `docker_config_auth` returns `auths.<host>.identitytoken` when there is one (Docker writes a
  user-only `auth` beside it), and a credential helper's `<token>` username now yields an
  identity token instead of an anonymous pull.
- `Registry::fetch_token` trades an identity token for a pull token with the distribution
  spec's OAuth2 flow: `POST <realm>` with a form body (`grant_type=refresh_token`, `service`,
  `client_id`, `scope`, `refresh_token`) and reads `access_token` from the reply. The token
  never goes to the registry, never over plain http off loopback, and a redirected `POST` is
  an error instead of being followed.
- `http::write_request` and the `Transport` closure take an optional body (a body makes it a
  `POST` with `Content-Length`); `http::get_to` became `http::request_to`.
- New tests: the config and helper parsing, the encoded form, the full 401 -> `POST` ->
  `Bearer` exchange against a fake token server, and refusals for plain-http realms,
  redirects and `Basic`-only registries. fmt, clippy `-D warnings` and 98 unit tests pass.
  No real OAuth token server was tried.

**Why this step**
It was the M2 leftover the last entry named. Before this, anyone whose `docker login` stored
an identity token (inline or via a credential helper) had their private pulls silently made
anonymous, so they failed with a bare 401.

**Gotcha worth sharing**
The same token endpoint does two different things depending on the method. `GET /token?scope=...`
with `Authorization: Basic` is the old password flow. An identity token instead goes in a
form-encoded `POST` body, with `grant_type=refresh_token` and a required `client_id`, and the
answer comes back as `access_token`, not `token`. Docker also writes `"auth": base64("user:")`
next to the `identitytoken`, so a reader that only looks at `auth` sends an empty password.

**Next step**
A human checks the latest CI run on `main`. If it's green, mark M2 done and start M3
(cgroups v2: create a cgroup and set `memory.max` for `run`).

## 2026-12-19 — M2: restart downloads that break in transit

**What changed**
- `Registry::pull` now tries each manifest, config and layer download up to three times (1 s,
  then 4 s apart) when the connection drops or times out, or the server answers
  500/502/503/504. Everything else still fails at once: 4xx, refused connections, bad
  certificates, digest mismatches, and 429, because Docker Hub's pull limit lasts hours.
- Bodies cut short are now reported as `UnexpectedEof`, not `InvalidData`, when a chunked body
  ends mid-chunk or a blob without a `Content-Length` ends early. Otherwise they would count
  as corrupt data and never be retried.
- Fixed a race in `credential_helper_get`: a helper that answers and exits without reading
  its stdin could make our write fail with `EPIPE`, and its valid answer was thrown away. It
  showed up as a randomly failing unit test.
- New tests: a pull where every request fails once (503, a reset halfway through a layer, a
  silently truncated layer), which errors are retried and how often, truncated-body error
  kinds, and the `EPIPE` made certain by overfilling the pipe. fmt, clippy `-D warnings` and
  100 library unit tests pass. Not tried against a real flaky registry.

**Why this step**
M2 closes on a green CI run that pulls from Docker Hub. One dropped connection anywhere in that
pull failed the run, and so could the helper test's race. The CI result itself couldn't be read
from here.

**Gotcha worth sharing**
A verified digest doesn't mean the file on disk is right. The hash is computed as the bytes
stream past, and each attempt starts a new hash. Reuse one file handle across attempts and the
second download lands after the first one's partial bytes: the digest check passes, and the
file is garbage. I broke the code that way on purpose. SHA-256 was happy, and the failure only
surfaced later, as `deflate: distance reaches before start of data`. A retry has to reset the
output along with the request.

**Next step**
A human checks the latest CI run on `main`. If it's green, mark M2 done and start M3
(cgroups v2: create a cgroup and set `memory.max` for `run`).
