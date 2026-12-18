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
