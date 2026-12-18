//! SHA-256 (FIPS 180-4) and blob digest verification, std only.
//!
//! Registries address every blob by its digest, and a pull must check that the bytes it
//! downloaded hash to that digest before `gunzip`/`unpack` see them. `Sha256` implements
//! `io::Write`, so a blob can be hashed while it streams with `io::copy`.

use std::io;

use crate::reference::validate_digest;

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Incremental SHA-256 hasher.
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    block: [u8; 64],
    /// Bytes currently buffered in `block` (always < 64 between calls).
    filled: usize,
    /// Total message length in bytes.
    len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Sha256 {
            state: H0,
            block: [0; 64],
            filled: 0,
            len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.len = self.len.wrapping_add(data.len() as u64);
        while !data.is_empty() {
            let take = (64 - self.filled).min(data.len());
            self.block[self.filled..self.filled + take].copy_from_slice(&data[..take]);
            self.filled += take;
            data = &data[take..];
            if self.filled == 64 {
                compress(&mut self.state, &self.block);
                self.filled = 0;
            }
        }
    }

    pub fn finish(mut self) -> [u8; 32] {
        let bit_len = self.len.wrapping_mul(8);
        // Pad with 0x80, zeros, then the 64-bit big-endian bit length, to a 64-byte multiple.
        self.update(&[0x80]);
        while self.filled != 56 {
            self.update(&[0]);
        }
        self.update(&bit_len.to_be_bytes());
        debug_assert_eq!(self.filled, 0);

        let mut out = [0; 32];
        for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state) {
            *chunk = word.to_be_bytes();
        }
        out
    }

    /// The digest in OCI form: `sha256:<64 lowercase hex chars>`.
    pub fn finish_digest(self) -> String {
        let hex: String = self.finish().iter().map(|b| format!("{b:02x}")).collect();
        format!("sha256:{hex}")
    }
}

impl io::Write for Sha256 {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (slot, word) in w.iter_mut().zip(block.as_chunks::<4>().0) {
        *slot = u32::from_be_bytes(*word);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(v);
    }
}

/// `sha256:<hex>` of `data`.
pub fn sha256_digest(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finish_digest()
}

/// Check that `data` hashes to `expected` (e.g. a manifest descriptor's `digest`).
///
/// shortcut: sha512 digests parse elsewhere but are refused here; add SHA-512 if a registry
/// ever serves one (Docker Hub, GHCR and Quay all use sha256).
pub fn verify(expected: &str, data: &[u8]) -> Result<(), String> {
    let mut hash = Sha256::new();
    hash.update(data);
    verify_hash(expected, hash)
}

/// Like [`verify`], for data already fed through `hash` (e.g. while it streamed to disk).
pub fn verify_hash(expected: &str, hash: Sha256) -> Result<(), String> {
    validate_digest(expected)?;
    if !expected.starts_with("sha256:") {
        return Err(format!(
            "cannot verify {expected:?}: only sha256 is supported"
        ));
    }
    let actual = hash.finish_digest();
    if actual == expected {
        Ok(())
    } else {
        Err(format!(
            "digest mismatch: expected {expected}, got {actual}"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn fips_180_vectors() {
        assert_eq!(
            sha256_digest(b""),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_digest(b"abc"),
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // 56 bytes: the length no longer fits in the first block, so padding needs a second.
        assert_eq!(
            sha256_digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "sha256:248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            sha256_digest(&vec![b'a'; 1_000_000]),
            "sha256:cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn streaming_matches_one_shot_for_every_split() {
        let data: Vec<u8> = (0..200u8).collect();
        let whole = sha256_digest(&data);
        for split in 0..data.len() {
            let mut h = Sha256::new();
            h.write_all(&data[..split]).unwrap();
            h.write_all(&data[split..]).unwrap();
            assert_eq!(h.finish_digest(), whole, "split at {split}");
        }
    }

    #[test]
    fn matches_system_sha256sum_on_fixture() {
        // Expected value from `sha256sum testdata/fixture-0.1.0.tar.gz`.
        let fixture: &[u8] = include_bytes!("../testdata/fixture-0.1.0.tar.gz");
        let mut h = Sha256::new();
        std::io::copy(&mut &fixture[..], &mut h).unwrap();
        let digest = h.finish_digest();
        assert_eq!(
            digest,
            "sha256:f28a9e4634c460e938531801eab6fea5bb5c98d956a08f04dbcaac3ccc8af317"
        );
        assert_eq!(verify(&digest, fixture), Ok(()));
    }

    #[test]
    fn verify_rejects_mismatch_bad_and_unsupported_digests() {
        let abc = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(verify(abc, b"abc"), Ok(()));
        assert!(verify(abc, b"abd").unwrap_err().contains("mismatch"));
        assert!(verify("sha256:ABC", b"abc").is_err());
        assert!(verify("md5:900150983cd24fb0d6963f7d28e17f72", b"abc").is_err());
        let sha512 = format!("sha512:{}", "0".repeat(128));
        assert!(verify(&sha512, b"abc").unwrap_err().contains("only sha256"));
    }
}
