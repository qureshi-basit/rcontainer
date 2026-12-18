//! gzip (RFC 1952) and DEFLATE (RFC 1951) decoding with std only, so `.tar.gz` image layers
//! can be fed to [`crate::unpack::unpack`] without a compression crate.
//!
//! The Huffman decoder follows the canonical-code approach of zlib's `puff.c`: codes are
//! decoded one bit at a time from per-length counts, which is short and easy to check.

use std::io::{self, Read, Write};

/// Decompresses a gzip stream into memory; see [`gunzip_to`].
pub fn gunzip(mut input: impl Read) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    input.read_to_end(&mut data)?;
    let mut out = Vec::new();
    gunzip_to(&data, &mut out)?;
    Ok(out)
}

/// Decompresses a gzip stream (one or more concatenated members) into `out`, verifying each
/// member's CRC-32 and length. Returns the number of bytes written.
///
/// Only the last 32 KiB of output (DEFLATE's maximum back-reference distance) is kept in
/// memory, so a multi-GB layer can be decoded straight to disk. On error, `out` may already
/// hold a prefix of the data: callers must not trust it until this returns `Ok`.
///
/// shortcut: the compressed input is a slice, held in memory by the caller; read it through
/// a buffered `Read` if compressed layers outgrow RAM too.
pub fn gunzip_to(data: &[u8], out: &mut impl Write) -> io::Result<u64> {
    let mut window = Window {
        out,
        buf: Vec::with_capacity(FLUSH_AT + 258),
        crc: !0,
        len: 0,
    };
    let mut total = 0;
    let mut pos = 0;
    loop {
        pos = member(data, pos, &mut window)?;
        total += window.len;
        if pos == data.len() {
            return Ok(total);
        }
    }
}

/// DEFLATE's largest back-reference distance (RFC 1951 3.2.5).
const WINDOW: usize = 32 * 1024;
/// Output is written out once this much is buffered, keeping the last `WINDOW` bytes.
const FLUSH_AT: usize = 4 * WINDOW;

/// The decoder's output: a buffer holding at least the last `WINDOW` bytes of the current
/// member (all of it until the first flush), with older bytes already written to `out`.
/// `crc` (pre-inverted) and `len` cover the bytes of the current member written to `out`
/// and counted so far respectively.
struct Window<'a, W> {
    out: &'a mut W,
    buf: Vec<u8>,
    crc: u32,
    len: u64,
}

impl<W: Write> Window<'_, W> {
    fn push(&mut self, byte: u8) -> io::Result<()> {
        self.buf.push(byte);
        self.len += 1;
        self.maybe_flush()
    }

    fn extend(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.buf.extend_from_slice(bytes);
        self.len += bytes.len() as u64;
        self.maybe_flush()
    }

    /// Appends `len` bytes copied from `distance` bytes back. Byte by byte on purpose: a
    /// reference may overlap the bytes it is producing (distance 1, length 100 repeats one
    /// byte 100 times).
    fn copy(&mut self, distance: usize, len: usize) -> io::Result<()> {
        // `len` counts this member only, so a reference can't reach into the previous one.
        // `distance <= WINDOW` (from the code tables) keeps `from` inside `buf` after a flush.
        if distance as u64 > self.len {
            return Err(invalid("deflate: distance reaches before start of data"));
        }
        let from = self.buf.len() - distance;
        for k in from..from + len {
            self.buf.push(self.buf[k]);
        }
        self.len += len as u64;
        self.maybe_flush()
    }

    fn maybe_flush(&mut self) -> io::Result<()> {
        if self.buf.len() >= FLUSH_AT {
            self.write_out(self.buf.len() - WINDOW)?;
        }
        Ok(())
    }

    /// Writes the oldest `n` buffered bytes to `out` and drops them from the buffer.
    fn write_out(&mut self, n: usize) -> io::Result<()> {
        self.crc = crc32_update(self.crc, &self.buf[..n]);
        self.out.write_all(&self.buf[..n])?;
        self.buf.drain(..n);
        Ok(())
    }

    /// Ends a member: writes out everything buffered and returns its CRC-32 and length
    /// (modulo 2^32, as gzip's ISIZE stores it), resetting both for the next member.
    fn finish_member(&mut self) -> io::Result<(u32, u32)> {
        self.write_out(self.buf.len())?;
        let crc = !std::mem::replace(&mut self.crc, !0);
        // ISIZE is the length modulo 2^32, so the truncating cast is the intended comparison.
        let len = self.len as u32;
        Ok((crc, len))
    }
}

/// Decodes the gzip member at `data[start..]` into `out`, returning where the next one starts.
fn member<W: Write>(data: &[u8], start: usize, out: &mut Window<W>) -> io::Result<usize> {
    out.len = 0;
    let mut bits = Bits {
        data,
        pos: header(data, start)?,
        buf: 0,
        n: 0,
    };
    loop {
        let last = bits.need(1)? == 1;
        match bits.need(2)? {
            0 => stored(&mut bits, out)?,
            1 => {
                let (lit, dist) = fixed_codes()?;
                codes(&mut bits, out, &lit, &dist)?;
            }
            2 => {
                let (lit, dist) = dynamic_codes(&mut bits)?;
                codes(&mut bits, out, &lit, &dist)?;
            }
            _ => return Err(invalid("deflate: invalid block type")),
        }
        if last {
            break;
        }
    }
    // The unused bits of the last byte are padding; the trailer starts at the next byte.
    let pos = bits.pos;
    let trailer = data.get(pos..pos + 8).ok_or_else(truncated)?;
    let crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    let size = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
    let (actual_crc, actual_size) = out.finish_member()?;
    if actual_crc != crc {
        return Err(invalid("gzip: CRC-32 mismatch"));
    }
    if actual_size != size {
        return Err(invalid("gzip: length mismatch"));
    }
    Ok(pos + 8)
}

/// Skips a gzip member header, returning the offset of the DEFLATE data.
fn header(data: &[u8], start: usize) -> io::Result<usize> {
    const FHCRC: u8 = 2;
    const FEXTRA: u8 = 4;
    const FNAME: u8 = 8;
    const FCOMMENT: u8 = 16;
    let fixed = data.get(start..start + 10).ok_or_else(truncated)?;
    if fixed[..3] != [0x1f, 0x8b, 8] {
        return Err(invalid("gzip: bad magic or compression method"));
    }
    let flags = fixed[3];
    if flags & 0xe0 != 0 {
        return Err(invalid("gzip: reserved header flags set"));
    }
    let mut pos = start + 10;
    if flags & FEXTRA != 0 {
        let len = data.get(pos..pos + 2).ok_or_else(truncated)?;
        pos += 2 + usize::from(u16::from_le_bytes([len[0], len[1]]));
    }
    for flag in [FNAME, FCOMMENT] {
        if flags & flag != 0 {
            let rest = data.get(pos..).ok_or_else(truncated)?;
            pos += rest.iter().position(|&b| b == 0).ok_or_else(truncated)? + 1;
        }
    }
    if flags & FHCRC != 0 {
        pos += 2; // header CRC: the CRC-32 of the data already protects what we use
    }
    Ok(pos)
}

/// LSB-first bit reader over a byte slice. Between calls fewer than 8 bits are buffered,
/// so `pos` is always the next whole byte after the bits consumed so far.
struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u32,
    n: u32,
}

impl Bits<'_> {
    fn need(&mut self, count: u32) -> io::Result<u32> {
        while self.n < count {
            let byte = *self.data.get(self.pos).ok_or_else(truncated)?;
            self.pos += 1;
            self.buf |= u32::from(byte) << self.n;
            self.n += 8;
        }
        let value = self.buf & ((1 << count) - 1);
        self.buf >>= count;
        self.n -= count;
        Ok(value)
    }
}

/// Copies a stored (uncompressed) block, which starts at the next byte boundary.
fn stored<W: Write>(bits: &mut Bits, out: &mut Window<W>) -> io::Result<()> {
    bits.buf = 0;
    bits.n = 0;
    let p = bits.pos;
    let h = bits.data.get(p..p + 4).ok_or_else(truncated)?;
    let len = u16::from_le_bytes([h[0], h[1]]);
    if len != !u16::from_le_bytes([h[2], h[3]]) {
        return Err(invalid("deflate: stored block length check failed"));
    }
    let end = p + 4 + usize::from(len);
    out.extend(bits.data.get(p + 4..end).ok_or_else(truncated)?)?;
    bits.pos = end;
    Ok(())
}

/// A canonical Huffman code: how many codes have each bit length, and the symbols ordered
/// by (length, value).
struct Huffman {
    counts: [usize; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> io::Result<Self> {
        let mut counts = [0; 16];
        for &len in lengths {
            counts[usize::from(len)] += 1;
        }
        // Each extra bit doubles the codes available; going negative means over-subscribed.
        // Incomplete codes are allowed (a lone distance code is legal); decode() rejects
        // the unused bit patterns.
        let mut left = 1isize;
        for &count in &counts[1..] {
            left = 2 * left - count as isize;
            if left < 0 {
                return Err(invalid("deflate: over-subscribed Huffman code"));
            }
        }
        let mut offsets = [0; 16];
        for len in 1..15 {
            offsets[len + 1] = offsets[len] + counts[len];
        }
        let mut symbols = vec![0; offsets[15] + counts[15]];
        for (symbol, &len) in lengths.iter().enumerate() {
            if len != 0 {
                symbols[offsets[usize::from(len)]] = symbol as u16;
                offsets[usize::from(len)] += 1;
            }
        }
        Ok(Huffman { counts, symbols })
    }

    fn decode(&self, bits: &mut Bits) -> io::Result<u16> {
        // `first` is the first code of the current length and `index` its position in
        // `symbols`; Huffman codes are packed MSB-first, so we grow `code` a bit at a time.
        let (mut code, mut first, mut index) = (0, 0, 0);
        for &count in &self.counts[1..] {
            code |= bits.need(1)? as usize;
            if code < first + count {
                return Ok(self.symbols[index + code - first]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(invalid("deflate: invalid Huffman code"))
    }
}

/// The literal/length and distance codes for a fixed-Huffman block (RFC 1951 3.2.6).
fn fixed_codes() -> io::Result<(Huffman, Huffman)> {
    let mut lengths = [8; 288];
    lengths[144..256].fill(9);
    lengths[256..280].fill(7);
    Ok((Huffman::new(&lengths)?, Huffman::new(&[5; 30])?))
}

/// Reads the code-length-encoded Huffman tables at the start of a dynamic block (3.2.7).
fn dynamic_codes(bits: &mut Bits) -> io::Result<(Huffman, Huffman)> {
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let nlen = bits.need(5)? as usize + 257;
    let ndist = bits.need(5)? as usize + 1;
    let ncode = bits.need(4)? as usize + 4;
    if nlen > 286 || ndist > 30 {
        return Err(invalid("deflate: too many length or distance codes"));
    }
    let mut code_lengths = [0; 19];
    for &i in &ORDER[..ncode] {
        code_lengths[i] = bits.need(3)? as u8;
    }
    let lencode = Huffman::new(&code_lengths)?;

    let mut lengths = Vec::with_capacity(nlen + ndist);
    while lengths.len() < nlen + ndist {
        let (value, repeat) = match lencode.decode(bits)? {
            sym @ 0..=15 => (sym as u8, 1),
            16 => {
                let prev = lengths.last().copied();
                let prev = prev.ok_or_else(|| invalid("deflate: repeat with no length"))?;
                (prev, 3 + bits.need(2)?)
            }
            17 => (0, 3 + bits.need(3)?),
            _ => (0, 11 + bits.need(7)?),
        };
        let new_len = lengths.len() + repeat as usize;
        if new_len > nlen + ndist {
            return Err(invalid("deflate: code lengths overrun the table"));
        }
        lengths.resize(new_len, value);
    }
    if lengths[256] == 0 {
        return Err(invalid("deflate: no end-of-block code"));
    }
    Ok((
        Huffman::new(&lengths[..nlen])?,
        Huffman::new(&lengths[nlen..])?,
    ))
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// Decodes literals and (length, distance) back-references until end-of-block.
fn codes<W: Write>(
    bits: &mut Bits,
    out: &mut Window<W>,
    lit: &Huffman,
    dist: &Huffman,
) -> io::Result<()> {
    loop {
        let sym = usize::from(lit.decode(bits)?);
        if sym < 256 {
            out.push(sym as u8)?;
            continue;
        }
        if sym == 256 {
            return Ok(());
        }
        let i = sym - 257;
        if i >= LEN_BASE.len() {
            return Err(invalid("deflate: invalid length symbol"));
        }
        let len = usize::from(LEN_BASE[i]) + bits.need(LEN_EXTRA[i])? as usize;
        let d = usize::from(dist.decode(bits)?);
        if d >= DIST_BASE.len() {
            return Err(invalid("deflate: invalid distance symbol"));
        }
        let distance = usize::from(DIST_BASE[d]) + bits.need(DIST_EXTRA[d])? as usize;
        out.copy(distance, len)?;
    }
}

/// CRC-32 (IEEE 802.3, reflected polynomial 0xEDB88320) as used by gzip.
#[cfg(test)]
fn crc32(data: &[u8]) -> u32 {
    !crc32_update(!0, data)
}

/// Feeds `data` into a running CRC-32 kept in its pre-inverted form: start from `!0` and
/// invert the final value.
fn crc32_update(crc: u32, data: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut table = [0; 256];
        let mut i = 0;
        while i < 256 {
            let mut c = i as u32;
            let mut k = 0;
            while k < 8 {
                c = if c & 1 != 0 {
                    0xedb8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
                k += 1;
            }
            table[i] = c;
            i += 1;
        }
        table
    };
    data.iter().fold(crc, |c, &b| {
        TABLE[((c ^ u32::from(b)) & 0xff) as usize] ^ (c >> 8)
    })
}

fn truncated() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "gzip: truncated stream")
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `gzip` of "hello" (fixed-Huffman block, as zlib emits it); the first code was checked
    /// by hand: bits 10011000 = 0x30 + 'h'.
    const HELLO: [u8; 25] = [
        0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, // header, no flags
        0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00, // deflate data
        0x86, 0xa6, 0x10, 0x36, 5, 0, 0, 0, // CRC-32, ISIZE
    ];

    /// Packed by `cargo package` (flate2), an encoder independent of this one.
    const FIXTURE: &[u8] = include_bytes!("../testdata/fixture-0.1.0.tar.gz");

    /// A gzip member made of stored blocks, one per chunk.
    fn stored_member(chunks: &[&[u8]]) -> Vec<u8> {
        let mut gz = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
        for (i, chunk) in chunks.iter().enumerate() {
            let len = chunk.len() as u16;
            gz.push(u8::from(i == chunks.len() - 1)); // BFINAL, BTYPE=00
            gz.extend(len.to_le_bytes());
            gz.extend((!len).to_le_bytes());
            gz.extend_from_slice(chunk);
        }
        let all = chunks.concat();
        gz.extend(crc32(&all).to_le_bytes());
        gz.extend((all.len() as u32).to_le_bytes());
        gz
    }

    /// A minimal fixed-Huffman DEFLATE encoder, so tests can place back-references exactly.
    #[derive(Default)]
    struct Encoder {
        out: Vec<u8>,
        buf: u64,
        n: u32,
    }

    enum Op {
        Literal(u8),
        Match { len: usize, distance: usize },
    }

    impl Encoder {
        /// Writes `count` bits of `value`, least significant first (DEFLATE's bit order).
        fn bits(&mut self, value: u32, count: u32) {
            self.buf |= u64::from(value) << self.n;
            self.n += count;
            while self.n >= 8 {
                self.out.push(self.buf as u8);
                self.buf >>= 8;
                self.n -= 8;
            }
        }

        /// Writes a Huffman code, which DEFLATE packs most significant bit first.
        fn code(&mut self, code: u32, len: u32) {
            self.bits(code.reverse_bits() >> (32 - len), len);
        }

        fn symbol(&mut self, sym: u16) {
            let sym = u32::from(sym);
            match sym {
                0..=143 => self.code(0x30 + sym, 8),
                144..=255 => self.code(0x190 + sym - 144, 9),
                256..=279 => self.code(sym - 256, 7),
                _ => self.code(0xc0 + sym - 280, 8),
            }
        }

        /// One gzip member holding a single fixed-Huffman block, and the data it decodes to.
        fn member(ops: &[Op]) -> (Vec<u8>, Vec<u8>) {
            let mut e = Encoder::default();
            let mut data = Vec::new();
            e.bits(1, 1); // BFINAL
            e.bits(1, 2); // BTYPE = fixed Huffman
            for op in ops {
                match *op {
                    Op::Literal(b) => {
                        e.symbol(u16::from(b));
                        data.push(b);
                    }
                    Op::Match { len, distance } => {
                        let i = LEN_BASE
                            .iter()
                            .rposition(|&b| usize::from(b) <= len)
                            .unwrap();
                        e.symbol(257 + i as u16);
                        e.bits((len - usize::from(LEN_BASE[i])) as u32, LEN_EXTRA[i]);
                        let d = DIST_BASE
                            .iter()
                            .rposition(|&b| usize::from(b) <= distance)
                            .unwrap();
                        e.code(d as u32, 5);
                        e.bits((distance - usize::from(DIST_BASE[d])) as u32, DIST_EXTRA[d]);
                        for _ in 0..len {
                            // A deliberately bad distance still encodes (as zeros here).
                            let at = data.len().checked_sub(distance);
                            data.push(at.map_or(0, |k| data[k]));
                        }
                    }
                }
            }
            e.symbol(256);
            e.bits(0, 7); // pad to a byte boundary
            let mut gz = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
            gz.extend(&e.out);
            gz.extend(crc32(&data).to_le_bytes());
            gz.extend((data.len() as u32).to_le_bytes());
            (gz, data)
        }
    }

    #[test]
    fn streams_back_references_across_flushes() {
        // 40 000 pseudo-random literals, then copies from the full 32 KiB back: ~300 KB of
        // output, so the window is flushed several times mid-member and every copy reads
        // bytes that are only still in memory because the window kept them.
        let mut seed = 1u32;
        let mut ops: Vec<Op> = (0..40_000)
            .map(|_| {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                Op::Literal((seed >> 16) as u8)
            })
            .collect();
        for _ in 0..1_000 {
            ops.push(Op::Match {
                len: 258,
                distance: WINDOW,
            });
        }
        ops.push(Op::Match {
            len: 3,
            distance: 1,
        });
        let (gz, data) = Encoder::member(&ops);
        assert!(data.len() > 2 * FLUSH_AT);

        let mut out = Vec::new();
        assert_eq!(gunzip_to(&gz, &mut out).unwrap(), data.len() as u64);
        assert!(out == data, "streamed output differs");

        // A second member is checked on its own: its CRC and length restart, and it may
        // not reach back into the first member's output.
        let (hello, _) = Encoder::member(&[Op::Literal(b'h'), Op::Literal(b'i')]);
        let two = [gz.clone(), hello].concat();
        assert_eq!(gunzip(two.as_slice()).unwrap().len(), data.len() + 2);
        let (reach_back, _) = Encoder::member(&[Op::Match {
            len: 3,
            distance: 1,
        }]);
        let err = gunzip([gz, reach_back].concat().as_slice()).unwrap_err();
        assert!(err.to_string().contains("distance"), "{err}");
    }

    #[test]
    fn crc32_matches_the_standard_check_value() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn decodes_fixed_huffman_and_concatenated_members() {
        assert_eq!(gunzip(&HELLO[..]).unwrap(), b"hello");
        assert_eq!(gunzip(&[HELLO, HELLO].concat()[..]).unwrap(), b"hellohello");
        // The smallest valid stream: one empty fixed block (just the end-of-block code).
        let empty = [
            0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        assert_eq!(gunzip(&empty[..]).unwrap(), b"");
    }

    #[test]
    fn decodes_stored_blocks() {
        let big = vec![7u8; 65_535];
        let gz = stored_member(&[b"abc", b"", &big]);
        let out = gunzip(gz.as_slice()).unwrap();
        assert_eq!(&out[..3], b"abc");
        assert_eq!(out.len(), 3 + big.len());
    }

    #[test]
    fn decodes_dynamic_huffman_from_an_independent_encoder() {
        // FNAME is set, so the first block header follows the NUL-terminated file name.
        assert_eq!(FIXTURE[3], 8);
        let name_end = FIXTURE[10..].iter().position(|&b| b == 0).unwrap();
        assert_eq!(
            (FIXTURE[10 + name_end + 1] >> 1) & 3,
            2,
            "expected a dynamic block"
        );

        let tar = gunzip(FIXTURE).unwrap();
        assert_eq!(tar.len() % 512, 0);
        let text = b"Pack my box with five dozen liquor jugs.";
        assert!(tar.windows(text.len()).any(|w| w == text));
    }

    #[test]
    fn rejects_corrupt_streams() {
        let err = |data: &[u8]| gunzip(data).unwrap_err().to_string();

        assert!(err(b"PK\x03\x04 not gzip").contains("magic"));
        assert!(err(&HELLO[..HELLO.len() - 3]).contains("truncated"));
        assert!(err(&FIXTURE[..FIXTURE.len() / 2]).contains("truncated"));

        let mut bad_crc = HELLO;
        bad_crc[17] ^= 1;
        assert!(err(&bad_crc).contains("CRC"));

        let mut reserved = HELLO;
        reserved[3] = 0x20;
        assert!(err(&reserved).contains("reserved"));

        let mut bad_len = stored_member(&[b"abc"]);
        bad_len[13] ^= 1; // NLEN no longer matches LEN
        assert!(err(&bad_len).contains("length check"));

        // A fixed block whose first code is a length-3, distance-1 copy with nothing to copy.
        let mut far = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 0x03, 0x02];
        far.extend([0; 8]);
        assert!(err(&far).contains("distance"));
    }
}
