//! BLAKE3, as specified by the C2SP document "The BLAKE3 Hashing Framework" (pinned commit 09f3e51): the unkeyed hash,
//! the keyed hash, key derivation, and the extendable output of all three. No RFC defines it (the RFC corpus holds only
//! two non-normative mentions).
//!
//! # Parameters accepted
//!
//! * `hash`: any input; 32 octets of output by default, any number of octets up to `2^64 - 1` through [`Blake3Reader`].
//! * `keyed_hash`: a 32-octet key.
//! * `derive_key`: a context string and key material, each of any length (the context string "should be hardcoded,
//!   globally unique, and application-specific", section 1.1; the module does not check it).
//!
//! The input is a stream of octets given in any number of [`Blake3::update`] calls. Shorter outputs are prefixes of
//! longer ones (section 5.4), and [`Blake3Reader`] can seek.
//!
//! # Side channels
//!
//! The compression function is additions, rotations and XORs of 32-bit words: no table and no branch depends on a
//! word. The tree shape depends on the input length alone (public). The key, the chaining values, the block of the
//! chunk in progress and the output-block state are held in wiping guards. A keyed hash is a MAC: compare tags with
//! [`crate::ct::eq`].

#![allow(
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::doc_markdown,
    reason = "names follow the specification; the narrowing casts take a low half or a length that is below the type on purpose"
)]

use crate::ct;

/// The key of the keyed mode, in octets.
pub const KEY_LEN: usize = 32;
/// The default output length, in octets.
pub const OUT_LEN: usize = 32;
const BLOCK_LEN: usize = 64;
const CHUNK_LEN: usize = 1024;
/// The deepest stack the tree can need: `2^64` octets are `2^54` chunks.
const MAX_DEPTH: usize = 54;

const CHUNK_START: u32 = 1;
const CHUNK_END: u32 = 2;
const PARENT: u32 = 4;
const ROOT: u32 = 8;
const KEYED_HASH: u32 = 0x10;
const DERIVE_KEY_CONTEXT: u32 = 0x20;
const DERIVE_KEY_MATERIAL: u32 = 0x40;

/// `IV[0..7]` (section 2.2): the SHA-256 initial value.
const IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// The message word permutation (section 2.3).
const PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

/// `G` of section 3.2.
#[inline]
fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(12);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(7);
}

/// `BLAKE3_COMPRESS(h, m, t, len, flags)` of section 3.3: the 16-word output (the first 8 words are the chaining
/// value of a chunk or a parent below the root).
fn compress(h: &[u32; 8], m: &[u32; 16], t: u64, len: u32, flags: u32) -> ct::Secret<[u32; 16]> {
    let mut v = ct::Secret::new([
        h[0],
        h[1],
        h[2],
        h[3],
        h[4],
        h[5],
        h[6],
        h[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        t as u32,
        (t >> 32) as u32,
        len,
        flags,
    ]);
    let mut m = ct::Secret::new(*m);
    for _ in 0..7 {
        g(&mut v, 0, 4, 8, 12, m[0], m[1]);
        g(&mut v, 1, 5, 9, 13, m[2], m[3]);
        g(&mut v, 2, 6, 10, 14, m[4], m[5]);
        g(&mut v, 3, 7, 11, 15, m[6], m[7]);
        g(&mut v, 0, 5, 10, 15, m[8], m[9]);
        g(&mut v, 1, 6, 11, 12, m[10], m[11]);
        g(&mut v, 2, 7, 8, 13, m[12], m[13]);
        g(&mut v, 3, 4, 9, 14, m[14], m[15]);
        let old = *m;
        for (i, p) in PERMUTATION.iter().enumerate() {
            m[i] = old[*p];
        }
    }
    for i in 0..8 {
        v[i] ^= v[i + 8];
        v[i + 8] ^= h[i];
    }
    v
}

fn words_of_block(block: &[u8; BLOCK_LEN]) -> ct::Secret<[u32; 16]> {
    let mut w = ct::Secret::new([0u32; 16]);
    for (i, c) in block.chunks_exact(4).enumerate() {
        w[i] = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
    }
    w
}

/// The first eight words of a compression output.
fn head(v: &[u32; 16]) -> [u32; 8] {
    let mut o = [0u32; 8];
    o.copy_from_slice(&v[..8]);
    o
}

/// The inputs of a compression that may be the root: kept so the output can be produced with `ROOT` and any counter.
struct Output {
    input_cv: ct::Secret<[u32; 8]>,
    block_words: ct::Secret<[u32; 16]>,
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl Output {
    fn chaining_value(&self) -> ct::Secret<[u32; 8]> {
        let v = compress(
            &self.input_cv,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        );
        ct::Secret::new(head(&v))
    }

    /// Root output block number `block` (64 octets), section 4.4.
    fn root_block(&self, block: u64) -> ct::Secret<[u8; 64]> {
        let v = compress(
            &self.input_cv,
            &self.block_words,
            block,
            self.block_len,
            self.flags | ROOT,
        );
        let mut out = ct::Secret::new([0u8; 64]);
        for (i, w) in v.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    }
}

/// The chunk in progress (section 4.2).
struct ChunkState {
    cv: ct::Secret<[u32; 8]>,
    counter: u64,
    block: ct::Secret<[u8; BLOCK_LEN]>,
    block_len: usize,
    blocks_compressed: usize,
    flags: u32,
}

impl ChunkState {
    fn new(key: &[u32; 8], counter: u64, flags: u32) -> Self {
        Self {
            cv: ct::Secret::new(*key),
            counter,
            block: ct::Secret::new([0u8; BLOCK_LEN]),
            block_len: 0,
            blocks_compressed: 0,
            flags,
        }
    }

    fn len(&self) -> usize {
        BLOCK_LEN * self.blocks_compressed + self.block_len
    }

    fn start_flag(&self) -> u32 {
        if self.blocks_compressed == 0 {
            CHUNK_START
        } else {
            0
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            // a full block is compressed only when more input follows: the last block of a chunk carries CHUNK_END
            if self.block_len == BLOCK_LEN {
                let words = words_of_block(&self.block);
                let out = compress(
                    &self.cv,
                    &words,
                    self.counter,
                    BLOCK_LEN as u32,
                    self.flags | self.start_flag(),
                );
                *self.cv = head(&out);
                self.blocks_compressed += 1;
                ct::zeroize(&mut *self.block);
                self.block_len = 0;
            }
            let take = (BLOCK_LEN - self.block_len).min(input.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&input[..take]);
            self.block_len += take;
            input = &input[take..];
        }
    }

    fn output(&self) -> Output {
        Output {
            input_cv: ct::Secret::new(*self.cv),
            block_words: words_of_block(&self.block),
            counter: self.counter,
            block_len: self.block_len as u32,
            flags: self.flags | self.start_flag() | CHUNK_END,
        }
    }
}

fn parent_output(left: &[u32; 8], right: &[u32; 8], key: &[u32; 8], flags: u32) -> Output {
    let mut w = ct::Secret::new([0u32; 16]);
    w[..8].copy_from_slice(left);
    w[8..].copy_from_slice(right);
    Output {
        input_cv: ct::Secret::new(*key),
        block_words: w,
        counter: 0,
        block_len: BLOCK_LEN as u32,
        flags: PARENT | flags,
    }
}

/// An incremental BLAKE3 computation in one of the three modes.
pub struct Blake3 {
    key: ct::Secret<[u32; 8]>,
    chunk: ChunkState,
    /// Chaining values of the finished left subtrees, `MAX_DEPTH` slots of 8 words.
    stack: ct::Secret<[u32; MAX_DEPTH * 8]>,
    stack_len: usize,
    flags: u32,
}

impl core::fmt::Debug for Blake3 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Blake3{ state: <redacted> }")
    }
}

impl Clone for Blake3 {
    fn clone(&self) -> Self {
        Self {
            key: ct::Secret::new(*self.key),
            chunk: ChunkState {
                cv: ct::Secret::new(*self.chunk.cv),
                counter: self.chunk.counter,
                block: ct::Secret::new(*self.chunk.block),
                block_len: self.chunk.block_len,
                blocks_compressed: self.chunk.blocks_compressed,
                flags: self.chunk.flags,
            },
            stack: ct::Secret::new(*self.stack),
            stack_len: self.stack_len,
            flags: self.flags,
        }
    }
}

impl Default for Blake3 {
    fn default() -> Self {
        Self::new()
    }
}

impl Blake3 {
    fn with(key: [u32; 8], flags: u32) -> Self {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid("FIPS mode: BLAKE3 is not an approved hash");
        Self {
            chunk: ChunkState::new(&key, 0, flags),
            key: ct::Secret::new(key),
            stack: ct::Secret::new([0u32; MAX_DEPTH * 8]),
            stack_len: 0,
            flags,
        }
    }

    /// The unkeyed `hash` mode.
    ///
    /// # Panics
    ///
    /// In the FIPS mode, which does not approve BLAKE3.
    #[must_use]
    pub fn new() -> Self {
        Self::with(IV, 0)
    }

    /// The `keyed_hash` mode with a 32-octet key.
    ///
    /// # Panics
    ///
    /// In the FIPS mode.
    #[must_use]
    pub fn new_keyed(key: &[u8; KEY_LEN]) -> Self {
        let mut words = ct::Secret::new([0u32; 8]);
        for (w, c) in words.iter_mut().zip(key.chunks_exact(4)) {
            *w = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        }
        Self::with(*words, KEYED_HASH)
    }

    /// [`Blake3::new_keyed`] after the rules of `policy`: BLAKE3 allowed ([`crate::policy::Alg::Blake3`]) and a key of
    /// at least `mac_min_key_len` octets.
    ///
    /// # Errors
    ///
    /// [`crate::error::Error::Policy`] for a refusal.
    ///
    /// # Panics
    ///
    /// In the FIPS mode.
    pub fn new_keyed_under_policy(
        key: &[u8; KEY_LEN],
        policy: &crate::policy::Policy,
    ) -> Result<Self, crate::error::Error> {
        policy.check_alg(crate::policy::Alg::Blake3)?;
        policy.check_mac_key(KEY_LEN)?;
        Ok(Self::new_keyed(key))
    }

    /// The `derive_key` mode: the context string is hashed first (flag `DERIVE_KEY_CONTEXT`) and its output is the key of
    /// the second phase over the key material, which is fed with [`Blake3::update`].
    ///
    /// # Panics
    ///
    /// In the FIPS mode.
    #[must_use]
    pub fn new_derive_key(context: &[u8]) -> Self {
        let mut c = Self::with(IV, DERIVE_KEY_CONTEXT);
        c.update(context);
        let mut out = ct::Secret::new([0u8; KEY_LEN]);
        c.finalize_into(&mut *out);
        let mut words = ct::Secret::new([0u32; 8]);
        for (w, ch) in words.iter_mut().zip(out.chunks_exact(4)) {
            *w = u32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]);
        }
        Self::with(*words, DERIVE_KEY_MATERIAL)
    }

    fn push(&mut self, cv: &[u32; 8]) {
        self.stack[self.stack_len * 8..self.stack_len * 8 + 8].copy_from_slice(cv);
        self.stack_len += 1;
    }

    fn pop(&mut self) -> ct::Secret<[u32; 8]> {
        self.stack_len -= 1;
        let mut cv = ct::Secret::new([0u32; 8]);
        cv.copy_from_slice(&self.stack[self.stack_len * 8..self.stack_len * 8 + 8]);
        ct::zeroize_u32(&mut self.stack[self.stack_len * 8..self.stack_len * 8 + 8]);
        cv
    }

    /// Adds the chaining value of a finished chunk, merging complete subtrees (section 4.3 and the paper's section 5.1):
    /// as many merges as the chunk count has trailing zero bits.
    fn add_chunk_cv(&mut self, mut cv: ct::Secret<[u32; 8]>, mut total_chunks: u64) {
        while total_chunks & 1 == 0 {
            let left = self.pop();
            let parent = parent_output(&left, &cv, &self.key, self.flags);
            cv = parent.chaining_value();
            total_chunks >>= 1;
        }
        self.push(&cv);
    }

    /// Absorbs `input`.
    pub fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            // a full chunk is closed only when more input follows: the last chunk may be the root
            if self.chunk.len() == CHUNK_LEN {
                let cv = self.chunk.output().chaining_value();
                let total = self.chunk.counter + 1;
                self.add_chunk_cv(cv, total);
                self.chunk = ChunkState::new(&self.key, total, self.flags);
            }
            let take = (CHUNK_LEN - self.chunk.len()).min(input.len());
            self.chunk.update(&input[..take]);
            input = &input[take..];
        }
    }

    /// The root node of the tree so far.
    fn root(&self) -> Output {
        let mut output = self.chunk.output();
        let mut i = self.stack_len;
        while i > 0 {
            i -= 1;
            let cv = output.chaining_value();
            let mut left = [0u32; 8];
            left.copy_from_slice(&self.stack[i * 8..i * 8 + 8]);
            output = parent_output(&left, &cv, &self.key, self.flags);
            ct::zeroize_u32(&mut left);
        }
        output
    }

    /// Writes the first `out.len()` octets of the output (the state is not consumed: more input may follow).
    pub fn finalize_into(&self, out: &mut [u8]) {
        self.finalize_xof().fill(out);
    }

    /// The 32-octet hash.
    #[must_use]
    pub fn finalize(&self) -> [u8; OUT_LEN] {
        let mut out = [0u8; OUT_LEN];
        self.finalize_into(&mut out);
        out
    }

    /// The output stream, which can be read in any number of pieces and sought.
    #[must_use]
    pub fn finalize_xof(&self) -> Blake3Reader {
        Blake3Reader {
            root: self.root(),
            position: 0,
        }
    }

    /// The hash of `data` in one call.
    #[must_use]
    pub fn hash(data: &[u8]) -> [u8; OUT_LEN] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }

    /// The keyed hash of `data` in one call.
    #[must_use]
    pub fn keyed_hash(key: &[u8; KEY_LEN], data: &[u8]) -> [u8; OUT_LEN] {
        let mut h = Self::new_keyed(key);
        h.update(data);
        h.finalize()
    }

    /// `out.len()` octets of key material derived from `material` under `context`.
    pub fn derive_key(context: &[u8], material: &[u8], out: &mut [u8]) {
        let mut h = Self::new_derive_key(context);
        h.update(material);
        h.finalize_into(out);
    }
}

/// The output of a BLAKE3 computation as a stream (section 4.4): root compressions with the counter 0, 1, 2, ...
pub struct Blake3Reader {
    root: Output,
    /// The octet offset of the next octet to give.
    position: u64,
}

impl core::fmt::Debug for Blake3Reader {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Blake3Reader{ state: <redacted> }")
    }
}

impl Blake3Reader {
    /// Moves to octet `position` of the output (section 5.4: the third block of output needs no earlier one).
    pub const fn seek(&mut self, position: u64) {
        self.position = position;
    }

    /// The offset of the next octet.
    #[must_use]
    pub const fn position(&self) -> u64 {
        self.position
    }

    /// Writes the next `out.len()` octets and advances.
    pub fn fill(&mut self, mut out: &mut [u8]) {
        while !out.is_empty() {
            let block = self.position / BLOCK_LEN as u64;
            let skip = (self.position % BLOCK_LEN as u64) as usize;
            let bytes = self.root.root_block(block);
            let take = (BLOCK_LEN - skip).min(out.len());
            out[..take].copy_from_slice(&bytes[skip..skip + take]);
            // the output is defined for 2^64 octets (section 5.4); past the last one the position wraps rather than aborts
            self.position = self.position.wrapping_add(take as u64);
            out = &mut out[take..];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(hex: &str) -> [u32; 8] {
        let mut w = [0u32; 8];
        for (i, part) in hex.split_whitespace().enumerate() {
            w[i] = u32::from_str_radix(part, 16).unwrap();
        }
        w
    }

    /// The execution trace of the C2SP appendix, "hash of a Single Block": the compress output for the 4-octet message
    /// "IETF" (flags 0x0b: CHUNK_START, CHUNK_END and ROOT), as words and as the hash value.
    #[test]
    fn single_block_trace() {
        let mut block = [0u8; 64];
        block[..4].copy_from_slice(b"IETF");
        let m = words_of_block(&block);
        assert_eq!(
            m[0], 0x4654_4549,
            "the message word, as the trace prints it"
        );
        let out = compress(&IV, &m, 0, 4, CHUNK_START | CHUNK_END | ROOT);
        assert_eq!(
            head(&out),
            words("1edea283 abe6f4e6 24896868 cfc04e8f 9470c54c ff82a646 d6b4cbd1 e2815116")
        );
        let h = Blake3::hash(b"IETF");
        let hex: alloc::string::String = h.iter().fold(alloc::string::String::new(), |mut a, b| {
            core::fmt::Write::write_fmt(&mut a, format_args!("{b:02x}")).unwrap();
            a
        });
        assert_eq!(
            hex,
            "83a2de1ee6f4e6ab686889248f4ec0cf4cc5709446a682ffd1cbb4d6165181e2"
        );
    }

    /// The trace of "keyedhash of Multiple Chunks": the chaining values of blocks 0, 1 and 15 of both chunks and the
    /// compress output of the root parent, with the key 0xcc * 32.
    #[test]
    fn keyed_two_chunk_trace() {
        let key = [0xcccc_cccc_u32; 8];
        let mut c0 = ChunkState::new(&key, 0, KEYED_HASH);
        c0.update(&[0xaa; 65]);
        assert_eq!(
            *c0.cv,
            words("baa549b8 dea706e4 798b0aa9 544f7920 fc8e1726 b97cd19b 493e836a 91cac56b")
        );
        c0.update(&[0xaa; 64]);
        assert_eq!(
            *c0.cv,
            words("dcc8eee6 e2cea5b5 5ff3c247 e11308d2 bc77281c 5445017f c9561731 1300e3f9")
        );
        let mut c0 = ChunkState::new(&key, 0, KEYED_HASH);
        c0.update(&[0xaa; 1024]);
        // blocks 0 to 14 are compressed (the last stays pending); the trace's block 14 output
        assert_eq!(
            *c0.cv,
            words("63e7e3be 04225085 80b70dfb 3abeec2f 03940104 81d8250a fe7c8027 0092e699")
        );
        let left = c0.output().chaining_value();
        assert_eq!(
            *left,
            words("29262c25 7bd34920 9f5c3d18 bf3fc32b 3a10e594 9837aef0 67216d78 7384dda8")
        );
        let mut c1 = ChunkState::new(&key, 1, KEYED_HASH);
        c1.update(&[0xbb; 65]);
        assert_eq!(
            *c1.cv,
            words("f8d2d7f6 da05998d f3e8d669 ea509854 a8640452 537101cf 3b74c8a7 c3140f9b")
        );
        c1.update(&[0xbb; 959]);
        let right = c1.output().chaining_value();
        assert_eq!(
            *right,
            words("a1df18f4 c3cd10d0 7a695bb0 35f28871 c2e85b18 bf08c8ea d99162be 51be2388")
        );
        // the root parent: PARENT | ROOT | KEYED_HASH = 0x1c, counter 0
        let parent = parent_output(&left, &right, &key, KEYED_HASH);
        assert_eq!(parent.flags | ROOT, 0x1c);
        let v = compress(
            &parent.input_cv,
            &parent.block_words,
            0,
            64,
            parent.flags | ROOT,
        );
        assert_eq!(
            head(&v),
            words("3dabaf34 1697b337 844bdf42 fa3d2c86 35d5505c e39ce71b de24d93b 058d9f55")
        );
        let mut message = [0xaau8; 2048];
        message[1024..].fill(0xbb);
        let hash = Blake3::keyed_hash(&[0xcc; 32], &message);
        let hex: alloc::string::String =
            hash.iter().fold(alloc::string::String::new(), |mut a, b| {
                core::fmt::Write::write_fmt(&mut a, format_args!("{b:02x}")).unwrap();
                a
            });
        assert_eq!(
            hex,
            "34afab3d37b3971642df4b84862c3dfa5c50d5351be79ce33bd924de559f8d05"
        );
    }

    /// The wipe: the state of a computation holds a key, a chunk, a stack and the chain; every guard that held a non-zero
    /// value is counted when it drops.
    #[test]
    fn the_state_is_wiped_when_dropped() {
        let before = ct::observe::nonzero_drops();
        let mut h = Blake3::new_keyed(&[9u8; 32]);
        h.update(&[1u8; 3000]);
        let mid = ct::observe::nonzero_drops();
        drop(h);
        // key, chunk chaining value, chunk block, and the stack
        assert_eq!(ct::observe::nonzero_drops() - mid, 4);
        assert!(
            mid - before >= 3,
            "the temporaries of the chunk and parent compressions"
        );
    }
}
