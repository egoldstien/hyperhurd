//! Tests for the `mszip.inflate`, `mszip.framing` and `mszip.history` rows.
//!
//! The stored, fixed-Huffman and history vectors were assembled by hand with a throwaway bit writer; the
//! dynamic vector was produced by `zlib.compressobj(9, DEFLATED, -15)` and its expected text is the
//! generator's input.

use cabkit::mszip::{MAX_BLOCK_IN, MszipDecoder};
use cabkit::{Error, inflate::inflate};

const BIG: usize = 1 << 20;

/// `CK` plus a raw deflate stream.
fn ck(body: &[u8]) -> Vec<u8> {
    let mut v = b"CK".to_vec();
    v.extend_from_slice(body);
    v
}

fn decode(d: &mut MszipDecoder, body: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    d.decode_block(&ck(body), BIG, &mut out).map(|()| out)
}

// A final stored block holding "hello".
const STORED: [u8; 10] = [0x01, 0x05, 0x00, 0xFA, 0xFF, b'h', b'e', b'l', b'l', b'o'];
// A final stored block holding "hello world".
const STORED_HW: [u8; 16] = [
    0x01, 0x0B, 0x00, 0xF4, 0xFF, b'h', b'e', b'l', b'l', b'o', b' ', b'w', b'o', b'r', b'l', b'd',
];
// A final fixed-Huffman block: 'a' 'b' 'c' then <length 6, distance 3>.
const FIXED: [u8; 6] = [0x4B, 0x4C, 0x4A, 0x86, 0x20, 0x00];
// A final fixed-Huffman block that is only <length 5, distance 5>.
const MATCH_5_5: [u8; 3] = [0x03, 0x13, 0x00];
// A final dynamic-Huffman block (BTYPE=2) from zlib.
const DYNAMIC: [u8; 129] = [
    0x85, 0x4F, 0x5B, 0x0A, 0x80, 0x20, 0x10, 0xBC, 0x8A, 0x57, 0x33, 0x53, 0x94, 0x4C, 0xC3, 0x8C,
    0xA8, 0xD3, 0xC7, 0xE6, 0x58, 0xAE, 0x04, 0x7D, 0xC8, 0xE2, 0xBC, 0x76, 0xD6, 0x6E, 0xC6, 0xCC,
    0x32, 0x88, 0x9C, 0xB4, 0x16, 0x16, 0x1F, 0xDB, 0x82, 0x26, 0xFA, 0x51, 0x27, 0x31, 0xAF, 0xA7,
    0x5B, 0xB8, 0xAC, 0x40, 0x2E, 0x18, 0x2F, 0xF3, 0x8B, 0x0E, 0x3E, 0xAA, 0xA9, 0xE3, 0x6E, 0x9B,
    0x92, 0x83, 0xD8, 0x5D, 0x18, 0xE3, 0xDE, 0x25, 0x10, 0x71, 0x2B, 0xAA, 0x9C, 0x00, 0x7A, 0x58,
    0x8D, 0x41, 0xC8, 0xD3, 0xD0, 0xAD, 0x39, 0xA6, 0xE3, 0xF9, 0x43, 0xD2, 0x16, 0x2E, 0x3D, 0xAA,
    0x80, 0xCC, 0xDF, 0x4D, 0x51, 0x89, 0x15, 0x80, 0x17, 0x4B, 0xDA, 0xF0, 0xC2, 0xB4, 0x69, 0x75,
    0x22, 0x87, 0x47, 0x74, 0xE0, 0xFF, 0x61, 0x30, 0xF0, 0x51, 0xED, 0xFC, 0x32, 0xB4, 0x03, 0x79,
    0x01,
];
const DYNAMIC_TEXT: &str = "huffman tree huffman huffman tree folder mszip tree huffman mszip inflate huffman block mszip inflate tree cab window huffman mszip cab tree inflate cab cab folder folder cab huffman history huffman folder tree folder block huffman cab inflate huffman block window tree inflate block history folder tree block cab inflate inflate window inflate block window inflate cab cab folder folder cab huffman window window window inflate folder block history inflate";

/// Least-significant-bit-first bit writer, enough to hand-assemble blocks.
#[derive(Default)]
struct BitWriter {
    bits: Vec<bool>,
}

impl BitWriter {
    fn bits(&mut self, v: u32, n: u32) -> &mut Self {
        for i in 0..n {
            self.bits.push((v >> i) & 1 == 1);
        }
        self
    }
    /// A Huffman code, most-significant bit first.
    fn code(&mut self, v: u32, n: u32) -> &mut Self {
        for i in (0..n).rev() {
            self.bits.push((v >> i) & 1 == 1);
        }
        self
    }
    fn finish(&self) -> Vec<u8> {
        self.bits
            .chunks(8)
            .map(|c| {
                c.iter()
                    .enumerate()
                    .fold(0u8, |a, (i, &b)| a | (u8::from(b) << i))
            })
            .collect()
    }
}

/// A final fixed-Huffman block: one literal 'a', `matches` copies of <258, 1>, then `tail` more 'a'.
fn run_of_a(matches: usize, tail: usize) -> Vec<u8> {
    let mut w = BitWriter::default();
    w.bits(1, 1).bits(1, 2);
    let lit_a = |w: &mut BitWriter| {
        w.code(0x30 + u32::from(b'a'), 8);
    };
    lit_a(&mut w);
    for _ in 0..matches {
        w.code(0xC5, 8).code(0, 5); // length symbol 285 (258), distance code 0 (1)
    }
    for _ in 0..tail {
        lit_a(&mut w);
    }
    w.code(0, 7);
    w.finish()
}

/// A dynamic block whose code-length alphabet uses only symbols 0 and 1 (one bit each).
/// `lengths` are the HLIT + HDIST + 258 code lengths, each 0 or 1, written with that alphabet.
fn dynamic_01(hlit: u32, hdist: u32, lengths: &[u32], data_bits: &[(u32, u32)]) -> Vec<u8> {
    let mut w = BitWriter::default();
    w.bits(1, 1)
        .bits(2, 2)
        .bits(hlit, 5)
        .bits(hdist, 5)
        .bits(15, 4);
    // Order 16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15: symbol 0 is index 3, symbol 1 is index 17.
    for i in 0..19 {
        w.bits(u32::from(i == 3 || i == 17), 3);
    }
    for &l in lengths {
        w.code(l, 1);
    }
    for &(v, n) in data_bits {
        w.code(v, n);
    }
    w.finish()
}

#[test]
fn row_mszip_inflate() {
    let mut d = MszipDecoder::new();
    assert_eq!(decode(&mut d, &STORED).unwrap(), b"hello");
    d.reset();
    assert_eq!(decode(&mut d, &FIXED).unwrap(), b"abcabcabc");
    d.reset();
    assert_eq!(decode(&mut d, &DYNAMIC).unwrap(), DYNAMIC_TEXT.as_bytes());
    assert_eq!((DYNAMIC[0] >> 1) & 3, 2, "vector is a dynamic block");

    // Raw inflate reports how much input it used and appends to a pre-filled buffer.
    let mut work = b"xy".to_vec();
    let used = inflate(&STORED, &mut work, BIG).unwrap();
    assert_eq!((used, work.as_slice()), (STORED.len(), &b"xyhello"[..]));

    // Reserved block type, bad LEN/NLEN, truncation.
    assert!(inflate(&[0x07], &mut Vec::new(), BIG).is_err());
    let mut bad = STORED;
    bad[3] = 0xFB;
    assert!(inflate(&bad, &mut Vec::new(), BIG).is_err());
    assert!(inflate(&STORED[..8], &mut Vec::new(), BIG).is_err());
    assert!(inflate(&[], &mut Vec::new(), BIG).is_err());
    assert!(inflate(&DYNAMIC[..60], &mut Vec::new(), BIG).is_err());

    // A distance past the start of the history.
    assert!(inflate(&MATCH_5_5, &mut Vec::new(), BIG).is_err());
    let mut four = b"abcd".to_vec();
    assert!(inflate(&MATCH_5_5, &mut four, BIG).is_err());

    // Output cap.
    assert_eq!(
        inflate(&STORED, &mut Vec::new(), 4),
        Err(Error::LimitExceeded("inflate output"))
    );
    assert!(inflate(&STORED, &mut Vec::new(), 5).is_ok());
    assert!(inflate(&FIXED, &mut Vec::new(), 8).is_err());
}

#[test]
fn row_mszip_inflate_code_sets() {
    let refuse = |b: Vec<u8>| match inflate(&b, &mut Vec::new(), BIG) {
        Err(Error::Malformed(m)) => m.to_string(),
        other => panic!("expected Malformed, got {other:?}"),
    };
    // Code-length code with four one-bit codes: over-subscribed.
    let mut w = BitWriter::default();
    w.bits(1, 1).bits(2, 2).bits(0, 5).bits(0, 5).bits(0, 4);
    for _ in 0..4 {
        w.bits(1, 3);
    }
    assert!(refuse(w.finish()).contains("over-subscribed"));
    // Code-length code with a single one-bit code: incomplete.
    let mut w = BitWriter::default();
    w.bits(1, 1).bits(2, 2).bits(0, 5).bits(0, 5).bits(0, 4);
    w.bits(1, 3).bits(0, 9);
    assert!(refuse(w.finish()).contains("incomplete"));

    // Literal/length lengths: 257 codes of length 1 (HLIT=0, HDIST=0 so 258 lengths in all).
    let mut l = vec![1u32; 257];
    l.push(0);
    assert!(refuse(dynamic_01(0, 0, &l, &[])).contains("over-subscribed"));
    // Only symbol 256 has a code, one bit long: incomplete literal/length set.
    let mut l = vec![0u32; 256];
    l.extend([1, 0]);
    assert!(refuse(dynamic_01(0, 0, &l, &[])).contains("incomplete"));
    // Three distance codes of length 1: over-subscribed distance set (HDIST=2).
    let mut l = vec![0u32; 256];
    l.push(1); // 256
    l[0] = 1; // symbol 0
    l.extend([1, 1, 1]);
    assert!(refuse(dynamic_01(0, 2, &l, &[])).contains("over-subscribed"));
}

#[test]
fn row_mszip_inflate_single_distance_code() {
    // Literal/length: symbols 0 and 256 with one bit each; distance: a single code of length one.
    // RFC 1951 section 3.2.7 allows this incomplete set. Data: literal 0x00 (bit 0), end of block (bit 1).
    let mut l = vec![0u32; 257];
    l[0] = 1;
    l[256] = 1;
    l.push(1);
    let b = dynamic_01(0, 0, &l, &[(0, 1), (1, 1)]);
    assert_eq!(inflate(&b, &mut Vec::new(), BIG), Ok(b.len()));
    let mut out = Vec::new();
    inflate(&b, &mut out, BIG).unwrap();
    assert_eq!(out, [0u8]);
    // A distance symbol cannot be decoded from the lone code if the stream uses the unused code word.
    // No distance codes at all (a zero length) is also accepted for a literals-only block.
    let mut l2 = l.clone();
    *l2.last_mut().unwrap() = 0;
    let b2 = dynamic_01(0, 0, &l2, &[(0, 1), (1, 1)]);
    let mut out = Vec::new();
    inflate(&b2, &mut out, BIG).unwrap();
    assert_eq!(out, [0u8]);
}

#[test]
fn row_mszip_framing() {
    let mut d = MszipDecoder::new();
    let mut out = Vec::new();
    // Missing or wrong signature.
    assert_eq!(
        d.decode_block(&STORED, BIG, &mut out),
        Err(Error::Malformed("MSZIP signature missing"))
    );
    assert!(
        d.decode_block(b"CJ\x01\x00\x00\xFF\xFF", BIG, &mut out)
            .is_err()
    );
    assert!(d.decode_block(b"C", BIG, &mut out).is_err());
    assert!(d.decode_block(b"", BIG, &mut out).is_err());
    // Signature but no deflate data.
    assert!(d.decode_block(b"CK", BIG, &mut out).is_err());
    assert_eq!(out.len(), 0);

    // A valid block, and two stored RFC 1951 blocks in one MSZIP block, the second one final.
    d.decode_block(&ck(&STORED), BIG, &mut out).unwrap();
    assert_eq!(out, b"hello");
    let two = [
        0x00, 0x02, 0x00, 0xFD, 0xFF, b'a', b'b', 0x01, 0x01, 0x00, 0xFE, 0xFF, b'c',
    ];
    let mut out = Vec::new();
    d.decode_block(&ck(&two), BIG, &mut out).unwrap();
    assert_eq!(out, b"abc");

    // Compressed side: at most 32 KB + 12.
    let mut big = ck(&STORED);
    big.resize(MAX_BLOCK_IN + 1, 0);
    assert!(matches!(
        d.decode_block(&big, BIG, &mut Vec::new()),
        Err(Error::LimitExceeded(_))
    ));
    // Exactly 32 KB + 12 in two stored blocks of 16 KB each is accepted (2 + 5 + 16384 + 5 + 16384 = 32780).
    let half = 16 * 1024u16;
    let mut body = vec![0x00];
    body.extend(half.to_le_bytes());
    body.extend((!half).to_le_bytes());
    body.extend(vec![7u8; usize::from(half)]);
    body.push(0x01);
    body.extend(half.to_le_bytes());
    body.extend((!half).to_le_bytes());
    body.extend(vec![9u8; usize::from(half)]);
    let payload = ck(&body);
    assert_eq!(payload.len(), MAX_BLOCK_IN);
    let mut out = Vec::new();
    d.decode_block(&payload, BIG, &mut out).unwrap();
    assert_eq!(out.len(), 32 * 1024);

    // Uncompressed side: exactly 32 KB is fine, one more byte is refused even though max_out allows it.
    let mut out = Vec::new();
    d.decode_block(&ck(&run_of_a(127, 1)), BIG, &mut out)
        .unwrap();
    assert_eq!(out.len(), 32 * 1024);
    assert!(out.iter().all(|&b| b == b'a'));
    let mut out = Vec::new();
    assert!(matches!(
        d.decode_block(&ck(&run_of_a(127, 2)), BIG, &mut out),
        Err(Error::LimitExceeded(_))
    ));
    assert_eq!(out.len(), 0);
    // The caller's own cap applies too.
    assert!(matches!(
        d.decode_block(&ck(&STORED), 4, &mut Vec::new()),
        Err(Error::LimitExceeded(_))
    ));
}

#[test]
fn row_mszip_history() {
    // Block 1 is "hello world"; block 2 is only a reference to the last 5 bytes of block 1.
    let mut d = MszipDecoder::new();
    let mut out = Vec::new();
    d.decode_block(&ck(&STORED_HW), BIG, &mut out).unwrap();
    d.decode_block(&ck(&MATCH_5_5), BIG, &mut out).unwrap();
    assert_eq!(out, b"hello worldworld");

    // The same second block alone, with no history, refers past the start and is refused.
    let mut fresh = MszipDecoder::new();
    assert!(
        fresh
            .decode_block(&ck(&MATCH_5_5), BIG, &mut Vec::new())
            .is_err()
    );

    // reset() is the folder boundary: afterwards the history is gone.
    d.reset();
    assert!(
        d.decode_block(&ck(&MATCH_5_5), BIG, &mut Vec::new())
            .is_err()
    );

    // Only the output of this block is appended, and a failed block leaves the history as it was.
    let mut d = MszipDecoder::new();
    let mut out = Vec::new();
    d.decode_block(&ck(&STORED_HW), BIG, &mut out).unwrap();
    let mut bad = STORED;
    bad[3] = 0;
    assert!(d.decode_block(&ck(&bad), BIG, &mut out).is_err());
    d.decode_block(&ck(&MATCH_5_5), BIG, &mut out).unwrap();
    assert_eq!(out, b"hello worldworld");

    // The window is the last 32 KB: block 1 is 'x' then 32767 'a'; block 2 is <length 3, distance 32768>,
    // which reaches exactly the 'x' and then repeats forward.
    let mut b1 = BitWriter::default();
    b1.bits(1, 1)
        .bits(1, 2)
        .code(0x30 + u32::from(b'x'), 8)
        .code(0x30 + u32::from(b'a'), 8);
    for _ in 0..127 {
        b1.code(0xC5, 8).code(0, 5);
    }
    b1.code(0, 7);
    let mut b2 = BitWriter::default();
    b2.bits(1, 1)
        .bits(1, 2)
        .code(1, 7)
        .code(29, 5)
        .bits(8191, 13)
        .code(0, 7);
    let mut d = MszipDecoder::new();
    let mut out = Vec::new();
    d.decode_block(&ck(&b1.finish()), BIG, &mut out).unwrap();
    assert_eq!(out.len(), 32 * 1024);
    let mut out = Vec::new();
    d.decode_block(&ck(&b2.finish()), BIG, &mut out).unwrap();
    assert_eq!(out, b"xaa");
    // The 'x' has now slid out of the window: the same reference lands on an 'a'.
    let mut out = Vec::new();
    d.decode_block(&ck(&b2.finish()), BIG, &mut out).unwrap();
    assert_eq!(out, b"aaa");
}
