//! Audit of the ECDSA-Sig-Value DER rules against the ITU-T X.690 (02/2021) clauses read from
//! `the ITU-T X.690 (02/2021) PDF`; see `docs/notes/public_key.md` ("DER audit"). Every case names its clause.
#![cfg(feature = "ecc")]
// Test code: narrowing casts on small test values and short names from the specifications.
#![allow(clippy::pedantic, clippy::type_complexity)]

use cryptokit::ecdsa::{p256 as e256, p384 as e384};
use cryptokit::error::Error;
use cryptokit::{p256 as k256, p384 as k384};

type Parse = fn(&[u8]) -> Result<Vec<u8>, Error>;

struct Curve {
    name: &'static str,
    len: usize,
    parse: Parse,
    encode: fn(&[u8]) -> Result<Vec<u8>, Error>,
    verify: fn(&[u8], &[u8]) -> Result<(), Error>,
}

fn curves() -> [Curve; 2] {
    [
        Curve {
            name: "P-256",
            len: 32,
            parse: |d| e256::parse_der(d).map(|a| a.to_vec()),
            encode: e256::encode_der,
            verify: |h, d| {
                let mut one = [0u8; 32];
                one[31] = 1;
                let q = k256::SecretKey::from_bytes(&one).unwrap().public_key();
                e256::verify_der(&q, h, d)
            },
        },
        Curve {
            name: "P-384",
            len: 48,
            parse: |d| e384::parse_der(d).map(|a| a.to_vec()),
            encode: e384::encode_der,
            verify: |h, d| {
                let mut one = [0u8; 48];
                one[47] = 1;
                let q = k384::SecretKey::from_bytes(&one).unwrap().public_key();
                e384::verify_der(&q, h, d)
            },
        },
    ]
}

/// `SEQUENCE { INTEGER r, INTEGER s }` with short-form lengths, from raw INTEGER contents.
fn seq(r: &[u8], s: &[u8]) -> Vec<u8> {
    let mut body = vec![0x02, r.len() as u8];
    body.extend(r);
    body.extend([0x02, s.len() as u8]);
    body.extend(s);
    let mut out = vec![0x30, body.len() as u8];
    out.extend(body);
    out
}

fn refused(c: &Curve, der: &[u8], clause: &str) {
    assert!(
        matches!((c.parse)(der), Err(Error::Invalid(_) | Error::Truncated)),
        "{}: accepted [{clause}]: {der:02x?}",
        c.name
    );
}

/// X.690 8.3.2: more than one content octet, then the first octet and bit 8 of the second are neither all
/// zero nor all one. 8.3.3: two's complement, so a set high bit is a negative value (ECDSA r, s are positive).
#[test]
fn integer_contents_8_3() {
    for c in curves() {
        let n = c.len;
        let s = vec![0x22u8; n];
        let r = vec![0x11u8; n];
        // 8.3.2 b): 00 followed by a byte with bit 8 clear.
        let mut z = vec![0u8];
        z.extend(&r);
        refused(&c, &seq(&z, &s), "8.3.2 b) 00 padding on r");
        refused(&c, &seq(&r, &z), "8.3.2 b) 00 padding on s");
        let mut zz = vec![0u8, 0u8];
        zz.extend(&r);
        refused(&c, &seq(&zz, &s), "8.3.2 b) two 00 octets");
        // 8.3.2 a): ff followed by a byte with bit 8 set (and the value is negative anyway).
        let mut f = vec![0xffu8];
        f.extend(vec![0x80u8; n]);
        refused(&c, &seq(&f, &s), "8.3.2 a) ff padding");
        refused(&c, &seq(&r, &f), "8.3.2 a) ff padding on s");
        // 8.3.3: high bit set without 00 is negative.
        refused(&c, &seq(&vec![0x80u8; n], &s), "8.3.3 negative r");
        refused(&c, &seq(&r, &vec![0xffu8; n]), "8.3.3 negative s");
        refused(&c, &seq(&[0xff], &s), "8.3.3 r = -1");
        // 8.3.1: at least one content octet.
        refused(&c, &seq(&[], &s), "8.3.1 empty r");
        refused(&c, &seq(&r, &[]), "8.3.1 empty s");
        // Wrong width: one octet more than the order's width after a legal pad.
        let mut w = vec![0u8];
        w.extend(vec![0x80u8; n + 1]);
        refused(&c, &seq(&w, &s), "r wider than curve size + 1");
        let wide = vec![0x41u8; n + 1];
        refused(&c, &seq(&r, &wide), "s of n + 1 octets without pad");
        // Legal: pad exactly when the high bit is set; short values are legal DER.
        let mut p = vec![0u8];
        p.extend(vec![0x80u8; n]);
        assert!(
            (c.parse)(&seq(&p, &s)).is_ok(),
            "{}: legal pad refused",
            c.name
        );
        assert!(
            (c.parse)(&seq(&[0x7f], &[0x01])).is_ok(),
            "{}: short ints",
            c.name
        );
        // INTEGER = 0 is a valid DER INTEGER; range 1..n-1 is the ECDSA rule, enforced by verify.
        let zero = seq(&[0], &s);
        assert!((c.parse)(&zero).is_ok());
        let digest = vec![0x5au8; n];
        assert!(
            (c.verify)(&digest, &zero).is_err(),
            "{}: r = 0 verified",
            c.name
        );
        assert!(
            (c.verify)(&digest, &seq(&r, &[0])).is_err(),
            "{}: s = 0 verified",
            c.name
        );
    }
}

/// X.690 8.1.3.3 to 8.1.3.6 and 10.1: DER uses the definite form in the fewest octets.
#[test]
fn length_forms_8_1_3_and_10_1() {
    for c in curves() {
        let n = c.len;
        let good = seq(&vec![0x11u8; n], &vec![0x22u8; n]);
        assert!((c.parse)(&good).is_ok());
        let body_len = good[1];
        // Long form where the short form fits (8.1.3.5 Note 2, 10.1), on the SEQUENCE.
        let mut v = vec![0x30, 0x81, body_len];
        v.extend(&good[2..]);
        refused(&c, &v, "10.1 sequence 81 xx");
        let mut v = vec![0x30, 0x82, 0x00, body_len];
        v.extend(&good[2..]);
        refused(&c, &v, "10.1 sequence 82 00 xx");
        // The same for an INTEGER, including the exact example from the brief (81 05).
        let mut v = vec![0x30, body_len + 1, 0x02, 0x81, n as u8];
        v.extend(vec![0x11u8; n]);
        v.extend(&good[2 + 2 + n..]);
        refused(&c, &v, "10.1 integer 81 xx");
        refused(
            &c,
            &[0x30, 0x81, 0x05, 0x02, 0x01, 0x01, 0x02, 0x00],
            "10.1 81 05",
        );
        // Indefinite form 8.1.3.6 (BER, and CER for constructed): 30 80 ... 00 00.
        let mut v = vec![0x30, 0x80];
        v.extend(&good[2..]);
        v.extend([0, 0]);
        refused(&c, &v, "8.1.3.6 indefinite SEQUENCE");
        // 8.1.3.5 c): 0xff is not a length.
        refused(&c, &[0x30, 0xff, 0x00], "8.1.3.5 c) ff");
        // Length larger or smaller than the contents.
        let mut v = good.clone();
        v[1] += 1;
        refused(&c, &v, "sequence length too long");
        let mut v = good.clone();
        v[1] -= 1;
        refused(&c, &v, "sequence length too short");
        let mut v = good.clone();
        v[3] += 1;
        refused(&c, &v, "r length too long");
        let mut v = good.clone();
        v[3] -= 1;
        refused(&c, &v, "r length too short");
    }
}

/// X.690 8.9.1/8.9.2 (SEQUENCE is constructed, components in order) and the identifier octets (8.1.2.5; tags from
/// X.680 Table 1: INTEGER 2, SEQUENCE 16). Trailing octets are not a clause of X.690: the signature is one
/// complete encoding, so anything after it is a framing error here.
#[test]
fn sequence_tags_and_trailing_8_9() {
    for c in curves() {
        let n = c.len;
        let (r, s) = (vec![0x11u8; n], vec![0x22u8; n]);
        let good = seq(&r, &s);
        let mut v = good.clone();
        v[0] = 0x10; // primitive SEQUENCE (8.9.1 requires constructed)
        refused(&c, &v, "8.9.1 primitive SEQUENCE tag");
        let mut v = good.clone();
        v[0] = 0x31; // SET
        refused(&c, &v, "SET tag");
        let mut v = good.clone();
        v[2] = 0x22; // constructed INTEGER (8.3.1 requires primitive)
        refused(&c, &v, "8.3.1 constructed INTEGER");
        let mut v = good.clone();
        v[2] = 0x04;
        refused(&c, &v, "OCTET STRING as r");
        let mut v = good.clone();
        v[4 + n] = 0x0a; // ENUMERATED as s
        refused(&c, &v, "ENUMERATED as s");
        let mut v = good.clone();
        v.push(0);
        refused(&c, &v, "trailing octet after the SEQUENCE");
        let mut v = good.clone();
        v.extend([0, 0]);
        refused(&c, &v, "end-of-contents after a definite SEQUENCE");
        let mut v = good.clone();
        v.extend([0x02, 0x01, 0x01]);
        v[1] += 3;
        refused(&c, &v, "third component inside the SEQUENCE (8.9.2)");
        let mut v = good.clone();
        v.truncate(v.len() - 1);
        refused(&c, &v, "truncated");
        refused(&c, &seq(&r, &s)[..2], "header only");
        refused(&c, &[], "empty");
        refused(&c, &[0x30], "tag only");
        // 8.9.2 order and count.
        let mut one = vec![0x02, n as u8];
        one.extend(&r);
        let mut v = vec![0x30, one.len() as u8];
        v.extend(&one);
        refused(&c, &v, "8.9.2 one component");
        // High tag number form of the SEQUENCE tag (8.1.2.4) is a different tag.
        refused(&c, &[0x3f, 0x10, 0x00], "8.1.2.4 high tag number");
    }
}

/// Encoder output is DER: minimal INTEGERs, short lengths, and the parser accepts exactly what it emits.
#[test]
fn encode_der_is_minimal_8_3_and_10_1() {
    for c in curves() {
        let n = c.len;
        // (r, s) leading-zero and high-bit shapes.
        let shapes: [(u8, u8); 5] = [
            (0x01, 0x01),
            (0x7f, 0x80),
            (0x80, 0xff),
            (0x00, 0x01),
            (0xff, 0x00),
        ];
        for (a, b) in shapes {
            let mut raw = vec![a; n];
            raw.extend(vec![b; n]);
            let der = (c.encode)(&raw).unwrap();
            assert_eq!(der[0], 0x30);
            assert_eq!(usize::from(der[1]), der.len() - 2, "10.1 short form, exact");
            assert!(der[1] < 0x80);
            let mut at = 2;
            for _ in 0..2 {
                assert_eq!(der[at], 0x02);
                let l = usize::from(der[at + 1]);
                assert!((1..0x80).contains(&l));
                let content = &der[at + 2..at + 2 + l];
                if l > 1 {
                    // 8.3.2: never 00 80.. -> forbidden pair is 00 followed by bit 8 clear; ff followed by bit 8 set.
                    assert!(
                        !(content[0] == 0 && content[1] & 0x80 == 0),
                        "8.3.2 b) padded"
                    );
                    assert!(!(content[0] == 0xff && content[1] & 0x80 != 0), "8.3.2 a)");
                }
                at += 2 + l;
            }
            assert_eq!(at, der.len());
            assert_eq!((c.parse)(&der).unwrap(), raw, "round trip {a:02x} {b:02x}");
        }
        // The zero scalar encodes as 02 01 00.
        let der = (c.encode)(&vec![0u8; 2 * n]).unwrap();
        assert_eq!(der, [0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00]);
        assert!(matches!(
            (c.encode)(&vec![0u8; 2 * n - 1]),
            Err(Error::Truncated)
        ));
        assert!(matches!(
            (c.encode)(&vec![0u8; 2 * n + 1]),
            Err(Error::TooLong(_))
        ));
    }
}
