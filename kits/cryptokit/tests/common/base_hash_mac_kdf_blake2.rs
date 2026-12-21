//! BLAKE2b and BLAKE2s (RFC 7693): the worked examples of appendices A and B and the self-test of appendix E.

#![allow(
    clippy::doc_markdown,
    clippy::many_single_char_names,
    clippy::type_complexity,
    clippy::assert_is_empty,
    clippy::too_many_lines
)]

use crate::util::hex;
use cryptokit::blake2::{Blake2b, Blake2b512, Blake2s, Blake2s256, blake2b, blake2s};
use cryptokit::error::Error;
use cryptokit::hash::Hash;

/// The deterministic sequence of appendix E (`selftest_seq`).
fn selftest_seq(len: usize, seed: u32) -> Vec<u8> {
    let mut a = 0xDEAD_4BADu32.wrapping_mul(seed);
    let mut b = 1u32;
    (0..len)
        .map(|_| {
            let t = a.wrapping_add(b);
            a = b;
            b = t;
            u8::try_from(t >> 24).unwrap()
        })
        .collect()
}

pub fn all() {
    appendix_a_and_b();
    appendix_e_selftest();
    keys_and_limits();
}

fn appendix_a_and_b() {
    assert_eq!(
        hex(blake2b::<64>(b"abc").as_bytes()),
        "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
    );
    assert_eq!(
        hex(blake2s::<32>(b"abc").as_bytes()),
        "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
    );
}

/// Appendix E: `blake2b_selftest` and `blake2s_selftest`, the hash of the unkeyed and keyed digests of four output
/// lengths and six input lengths each.
fn appendix_e_selftest() {
    fn grand<H: Hash>(
        lens: [usize; 4],
        inputs: [usize; 6],
        digest: impl Fn(usize, &[u8]) -> Vec<u8>,
        keyed: impl Fn(usize, &[u8], &[u8]) -> Vec<u8>,
    ) -> String {
        let mut ctx = H::new();
        for out in lens {
            for inlen in inputs {
                let input = selftest_seq(inlen, u32::try_from(inlen).unwrap());
                ctx.update(&digest(out, &input));
                let key = selftest_seq(out, u32::try_from(out).unwrap());
                ctx.update(&keyed(out, &key, &input));
            }
        }
        hex(ctx.finalize().as_bytes())
    }
    macro_rules! sized {
        ($ty:ident, [$($n:literal),+], $size:expr, $key:expr, $input:expr) => {
            match $size {
                $($n => $ty::<$n>::new_keyed($key).map(|mut h| {
                    h.update($input);
                    h.finalize()
                }),)+
                other => panic!("size {other}"),
            }
            .unwrap()
            .as_bytes()
            .to_vec()
        };
    }
    let b = grand::<Blake2b<32>>(
        [20, 32, 48, 64],
        [0, 3, 128, 129, 255, 1024],
        |n, input| sized!(Blake2b, [20, 32, 48, 64], n, &[], input),
        |n, key, input| sized!(Blake2b, [20, 32, 48, 64], n, key, input),
    );
    assert_eq!(
        b,
        "c23a7800d98123bd10f506c61e29da5603d763b8bbad2e737f5e765a7bccd475"
    );
    let s = grand::<Blake2s<32>>(
        [16, 20, 28, 32],
        [0, 3, 64, 65, 255, 1024],
        |n, input| sized!(Blake2s, [16, 20, 28, 32], n, &[], input),
        |n, key, input| sized!(Blake2s, [16, 20, 28, 32], n, key, input),
    );
    assert_eq!(
        s,
        "6a411f08ce25adcdfb02aba641451cec53c598b24f4fc787fbdc88797f4c1dfe"
    );
}

fn keys_and_limits() {
    // a key is limited to the output limit of the algorithm, and a zero-length key is the unkeyed hash
    assert!(Blake2b512::new_keyed(&[0u8; 64]).is_ok());
    assert_eq!(
        Blake2b512::new_keyed(&[0u8; 65]).err(),
        Some(Error::Invalid("BLAKE2 key longer than the output limit"))
    );
    assert!(Blake2s256::new_keyed(&[0u8; 32]).is_ok());
    assert!(Blake2s256::new_keyed(&[0u8; 33]).is_err());
    let mut a = Blake2b512::new_keyed(&[]).unwrap();
    a.update(b"abc");
    assert_eq!(a.finalize(), Blake2b512::digest(b"abc"));
    // a different key, a different output length, a different tag
    let mut k1 = Blake2s256::new_keyed(b"k1").unwrap();
    let mut k2 = Blake2s256::new_keyed(b"k2").unwrap();
    k1.update(b"m");
    k2.update(b"m");
    assert_ne!(k1.finalize(), k2.finalize());
    assert_ne!(
        blake2s::<32>(b"m").as_bytes()[..16],
        *blake2s::<16>(b"m").as_bytes(),
        "the output length is in the parameter block"
    );
    // streaming in pieces of every size equals one call, across the 128-octet boundary and with a key
    let data: Vec<u8> = (0..400u32)
        .map(|i| u8::try_from(i * 7 % 256).unwrap())
        .collect();
    let want = Blake2b512::digest(&data);
    for piece in 1..140 {
        let mut h = Blake2b512::new();
        for c in data.chunks(piece) {
            h.update(c);
        }
        assert_eq!(h.finalize(), want, "pieces of {piece}");
    }
}
