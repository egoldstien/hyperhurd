//! AES-SIV and S2V (RFC 5297): the two examples of appendix A (both directions, and the intermediate S2V values the
//! appendix prints), the pseudorandom function on its own, and the rules of the interface.

#![cfg(all(feature = "aes", feature = "siv"))]
#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    clippy::similar_names
)]

use cryptokit::Error;
use cryptokit::aead::Aead;
use cryptokit::policy::{Alg, Policy};
use cryptokit::siv::{AesSivAead, S2v, Siv};

fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// A.1, the deterministic example, with the S2V output `CMAC(final)` it prints.
#[test]
fn rfc5297_a1_deterministic() {
    let key = h("fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0 f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    let ad = h("10111213141516171819 1a1b1c1d1e1f2021222324252627");
    let pt = h("112233445566778899aabbccddee");
    let siv = Siv::new(&key).unwrap();
    let want = h("85632d07c6e8f37f950acd320a2ecc93 40c02b9690c4dc04daef7f6afe5c");
    assert_eq!(siv.seal(&[&ad], &pt).unwrap(), want);
    assert_eq!(siv.open(&[&ad], &want).unwrap(), pt);
    // S2V alone: the first half of the key, and the value of the appendix
    let s2v = S2v::new(&key[..16]).unwrap();
    assert_eq!(
        s2v.s2v(&[&ad, &pt]).unwrap().to_vec(),
        h("85632d07c6e8f37f950acd320a2ecc93")
    );
}

/// A.2, the nonce-based example: AD1, AD2, the nonce, then the plaintext.
#[test]
fn rfc5297_a2_nonce_based() {
    let key = h("7f7e7d7c7b7a79787776757473727170 404142434445464748494a4b4c4d4e4f");
    let ad1 =
        h("00112233445566778899aabbccddeeff deaddadadeaddada ffeeddccbbaa9988 7766554433221100");
    let ad2 = h("102030405060708090a0");
    let nonce = h("09f911029d74e35bd84156c5635688c0");
    let pt = h(
        "74686973 20697320 736f6d65 20706c61 696e7465 78742074 6f20656e 63727970 74207573 696e6720 5349562d 414553",
    );
    let want = h(
        "7bdb6e3b432667eb06f4d14bff2fbd0f cb900f2fddbe404326601965c889bf17 dba77ceb094fa663b7a3f748ba8af829 ea64ad544a272e9c485b62a3fd5c0d",
    );
    let siv = Siv::new(&key).unwrap();
    assert_eq!(siv.seal(&[&ad1, &ad2, &nonce], &pt).unwrap(), want);
    assert_eq!(siv.open(&[&ad1, &ad2, &nonce], &want).unwrap(), pt);
}

#[test]
fn rules() {
    for n in [32usize, 48, 64] {
        let key: Vec<u8> = (0..n).map(|i| i as u8).collect();
        let siv = Siv::new(&key).unwrap();
        for len in [0usize, 1, 15, 16, 17, 31, 32, 100, 1000] {
            let pt: Vec<u8> = (0..len).map(|i| (i * 3) as u8).collect();
            let sealed = siv.seal(&[b"one", b""], &pt).unwrap();
            assert_eq!(sealed.len(), len + 16);
            assert_eq!(siv.open(&[b"one", b""], &sealed).unwrap(), pt);
            // deterministic
            assert_eq!(sealed, siv.seal(&[b"one", b""], &pt).unwrap());
            // the vector is part of the input: other strings, other order, a split string
            assert_ne!(sealed[..16], siv.seal(&[b"", b"one"], &pt).unwrap()[..16]);
            assert_ne!(
                sealed[..16],
                siv.seal(&[b"on", b"e", b""], &pt).unwrap()[..16]
            );
            assert!(siv.open(&[b"two", b""], &sealed).is_err());
            let mut v: [u8; 16] = sealed[..16].try_into().unwrap();
            let mut c = sealed[16..].to_vec();
            if !c.is_empty() {
                c[0] ^= 1;
                let before = c.clone();
                assert!(siv.decrypt_detached(&[b"one", b""], &mut c, &v).is_err());
                assert_eq!(c, before, "the ciphertext is restored");
            }
            v[15] ^= 0x80;
            assert!(
                siv.decrypt_detached(&[b"one", b""], &mut sealed[16..].to_vec(), &v)
                    .is_err()
            );
        }
    }
    assert!(Siv::new(&[0u8; 16]).is_err());
    assert!(Siv::new(&[0u8; 40]).is_err());
    let siv = Siv::new(&[1u8; 32]).unwrap();
    assert!(matches!(siv.open(&[], &[0u8; 15]), Err(Error::Truncated)));
    // 126 strings of AD are the most; 127 are refused, and S2V takes 127
    let strings = vec![b"x".as_slice(); 127];
    assert!(siv.seal(&strings[..126], b"p").is_ok());
    assert!(matches!(siv.seal(&strings, b"p"), Err(Error::TooLong(_))));
    let s2v = S2v::new(&[1u8; 16]).unwrap();
    assert!(s2v.s2v(&strings).is_ok());
    let mut many = strings.clone();
    many.push(b"y");
    assert!(matches!(s2v.s2v(&many), Err(Error::TooLong(_))));
    // no strings: CMAC of <one> (RFC 5297 section 2.4)
    let aes = cryptokit::aes::Aes::new(&[1u8; 16]).unwrap();
    let mut one = [0u8; 16];
    one[15] = 1;
    assert_eq!(
        s2v.s2v(&[]).unwrap(),
        cryptokit::cmac::Cmac::new(&aes).unwrap().mac(&one)
    );
}

#[test]
fn aead_view_and_policy() {
    let key = [5u8; 32];
    let a = AesSivAead::new(&key).unwrap();
    assert_eq!((a.key_len(), a.nonce_len(), a.tag_len()), (32, 12, 16));
    let nonce = [1u8; 12];
    let mut buf = b"hello world".to_vec();
    buf.resize(buf.len() + 16, 0);
    a.seal(&nonce, b"aad", &mut buf).unwrap();
    // equal to SIV over (aad, nonce, plaintext)
    let siv = Siv::new(&key).unwrap();
    let z = siv.seal(&[b"aad", &nonce], b"hello world").unwrap();
    assert_eq!(&buf[11..], &z[..16]);
    assert_eq!(&buf[..11], &z[16..]);
    assert_eq!(a.open(&nonce, b"aad", &mut buf).unwrap(), 11);
    assert!(
        a.seal_detached(&[], b"", &mut [0u8; 1], &mut [0u8; 16])
            .is_err()
    );
    assert!(
        a.seal_detached(&nonce, b"", &mut [0u8; 1], &mut [0u8; 15])
            .is_err()
    );
    let mut p = Policy::PERMISSIVE;
    siv.seal_under_policy(&[b"a"], b"p", &p).unwrap();
    p.aes_min_key_len = 32;
    assert!(matches!(
        siv.seal_under_policy(&[b"a"], b"p", &p),
        Err(Error::Policy(_))
    ));
    assert!(Policy::FIPS.check_alg(Alg::AesSiv).is_err());
    assert!(matches!(
        siv.open_under_policy(&[], &[0u8; 20], &Policy::FIPS),
        Err(Error::Policy(_))
    ));
}
