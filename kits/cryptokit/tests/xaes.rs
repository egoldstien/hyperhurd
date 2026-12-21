//! XAES-256-GCM (C2SP specification at commit 09f3e51): the two worked examples of its "Test vectors" section, and the
//! accumulated randomized test (10 000 iterations; the 1 000 000-iteration hash is checked too, as a slower test).

#![cfg(feature = "xaes")]

use cryptokit::aead::Aead;
#[cfg(feature = "sha3")]
use cryptokit::sha3::Shake128;
use cryptokit::xaes::Xaes256Gcm;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn seal(key: &[u8], nonce: &[u8], aad: &[u8], pt: &[u8]) -> Vec<u8> {
    let x = Xaes256Gcm::new(key).unwrap();
    let mut buf = pt.to_vec();
    buf.extend_from_slice(&[0u8; 16]);
    x.seal(nonce, aad, &mut buf).unwrap();
    buf
}

#[test]
fn the_two_worked_examples() {
    let nonce = b"ABCDEFGHIJKLMNOPQRSTUVWX";
    let got = seal(&[1u8; 32], nonce, b"", b"XAES-256-GCM");
    // the specification prints the ciphertext of 12 octets and 16 more: the GCM tag follows the ciphertext
    assert_eq!(
        got[..12],
        unhex("ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271")[..12]
    );
    assert_eq!(
        got,
        unhex("ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271")
    );
    let got = seal(&[3u8; 32], nonce, b"c2sp.org/XAES-256-GCM", b"XAES-256-GCM");
    assert_eq!(
        got,
        unhex("986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d")
    );
    // and they open
    let x = Xaes256Gcm::new(&[3u8; 32]).unwrap();
    let mut buf = got.clone();
    let n = x.open(nonce, b"c2sp.org/XAES-256-GCM", &mut buf).unwrap();
    assert_eq!(&buf[..n], b"XAES-256-GCM");
    let mut bad = got;
    bad[0] ^= 1;
    assert!(x.open(nonce, b"c2sp.org/XAES-256-GCM", &mut bad).is_err());
}

#[cfg(feature = "sha3")]
fn accumulated(iterations: usize) -> [u8; 32] {
    let mut rng = Shake128::new().finalize_xof();
    let mut first = [0u8; 16];
    // the generator is SHAKE-128 of the empty string (its first octets are 7f9c2ba4e88f827d616045507605853e)
    let mut peek = Shake128::new().finalize_xof();
    peek.squeeze(&mut first);
    assert_eq!(first.to_vec(), unhex("7f9c2ba4e88f827d616045507605853e"));
    let mut hash = Shake128::new();
    for _ in 0..iterations {
        let mut key = [0u8; 32];
        let mut nonce = [0u8; 24];
        let mut len = [0u8; 1];
        rng.squeeze(&mut key);
        rng.squeeze(&mut nonce);
        rng.squeeze(&mut len);
        let mut pt = vec![0u8; usize::from(len[0])];
        rng.squeeze(&mut pt);
        rng.squeeze(&mut len);
        let mut aad = vec![0u8; usize::from(len[0])];
        rng.squeeze(&mut aad);
        hash.absorb(&seal(&key, &nonce, &aad, &pt));
    }
    let mut out = [0u8; 32];
    hash.finalize_xof().squeeze(&mut out);
    out
}

#[cfg(feature = "sha3")]
#[test]
fn accumulated_randomized_test_10_000() {
    assert_eq!(
        accumulated(10_000).to_vec(),
        unhex("e6b9edf2df6cec60c8cbd864e2211b597fb69a529160cd040d56c0c210081939")
    );
}

/// 1 000 000 iterations: slow (two AES-256 key schedules and a GCM per iteration). Slow under Miri.
#[cfg(feature = "sha3")]
#[test]
fn accumulated_randomized_test_1_000_000() {
    assert_eq!(
        accumulated(1_000_000).to_vec(),
        unhex("2163ae1445985a30b60585ee67daa55674df06901b890593e824b8a7c885ab15")
    );
}

#[test]
fn nonce_and_key_lengths() {
    assert!(Xaes256Gcm::new(&[0u8; 31]).is_err());
    let x = Xaes256Gcm::new(&[0u8; 32]).unwrap();
    let mut buf = [0u8; 20];
    assert!(x.seal(&[0u8; 12], b"", &mut buf).is_err());
    assert!(x.seal(&[0u8; 25], b"", &mut buf).is_err());
    assert_eq!((x.key_len(), x.nonce_len(), x.tag_len()), (32, 24, 16));
    assert!(format!("{x:?}").contains("redacted"));
}
