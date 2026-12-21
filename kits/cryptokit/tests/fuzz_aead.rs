//! Round 10 robustness sweep of the symmetric openers: every AEAD, key wrap, CTS, CBC, the MAC verifiers.
//!
//! Deterministic (fixed seeds, `CRYPTOKIT_FUZZ_ITERS` scales it, see `tests/common/fuzz.rs`). For each opener: random
//! bytes, a valid message with one mutation (bit, byte, truncation, extension, insertion, deletion), boundary lengths, a
//! wrong nonce and tag length. Asserted: no panic, no hang, a mutated authenticated input is never accepted, a failed
//! open leaves the buffer as it was, and every authentication failure of one opener is the same error value.
//!
//! Slow under Miri: all of them (`#[cfg_attr(miri, ignore)]`); the whole target is about 5 s natively.
#![cfg(feature = "full")]
#![allow(
    dead_code,
    unused_imports,
    clippy::pedantic,
    clippy::type_complexity,
    clippy::too_many_lines,
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::useless_vec,
    clippy::while_let_loop,
    clippy::manual_flatten,
    clippy::redundant_slicing,
    clippy::overly_complex_bool_expr,
    clippy::nonminimal_bool,
    unknown_lints
)]

#[path = "common/fuzz.rs"]
mod fuzz;

use cryptokit::aead::Aead;
use cryptokit::aes::Aes;
use cryptokit::ccm::{AesCcm, AesCcm8, Ccm};
use cryptokit::chacha::ChaCha20Poly1305;
use cryptokit::cmac::Cmac;
use cryptokit::error::Error;
use cryptokit::gcm::{Aes128Gcm, Aes192Gcm, Aes256Gcm, Gmac, TAG_LENS};
use cryptokit::gcmsiv::AesGcmSiv;
use cryptokit::hmac::Hmac;
use cryptokit::kuznyechik::Kuznyechik;
use cryptokit::magma::Magma;
use cryptokit::mgm::Mgm;
use cryptokit::ocb::{AesOcb, Ocb};
use cryptokit::sha2::Sha256;
use cryptokit::siv::{AesSivAead, Siv};
use cryptokit::xcbc::Xcbc;
use cryptokit::{cbc, cts, keywrap};
use fuzz::{Rng, boundary_lens, flip_bit, guard, iters, mutate, pick_len};

fn aeads(rng: &mut Rng) -> Vec<(&'static str, Box<dyn Aead>)> {
    let k16 = rng.bytes(16);
    let k24 = rng.bytes(24);
    let k32 = rng.bytes(32);
    let k48 = rng.bytes(48);
    let k64 = rng.bytes(64);
    vec![
        ("aes128gcm", Box::new(Aes128Gcm::new(&k16).unwrap())),
        ("aes192gcm", Box::new(Aes192Gcm::new(&k24).unwrap())),
        ("aes256gcm", Box::new(Aes256Gcm::new(&k32).unwrap())),
        (
            "chacha20poly1305",
            Box::new(ChaCha20Poly1305::new(&k32).unwrap()),
        ),
        ("aesccm", Box::new(AesCcm::new(&k16).unwrap())),
        ("aesccm8", Box::new(AesCcm8::new(&k32).unwrap())),
        (
            "aesccm-7-4",
            Box::new(cryptokit::ccm::AeadCcm::<7, 4>::new(&k24).unwrap()),
        ),
        (
            "aesccm-13-16",
            Box::new(cryptokit::ccm::AeadCcm::<13, 16>::new(&k16).unwrap()),
        ),
        ("aesocb-16", Box::new(AesOcb::new(&k16, 16).unwrap())),
        ("aesocb-12", Box::new(AesOcb::new(&k32, 12).unwrap())),
        // a 1-octet tag is not in the list: a forger succeeds one time in 256 and the sweep asserts rejection
        ("aesocb-4", Box::new(AesOcb::new(&k24, 4).unwrap())),
        ("aesgcmsiv128", Box::new(AesGcmSiv::new(&k16).unwrap())),
        ("aesgcmsiv256", Box::new(AesGcmSiv::new(&k32).unwrap())),
        ("aessiv256", Box::new(AesSivAead::new(&k32).unwrap())),
        ("aessiv384", Box::new(AesSivAead::new(&k48).unwrap())),
        ("aessiv512", Box::new(AesSivAead::new(&k64).unwrap())),
    ]
}

/// The sweep of one AEAD behind the trait; returns the error every authentication failure produced.
fn sweep_aead(name: &str, a: &dyn Aead, rng: &mut Rng, cases: usize) -> Option<Error> {
    let mut auth_error: Option<Error> = None;
    let mut note = |e: Error, what: &str| match auth_error {
        None => auth_error = Some(e),
        Some(first) => assert_eq!(
            first, e,
            "{name}: the error of {what} differs from the first"
        ),
    };
    let tl = a.tag_len();
    for case in 0..cases {
        let mlen = pick_len(rng, 16, 300);
        let alen = pick_len(rng, 16, 80);
        let nonce = rng.bytes(a.nonce_len());
        let aad = rng.bytes(alen);
        let pt = rng.bytes(mlen);
        let mut buf = pt.clone();
        buf.resize(mlen + tl, 0);
        let sealed = guard(name, || a.seal(&nonce, &aad, &mut buf));
        if sealed.is_err() {
            // an AEAD that refuses this shape (empty message with empty AAD, say) refuses it for the opener as well
            let mut junk = rng.bytes(mlen + tl);
            assert!(guard(name, || a.open(&nonce, &aad, &mut junk)).is_err());
            continue;
        }
        // one-shot round trip and determinism
        let mut again = buf.clone();
        let n = guard(name, || a.open(&nonce, &aad, &mut again)).unwrap_or_else(|e| {
            panic!("{name}: a sealed message did not open ({e:?}) case {case}")
        });
        assert_eq!(n, mlen);
        assert_eq!(&again[..n], &pt[..], "{name}: round trip");

        // every length-preserving mutation of ciphertext or tag: rejected, buffer untouched, one error value
        for _ in 0..8 {
            let mut bad = flip_bit(rng, &buf).unwrap();
            let before = bad.clone();
            let r = guard(name, || a.open(&nonce, &aad, &mut bad));
            let e = r.expect_err(&format!("{name}: a flipped ciphertext/tag bit opened"));
            assert_eq!(bad, before, "{name}: a failed open changed the buffer");
            note(e, "a flipped ciphertext or tag bit");
        }
        // the associated data mutated (also truncated, extended)
        for _ in 0..4 {
            let bad_aad = mutate(rng, &aad);
            let mut b = buf.clone();
            let e = guard(name, || a.open(&nonce, &bad_aad, &mut b))
                .expect_err(&format!("{name}: mutated AAD opened"));
            note(e, "mutated associated data");
        }
        // the nonce: same length flipped, and other lengths
        if let Some(bad_nonce) = flip_bit(rng, &nonce) {
            let mut b = buf.clone();
            let e = guard(name, || a.open(&bad_nonce, &aad, &mut b))
                .expect_err(&format!("{name}: flipped nonce opened"));
            note(e, "a flipped nonce bit");
        }
        for nl in [
            0usize,
            1,
            nonce.len().saturating_sub(1),
            nonce.len() + 1,
            64,
            1000,
        ] {
            if nl == nonce.len() {
                continue;
            }
            let bad_nonce = rng.bytes(nl);
            let mut b = buf.clone();
            assert!(
                guard(name, || a.open(&bad_nonce, &aad, &mut b)).is_err(),
                "{name}: a nonce of {nl} bytes opened a message sealed under {}",
                nonce.len()
            );
        }
        // truncated and extended buffers
        for _ in 0..3 {
            let bad = mutate(rng, &buf);
            let mut b = bad.clone();
            let r = guard(name, || a.open(&nonce, &aad, &mut b));
            assert!(r.is_err(), "{name}: a length-changed ciphertext opened");
            assert_eq!(b, bad, "{name}: a failed open changed the buffer");
        }
        // pure noise
        let nl = pick_len(rng, 16, 200);
        let mut noise = rng.nasty_bytes(nl);
        assert!(guard(name, || a.open(&nonce, &aad, &mut noise)).is_err());
        // a detached open with a wrong tag length
        let (ct, tag) = buf.split_at(mlen);
        for tl2 in [0usize, 1, tl.saturating_sub(1), tl + 1, 64] {
            if tl2 == tl {
                continue;
            }
            let mut c = ct.to_vec();
            let t2 = rng.bytes(tl2);
            // a different tag length may legitimately be a different (shorter) tag of the same AEAD for a mode that
            // truncates; random bytes of that length must still not verify
            assert!(guard(name, || a.open_detached(&nonce, &aad, &mut c, &t2)).is_err());
            let _ = tag;
        }
    }
    auth_error
}

#[test]
#[cfg_attr(miri, ignore)]
fn every_aead_rejects_every_mutation_and_says_so_one_way() {
    let mut rng = Rng::new(0xA11CE);
    let list = aeads(&mut rng);
    let mut errors = Vec::new();
    for (name, a) in &list {
        let e = sweep_aead(name, a.as_ref(), &mut rng, iters(120));
        errors.push((*name, e));
    }
    // one error value for an authentication failure across the whole crate
    let first = errors[0].1.expect("an error");
    for (name, e) in &errors {
        assert_eq!(
            e.unwrap(),
            first,
            "{name}: authentication failure error differs across AEADs"
        );
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn aead_buffers_shorter_than_a_tag_are_errors_not_panics() {
    let mut rng = Rng::new(0x5407);
    for (name, a) in aeads(&mut rng) {
        let nonce = rng.bytes(a.nonce_len());
        for l in 0..a.tag_len() + 2 {
            let mut b = rng.bytes(l);
            let r = guard(name, || a.open(&nonce, b"", &mut b));
            assert!(r.is_err(), "{name}: {l} bytes opened");
            let mut b = rng.bytes(l);
            let _ = guard(name, || a.seal(&nonce, b"", &mut b));
        }
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn aead_boundary_lengths_round_trip() {
    let mut rng = Rng::new(0xB0DA);
    for (name, a) in aeads(&mut rng) {
        let nonce = rng.bytes(a.nonce_len());
        for len in boundary_lens(16, 4200) {
            let pt = rng.bytes(len);
            let aad = rng.bytes(len % 37);
            let mut buf = pt.clone();
            buf.resize(len + a.tag_len(), 0);
            if guard(name, || a.seal(&nonce, &aad, &mut buf)).is_err() {
                continue;
            }
            let mut o = buf.clone();
            let n = guard(name, || a.open(&nonce, &aad, &mut o)).unwrap();
            assert_eq!(&o[..n], &pt[..], "{name} len {len}");
            // the last bit of the last byte, and the first bit of the first
            for pos in [0, buf.len() - 1] {
                let mut bad = buf.clone();
                bad[pos] ^= 0x80;
                assert!(
                    guard(name, || a.open(&nonce, &aad, &mut bad)).is_err(),
                    "{name} len {len} pos {pos}"
                );
            }
        }
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn aead_constructors_reject_every_wrong_key_length() {
    for l in 0..=70usize {
        let key = vec![0x42u8; l];
        assert_eq!(Aes128Gcm::new(&key).is_ok(), l == 16, "gcm128 {l}");
        assert_eq!(Aes192Gcm::new(&key).is_ok(), l == 24, "gcm192 {l}");
        assert_eq!(Aes256Gcm::new(&key).is_ok(), l == 32, "gcm256 {l}");
        assert_eq!(ChaCha20Poly1305::new(&key).is_ok(), l == 32, "chacha {l}");
        assert_eq!(
            AesCcm::new(&key).is_ok(),
            matches!(l, 16 | 24 | 32),
            "ccm {l}"
        );
        assert_eq!(
            AesGcmSiv::new(&key).is_ok(),
            matches!(l, 16 | 32),
            "gcmsiv {l}"
        );
        assert_eq!(
            AesSivAead::new(&key).is_ok(),
            matches!(l, 32 | 48 | 64),
            "siv {l}"
        );
        assert_eq!(
            AesOcb::new(&key, 16).is_ok(),
            matches!(l, 16 | 24 | 32),
            "ocb {l}"
        );
        assert_eq!(Aes::new(&key).is_ok(), matches!(l, 16 | 24 | 32), "aes {l}");
    }
    let k = [7u8; 16];
    for t in 0..40usize {
        assert_eq!(
            AesOcb::new(&k, t).is_ok(),
            (1..=16).contains(&t),
            "ocb tag {t}"
        );
    }
}

/// CCM and OCB and GCM outside the fixed-size wrappers: every nonce and tag length the generic type takes.
#[test]
#[cfg_attr(miri, ignore)]
fn generic_ccm_ocb_gcm_reject_mutations_at_every_parameter() {
    let mut rng = Rng::new(0xCC11);
    let key = rng.bytes(16);
    let ccm = Ccm::new(Aes::new(&key).unwrap());
    for _ in 0..iters(300) {
        let nl = rng.range(0, 16);
        let tl = rng.range(0, 20);
        let nonce = rng.bytes(nl);
        let aad = rng.vec_below(40);
        let pt = rng.blob(16, 100);
        let mut data = pt.clone();
        let mut tag = vec![0u8; tl];
        let sealed = guard("ccm", || {
            ccm.seal_detached(&nonce, &aad, &mut data, &mut tag)
        });
        let mut probe = data.clone();
        let r = guard("ccm", || ccm.open_detached(&nonce, &aad, &mut probe, &tag));
        if sealed.is_err() {
            assert!(
                r.is_err(),
                "ccm nonce {nl} tag {tl}: open accepted what seal refused"
            );
            continue;
        }
        r.unwrap();
        assert_eq!(probe, pt);
        let bad_tag = mutate(&mut rng, &tag);
        let mut c = data.clone();
        assert!(guard("ccm", || ccm.open_detached(&nonce, &aad, &mut c, &bad_tag)).is_err());
        assert_eq!(c, data, "ccm: failed open must restore the ciphertext");
        if let Some(bad) = flip_bit(&mut rng, &data) {
            let mut c = bad.clone();
            assert!(guard("ccm", || ccm.open_detached(&nonce, &aad, &mut c, &tag)).is_err());
            assert_eq!(c, bad);
        }
    }
    for _ in 0..iters(200) {
        let tl = rng.range(0, 20);
        let ocb = Ocb::new(Aes::new(&key).unwrap(), tl);
        let Ok(ocb) = ocb else {
            continue;
        };
        let nl = rng.range(0, 20);
        let nonce = rng.bytes(nl);
        let aad = rng.vec_below(40);
        let pt = rng.blob(16, 100);
        let mut data = pt.clone();
        let mut tag = vec![0u8; tl];
        if guard("ocb", || {
            ocb.seal_detached(&nonce, &aad, &mut data, &mut tag)
        })
        .is_err()
        {
            continue;
        }
        let mut p = data.clone();
        guard("ocb", || ocb.open_detached(&nonce, &aad, &mut p, &tag)).unwrap();
        assert_eq!(p, pt);
        let bad_tag = mutate(&mut rng, &tag);
        let mut c = data.clone();
        assert!(guard("ocb", || ocb.open_detached(&nonce, &aad, &mut c, &bad_tag)).is_err());
    }
    let gcm = cryptokit::gcm::GcmWith::new(Aes::new(&key).unwrap()).unwrap();
    for _ in 0..iters(200) {
        let tl = *rng.pick(&TAG_LENS);
        let nonce = rng.vec_range(0, 40);
        let aad = rng.vec_below(40);
        let pt = rng.blob(16, 100);
        let mut data = pt.clone();
        let mut tag = vec![0u8; tl];
        if guard("gcm", || {
            gcm.seal_detached(&nonce, &aad, &mut data, &mut tag)
        })
        .is_err()
        {
            continue;
        }
        let mut p = data.clone();
        guard("gcm", || gcm.open_detached(&nonce, &aad, &mut p, &tag)).unwrap();
        assert_eq!(p, pt);
        let bad_tag = flip_bit(&mut rng, &tag).unwrap();
        let mut c = data.clone();
        assert!(guard("gcm", || gcm.open_detached(&nonce, &aad, &mut c, &bad_tag)).is_err());
        assert_eq!(c, data);
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn gmac_verify_rejects_every_mutation() {
    let mut rng = Rng::new(0x6AAC);
    let g = Gmac::new(&rng.bytes(16)).unwrap();
    for _ in 0..iters(300) {
        let iv = rng.vec_range(0, 24);
        let aad = rng.blob(16, 200);
        let tl = *rng.pick(&TAG_LENS);
        let mut tag = vec![0u8; tl];
        if guard("gmac", || g.compute(&iv, &aad, &mut tag)).is_err() {
            assert!(iv.is_empty());
            continue;
        }
        guard("gmac", || g.verify(&iv, &aad, &tag)).unwrap();
        let t2 = mutate(&mut rng, &tag);
        // a prefix of the tag is a shorter tag of the same GMAC, accepted when its length is one of TAG_LENS
        // (round 12: the oracle is the real tag of the mutated length; an extension by one octet is the true longer
        // tag one time in 256)
        let prefix = TAG_LENS.contains(&t2.len()) && {
            let mut want = vec![0u8; t2.len()];
            g.compute(&iv, &aad, &mut want).unwrap();
            want == t2
        };
        assert_eq!(guard("gmac", || g.verify(&iv, &aad, &t2)).is_ok(), prefix);
        let a2 = mutate(&mut rng, &aad);
        assert!(guard("gmac", || g.verify(&iv, &a2, &tag)).is_err());
        let i2 = mutate(&mut rng, &iv);
        assert!(guard("gmac", || g.verify(&i2, &aad, &tag)).is_err());
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn mgm_over_magma_and_kuznyechik_rejects_every_mutation() {
    let mut rng = Rng::new(0x3636);
    let key = rng.bytes(32);
    let mg = Mgm::new(Magma::new(&key).unwrap()).unwrap();
    let ku = Mgm::new(Kuznyechik::new(&key).unwrap()).unwrap();
    macro_rules! sweep {
        ($m:expr, $bl:expr, $name:expr) => {
            for _ in 0..iters(150) {
                let mut nonce = rng.bytes($bl);
                nonce[0] &= 0x7f;
                let aad = rng.blob($bl, 80);
                let pt = rng.blob($bl, 120);
                let tl = rng.range(1, $bl);
                let mut data = pt.clone();
                let mut tag = vec![0u8; tl];
                if guard($name, || {
                    $m.seal_detached(&nonce, &aad, &mut data, &mut tag)
                })
                .is_err()
                {
                    let mut c = pt.clone();
                    assert!(guard($name, || $m.open_detached(&nonce, &aad, &mut c, &tag)).is_err());
                    continue;
                }
                let mut p = data.clone();
                guard($name, || $m.open_detached(&nonce, &aad, &mut p, &tag)).unwrap();
                assert_eq!(p, pt);
                let t2 = flip_bit(&mut rng, &tag).unwrap();
                let mut c = data.clone();
                assert!(guard($name, || $m.open_detached(&nonce, &aad, &mut c, &t2)).is_err());
                assert_eq!(c, data);
                if let Some(c2) = flip_bit(&mut rng, &data) {
                    let mut c = c2.clone();
                    assert!(guard($name, || $m.open_detached(&nonce, &aad, &mut c, &tag)).is_err());
                    assert_eq!(c, c2);
                }
                let a2 = mutate(&mut rng, &aad);
                let mut c = data.clone();
                assert!(guard($name, || $m.open_detached(&nonce, &a2, &mut c, &tag)).is_err());
                // wrong nonce lengths, a nonce with the top bit set, and a tag over a block long
                for nl in [0, 1, $bl - 1, $bl + 1, 100] {
                    let n2 = rng.bytes(nl);
                    let mut c = data.clone();
                    assert!(guard($name, || $m.open_detached(&n2, &aad, &mut c, &tag)).is_err());
                }
                let mut top = nonce.clone();
                top[0] |= 0x80;
                let mut c = data.clone();
                assert!(guard($name, || $m.open_detached(&top, &aad, &mut c, &tag)).is_err());
                let long_tag = rng.bytes($bl + 1);
                let mut c = data.clone();
                assert!(
                    guard($name, || $m.open_detached(&nonce, &aad, &mut c, &long_tag)).is_err()
                );
                let mut c = data.clone();
                assert!(guard($name, || $m.open_detached(&nonce, &aad, &mut c, &[])).is_err());
            }
        };
    }
    sweep!(mg, 8, "mgm-magma");
    sweep!(ku, 16, "mgm-kuznyechik");
}

#[test]
#[cfg_attr(miri, ignore)]
fn siv_open_and_decrypt_detached_reject_every_mutation() {
    let mut rng = Rng::new(0x5171);
    for klen in [32usize, 48, 64] {
        let siv = Siv::new(&rng.bytes(klen)).unwrap();
        for _ in 0..iters(100) {
            let nad = rng.below(5);
            let ads: Vec<Vec<u8>> = (0..nad).map(|_| rng.blob(16, 60)).collect();
            let adr: Vec<&[u8]> = ads.iter().map(Vec::as_slice).collect();
            let pt = rng.blob(16, 100);
            let sealed = guard("siv", || siv.seal(&adr, &pt)).unwrap();
            assert_eq!(guard("siv", || siv.open(&adr, &sealed)).unwrap(), pt);
            let bad = mutate(&mut rng, &sealed);
            assert!(guard("siv", || siv.open(&adr, &bad)).is_err());
            // another AD vector: one string mutated, one dropped, one added
            if let Some(first) = ads.first() {
                let mut m = ads.clone();
                m[0] = mutate(&mut rng, first);
                let mr: Vec<&[u8]> = m.iter().map(Vec::as_slice).collect();
                assert!(guard("siv", || siv.open(&mr, &sealed)).is_err());
                assert!(guard("siv", || siv.open(&adr[1..], &sealed)).is_err());
            }
            let mut plus = adr.clone();
            plus.push(b"x");
            assert!(guard("siv", || siv.open(&plus, &sealed)).is_err());
            // 127 strings is over the bound: an error, not a panic
            let many: Vec<&[u8]> = (0..200).map(|_| &b"a"[..]).collect();
            assert!(guard("siv", || siv.open(&many, &sealed)).is_err());
            assert!(guard("siv", || siv.seal(&many, &pt)).is_err());
            // shorter than the 16-byte synthetic IV
            for l in 0..17 {
                let junk = rng.bytes(l);
                let _ = guard("siv", || siv.open(&adr, &junk));
            }
        }
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn key_wrap_rejects_every_mutation_with_one_error() {
    let mut rng = Rng::new(0x3394);
    for klen in [16usize, 24, 32] {
        let aes = Aes::new(&rng.bytes(klen)).unwrap();
        let mut first: Option<Error> = None;
        for _ in 0..iters(150) {
            let n = rng.range(2, 12) * 8;
            let key = rng.bytes(n);
            let w = guard("kw", || keywrap::wrap(&aes, &key)).unwrap();
            assert_eq!(guard("kw", || keywrap::unwrap(&aes, &w)).unwrap(), key);
            for _ in 0..4 {
                let bad = mutate(&mut rng, &w);
                let e = guard("kw", || keywrap::unwrap(&aes, &bad))
                    .expect_err("a mutated wrapped key unwrapped");
                // the length is public: a bad length may be told apart; every integrity failure is one value
                if bad.len() % 8 == 0 && bad.len() >= 24 {
                    match first {
                        None => first = Some(e),
                        Some(f) => assert_eq!(f, e, "kw: integrity failures differ"),
                    }
                }
            }
            // padding variant (RFC 5649)
            let plen = rng.range(1, 80);
            let pt = rng.bytes(plen);
            let wp = guard("kwp", || keywrap::wrap_with_padding(&aes, &pt)).unwrap();
            assert_eq!(
                guard("kwp", || keywrap::unwrap_with_padding(&aes, &wp)).unwrap(),
                pt
            );
            let mut pe: Option<Error> = None;
            for _ in 0..4 {
                let bad = mutate(&mut rng, &wp);
                let e = guard("kwp", || keywrap::unwrap_with_padding(&aes, &bad))
                    .expect_err("a mutated padded wrap unwrapped");
                if bad.len() % 8 == 0 && bad.len() >= 16 {
                    match pe {
                        None => pe = Some(e),
                        Some(f) => assert_eq!(
                            f, e,
                            "kwp: integrity, length-field, padding failures differ"
                        ),
                    }
                }
            }
            // noise of every length is an error or (at 2^-64) a key; never a panic
            for l in [0usize, 1, 7, 8, 15, 16, 23, 24, 25, 40, 1024] {
                let junk = rng.bytes(l);
                assert!(guard("kw", || keywrap::unwrap(&aes, &junk)).is_err());
                assert!(guard("kwp", || keywrap::unwrap_with_padding(&aes, &junk)).is_err());
            }
        }
        assert!(keywrap::wrap(&aes, &[0u8; 8]).is_err());
        assert!(keywrap::wrap(&aes, &[0u8; 17]).is_err());
        assert!(keywrap::wrap_with_padding(&aes, &[]).is_err());
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn cts_and_cbc_never_panic_and_round_trip() {
    let mut rng = Rng::new(0xC75C);
    let aes = Aes::new(&rng.bytes(16)).unwrap();
    for _ in 0..iters(300) {
        let iv: [u8; 16] = rng.array();
        let len = pick_len(&mut rng, 16, 200);
        let pt = rng.bytes(len);
        for v in [cts::Variant::Cs1, cts::Variant::Cs2, cts::Variant::Cs3] {
            let mut b = pt.clone();
            let r = guard("cts", || cts::encrypt_in_place(&aes, &iv, v, &mut b));
            let mut d = rng.bytes(len);
            let rd = guard("cts", || cts::decrypt_in_place(&aes, &iv, v, &mut d));
            assert_eq!(r.is_ok(), len >= 16);
            assert_eq!(rd.is_ok(), len >= 16);
            if r.is_ok() {
                assert_eq!(b.len(), len);
                guard("cts", || cts::decrypt_in_place(&aes, &iv, v, &mut b)).unwrap();
                assert_eq!(b, pt, "cts {v:?} round trip at {len}");
            }
        }
        let mut b = pt.clone();
        let r = guard("cbc", || cbc::encrypt_in_place(&aes, &iv, &mut b));
        assert_eq!(r.is_ok(), len % 16 == 0);
        let mut d = rng.bytes(len);
        let rd = guard("cbc", || cbc::decrypt_in_place(&aes, &iv, &mut d));
        assert_eq!(rd.is_ok(), len % 16 == 0);
        if r.is_ok() {
            guard("cbc", || cbc::decrypt_in_place(&aes, &iv, &mut b)).unwrap();
            assert_eq!(b, pt);
        }
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn mac_verifiers_reject_every_mutation() {
    let mut rng = Rng::new(0x3AC5);
    let aes = Aes::new(&rng.bytes(16)).unwrap();
    let cmac = Cmac::new(aes).unwrap();
    let xcbc = Xcbc::new(&rng.bytes(16)).unwrap();
    for _ in 0..iters(300) {
        let msg = rng.blob(16, 200);
        // CMAC, truncated tags too
        let full = cmac.mac(&msg);
        let tl = rng.range(1, 16);
        assert!(guard("cmac", || cmac.verify(&msg, &full[..tl])).is_ok());
        let bt = mutate(&mut rng, &full[..tl]);
        // a truncation of the tag is a shorter, valid tag of the same MAC
        let valid_prefix = !bt.is_empty() && bt.len() <= 16 && full[..bt.len()] == bt[..];
        assert_eq!(
            guard("cmac", || cmac.verify(&msg, &bt)).is_ok(),
            valid_prefix
        );
        assert!(guard("cmac", || cmac.verify(&msg, &[])).is_err());
        assert!(guard("cmac", || cmac.verify(&msg, &[0u8; 17])).is_err());
        let bm = mutate(&mut rng, &msg);
        assert!(guard("cmac", || cmac.verify(&bm, &full)).is_err());
        // XCBC
        let t = xcbc.mac(&msg);
        assert!(guard("xcbc", || xcbc.verify(&msg, &t)).is_ok());
        let bt = mutate(&mut rng, &t);
        let valid_prefix = !bt.is_empty() && bt.len() <= 16 && t[..bt.len()] == bt[..];
        assert_eq!(
            guard("xcbc", || xcbc.verify(&msg, &bt)).is_ok(),
            valid_prefix
        );
        assert!(guard("xcbc", || xcbc.verify(&bm, &t)).is_err());
        // HMAC
        let key = rng.blob(64, 140);
        let tag = Hmac::<Sha256>::mac(&key, &msg);
        assert!(Hmac::<Sha256>::mac(&key, &bm).as_bytes() != tag.as_bytes());
        let mk = || {
            let mut h = Hmac::<Sha256>::new(&key);
            h.update(&msg);
            h
        };
        assert!(mk().verify(tag.as_bytes()));
        let bt = mutate(&mut rng, tag.as_bytes());
        assert!(!mk().verify(&bt));
        assert!(
            !mk().verify_truncated(&bt)
                || bt.len() <= tag.len() && bt[..] == tag.as_bytes()[..bt.len()]
        );
        assert!(!mk().verify_truncated(&[]));
        assert!(!mk().verify_truncated(&[0u8; 33]));
        assert!(mk().verify_truncated(&tag.as_bytes()[..rng.range(1, 32)]));
    }
}
