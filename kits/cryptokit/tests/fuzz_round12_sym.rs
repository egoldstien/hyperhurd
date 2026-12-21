//! Round 12 fuzz and property layer, symmetric side: everything added since `fuzz_aead` and `fuzz_props` were written and
//! not covered there. UMAC (RFC 4418), Ascon (SP 800-232: hash, XOF, CXOF, AEAD with and without nonce masking),
//! BLAKE3 (streaming at random splits, the XOF seeked against read-all-then-slice, keyed and derive-key), XAES-256-GCM,
//! CRC-32, and the `*_under_policy` constructors of RC2, RC5, CAST-128, Kuznyechik, Magma and MGM against their plain
//! forms. Deterministic; see `tests/common/fuzz.rs`. Slow under Miri: all of them (`#[cfg_attr(miri, ignore)]`); about 5 s
//! natively.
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
use cryptokit::ascon::{
    self, AsconAead128, AsconCxof128, AsconHash256, AsconXof128, MAX_CUSTOM_LEN,
};
use cryptokit::blake3::Blake3;
use cryptokit::cast128::Cast128;
use cryptokit::crc32;
use cryptokit::error::Error;
use cryptokit::kuznyechik::Kuznyechik;
use cryptokit::magma::Magma;
use cryptokit::mgm::Mgm;
use cryptokit::policy::Policy;
use cryptokit::rc2::Rc2;
use cryptokit::rc5::Rc5;
use cryptokit::umac::Umac;
use cryptokit::xaes::Xaes256Gcm;
use fuzz::{Rng, boundary_lens, flip_bit, guard, hex, iters, mutate, pick_len};

/// Random split points of `n`: 0 to 6 cut positions, sorted, with edges of `block` over-represented.
fn splits(rng: &mut Rng, n: usize, block: usize) -> Vec<usize> {
    let mut cuts: Vec<usize> = (0..rng.below(7))
        .map(|_| {
            if rng.chance(3) {
                let k = rng.below(n / block + 2);
                (k * block + rng.below(3)).saturating_sub(1).min(n)
            } else {
                rng.below(n + 1)
            }
        })
        .collect();
    cuts.push(0);
    cuts.push(n);
    cuts.sort_unstable();
    cuts
}

/// A random policy: `PERMISSIVE` with the numeric floors moved.
fn random_policy(rng: &mut Rng) -> Policy {
    let mut p = match rng.below(4) {
        0 => Policy::PERMISSIVE,
        1 => Policy::FIPS,
        2 => Policy::CNSA2,
        _ => Policy::default(),
    };
    if rng.chance(2) {
        p.aes_min_key_len = *rng.pick(&[0, 16, 24, 32, 33]);
        p.aead_min_tag_len = rng.below(18);
        p.mac_min_key_len = rng.below(40);
        p.mac_min_tag_len = rng.below(20);
    }
    p
}

/// `under` against `plain`: an accepted policy form is the plain form, a refusal is a policy error or the plain error,
/// and neither panics.
fn agrees<T: PartialEq + core::fmt::Debug>(
    what: &str,
    plain: Result<T, Error>,
    under: Result<T, Error>,
    permissive: bool,
) {
    match (&plain, &under) {
        (Ok(a), Ok(b)) => assert_eq!(a, b, "{what}"),
        (Err(a), Err(b)) => assert!(
            a == b || matches!(b, Error::Policy(_)),
            "{what}: {a:?} {b:?}"
        ),
        (Ok(_), Err(Error::Policy(_))) => assert!(!permissive, "{what}: PERMISSIVE refused"),
        (a, b) => panic!("{what}: plain {a:?} but under policy {b:?}"),
    }
}

// ---- UMAC

#[test]
#[cfg_attr(miri, ignore)]
fn umac_tags_verify_and_every_mutation_is_refused() {
    let mut rng = Rng::new(0x12_0001);
    for taglen in [4usize, 8, 12, 16] {
        for _ in 0..iters(4) {
            let key = rng.bytes(16);
            let u = Umac::new(&key, taglen).unwrap();
            assert_eq!(u.tag_len(), taglen);
            // lengths around the 1024-octet L1 chunk and the 16-octet block, and the empty message
            let mut lens = boundary_lens(32, 5000);
            lens.extend([1023, 1024, 1025, 2047, 2048, 2049, 3072]);
            for &l in lens.iter().step_by(1 + rng.below(3)) {
                let msg = rng.bytes(l);
                let nonce = rng.vec_range(1, 16);
                let tag = guard("umac", || u.tag(&nonce, &msg)).unwrap();
                assert_eq!(tag.len(), taglen);
                let mut again = vec![0u8; taglen];
                u.tag_into(&nonce, &msg, &mut again).unwrap();
                assert_eq!(tag, again, "tag and tag_into differ at {l}");
                guard("umac", || u.verify(&nonce, &msg, &tag)).unwrap();
                // a mutated tag, of any length: refused (the whole tag is compared)
                let bad = mutate(&mut rng, &tag);
                assert!(
                    u.verify(&nonce, &msg, &bad).is_err(),
                    "umac tag {}",
                    hex(&bad)
                );
                // a mutated message gives another tag (a collision is 2^-(8 taglen) per try, or 2^-30 for UMAC-32)
                if taglen >= 8 {
                    let m2 = mutate(&mut rng, &msg);
                    assert!(
                        u.verify(&nonce, &m2, &tag).is_err(),
                        "umac: message {} verified under the tag of {}",
                        hex(&m2),
                        hex(&msg)
                    );
                    // the same bit flipped at the edge of a chunk
                    if !msg.is_empty() {
                        for pos in [0, msg.len() - 1, msg.len() / 2, 1023.min(msg.len() - 1)] {
                            let mut m3 = msg.clone();
                            m3[pos] ^= 1 << rng.below(8);
                            assert!(
                                u.verify(&nonce, &m3, &tag).is_err(),
                                "umac flip at {pos}/{l}"
                            );
                        }
                    }
                }
            }
            // nonce bounds
            assert!(u.tag(&[], b"m").is_err());
            assert!(u.tag(&[0u8; 17], b"m").is_err());
            assert!(u.tag(&rng.bytes(1 << 12), b"m").is_err());
            // output and tag lengths
            for l in [0usize, 1, taglen - 1, taglen + 1, 64] {
                assert!(u.tag_into(&[1], b"m", &mut vec![0u8; l]).is_err() || l == taglen);
            }
        }
        // key and tag length grid
        for kl in [0usize, 1, 15, 16, 17, 32, 4096] {
            for tl in [0usize, 1, 3, 4, 5, 8, 12, 16, 20, 1 << 20] {
                let ok = Umac::new(&rng.bytes(kl), tl).is_ok();
                assert_eq!(
                    ok,
                    kl == 16 && matches!(tl, 4 | 8 | 12 | 16),
                    "umac {kl} {tl}"
                );
            }
        }
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn umac_under_policy_is_the_plain_form_or_a_refusal() {
    let mut rng = Rng::new(0x12_0002);
    for _ in 0..iters(300) {
        let p = random_policy(&mut rng);
        let kl = *rng.pick(&[15usize, 16, 16, 16, 17]);
        let tl = *rng.pick(&[3usize, 4, 8, 12, 16]);
        let key = rng.bytes(kl);
        let plain = Umac::new(&key, tl);
        let under = Umac::new_under_policy(&key, tl, &p);
        match (&plain, &under) {
            (Ok(a), Ok(b)) => {
                let msg = rng.vec_below(100);
                let n = rng.vec_range(1, 16);
                let t = a.tag(&n, &msg).unwrap();
                assert_eq!(t, b.tag(&n, &msg).unwrap());
                let vp = a.verify(&n, &msg, &t);
                let vu = b.verify_under_policy(&n, &msg, &t, &p);
                assert!(vp.is_ok());
                assert!(vu.is_ok() || matches!(vu, Err(Error::Policy(_))));
                let bad = mutate(&mut rng, &t);
                assert!(b.verify_under_policy(&n, &msg, &bad, &p).is_err());
            }
            (Ok(_), Err(e)) => assert!(matches!(e, Error::Policy(_)), "{e:?}"),
            (Err(a), Err(b)) => assert!(a == b || matches!(b, Error::Policy(_))),
            (Err(_), Ok(_)) => panic!("under policy accepted what the plain form refused"),
        }
    }
    // PERMISSIVE never refuses a valid construction, and a floor above the key or the tag does refuse (round 12: the
    // consistency check above cannot see a policy form that dropped its checks)
    for tl in [4usize, 8, 12, 16] {
        assert!(Umac::new_under_policy(&[7u8; 16], tl, &Policy::PERMISSIVE).is_ok());
        let mut p = Policy::PERMISSIVE;
        p.mac_min_tag_len = tl + 1;
        assert!(
            matches!(
                Umac::new_under_policy(&[7u8; 16], tl, &p),
                Err(Error::Policy(_))
            ),
            "tag floor {tl}"
        );
        let mut p = Policy::PERMISSIVE;
        p.mac_min_key_len = 17;
        assert!(
            matches!(
                Umac::new_under_policy(&[7u8; 16], tl, &p),
                Err(Error::Policy(_))
            ),
            "key floor"
        );
        let u = Umac::new(&[7u8; 16], tl).unwrap();
        let tag = u.tag(&[1], b"m").unwrap();
        let mut p = Policy::PERMISSIVE;
        p.mac_min_tag_len = tl + 1;
        assert!(
            matches!(
                u.verify_under_policy(&[1], b"m", &tag, &p),
                Err(Error::Policy(_))
            ),
            "verify tag floor"
        );
        assert!(
            u.verify_under_policy(&[1], b"m", &tag, &Policy::PERMISSIVE)
                .is_ok()
        );
    }
}

// ---- Ascon

#[test]
#[cfg_attr(miri, ignore)]
fn ascon_hash_xof_and_cxof_streaming_and_squeeze_splits() {
    let mut rng = Rng::new(0x12_0003);
    for _ in 0..iters(200) {
        let n = pick_len(&mut rng, 8, 300);
        let data = rng.bytes(n);
        let cuts = splits(&mut rng, n, 8);
        // hash
        let want = AsconHash256::digest(&data);
        let mut h = AsconHash256::new();
        for w in cuts.windows(2) {
            h.update(&data[w[0]..w[1]]);
        }
        assert_eq!(h.finalize(), want, "ascon-hash split {cuts:?} of {n}");
        // XOF: one-shot, then squeezed in random pieces
        let ol = pick_len(&mut rng, 8, 200);
        let mut one = vec![0u8; ol];
        AsconXof128::xof(&data, &mut one);
        let mut x = AsconXof128::new();
        for w in cuts.windows(2) {
            x.update(&data[w[0]..w[1]]);
        }
        let mut r = x.finalize_xof();
        let mut got = vec![0u8; ol];
        let oc = splits(&mut rng, ol, 8);
        for w in oc.windows(2) {
            r.squeeze(&mut got[w[0]..w[1]]);
        }
        assert_eq!(got, one, "ascon-xof squeeze split {oc:?} of {ol}");
        // a XOF output is a prefix of a longer one
        let mut longer = vec![0u8; ol + 1 + rng.below(40)];
        AsconXof128::xof(&data, &mut longer);
        assert_eq!(&longer[..ol], &one[..]);
        // CXOF with a customization string of any length up to the limit, and over it
        let cl = *rng.pick(&[0usize, 1, 7, 8, 9, 100, 255, 256]);
        let custom = rng.bytes(cl);
        let mut one = vec![0u8; ol];
        AsconCxof128::xof(&data, &custom, &mut one).unwrap();
        let mut c = AsconCxof128::new(&custom).unwrap();
        for w in cuts.windows(2) {
            c.update(&data[w[0]..w[1]]);
        }
        let mut r = c.finalize_xof();
        let mut got = vec![0u8; ol];
        for w in oc.windows(2) {
            r.squeeze(&mut got[w[0]..w[1]]);
        }
        assert_eq!(got, one, "ascon-cxof");
        // another customization string, another stream
        if ol >= 8 {
            let mut other = vec![0u8; ol];
            let mut custom2 = mutate(&mut rng, &custom);
            custom2.truncate(MAX_CUSTOM_LEN);
            AsconCxof128::xof(&data, &custom2, &mut other).unwrap();
            assert_eq!(other == one, custom2 == custom);
        }
        let extra = rng.below(100);
        let over = rng.bytes(MAX_CUSTOM_LEN + 1 + extra);
        assert!(AsconCxof128::new(&over).is_err());
        assert!(AsconCxof128::xof(&data, &over, &mut one).is_err());
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn ascon_aead_round_trips_and_refuses_every_mutation() {
    let mut rng = Rng::new(0x12_0004);
    for masked in [false, true] {
        for _ in 0..iters(10) {
            let tl = *rng.pick(&[1usize, 4, 8, 12, 16]);
            let a = if masked {
                AsconAead128::new_with_nonce_masking(&rng.bytes(32), tl).unwrap()
            } else {
                AsconAead128::new(&rng.bytes(16), tl).unwrap()
            };
            assert_eq!(a.key_len(), if masked { 32 } else { 16 });
            for _ in 0..30 {
                let mlen = pick_len(&mut rng, 16, 200);
                let alen = pick_len(&mut rng, 16, 100);
                let nonce = rng.bytes(16);
                let aad = rng.bytes(alen);
                let pt = rng.bytes(mlen);
                let mut buf = pt.clone();
                buf.resize(mlen + tl, 0);
                guard("ascon", || a.seal(&nonce, &aad, &mut buf)).unwrap();
                let sealed = buf.clone();
                let mut back = sealed.clone();
                let n = guard("ascon", || a.open(&nonce, &aad, &mut back)).unwrap();
                assert_eq!(&back[..n], &pt[..]);
                // seal_detached and open_detached agree with seal and open
                let mut d = pt.clone();
                let mut tag = vec![0u8; tl];
                a.seal_detached(&nonce, &aad, &mut d, &mut tag).unwrap();
                assert_eq!([d.as_slice(), tag.as_slice()].concat(), sealed);
                // every mutation of the sealed message, the nonce and the AAD is refused, and leaves the buffer alone.
                // A 1-octet tag is forgeable by chance, as it must be.
                if tl >= 4 {
                    let bad = mutate(&mut rng, &sealed);
                    let mut b = bad.clone();
                    let r = a.open(&nonce, &aad, &mut b);
                    if bad.len() == sealed.len() {
                        assert!(r.is_err(), "ascon accepted a mutated message");
                        assert_eq!(b, bad, "a failed open changed the buffer");
                    }
                    let bn = flip_bit(&mut rng, &nonce).unwrap();
                    let mut b = sealed.clone();
                    assert!(a.open(&bn, &aad, &mut b).is_err());
                    let ba = mutate(&mut rng, &aad);
                    let mut b = sealed.clone();
                    assert!(a.open(&nonce, &ba, &mut b).is_err());
                }
                // the policy constructor refuses a tag below the floor
                let mut p = Policy::PERMISSIVE;
                p.aead_min_tag_len = tl + 1;
                assert!(matches!(
                    AsconAead128::new_under_policy(&[3u8; 16], tl, &p),
                    Err(Error::Policy(_))
                ));
                // (PERMISSIVE itself floors an AEAD tag at 4 octets)
                assert_eq!(
                    AsconAead128::new_under_policy(&[3u8; 16], tl, &Policy::PERMISSIVE).is_ok(),
                    tl >= 4
                );
                // wrong nonce and tag lengths
                let mut b = sealed.clone();
                assert!(a.open(&nonce[1..], &aad, &mut b).is_err());
                assert!(a.seal_detached(&[0u8; 17], &aad, &mut d, &mut tag).is_err());
                let mut short = vec![0u8; tl + 1];
                assert!(a.seal_detached(&nonce, &aad, &mut d, &mut short).is_err());
            }
        }
    }
    // key and tag length grid
    for kl in [0usize, 15, 16, 17, 32, 33] {
        for tl in [0usize, 1, 16, 17, 255] {
            assert_eq!(
                AsconAead128::new(&rng.bytes(kl), tl).is_ok(),
                kl == 16 && (1..=16).contains(&tl)
            );
            assert_eq!(
                AsconAead128::new_with_nonce_masking(&rng.bytes(kl), tl).is_ok(),
                kl == 32 && (1..=16).contains(&tl)
            );
        }
    }
}

// ---- BLAKE3

#[test]
#[cfg_attr(miri, ignore)]
fn blake3_streaming_xof_seek_and_modes() {
    let mut rng = Rng::new(0x12_0005);
    for _ in 0..iters(60) {
        // lengths at the chunk (1024) and tree edges
        let n = *rng.pick(&[
            0usize,
            1,
            63,
            64,
            65,
            1023,
            1024,
            1025,
            2047,
            2048,
            2049,
            3072,
            3073,
            4096,
            4097,
            8192,
            8193,
            31 * 1024 + 1,
            5000,
            100,
        ]);
        let n = if rng.chance(3) { rng.below(10_000) } else { n };
        let data = rng.bytes(n);
        let key: [u8; 32] = rng.array();
        let cuts = splits(&mut rng, n, 64);
        let cuts_k = splits(&mut rng, n, 1024);
        for mode in 0..3 {
            let (mut s, oneshot_xof): (Blake3, Blake3) = match mode {
                0 => (Blake3::new(), {
                    let mut o = Blake3::new();
                    o.update(&data);
                    o
                }),
                1 => (Blake3::new_keyed(&key), {
                    let mut o = Blake3::new_keyed(&key);
                    o.update(&data);
                    o
                }),
                _ => (Blake3::new_derive_key(&key[..rng.below(33)]), Blake3::new()),
            };
            if mode == 2 {
                // derive_key one-shot against the streaming constructor
                let cl = rng.below(40);
                let ctx = rng.bytes(cl);
                let mut s2 = Blake3::new_derive_key(&ctx);
                for w in cuts.windows(2) {
                    s2.update(&data[w[0]..w[1]]);
                }
                let ol = rng.below(200);
                let mut a = vec![0u8; ol];
                s2.finalize_into(&mut a);
                let mut b = vec![0u8; ol];
                Blake3::derive_key(&ctx, &data, &mut b);
                assert_eq!(a, b, "derive_key vs streaming, {n}");
                continue;
            }
            for w in cuts.windows(2) {
                s.update(&data[w[0]..w[1]]);
            }
            let mut s_k = if mode == 0 {
                Blake3::new()
            } else {
                Blake3::new_keyed(&key)
            };
            for w in cuts_k.windows(2) {
                s_k.update(&data[w[0]..w[1]]);
            }
            let want = oneshot_xof.finalize();
            assert_eq!(
                s.finalize(),
                want,
                "blake3 mode {mode} split {cuts:?} of {n}"
            );
            assert_eq!(
                s_k.finalize(),
                want,
                "blake3 mode {mode} split {cuts_k:?} of {n}"
            );
            assert_eq!(
                want,
                if mode == 0 {
                    Blake3::hash(&data)
                } else {
                    Blake3::keyed_hash(&key, &data)
                }
            );
            // the XOF: read everything, then seek and read slices, and read in random pieces
            let total = rng.range(32, 700);
            let mut all = vec![0u8; total];
            s.finalize_xof().fill(&mut all);
            let mut fin = vec![0u8; total];
            s.finalize_into(&mut fin);
            assert_eq!(all, fin);
            assert_eq!(&all[..32], &want[..]);
            for _ in 0..6 {
                let from = rng.below(total);
                let len = rng.below(total - from + 1);
                let mut r = s.finalize_xof();
                r.seek(from as u64);
                assert_eq!(r.position(), from as u64);
                let mut got = vec![0u8; len];
                r.fill(&mut got);
                assert_eq!(got, &all[from..from + len], "seek {from} len {len}");
                assert_eq!(r.position(), (from + len) as u64);
            }
            let mut r = s.finalize_xof();
            let mut got = vec![0u8; total];
            let oc = splits(&mut rng, total, 64);
            for w in oc.windows(2) {
                r.fill(&mut got[w[0]..w[1]]);
            }
            assert_eq!(got, all, "fill pieces {oc:?}");
            // seeking back
            r.seek(0);
            let mut again = vec![0u8; total.min(10)];
            r.fill(&mut again);
            assert_eq!(&again[..], &all[..again.len()]);
            // a clone continues independently
            let mut c = s.clone();
            c.update(b"x");
            assert_ne!(c.finalize(), want);
            assert_eq!(s.finalize(), want);
        }
    }
    // an enormous seek is only arithmetic
    let mut r = Blake3::new().finalize_xof();
    r.seek(u64::MAX - 64);
    let mut out = [0u8; 8];
    guard("blake3", || r.fill(&mut out));
}

#[test]
#[cfg_attr(miri, ignore)]
fn blake3_keyed_under_policy_matches_the_plain_form() {
    let mut rng = Rng::new(0x12_0006);
    for _ in 0..iters(200) {
        let p = random_policy(&mut rng);
        let key: [u8; 32] = rng.array();
        let data = rng.vec_below(300);
        let plain = Blake3::keyed_hash(&key, &data);
        match Blake3::new_keyed_under_policy(&key, &p) {
            Ok(mut b) => {
                b.update(&data);
                assert_eq!(b.finalize(), plain);
            }
            Err(e) => assert!(matches!(e, Error::Policy(_)), "{e:?}"),
        }
    }
    assert!(Blake3::new_keyed_under_policy(&[1u8; 32], &Policy::PERMISSIVE).is_ok());
    // the profiles that do not name BLAKE3 refuse it (if either of them does list it, this line says so)
    let fips = Blake3::new_keyed_under_policy(&[1u8; 32], &Policy::FIPS);
    assert!(fips.is_err(), "Policy::FIPS allows BLAKE3");
}

// ---- XAES-256-GCM

#[test]
#[cfg_attr(miri, ignore)]
fn xaes_round_trips_and_refuses_every_mutation() {
    let mut rng = Rng::new(0x12_0007);
    for _ in 0..iters(6) {
        let a = Xaes256Gcm::new(&rng.bytes(32)).unwrap();
        for _ in 0..40 {
            let mlen = pick_len(&mut rng, 16, 300);
            let alen = pick_len(&mut rng, 16, 100);
            let nonce = rng.bytes(24);
            let aad = rng.bytes(alen);
            let pt = rng.bytes(mlen);
            let mut buf = pt.clone();
            buf.resize(mlen + 16, 0);
            guard("xaes", || a.seal(&nonce, &aad, &mut buf)).unwrap();
            let sealed = buf.clone();
            let mut b = sealed.clone();
            let n = guard("xaes", || a.open(&nonce, &aad, &mut b)).unwrap();
            assert_eq!(&b[..n], &pt[..]);
            // two nonces that differ only in the second half still give different ciphertext
            let mut n2 = nonce.clone();
            n2[20] ^= 1;
            let mut b2 = pt.clone();
            b2.resize(mlen + 16, 0);
            a.seal(&n2, &aad, &mut b2).unwrap();
            assert_ne!(b2, sealed);
            let bad = mutate(&mut rng, &sealed);
            let mut b = bad.clone();
            assert!(
                a.open(&nonce, &aad, &mut b).is_err(),
                "xaes accepted a mutation"
            );
            if bad.len() == sealed.len() {
                assert_eq!(b, bad);
            }
            let mut b = sealed.clone();
            assert!(a.open(&mutate(&mut rng, &nonce), &aad, &mut b).is_err());
            let mut b = sealed.clone();
            assert!(a.open(&nonce, &mutate(&mut rng, &aad), &mut b).is_err());
        }
    }
    for kl in [0usize, 16, 24, 31, 32, 33, 64] {
        assert_eq!(Xaes256Gcm::new(&rng.bytes(kl)).is_ok(), kl == 32);
    }
    // a key floor above AES-256 refuses, PERMISSIVE accepts
    let mut high = Policy::PERMISSIVE;
    high.aes_min_key_len = 33;
    assert!(matches!(
        Xaes256Gcm::new_under_policy(&[1u8; 32], &high),
        Err(Error::Policy(_))
    ));
    assert!(Xaes256Gcm::new_under_policy(&[1u8; 32], &Policy::PERMISSIVE).is_ok());
    // under a policy
    for _ in 0..iters(100) {
        let p = random_policy(&mut rng);
        let kl = *rng.pick(&[31usize, 32, 33]);
        let key = rng.bytes(kl);
        agrees(
            "xaes",
            Xaes256Gcm::new(&key).map(|_| ()),
            Xaes256Gcm::new_under_policy(&key, &p).map(|_| ()),
            false,
        );
    }
}

// ---- CRC-32

#[test]
#[cfg_attr(miri, ignore)]
fn crc32_update_is_streaming_and_linear() {
    let mut rng = Rng::new(0x12_0008);
    for _ in 0..iters(300) {
        let n = pick_len(&mut rng, 4, 500);
        let data = rng.bytes(n);
        let cuts = splits(&mut rng, n, 4);
        let mut c = 0u32;
        for w in cuts.windows(2) {
            c = crc32::update(c, &data[w[0]..w[1]]);
        }
        assert_eq!(c, crc32::crc32(&data));
        // CRC is affine over GF(2): crc(a ^ b ^ c) = crc(a) ^ crc(b) ^ crc(c) for equal lengths
        let a = rng.bytes(n);
        let b = rng.bytes(n);
        let z = vec![0u8; n];
        let x: Vec<u8> = data
            .iter()
            .zip(&a)
            .zip(&b)
            .map(|((p, q), r)| p ^ q ^ r)
            .collect();
        assert_eq!(
            crc32::crc32(&x),
            crc32::crc32(&data) ^ crc32::crc32(&a) ^ crc32::crc32(&b),
            "CRC-32 is not affine at {n}"
        );
        let _ = z;
        // a single bit flip always changes it (CRC-32 detects every burst up to 32 bits)
        if let Some(m) = flip_bit(&mut rng, &data) {
            assert_ne!(crc32::crc32(&m), crc32::crc32(&data));
        }
    }
    assert_eq!(crc32::crc32(b"123456789"), 0xCBF4_3926);
}

// ---- the `_under_policy` constructors of the block ciphers

#[test]
#[cfg_attr(miri, ignore)]
fn block_cipher_under_policy_constructors_are_the_plain_form_or_a_refusal() {
    let mut rng = Rng::new(0x12_0009);
    let block = [0x5Au8; 8];
    for _ in 0..iters(300) {
        let p = random_policy(&mut rng);
        let permissive = p == Policy::PERMISSIVE;
        let kl = rng.below(140);
        let key = rng.bytes(kl);
        let bits = *rng.pick(&[0usize, 1, 40, 64, 128, 1024, 1025]);
        // RC2 and RC5 and CAST-128 are legacy ciphers: a policy may refuse them, a PERMISSIVE one does not
        let mut e = block;
        let plain = Rc2::new(&key, bits).map(|c| {
            use cryptokit::blockcipher::BlockCipher;
            let mut b = block;
            c.encrypt_block(&mut b);
            b
        });
        let under = Rc2::new_under_policy(&key, bits, &p).map(|c| {
            use cryptokit::blockcipher::BlockCipher;
            let mut b = block;
            c.encrypt_block(&mut b);
            b
        });
        agrees("rc2", plain, under, permissive);
        let rounds = *rng.pick(&[0usize, 1, 12, 16, 255, 256]);
        let enc5 = |c: Rc5| {
            use cryptokit::blockcipher::BlockCipher;
            let mut b = block;
            c.encrypt_block(&mut b);
            b
        };
        agrees(
            "rc5",
            Rc5::new(&key, rounds).map(enc5),
            Rc5::new_under_policy(&key, rounds, &p).map(enc5),
            permissive,
        );
        let enc_c = |c: Cast128| {
            use cryptokit::blockcipher::BlockCipher;
            let mut b = block;
            c.encrypt_block(&mut b);
            b
        };
        agrees(
            "cast128",
            Cast128::new(&key).map(enc_c),
            Cast128::new_under_policy(&key, &p).map(enc_c),
            permissive,
        );
        let enc_k = |c: Kuznyechik| {
            use cryptokit::blockcipher::BlockCipher;
            let mut b = [0x5Au8; 16];
            c.encrypt_block(&mut b);
            b
        };
        let kl32 = *rng.pick(&[31usize, 32, 32, 33]);
        let key32 = rng.bytes(kl32);
        agrees(
            "kuznyechik",
            Kuznyechik::new(&key32).map(enc_k),
            Kuznyechik::new_under_policy(&key32, &p).map(enc_k),
            permissive,
        );
        let enc_m = |c: Magma| {
            use cryptokit::blockcipher::BlockCipher;
            let mut b = block;
            c.encrypt_block(&mut b);
            b
        };
        agrees(
            "magma",
            Magma::new(&key32).map(enc_m),
            Magma::new_under_policy(&key32, &p).map(enc_m),
            permissive,
        );
        // MGM under a policy: the cipher and the tag length
        if let (Ok(c1), Ok(c2)) = (Magma::new(&key32), Magma::new(&key32)) {
            let plain = Mgm::new(c1);
            let under = Mgm::new_under_policy(c2, &p);
            match (plain, under) {
                (Ok(_), Ok(_)) => {}
                (Ok(_), Err(e)) => assert!(matches!(e, Error::Policy(_)) && !permissive, "{e:?}"),
                (Err(_), Err(_)) => {}
                (Err(e), Ok(_)) => {
                    panic!("mgm: under policy accepted what the plain form refused: {e:?}")
                }
            }
        }
        let _ = &mut e;
    }
    // a PERMISSIVE policy accepts every valid legacy shape
    assert!(Rc2::new_under_policy(&[1u8; 16], 128, &Policy::PERMISSIVE).is_ok());
    assert!(Rc5::new_under_policy(&[1u8; 16], 12, &Policy::PERMISSIVE).is_ok());
    assert!(Cast128::new_under_policy(&[1u8; 16], &Policy::PERMISSIVE).is_ok());
}
