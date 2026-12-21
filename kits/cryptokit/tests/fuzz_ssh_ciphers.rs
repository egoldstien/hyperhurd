//! Fuzz and property layer for the SSH cipher round: Blowfish, Twofish, Serpent, IDEA (random key lengths: never a panic, an
//! accepted key round-trips every mode, the `_under_policy` constructor is the plain form or a refusal), `bcrypt_pbkdf`
//! (random shapes at a low round count: deterministic, no panic, the domain refused) and the SSH ChaCha20-Poly1305 (random
//! packets round-trip; every mutated ciphertext, tag, sequence number or length never opens). Deterministic; see
//! `tests/common/fuzz.rs`. Slow under Miri: all of them (`#[cfg_attr(miri, ignore)]`); about 2 s natively.
#![cfg(feature = "full")]
#![allow(
    dead_code,
    unused_imports,
    clippy::pedantic,
    clippy::type_complexity,
    clippy::too_many_lines,
    clippy::needless_range_loop,
    clippy::useless_vec,
    unknown_lints
)]

#[path = "common/fuzz.rs"]
mod fuzz;

use cryptokit::blockcipher::BlockCipher;
use cryptokit::error::Error;
use cryptokit::policy::Policy;
use fuzz::{Rng, flip_bit, guard, iters, mutate};

/// A random buffer of whole blocks (up to 12) through ECB and CBC, both directions, and CTR when `ctr` is built.
fn modes<C: BlockCipher>(rng: &mut Rng, c: &C, label: &str) {
    let n = rng.below(12) * C::BLOCK_LEN;
    let data = rng.bytes(n);
    let mut b = data.clone();
    for ch in b.chunks_exact_mut(C::BLOCK_LEN) {
        let mut blk = C::Block::default();
        blk.as_mut().copy_from_slice(ch);
        c.encrypt_block(&mut blk);
        ch.copy_from_slice(blk.as_ref());
    }
    if n > 0 {
        assert_ne!(b, data, "{label}: ECB changed nothing");
    }
    for ch in b.chunks_exact_mut(C::BLOCK_LEN) {
        let mut blk = C::Block::default();
        blk.as_mut().copy_from_slice(ch);
        c.decrypt_block(&mut blk);
        ch.copy_from_slice(blk.as_ref());
    }
    assert_eq!(b, data, "{label}: ECB round trip");
    let mut iv = C::Block::default();
    rng.fill(iv.as_mut());
    cryptokit::cbc::encrypt_in_place(c, &iv, &mut b).unwrap();
    cryptokit::cbc::decrypt_in_place(c, &iv, &mut b).unwrap();
    assert_eq!(b, data, "{label}: CBC round trip");
    #[cfg(feature = "ctr")]
    {
        let bits = (C::BLOCK_LEN * 8) as u32;
        let len = rng.below(200);
        let d2 = rng.bytes(len);
        let mut e = d2.clone();
        cryptokit::ctr::apply_in_place(c, &iv, bits, &mut e).unwrap();
        cryptokit::ctr::apply_in_place(c, &iv, bits, &mut e).unwrap();
        assert_eq!(e, d2, "{label}: CTR round trip");
    }
}

fn first_block<C: BlockCipher>(c: &C) -> Vec<u8> {
    let mut b = C::Block::default();
    for (i, x) in b.as_mut().iter_mut().enumerate() {
        *x = i as u8 ^ 0x5a;
    }
    c.encrypt_block(&mut b);
    b.as_ref().to_vec()
}

/// `under` against `plain`: an accepted policy form is the plain form, a refusal is a policy error or the plain error.
fn agrees(
    what: &str,
    plain: Result<Vec<u8>, Error>,
    under: Result<Vec<u8>, Error>,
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

fn random_policy(rng: &mut Rng) -> Policy {
    match rng.below(4) {
        0 => Policy::PERMISSIVE,
        1 => Policy::FIPS,
        2 => Policy::CNSA2,
        _ => Policy::default(),
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn ciphers_take_random_keys_without_panicking_and_round_trip() {
    let mut rng = Rng::new(0x13_0001);
    for _ in 0..iters(150) {
        let kl = rng.below(80);
        let key = rng.bytes(kl);
        let p = random_policy(&mut rng);
        let permissive = p == Policy::PERMISSIVE;
        #[cfg(feature = "blowfish")]
        {
            use cryptokit::blowfish::Blowfish;
            let plain = guard("blowfish", || Blowfish::new(&key));
            if let Ok(c) = &plain {
                modes(&mut rng, c, "blowfish");
            } else {
                assert!(!(4..=56).contains(&kl));
            }
            agrees(
                "blowfish",
                plain.map(|c| first_block(&c)),
                Blowfish::new_under_policy(&key, &p).map(|c| first_block(&c)),
                permissive,
            );
        }
        #[cfg(feature = "twofish")]
        {
            use cryptokit::twofish::Twofish;
            let plain = guard("twofish", || Twofish::new(&key));
            if let Ok(c) = &plain {
                modes(&mut rng, c, "twofish");
            } else {
                assert!(!matches!(kl, 16 | 24 | 32));
            }
            agrees(
                "twofish",
                plain.map(|c| first_block(&c)),
                Twofish::new_under_policy(&key, &p).map(|c| first_block(&c)),
                permissive,
            );
        }
        #[cfg(feature = "serpent")]
        {
            use cryptokit::serpent::Serpent;
            let plain = guard("serpent", || Serpent::new(&key));
            if let Ok(c) = &plain {
                modes(&mut rng, c, "serpent");
            } else {
                assert!(!(16..=32).contains(&kl));
            }
            agrees(
                "serpent",
                plain.map(|c| first_block(&c)),
                Serpent::new_under_policy(&key, &p).map(|c| first_block(&c)),
                permissive,
            );
        }
        #[cfg(feature = "idea")]
        {
            use cryptokit::idea::Idea;
            let plain = guard("idea", || Idea::new(&key));
            if let Ok(c) = &plain {
                modes(&mut rng, c, "idea");
            } else {
                assert_ne!(kl, 16);
            }
            agrees(
                "idea",
                plain.map(|c| first_block(&c)),
                Idea::new_under_policy(&key, &p).map(|c| first_block(&c)),
                permissive,
            );
        }
    }
    // every valid length accepted under a PERMISSIVE policy, refused under the FIPS profile
    #[cfg(feature = "twofish")]
    for n in [16usize, 24, 32] {
        assert!(
            cryptokit::twofish::Twofish::new_under_policy(&vec![1u8; n], &Policy::PERMISSIVE)
                .is_ok()
        );
        assert!(matches!(
            cryptokit::twofish::Twofish::new_under_policy(&vec![1u8; n], &Policy::FIPS),
            Err(Error::Policy(_))
        ));
    }
}

#[cfg(feature = "bcrypt-pbkdf")]
#[test]
#[cfg_attr(miri, ignore)]
fn bcrypt_pbkdf_random_shapes_are_deterministic_and_never_panic() {
    use cryptokit::bcrypt_pbkdf::{MAX_OUTPUT_LEN, bcrypt_pbkdf, bcrypt_pbkdf_under_policy};
    let mut rng = Rng::new(0x13_0002);
    for _ in 0..iters(12) {
        let pw = rng.vec_below(100);
        let salt = rng.vec_below(40);
        let rounds = rng.below(4) as u32; // 0 is refused
        let outlen = *rng.pick(&[0usize, 1, 31, 32, 33, 65, 100, MAX_OUTPUT_LEN + 1]);
        let mut a = vec![0u8; outlen];
        let mut b = vec![0u8; outlen];
        let ra = guard("bcrypt", || bcrypt_pbkdf(&pw, &salt, rounds, &mut a));
        let rb = bcrypt_pbkdf(&pw, &salt, rounds, &mut b);
        assert_eq!(ra, rb);
        let valid = !pw.is_empty()
            && !salt.is_empty()
            && rounds >= 1
            && (1..=MAX_OUTPUT_LEN).contains(&outlen);
        assert_eq!(
            ra.is_ok(),
            valid,
            "pw {} salt {} rounds {rounds} len {outlen}",
            pw.len(),
            salt.len()
        );
        if valid {
            assert_eq!(a, b);
            let mut c = vec![0u8; outlen];
            let mut pw2 = pw.clone();
            pw2[0] ^= 1;
            bcrypt_pbkdf(&pw2, &salt, rounds, &mut c).unwrap();
            assert_ne!(a, c, "the first password octet is ignored");
            let mut salt2 = salt.clone();
            salt2[0] ^= 1;
            bcrypt_pbkdf(&pw, &salt2, rounds, &mut c).unwrap();
            assert_ne!(a, c, "the first salt octet is ignored");
            let p = random_policy(&mut rng);
            let mut d = vec![0u8; outlen];
            match bcrypt_pbkdf_under_policy(&pw, &salt, rounds, &mut d, &p) {
                Ok(()) => assert_eq!(a, d),
                Err(e) => assert!(matches!(e, Error::Policy(_)) && p != Policy::PERMISSIVE),
            }
        }
    }
}

#[cfg(feature = "ssh-chacha")]
#[test]
#[cfg_attr(miri, ignore)]
fn ssh_chacha_round_trips_and_rejects_every_mutation() {
    use cryptokit::sshchacha::{KEY_LEN, SshChaCha20Poly1305, TAG_LEN};
    let mut rng = Rng::new(0x13_0003);
    for _ in 0..iters(150) {
        let key = rng.bytes(KEY_LEN);
        let c = SshChaCha20Poly1305::new(&key).unwrap();
        let seq = if rng.chance(4) {
            u64::from(u32::MAX)
        } else {
            rng.u64() & 0xffff_ffff
        };
        let aad = if rng.chance(3) { 0 } else { 4 };
        let n = aad + rng.below(400);
        let plain = rng.bytes(n);
        let mut buf = plain.clone();
        let tag = guard("seal", || c.seal(seq, aad, &mut buf)).unwrap();
        if n > aad + 8 {
            assert_ne!(buf[aad..], plain[aad..]);
        }
        let ct = buf.clone();
        // the length can be read before the rest
        if aad == 4 {
            let l: [u8; 4] = ct[..4].try_into().unwrap();
            assert_eq!(c.decrypt_length(seq, &l).unwrap(), plain[..4]);
        }
        // every single mutation fails and leaves the buffer as it was
        let mut bad_tag = tag;
        bad_tag[rng.below(TAG_LEN)] ^= 1 << rng.below(8);
        assert!(c.open(seq, aad, &mut buf, &bad_tag).is_err());
        assert_eq!(buf, ct);
        assert!(c.open(seq ^ 1, aad, &mut buf, &tag).is_err());
        if let Some(m) = flip_bit(&mut rng, &ct) {
            let mut m = m;
            assert!(c.open(seq, aad, &mut m, &tag).is_err());
        }
        if !ct.is_empty() {
            let mut shorter = ct.clone();
            shorter.pop();
            if shorter.len() >= aad {
                assert!(c.open(seq, aad, &mut shorter, &tag).is_err());
            }
        }
        c.open(seq, aad, &mut buf, &tag).unwrap();
        assert_eq!(buf, plain);
    }
    // an `aad_len` beyond the buffer is refused, not a panic
    let c = SshChaCha20Poly1305::new(&[0; KEY_LEN]).unwrap();
    assert!(c.seal(0, 5, &mut [0u8; 4]).is_err());
    assert!(c.open(0, 5, &mut [0u8; 4], &[0; TAG_LEN]).is_err());
}
