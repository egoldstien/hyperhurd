//! Big-integer tests: published-style known answers (generated with an independent big-integer
//! implementation from a fixed seed), algebraic identities on random inputs, and refusals.
#![cfg(feature = "bignum")]
#![allow(clippy::many_single_char_names)] // hash and number-theory notation
#![allow(clippy::doc_markdown)] // docs name protocol fields such as CertificateVerify

#[path = "common/public_key_support.rs"]
mod common;

use common::{Rng, uint_hex};
use cryptokit::bignum::{MAX_BITS, Uint};
use cryptokit::error::Error;

const MODEXP_M: &str = "f02891c9b0ecd31fe4ff5cd52e6064425f3d5012f8a8802f97cf927fe49ba9ed1376fc15a0aa01205f27112a0563b46be15dd35f55dc1ef1a484f1748d2ab5402d0705275f3f9a0c34262e598f6d470dd57b64f787280717fd9ca09719a06ba02c21a4b6c51a19903440b0841534f73a5a486531020173e07d81d544bb08d0dd";
const MODEXP_A: &str = "b096f26acb935e320b435354c1fc13609af52b1617d9604d41eed966b00463893efc6ae0e51405dc3a332b333cb5755b6f92b043d30b8670cc7fc5fb8e29aaf9b1c8f1b0e4449c96c4e47be0224bfa882290acc7a900a1c69e323b0ef96625029af578d8ed8d43c942802afab277a35c3a021be31f96f6ebf160890d93";
const MODEXP_E: &str = "fedc7b332e3904b15aa819b8d2114dbb3ba2b94abfa4fc06eccd3f2800446cf0c4298b58ecb24e7e28205af37c9a6a919d24fbdc47af4800a55c08b77b4582383ae35e333df8078a7320887f0d8fa442117bd4e6c6d836a7b0099b6a03e6cc1821edafa6388b6bc5c5a6eeeffa50595d8ac606ad9b6f2b1633cee0b663141804";
const MODEXP_R: &str = "5915f925dd33cde332a80eb9f29cd2399ed720f1e73907814ad6be2ff0696bfbf0bf35d1a95ee0209b9f403fc2874399484f71393e96b65107d693d7e3f60145b73af54338fb7c46d2078c1fb72b269a605d167543b09a3a825cdfeac7ca11d7389ac0589cd095887d755d61ddbf68d25100040877f833f9eb0ddbfcd0c742df";
const MODEXP2_M: &str = "f6b2f035f152a822cd9c269474c3645c49b7d6184f93128757a19ff2625c245a82d424a91cc248756aac44fe0c4a57332f8fa4ffcd0633122ada129f3ec8d3fa4787675c685fe4a13e23d41d9340198f8efd03374559f614698036be355ca022e37ac6e83a46eea5d25a061146d6a8b2062277103c859b1e8282e5e194b3b8c48ed67cd1a5f5e1ca9449ac51d724c015bcbb4426db2283c54f1cba7b79bbcb920d6ba23fa09cf0fa2300957faed4914fed59bd3a9fda995ea1917604ffbf5b87aa59b064e6d3b0775bfbbd2a1924fb8a974ca429ae9311320918d60b1f6a71e8d4b6d94ff23e31c2ad643c243d66a0c82f88b732d761ae0f547289de824e5a3f";
const MODEXP2_A: &str = "5ba4bf855a4fc6468f72ee267f4af87a3681603dc318291585bf059e057a4bd1fbb83372ad2f683372067a052ae0238da27a41a9a5fb7cb538fa4fb3e1c69d94ab1fed62cb94d518e92e4a1be620c7e24f8d1501c5e5e60ea734f2da25d836061028ba7650c482ad028baac2d52383f5a3c7e13d9ee277e26bb8c842d3ebf5b55381f8079ebf138a7ede13b813856565f6117d47f5eead8fe89fb1e659a22955e912e714b97474ff6c57bfe8bfe79136afc2067170cfe7ab6b8cb00840ab657b6e3c7fa95ba41b6fb9e67eff61eafdc069c6c22f8fb3ed8019cd8eaba16497b3af1924501352e5469f33f63df0b7eb1cf23fc809c5daa6a8c0b4d141a68e2b29";
const MODEXP2_E: &str = "10001";
const MODEXP2_R: &str = "972c03cda743eb16c608d12a2f434ba6f246cd6d0b2bff7153accb1d60137e4f82b6871367db63e85c84cd752114dd7adc1a804057126bd2f153649f5b3d6b23f6cd2943104b92c4fc035494360c8a74386cda1a6e1b42d4110e2df62c545bcccf19d66666b41ae4614809b3125ac267c8f453c5e27e8ee5a4cf1142fae10a97799ffbf2daaf8ae035e01486d2d9a13719bf41986f6fe68c9762f9b472530c4d921d80f7ce6e7fdbf08aeac846c9fd3d23bf01b4d6835c9c82231bbe8912c401ce27da5924411a1c2ad725c55bd539bbeda9ba2d238ac8feb59accfa5b743ca12956aa76ba9dcb6322e35423a5a04c9fef6f4056b2877e1da5a675a1126e6113";
const DIV_X: &str = "fb6eaba7bec1fe2b97f6646f5c9d6d8730a2fbe61d53ee2421433bfbd420de7e7d9db6e087e070ec4d941cf4c020c733906e1391f8102feb2266cd00f60d266852abb421745b8858604c074b102c37e070e3d1bf500628d94d7c45c7eeec9bdb821fd075193f27a6d1d10bc3acf40c30a6ce235ce864f041d9efd158cc3f23e28d4b113dff194ce9eccd2a93106812a773fb76663d5c813037f4359c119acc3df5e35f8579e34fdd39fcf73698ed15f13066c8be2a82da3d5ce92ac";
const DIV_Y: &str = "cc4af0c39fc4d32b0eee0f6d469ef10423d2695db93b273161456e30d8eb2951ab66562afd58e3c42ec4d19fc29b0f594a83042131b979fcb930958046f504ceb968649bfd494214cfa6185788d4157a1397e46b8cb323b";
const DIV_Q: &str = "13b121e3dcf3078d53fb50cba8de7250a84d073045b9afd1d05acd6c7b158fc5c5ab2c76eca2c89789399d8f89afd9090a52985cdb9b1a4cca0ed88fc711aa19686cbb3070e5b2cc43f7f7a81ac364fc139e2dd0c63f90bf2ff6e8dbca45c8f1bd1cad770";
const DIV_R: &str = "52d658bd7582c66f0470502c10a7073f70f404b2154ff31dbc99adb72e6a35e02f8b1cbcd1990ebac4f2bdec61373f714dd0409d4a30f89cbfcf62872a20163b45eaa5e760b69be6f577d3bd0f04c21d81693ef882b0bdc";
const INV_A: &str = "858f791ca133f6172cc3991d38f016c254adcaa2310eb0650b8b6ad4f627d92f88a6790e3fe20443698882dcef153a18d72bc2657804c5b165c4f54800f3a";
const INV_M: &str = "1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
const INV_R: &str = "99e2c9ba1909aab979ae7b5f080c9caec7bd8634390cf7f37f5d9fabebd32caf1d587c4c94c044fd34e7760c6d0af04e88a3a8bfca96ef5476e9c58683fd9d4a46";
const MUL_X: &str = "fb6eaba7bec1fe2b97f6646f5c9d6d8730a2fbe61d53ee2421433bfbd420de7e7d9db6e087e070ec4d941cf4c020c733906e1391f8102feb2266cd00f60d266852abb421745b8858604c074b102c37e070e3d1bf500628d94d7c45c7eeec9bdb821fd075193f27a6d1d10bc3acf40c30a6ce235ce864f041d9efd158cc3f23e28d4b113dff194ce9eccd2a93106812a773fb76663d5c813037f4359c119acc3df5e35f8579e34fdd39fcf73698ed15f13066c8be2a82da3d5ce92ac";
const MUL_Y: &str = "cc4af0c39fc4d32b0eee0f6d469ef10423d2695db93b273161456e30d8eb2951ab66562afd58e3c42ec4d19fc29b0f594a83042131b979fcb930958046f504ceb968649bfd494214cfa6185788d4157a1397e46b8cb323b";
const MUL_R: &str = "c8a5cb3f2da4caf97f643d25b2975dd886ea24365affab6a0d6b9158e177024431d413b631677b30e61541f7160be668b36c5ef0e4c5b8030d9d555d22eea4cb14cc287222341845607d63cb84b9e857f7aeb2ef00db6c435358867216ec9f64b2c156e84d0d176e1fdf03881bfe3386b57587187371d031791558f01f295a52363fbc88e89183a4cf2a6b138489c51c460c70cbf3dabb221d6b518f70e8abb29d9a845d0a0be38782639e09b47913b98121aeba97d34adc51cccbd4480b59354a8170616c80939b3cb64fe2a9af217539acf9f99a5b8b2b22b3503556e47d380790f5482340a89b8a0e1cabce92d85282421f44b4d5a8778b5d331f2467d2ed015cb266d05d8cba161a64ff3c4bc68da565a4";

#[test]
fn bytes_round_trip_and_leading_zeros() {
    let n = Uint::from_be_bytes(&[0, 0, 1, 2, 3]).unwrap();
    assert_eq!(n.to_be_bytes(), [1, 2, 3]);
    assert_eq!(n.to_be_bytes_padded(5).unwrap(), [0, 0, 1, 2, 3]);
    assert_eq!(
        n.to_be_bytes_padded(2),
        Err(Error::Invalid("integer does not fit the requested length"))
    );
    assert!(Uint::from_be_bytes(&[]).unwrap().is_zero());
    assert_eq!(
        Uint::from_be_bytes(&[0, 0]).unwrap().to_be_bytes(),
        Vec::<u8>::new()
    );
    let mut rng = Rng(1);
    for len in [1usize, 7, 8, 9, 63, 64, 65, 129] {
        let b = rng.nonzero_bytes(len);
        assert_eq!(Uint::from_be_bytes(&b).unwrap().to_be_bytes(), b);
    }
}

#[test]
fn size_bound_is_enforced() {
    let max = vec![0xffu8; MAX_BITS / 8];
    assert_eq!(Uint::from_be_bytes(&max).unwrap().bits(), MAX_BITS);
    let mut over = vec![1u8];
    over.extend_from_slice(&max);
    assert!(matches!(Uint::from_be_bytes(&over), Err(Error::TooLong(_))));
    // leading zeros do not count
    let mut padded = vec![0u8; 100];
    padded.extend_from_slice(&max);
    assert!(Uint::from_be_bytes(&padded).is_ok());
    // arithmetic is bounded too
    let big = Uint::from_be_bytes(&max).unwrap();
    assert!(big.mul(&big).is_ok());
    let twice = big.mul(&big).unwrap();
    assert!(matches!(twice.mul(&big), Err(Error::TooLong(_))));
    assert!(matches!(twice.shl(1), Err(Error::TooLong(_))));
    assert!(matches!(twice.add(&twice), Err(Error::TooLong(_))));
}

#[test]
fn add_sub_mul_match_u128() {
    let mut rng = Rng(2);
    for _ in 0..200 {
        let a = u128::from(rng.next_u64()) << 33 | u128::from(rng.next_u64() >> 31);
        let b = u128::from(rng.next_u64() >> 3);
        let (ua, ub) = (
            Uint::from_be_bytes(&a.to_be_bytes()).unwrap(),
            Uint::from_be_bytes(&b.to_be_bytes()).unwrap(),
        );
        assert_eq!(
            ua.add(&ub).unwrap().to_be_bytes(),
            Uint::from_be_bytes(&(a + b).to_be_bytes())
                .unwrap()
                .to_be_bytes()
        );
        let (hi, lo) = if a >= b { (a, b) } else { (b, a) };
        let (uhi, ulo) = if a >= b { (&ua, &ub) } else { (&ub, &ua) };
        assert_eq!(
            uhi.sub(ulo).unwrap().to_be_bytes(),
            Uint::from_be_bytes(&(hi - lo).to_be_bytes())
                .unwrap()
                .to_be_bytes()
        );
        assert_eq!(ulo.sub(uhi).is_err(), hi != lo);
        let (p, q) = (a >> 64, b >> 3);
        let up = Uint::from_be_bytes(&p.to_be_bytes()).unwrap();
        let uq = Uint::from_be_bytes(&q.to_be_bytes()).unwrap();
        assert_eq!(
            up.mul(&uq).unwrap().to_be_bytes(),
            Uint::from_be_bytes(&(p * q).to_be_bytes())
                .unwrap()
                .to_be_bytes()
        );
    }
}

#[test]
fn multiplication_known_answer() {
    let r = uint_hex(MUL_X).mul(&uint_hex(MUL_Y)).unwrap();
    assert_eq!(r, uint_hex(MUL_R));
}

#[test]
fn shifts() {
    let x = uint_hex(DIV_X);
    for n in [0usize, 1, 7, 63, 64, 65, 128, 200] {
        let s = x.shl(n).unwrap();
        assert_eq!(s.bits(), x.bits() + n);
        assert_eq!(s.shr(n), x);
    }
    assert!(x.shr(5000).is_zero());
    assert!(Uint::zero().shl(100).unwrap().is_zero());
    assert_eq!(Uint::from_u64(0b1011).shr(1), Uint::from_u64(0b101));
}

#[test]
fn division_known_answer_and_identity() {
    let (q, r) = uint_hex(DIV_X).divrem(&uint_hex(DIV_Y)).unwrap();
    assert_eq!(q, uint_hex(DIV_Q));
    assert_eq!(r, uint_hex(DIV_R));
    let mut rng = Rng(3);
    for _ in 0..40 {
        let w = 1 + rng.below(900);
        let a = rng.uint(w);
        let w = 1 + rng.below(400);
        let d = rng.uint(w);
        let (q, r) = a.divrem(&d).unwrap();
        assert!(r < d);
        assert_eq!(q.mul(&d).unwrap().add(&r).unwrap(), a);
    }
    assert!(Uint::one().divrem(&Uint::zero()).is_err());
}

#[test]
fn modexp_known_answers_both_paths() {
    let (m, a, e) = (uint_hex(MODEXP_M), uint_hex(MODEXP_A), uint_hex(MODEXP_E));
    assert_eq!(a.mod_exp(&e, &m).unwrap(), uint_hex(MODEXP_R));
    assert_eq!(a.mod_exp_secret(&e, &m).unwrap(), uint_hex(MODEXP_R));
    let (m, a, e) = (
        uint_hex(MODEXP2_M),
        uint_hex(MODEXP2_A),
        uint_hex(MODEXP2_E),
    );
    assert_eq!(a.mod_exp(&e, &m).unwrap(), uint_hex(MODEXP2_R));
    assert_eq!(a.mod_exp_secret(&e, &m).unwrap(), uint_hex(MODEXP2_R));
}

#[test]
fn modexp_paths_agree_on_random_inputs_and_edge_cases() {
    let mut rng = Rng(4);
    for _ in 0..20 {
        let bits = 65 + rng.below(400);
        let m = rng.uint(bits).add(&Uint::one()).unwrap();
        let m = if m.is_odd() {
            m
        } else {
            m.add(&Uint::one()).unwrap()
        };
        let a = rng.uint(bits - 1).rem(&m).unwrap();
        let w = 1 + rng.below(bits);
        let e = rng.uint(w);
        assert_eq!(
            a.mod_exp(&e, &m).unwrap(),
            a.mod_exp_secret(&e, &m).unwrap()
        );
    }
    let m = uint_hex(MODEXP_M);
    let a = uint_hex(MODEXP_A);
    assert!(a.mod_exp(&Uint::zero(), &m).unwrap().is_one());
    assert!(a.mod_exp_secret(&Uint::zero(), &m).unwrap().is_one());
    assert_eq!(a.mod_exp(&Uint::one(), &m).unwrap(), a);
    assert!(
        Uint::zero()
            .mod_exp(&Uint::from_u64(5), &m)
            .unwrap()
            .is_zero()
    );
}

#[test]
fn fermat_on_a_mersenne_prime() {
    // 2^521 - 1 is prime: a^(p-1) = 1 and a^p = a.
    let p = Uint::one().shl(521).unwrap().sub(&Uint::one()).unwrap();
    let pm1 = p.sub(&Uint::one()).unwrap();
    let mut rng = Rng(5);
    for _ in 0..5 {
        let a = rng.uint(500);
        assert!(a.mod_exp(&pm1, &p).unwrap().is_one());
        assert!(a.mod_exp_secret(&pm1, &p).unwrap().is_one());
        assert_eq!(a.mod_exp(&p, &p).unwrap(), a);
    }
}

#[test]
fn modexp_refusals() {
    let m = uint_hex(MODEXP_M);
    let even = m.add(&Uint::one()).unwrap();
    assert!(matches!(
        Uint::from_u64(3).mod_exp(&Uint::from_u64(3), &even),
        Err(Error::Unsupported(_))
    ));
    assert!(
        Uint::from_u64(3)
            .mod_exp(&Uint::from_u64(3), &Uint::one())
            .is_err()
    );
    assert!(
        Uint::from_u64(3)
            .mod_exp(&Uint::from_u64(3), &Uint::zero())
            .is_err()
    );
    // the secret path never reduces: an unreduced base or an over-long exponent is an error
    assert!(m.mod_exp_secret(&Uint::from_u64(3), &m).is_err());
    let long = m.shl(1).unwrap();
    assert!(Uint::from_u64(3).mod_exp_secret(&long, &m).is_err());
    // modulus of 3 with every base
    for a in 0..3u64 {
        let want = Uint::from_u64(a)
            .mod_exp(&Uint::from_u64(3), &Uint::from_u64(3))
            .unwrap();
        assert_eq!(
            Uint::from_u64(a)
                .mod_exp_secret(&Uint::from_u64(3), &Uint::from_u64(3))
                .unwrap(),
            want
        );
    }
}

#[test]
fn inverse_known_answer_and_properties() {
    let (a, m) = (uint_hex(INV_A), uint_hex(INV_M));
    let inv = a.mod_inverse(&m).unwrap();
    assert_eq!(inv, uint_hex(INV_R));
    assert!(a.mod_mul(&inv, &m).unwrap().is_one());
    assert_eq!(
        Uint::from_u64(3).mod_inverse(&Uint::from_u64(7)).unwrap(),
        Uint::from_u64(5)
    );
    assert!(Uint::from_u64(6).mod_inverse(&Uint::from_u64(9)).is_err());
    assert!(Uint::zero().mod_inverse(&Uint::from_u64(9)).is_err());
    assert!(Uint::from_u64(3).mod_inverse(&Uint::one()).is_err());
}

#[test]
fn debug_shows_only_the_size() {
    let s = format!("{:?}", uint_hex("deadbeefdeadbeef"));
    assert_eq!(s, "Uint(<64 bits>)");
}

/// The black-box half of the row on secret operations: the secret paths give the right answer for every shape of
/// secret the in-crate operation-trace tests (`bignum::tests`, `rsa::tests`, `ecdsa::*::tests`, which count the
/// field operations and table selects and are shown to fail on a skipped multiplication, a short-cut inversion and
/// a skipped private operation) feed them, so a "fix" that makes the work uniform by making it wrong fails here.
/// Exponent shapes against the public path on a 1024-bit modulus; the private RSA decrypt, whose padding parse is
/// now a masked scan (finding R3), against a plain `position`-based reference over every separator position and
/// every header defect.
#[cfg(all(feature = "rsa", feature = "sha1", feature = "sha2"))]
#[test]
fn secret_operations_are_constant_time() {
    use common::{TestKey, gen_key};
    use cryptokit::rsa::RsaPrivateKey;
    let k: TestKey = gen_key(0x5eed_0b1e, 1024, 65537);
    let n = Uint::from_be_bytes(&k.n).unwrap();
    let top = n.bits() - 1;
    let ones = Uint::one().shl(top).unwrap().sub(&Uint::one()).unwrap();
    let exps = [
        Uint::zero(),
        Uint::one(),
        Uint::from_u64(2),
        Uint::from_u64(0xf),
        Uint::from_u64(0xaaaa_aaaa_aaaa_aaaa),
        Uint::one().shl(top - 1).unwrap(),
        ones,
        Uint::from_be_bytes(&k.d).unwrap(),
    ];
    let bases = [
        Uint::zero(),
        Uint::one(),
        Uint::from_u64(2),
        n.sub(&Uint::one()).unwrap(),
        Uint::from_u64(0xdead_beef_0bad_cafe).shl(300).unwrap(),
    ];
    for b in &bases {
        for e in &exps {
            assert_eq!(
                b.mod_exp_secret(e, &n).unwrap(),
                b.mod_exp(e, &n).unwrap(),
                "base {b:?} exponent {e:?}"
            );
        }
    }

    let key = RsaPrivateKey::from_be_bytes(&k.n, &k.e, &k.d).unwrap();
    let len = k.n.len();
    let e = Uint::from_be_bytes(&k.e).unwrap();
    let mut rng = Rng(7);
    // The reference parse of RFC 8017 section 7.2.2 step 3, written with an early exit.
    let reference = |em: &[u8]| -> Option<Vec<u8>> {
        if em[0] != 0 || em[1] != 2 {
            return None;
        }
        let sep = em[2..].iter().position(|&b| b == 0)? + 2;
        (sep >= 10).then(|| em[sep + 1..].to_vec())
    };
    let mut seen_ok = 0;
    let mut seen_err = 0;
    for sep in (2..len).chain([len - 1, 2, 9, 10, 11]) {
        for defect in 0..4 {
            let mut em = rng.nonzero_bytes(len);
            em[0] = 0;
            em[1] = 2;
            em[sep] = 0;
            match defect {
                1 => em[1] = 1,
                2 => em[0] = 1,
                _ => {}
            }
            if defect == 3 {
                em[sep] = 7; // every octet after the header is non-zero: no separator at all
            } else {
                // A message of arbitrary octets, zeros included: the separator is the first zero, not the last.
                let tail = rng.bytes(len - sep - 1);
                em[sep + 1..].copy_from_slice(&tail);
            }
            let ct = Uint::from_be_bytes(&em)
                .unwrap()
                .mod_exp(&e, &n)
                .unwrap()
                .to_be_bytes_padded(len)
                .unwrap();
            let got = key.decrypt_pkcs1_v15(&ct).ok();
            assert_eq!(got, reference(&em), "separator {sep} defect {defect}");
            if got.is_some() {
                seen_ok += 1;
            } else {
                seen_err += 1;
            }
        }
    }
    assert!(
        seen_ok > 100 && seen_err > 100,
        "{seen_ok} accepted, {seen_err} refused"
    );
}
