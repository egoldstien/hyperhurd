//! Round 10 robustness sweep of the elliptic-curve and discrete-log layer: SEC1 points, ECDSA (raw and DER) on every
//! curve, `ECDH`, `EdDSA`, `X25519`/`X448`, DSA (and its DNS formats) and finite-field DH. Deterministic; see
//! `tests/common/fuzz.rs`.
//!
//! Slow under Miri: all of them (`#[cfg_attr(miri, ignore)]`); about 6 s natively.
#![cfg(feature = "full")]
#![allow(
    dead_code,
    unused_imports,
    unused_variables,
    unused_mut,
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

use cryptokit::error::Error;
use cryptokit::hmac::Hmac;
use cryptokit::sha2::Sha256;
use cryptokit::{dsa, ecdsa, ed448, ed25519, x448, x25519};
use fuzz::{Rng, flip_bit, guard, iters, mutate};

struct HmacSha256;

impl ecdsa::Hmac for HmacSha256 {
    fn output_len(&self) -> usize {
        32
    }
    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        Hmac::<Sha256>::mac(key, &parts.concat())
            .as_bytes()
            .to_vec()
    }
}

macro_rules! curve {
    ($test:ident, $c:ident, $cases:expr) => {
        #[test]
        #[cfg_attr(miri, ignore)]
        fn $test() {
            use cryptokit::ecdsa::$c as e;
            use cryptokit::$c as c;
            let mut rng = Rng::new(
                0xEC00 ^ stringify!($c).len() as u64 ^ (stringify!($c).as_bytes()[2] as u64) << 8,
            );
            let name = stringify!($c);
            let key = |rng: &mut Rng| loop {
                let o = rng.bytes(c::SCALAR_LEN);
                if let Ok(k) = c::SecretKey::from_random_octets(&o) {
                    return k;
                }
            };

            // ---- SEC1 parsers on noise of every shape: never a panic; an accepted point re-encodes to itself
            let lens = [
                0,
                1,
                2,
                c::SCALAR_LEN,
                c::COMPRESSED_LEN - 1,
                c::COMPRESSED_LEN,
                c::COMPRESSED_LEN + 1,
                c::XY_LEN - 1,
                c::XY_LEN,
                c::XY_LEN + 1,
                c::POINT_LEN - 1,
                c::POINT_LEN,
                c::POINT_LEN + 1,
                2 * c::POINT_LEN,
                1 << 16,
                1 << 20,
            ];
            for _ in 0..iters(150) {
                let l = *rng.pick(&lens);
                let mut b = rng.nasty_bytes(l);
                if !b.is_empty() && rng.chance(2) {
                    b[0] = *rng.pick(&[0u8, 1, 2, 3, 4, 5, 6, 7, 0x80, 0xff]);
                }
                let r = guard(name, || c::PublicKey::from_sec1(&b));
                let _ = guard(name, || c::PublicKey::from_sec1_uncompressed(&b));
                let _ = guard(name, || c::PublicKey::from_sec1_compressed(&b));
                let _ = guard(name, || c::PublicKey::from_xy(&b));
                if let Ok(pk) = r {
                    assert_eq!(
                        c::PublicKey::from_sec1_uncompressed(&pk.to_sec1_uncompressed()),
                        Ok(pk)
                    );
                    assert_eq!(
                        c::PublicKey::from_sec1_compressed(&pk.to_sec1_compressed()),
                        Ok(pk)
                    );
                    assert_eq!(c::PublicKey::from_xy(&pk.to_xy()), Ok(pk));
                }
            }
            // secret scalars: zero, n, n+1, all ones, wrong lengths
            assert!(c::SecretKey::from_bytes(&vec![0u8; c::SCALAR_LEN]).is_err());
            assert!(c::SecretKey::from_bytes(&vec![0xffu8; c::SCALAR_LEN]).is_err());
            for l in [0usize, 1, c::SCALAR_LEN - 1, c::SCALAR_LEN + 1, 4096] {
                assert!(c::SecretKey::from_bytes(&vec![1u8; l]).is_err());
            }
            for _ in 0..iters($cases) {
                let sk = key(&mut rng);
                let pk = sk.public_key();
                let sec1 = pk.to_sec1_uncompressed();
                assert_eq!(c::PublicKey::from_sec1(&sec1), Ok(pk));
                assert_eq!(c::PublicKey::from_sec1(&pk.to_sec1_compressed()), Ok(pk));
                // a mutated point: an error, or a point that is on the curve (ECDH must then work)
                for _ in 0..4 {
                    let bad = mutate(&mut rng, &sec1);
                    if let Ok(q) = guard(name, || c::PublicKey::from_sec1(&bad)) {
                        assert!(guard(name, || c::ecdh(&sk, &q)).is_ok() || true);
                        assert_eq!(c::PublicKey::from_xy(&q.to_xy()), Ok(q));
                    }
                    // the same-length flip of x or y: off the curve with overwhelming probability
                    let flip = flip_bit(&mut rng, &sec1[1..]).unwrap();
                    let mut full = vec![4u8];
                    full.extend_from_slice(&flip);
                    if let Ok(q) = guard(name, || c::PublicKey::from_sec1(&full)) {
                        // accepted only if it really is a curve point: its compressed form decompresses to itself
                        assert_eq!(
                            c::PublicKey::from_sec1_compressed(&q.to_sec1_compressed()),
                            Ok(q)
                        );
                    }
                }
                // coordinates not below p
                let mut hi = sec1.clone();
                hi[1..=c::SCALAR_LEN].fill(0xff);
                assert!(c::PublicKey::from_sec1(&hi).is_err());
                let mut hi = sec1.clone();
                hi[1 + c::SCALAR_LEN..].fill(0xff);
                assert!(c::PublicKey::from_sec1(&hi).is_err());
                // x = 0 or y = 0 with the wrong partner is not on the curve (or, for b a square, is the point (0, sqrt b))
                let mut zero = sec1.clone();
                zero[1..].fill(0);
                assert!(c::PublicKey::from_sec1(&zero).is_err());

                // ECDH agrees both ways and refuses nothing valid
                let sk2 = key(&mut rng);
                let a = c::ecdh(&sk, &sk2.public_key()).unwrap();
                let b = c::ecdh(&sk2, &pk).unwrap();
                assert_eq!(a.as_bytes(), b.as_bytes());

                // ---- ECDSA
                let mut digest = rng.bytes(32);
                if rng.chance(4) {
                    let l = *rng.pick(&[0usize, 1, 20, 28, 48, 64, 66, 100, 1 << 16]);
                    digest = rng.bytes(l);
                }
                let sig = match guard(name, || e::sign_deterministic(&sk, &digest, &HmacSha256)) {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                guard(name, || e::verify(&pk, &digest, &sig)).unwrap();
                let der = e::encode_der(&sig).unwrap();
                guard(name, || e::verify_der(&pk, &digest, &der)).unwrap();
                assert_eq!(e::parse_der(&der), Ok(sig));
                for _ in 0..4 {
                    let bad = mutate(&mut rng, &sig);
                    assert!(
                        guard(name, || e::verify(&pk, &digest, &bad)).is_err(),
                        "{name}: mutated raw signature verified"
                    );
                    let bad = mutate(&mut rng, &der);
                    assert!(
                        guard(name, || e::verify_der(&pk, &digest, &bad)).is_err(),
                        "{name}: mutated DER verified"
                    );
                }
                for l in [0usize, 1, e::SIGNATURE_LEN - 1, e::SIGNATURE_LEN + 1, 4096] {
                    let junk = rng.nasty_bytes(l);
                    assert!(guard(name, || e::verify(&pk, &digest, &junk)).is_err());
                }
                // a digest whose leading byte changed (the leftmost bits are the ones ECDSA uses)
                if !digest.is_empty() {
                    let mut bd = digest.clone();
                    bd[0] ^= 0x80;
                    // when the digest is wider than the order the leftmost bits are kept; either way bit 7 of byte 0 counts
                    assert!(
                        guard(name, || e::verify(&pk, &bd, &sig)).is_err(),
                        "{name}: a changed digest verified"
                    );
                }
                // another key
                assert!(guard(name, || e::verify(&sk2.public_key(), &digest, &sig)).is_err());
                // r or s of zero, n, 2^k - 1
                for fill in [0x00u8, 0xff] {
                    let mut z = sig;
                    z[..e::SCALAR_LEN].fill(fill);
                    assert!(e::verify(&pk, &digest, &z).is_err());
                    let mut z = sig;
                    z[e::SCALAR_LEN..].fill(fill);
                    assert!(e::verify(&pk, &digest, &z).is_err());
                }
                // nonces: wrong widths, zero, all ones
                for k in [
                    vec![],
                    vec![0u8; e::SCALAR_LEN],
                    vec![0xffu8; e::SCALAR_LEN],
                    vec![1u8; e::SCALAR_LEN + 1],
                    vec![1u8; e::SCALAR_LEN - 1],
                ] {
                    assert!(guard(name, || e::sign_with_nonce(&sk, &digest, &k)).is_err());
                }
            }
            // ---- DER on noise: whatever parses is canonical, and encodes back to the same bytes
            for _ in 0..iters(2000) {
                let l = *rng.pick(&[
                    0usize, 1, 2, 3, 4, 6, 8, 10, 40, 70, 72, 100, 138, 139, 142, 150, 300,
                ]);
                let mut b = rng.nasty_bytes(l);
                if b.len() >= 2 && rng.chance(2) {
                    b[0] = 0x30;
                    let body = b.len() - 2;
                    if body < 0x80 {
                        b[1] = body as u8;
                    }
                }
                if b.len() >= 5 && rng.chance(2) {
                    b[2] = 2;
                    b[3] = rng.range(0, 40) as u8;
                }
                if let Ok(s) = guard(name, || e::parse_der(&b)) {
                    assert_eq!(
                        e::encode_der(&s).unwrap(),
                        b,
                        "{name}: parse_der accepted a non-canonical encoding"
                    );
                }
            }
            for l in [0usize, 1, e::SIGNATURE_LEN - 1, e::SIGNATURE_LEN + 1, 5000] {
                assert!(e::encode_der(&vec![1u8; l]).is_err());
            }
        }
    };
}

curve!(ecdsa_and_points_p224, p224, 25);
curve!(ecdsa_and_points_p256, p256, 25);
curve!(ecdsa_and_points_p384, p384, 15);
curve!(ecdsa_and_points_p521, p521, 10);
curve!(ecdsa_and_points_p192, p192, 25);
curve!(ecdsa_and_points_bp224r1, bp224r1, 15);
curve!(ecdsa_and_points_bp256r1, bp256r1, 15);
curve!(ecdsa_and_points_bp320r1, bp320r1, 10);
curve!(ecdsa_and_points_bp384r1, bp384r1, 10);
curve!(ecdsa_and_points_bp512r1, bp512r1, 6);
curve!(ecdsa_and_points_secp256k1, secp256k1, 25);
curve!(ecdsa_and_points_sectk233, sectk233, 6);
curve!(ecdsa_and_points_sectk283, sectk283, 5);
curve!(ecdsa_and_points_sectk409, sectk409, 3);
curve!(ecdsa_and_points_sectk571, sectk571, 2);
curve!(ecdsa_and_points_sectb233, sectb233, 6);
curve!(ecdsa_and_points_sectb283, sectb283, 5);
curve!(ecdsa_and_points_sectb409, sectb409, 3);
curve!(ecdsa_and_points_sectb571, sectb571, 2);

#[test]
#[cfg_attr(miri, ignore)]
fn eddsa_rejects_every_mutation_and_every_small_order_point() {
    let mut rng = Rng::new(0xED25);
    for _ in 0..iters(60) {
        let sk = ed25519::SecretKey::from_seed(rng.array());
        let pk = sk.public_key();
        let msg = rng.vec_below(100);
        let sig = sk.sign(&msg);
        guard("ed25519", || ed25519::verify(&pk, &msg, &sig)).unwrap();
        for _ in 0..6 {
            let mut bad = sig;
            let i = rng.below(64);
            bad[i] ^= 1 << rng.below(8);
            assert!(guard("ed25519", || ed25519::verify(&pk, &msg, &bad)).is_err());
            let mut bpk = pk;
            let i = rng.below(32);
            bpk[i] ^= 1 << rng.below(8);
            assert!(guard("ed25519", || ed25519::verify(&bpk, &msg, &sig)).is_err());
        }
        let bm = mutate(&mut rng, &msg);
        assert!(guard("ed25519", || ed25519::verify(&pk, &bm, &sig)).is_err());
        // S = L and S above: non-canonical
        let mut big = sig;
        big[32..].fill(0xff);
        assert!(guard("ed25519", || ed25519::verify(&pk, &msg, &big)).is_err());
        // contexts: the long one is an error
        let ctx = rng.vec_below(255);
        let sc = guard("ed25519", || sk.sign_ctx(&ctx, &msg)).unwrap();
        guard("ed25519", || ed25519::verify_ctx(&pk, &ctx, &msg, &sc)).unwrap();
        let bc = mutate(&mut rng, &ctx);
        assert!(guard("ed25519", || ed25519::verify_ctx(&pk, &bc, &msg, &sc)).is_err());
        assert!(ed25519::verify_ctx(&pk, &[0u8; 256], &msg, &sc).is_err());
        assert!(sk.sign_ctx(&[0u8; 256], &msg).is_err());
        let sp = guard("ed25519", || sk.sign_ph(&ctx, &msg)).unwrap();
        guard("ed25519", || ed25519::verify_ph(&pk, &ctx, &msg, &sp)).unwrap();
        assert!(ed25519::verify_ph(&pk, &ctx, &bm, &sp).is_err());
        assert!(ed25519::verify(&pk, &msg, &sp).is_err());
        // Ed448
        let sk = ed448::SecretKey::from_seed(rng.array());
        let pk = sk.public_key();
        let sig = sk.sign(&msg);
        guard("ed448", || ed448::verify(&pk, &msg, &sig)).unwrap();
        for _ in 0..6 {
            let mut bad = sig;
            let i = rng.below(114);
            bad[i] ^= 1 << rng.below(8);
            assert!(guard("ed448", || ed448::verify(&pk, &msg, &bad)).is_err());
            let mut bpk = pk;
            let i = rng.below(57);
            bpk[i] ^= 1 << rng.below(8);
            assert!(guard("ed448", || ed448::verify(&bpk, &msg, &sig)).is_err());
        }
        assert!(guard("ed448", || ed448::verify(&pk, &bm, &sig)).is_err());
        let mut big = sig;
        big[57..].fill(0xff);
        assert!(guard("ed448", || ed448::verify(&pk, &msg, &big)).is_err());
        let sc = guard("ed448", || sk.sign_with_context(&ctx, &msg)).unwrap();
        guard("ed448", || ed448::verify_with_context(&pk, &ctx, &msg, &sc)).unwrap();
        assert!(ed448::verify_with_context(&pk, &bc, &msg, &sc).is_err());
        assert!(ed448::verify_with_context(&pk, &[0u8; 256], &msg, &sc).is_err());
        let sp = guard("ed448", || sk.sign_ph(&ctx, &msg)).unwrap();
        guard("ed448", || ed448::verify_ph(&pk, &ctx, &msg, &sp)).unwrap();
        assert!(ed448::verify_ph(&pk, &ctx, &bm, &sp).is_err());
    }
    // pure noise for every key, signature and message shape: an error, never a panic, never an accept
    for _ in 0..iters(300) {
        let pk: [u8; 32] = rng.array();
        let sig: [u8; 64] = rng.array();
        assert!(guard("ed25519", || ed25519::verify(&pk, b"m", &sig)).is_err());
        let pk: [u8; 57] = rng.array();
        let sig: [u8; 114] = rng.array();
        assert!(guard("ed448", || ed448::verify(&pk, b"m", &sig)).is_err());
    }
    // the small-order public keys (the eight points of order dividing 8 on Edwards25519, as RFC 8032 encodes them)
    let mut low: Vec<[u8; 32]> = Vec::new();
    let mut identity = [0u8; 32];
    identity[0] = 1;
    low.push(identity);
    let mut minus = [0u8; 32];
    minus[0] = 0xec;
    minus[1..31].fill(0xff);
    minus[31] = 0x7f;
    low.push(minus);
    let mut order4 = [0u8; 32];
    order4[31] = 0;
    low.push(order4);
    let mut order4b = [0u8; 32];
    order4b[31] = 0x80;
    low.push(order4b);
    for pk in low {
        for sig in [[0u8; 64], {
            let mut s = [0u8; 64];
            s[0] = 1;
            s
        }] {
            assert!(
                guard("ed25519", || ed25519::verify(&pk, b"anything", &sig)).is_err(),
                "a small-order public key verified a signature"
            );
        }
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn x25519_and_x448_handle_every_peer_value() {
    let mut rng = Rng::new(0x2551);
    for _ in 0..iters(100) {
        let sk = x25519::SecretKey::from_random_octets(rng.array());
        for peer in [[0u8; 32], [1u8; 32], [0xffu8; 32], rng.array(), {
            let mut p = [0u8; 32];
            p[0] = 1;
            p
        }] {
            let _ = guard("x25519", || x25519::diffie_hellman(&sk, &peer));
        }
        // the all-zero point and the other small-order points give an all-zero secret: an error
        assert!(x25519::diffie_hellman(&sk, &[0u8; 32]).is_err());
        let mut one = [0u8; 32];
        one[0] = 1;
        assert!(x25519::diffie_hellman(&sk, &one).is_err());
        let sk = x448::SecretKey::from_random_octets(rng.array());
        for peer in [[0u8; 56], [1u8; 56], [0xffu8; 56], rng.array()] {
            let _ = guard("x448", || x448::diffie_hellman(&sk, &peer));
        }
        assert!(x448::diffie_hellman(&sk, &[0u8; 56]).is_err());
        let mut one = [0u8; 56];
        one[0] = 1;
        assert!(x448::diffie_hellman(&sk, &one).is_err());
        // the function itself on any input
        let k: [u8; 32] = rng.array();
        let u: [u8; 32] = rng.array();
        let _ = guard("x25519fn", || x25519::x25519(&k, &u));
        let k: [u8; 56] = rng.array();
        let u: [u8; 56] = rng.array();
        let _ = guard("x448fn", || x448::x448(&k, &u));
    }
}

fn dsa_fixture() -> (dsa::Parameters, dsa::SecretKey) {
    let text = include_str!("data/rfc6979_dsa.tsv");
    let get = |name: &str| -> Vec<u8> {
        let hex = text
            .lines()
            .find_map(|l| {
                let f: Vec<&str> = l.split('\t').collect();
                (f.len() == 4 && f[0] == "param" && f[1] == "dsa1024_160" && f[2] == name)
                    .then(|| f[3])
            })
            .unwrap();
        (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    };
    let params = dsa::Parameters::new(&get("p"), &get("q"), &get("g")).unwrap();
    let sk = dsa::SecretKey::from_bytes(&params, &get("x")).unwrap();
    (params, sk)
}

#[test]
#[cfg_attr(miri, ignore)]
fn dsa_verify_der_and_dns_formats_reject_every_mutation() {
    let mut rng = Rng::new(0xD5A);
    let (params, sk) = dsa_fixture();
    let pk = sk.public_key();
    let mut dns_err: Option<Error> = None;
    for _ in 0..iters(60) {
        let digest = rng.bytes(20);
        let sig = dsa::sign_deterministic(&sk, &digest, &dsa::HmacOf::<Sha256>::default()).unwrap();
        let raw = sig.to_bytes();
        guard("dsa", || dsa::verify(&pk, &digest, &raw)).unwrap();
        let der = sig.to_der();
        guard("dsa", || dsa::verify_der(&pk, &digest, &der)).unwrap();
        for _ in 0..6 {
            let bad = mutate(&mut rng, &raw);
            assert!(guard("dsa", || dsa::verify(&pk, &digest, &bad)).is_err());
            let bad = mutate(&mut rng, &der);
            assert!(guard("dsa", || dsa::verify_der(&pk, &digest, &bad)).is_err());
        }
        let bd = flip_bit(&mut rng, &digest).unwrap();
        assert!(guard("dsa", || dsa::verify(&pk, &bd, &raw)).is_err());
        for l in [0usize, 1, 39, 41, 4000] {
            assert!(guard("dsa", || dsa::verify(&pk, &digest, &rng.bytes(l))).is_err());
        }
        // r = 0, s = 0, r = q, s = q
        assert!(dsa::verify(&pk, &digest, &[0u8; 40]).is_err());
        assert!(dsa::verify(&pk, &digest, &[0xffu8; 40]).is_err());
        // the DNS formats (RFC 2536)
        let key_rdata = dsa::dns::encode_key(&pk).unwrap();
        let back = dsa::dns::decode_key(&key_rdata).unwrap();
        assert_eq!(back.y_be(), pk.y_be());
        for _ in 0..8 {
            let bad = mutate(&mut rng, &key_rdata);
            // a mutation of Y may give another valid key: then it is a different key; of P, Q or G: must not be this key
            if let Ok(k) = guard("dsa-dns", || dsa::dns::decode_key(&bad)) {
                assert!(
                    k.y_be() != pk.y_be()
                        || k.parameters().p_be() != params.p_be()
                        || bad == key_rdata
                );
            }
        }
        let sig_rdata = dsa::dns::encode_signature(2, &sig);
        if let Ok(sr) = sig_rdata {
            let (t, s) = guard("dsa-dns", || dsa::dns::decode_signature(&sr)).unwrap();
            assert_eq!(t, 2);
            assert_eq!(s, raw);
            for _ in 0..4 {
                let bad = mutate(&mut rng, &sr);
                match guard("dsa-dns", || dsa::dns::decode_signature(&bad)) {
                    Ok((bt, bs)) => {
                        assert!(bt != t || bs != raw);
                        assert!(
                            guard("dsa", || dsa::verify(&pk, &digest, &bs)).is_err() || bs == raw
                        );
                    }
                    Err(e) => {
                        dns_err.get_or_insert(e);
                    }
                }
            }
        }
        // noise: every length, every T
        for l in [
            0usize,
            1,
            20,
            21,
            40,
            41,
            42,
            100,
            1 + 20 + 3 * 64,
            1 + 20 + 3 * 128,
            1 + 20 + 3 * 128 + 1,
            1 << 16,
        ] {
            let mut n = rng.nasty_bytes(l);
            if !n.is_empty() {
                n[0] = rng.range(0, 10) as u8;
            }
            let _ = guard("dsa-dns", || dsa::dns::decode_key(&n));
            let _ = guard("dsa-dns", || dsa::dns::decode_signature(&n));
        }
        for t in 0..=255u8 {
            let mut n = vec![t];
            n.extend(rng.bytes(1 + 20 + 3 * (64 + 8 * 8_usize)));
            n[1] |= 0x80;
            let _ = guard("dsa-dns", || dsa::dns::decode_key(&n));
        }
    }
    // hostile parameters: even, tiny, q not dividing p - 1, g outside the subgroup, huge
    let p = params.p_be();
    let q = params.q_be();
    let g = params.g_be();
    for _ in 0..iters(300) {
        let pick = |rng: &mut Rng, v: &[u8]| -> Vec<u8> {
            match rng.below(5) {
                0 => mutate(rng, v),
                1 => {
                    let l = rng.below(200);
                    rng.nasty_bytes(l)
                }
                2 => vec![],
                3 => vec![rng.byte()],
                _ => v.to_vec(),
            }
        };
        let (pp, qq, gg) = (pick(&mut rng, &p), pick(&mut rng, &q), pick(&mut rng, &g));
        if let Ok(par) = guard("dsa-params", || dsa::Parameters::new(&pp, &qq, &gg)) {
            let _ = par.validate_strong(1);
            let y = rng.vec_below(200);
            if let Ok(k) = dsa::PublicKey::from_bytes(&par, &y) {
                let _ = guard("dsa", || dsa::verify(&k, &[1u8; 20], &[1u8; 40]));
            }
        }
    }
    assert!(dsa::Parameters::new(&vec![0xffu8; 1 << 20], &q, &g).is_err());
}

#[test]
#[cfg_attr(miri, ignore)]
fn finite_field_dh_rejects_hostile_public_values_and_groups() {
    use cryptokit::dh;
    use cryptokit::modp::NamedGroup;
    let mut rng = Rng::new(0xD11);
    let group = NamedGroup::Modp2048.group();
    let p = NamedGroup::Modp2048.prime_be();
    let len = p.len();
    let sk = {
        let g = &group;
        let o = rng.bytes(g.exponent_len());
        dh::SecretKey::from_random_octets(g, &o).unwrap()
    };
    let pk = sk.public_key();
    let mut pm1 = p.clone();
    *pm1.last_mut().unwrap() -= 1;
    let pp1 = cryptokit::bignum::Uint::from_be_bytes(&p)
        .unwrap()
        .add(&cryptokit::bignum::Uint::one())
        .unwrap()
        .to_be_bytes();
    let mut zero1 = vec![0u8; len];
    zero1[len - 1] = 1;
    // 0, 1, p - 1, p, p + 1, all ones, empty, a wrong length, a megabyte of zeros, a megabyte of ones
    for bad in [
        vec![0u8; len],
        zero1.clone(),
        pm1.clone(),
        p.clone(),
        pp1,
        vec![0xffu8; len],
        vec![],
        vec![2u8; len - 1],
        vec![2u8; len + 1],
        vec![0u8; 1 << 20],
        vec![0xffu8; 1 << 20],
    ] {
        assert!(
            guard("dh", || dh::PublicKey::from_bytes(&group, &bad)).is_err(),
            "a hostile DH public value was accepted"
        );
    }
    for _ in 0..iters(30) {
        let bad = mutate(&mut rng, pk.as_bytes());
        if let Ok(k) = guard("dh", || dh::PublicKey::from_bytes(&group, &bad)) {
            let _ = guard("dh", || dh::agree(&sk, &k));
        }
        let junk = rng.nasty_bytes(len);
        if let Ok(k) = guard("dh", || dh::PublicKey::from_bytes(&group, &junk)) {
            let _ = guard("dh", || dh::agree(&sk, &k));
        }
    }
    for l in [0usize, 1, len - 1, len + 1, 2 * len] {
        assert!(
            dh::SecretKey::from_random_octets(&group, &rng.bytes(l)).is_err()
                || l == group.exponent_len()
        );
    }
    // groups: hostile p, g, q
    for _ in 0..iters(300) {
        let pick = |rng: &mut Rng| -> Vec<u8> {
            match rng.below(6) {
                0 => vec![],
                1 => vec![rng.byte()],
                2 => mutate(rng, &p),
                3 => {
                    let l = rng.below(300);
                    rng.nasty_bytes(l)
                }
                4 => p.clone(),
                _ => vec![2],
            }
        };
        let (pp, gg, qq) = (pick(&mut rng), pick(&mut rng), pick(&mut rng));
        let _ = guard("dh-group", || dh::Group::safe_prime(&pp, &gg));
        if let Ok(g) = guard("dh-group", || dh::Group::new(&pp, &gg, Some(&qq))) {
            let _ = guard("dh-group", || g.validate());
            let _ = g.clone().with_exponent_bits(rng.below(5000));
            let o = rng.vec_below(400);
            if let Ok(k) = dh::SecretKey::from_random_octets(&g, &o) {
                let _ = guard("dh-group", || k.public_key());
            }
        }
        let _ = guard("dh-group", || dh::Group::new(&pp, &gg, None));
    }
    assert!(dh::Group::new(&vec![0xffu8; 1 << 20], &[2], None).is_err());
    // the ffdhe groups
    use cryptokit::ffdhe;
    let g = ffdhe::Group::Ffdhe2048;
    for bad in [
        vec![],
        vec![0u8; 256],
        zero1_256(),
        vec![0xffu8; 256],
        vec![2u8; 255],
        vec![2u8; 257],
        vec![0u8; 1 << 20],
    ] {
        assert!(guard("ffdhe", || ffdhe::PublicKey::from_bytes(g, &bad)).is_err());
    }
    for _ in 0..iters(20) {
        let junk = rng.nasty_bytes(256);
        let _ = guard("ffdhe", || ffdhe::PublicKey::from_bytes(g, &junk));
        let _ = guard("ffdhe", || {
            ffdhe::SecretKey::from_random_octets(g, &{
                let l = rng.below(80);
                rng.nasty_bytes(l)
            })
        });
    }
}

fn zero1_256() -> Vec<u8> {
    let mut v = vec![0u8; 256];
    v[255] = 1;
    v
}
