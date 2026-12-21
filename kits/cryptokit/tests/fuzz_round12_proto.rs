//! Round 12 fuzz and property layer, protocol helpers and password-based derivations that `fuzz_misc` and `fuzz_kdf` did not
//! reach: NTLM (MS-NLMP: the hashes, the responses, the signing and sealing functions over an arbitrary stream cipher),
//! RDP Standard Security (MS-RDPBCGR: session keys, MAC signatures, key update, the FIPS keys and the parity of the 168-to-192
//! bit expansion), the Kerberos string-to-key and key-usage functions on inputs of any length, the PBES1, PBES2, PBMAC1 and
//! PKCS #12 derivations on hostile iteration counts, salts and output lengths, and Argon2 and scrypt on hostile parameters
//! under a bounding policy. Deterministic; see `tests/common/fuzz.rs`. Slow under Miri: all of them
//! (`#[cfg_attr(miri, ignore)]`); about 5 s natively.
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

use cryptokit::argon2::{self, Inputs, Variant};
use cryptokit::error::Error;
use cryptokit::kerberos::{self, AesSha2, Enctype};
use cryptokit::md5::Md5;
use cryptokit::ntlm;
use cryptokit::pbes::{self, Pbkdf2Params, Prf};
use cryptokit::pkcs12;
use cryptokit::policy::Policy;
use cryptokit::rdpsec::{self, KeyStrength, Side};
use cryptokit::scrypt;
use cryptokit::sha1::Sha1;
use cryptokit::sha2::{Sha256, Sha512};
use cryptokit::streamcipher::StreamCipher;
use fuzz::{Rng, boundary_lens, flip_bit, guard, hex, iters, mutate, pick_len};

/// A keystream generator that is not a real cipher (the functions under test are generic over the trait): the same state
/// gives the same stream, and applying it twice is the identity.
#[derive(Clone)]
struct Toy(u64);

impl StreamCipher for Toy {
    fn apply_keystream(&mut self, data: &mut [u8]) {
        for b in data {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *b ^= (self.0 >> 24) as u8;
        }
    }
}

fn text(rng: &mut Rng, max: usize) -> String {
    let n = rng.below(max + 1);
    (0..n)
        .map(|_| match rng.below(5) {
            0 => char::from_u32(rng.below(0x80) as u32).unwrap(),
            1 => char::from_u32(0xa0 + rng.below(0x600) as u32).unwrap(),
            2 => char::from_u32(0x1_0000 + rng.below(0x1000) as u32).unwrap(),
            3 => 'ß',
            _ => (b'a' + rng.below(26) as u8) as char,
        })
        .collect()
}

fn random_policy(rng: &mut Rng) -> Policy {
    match rng.below(4) {
        0 => Policy::PERMISSIVE,
        1 => Policy::FIPS,
        2 => Policy::CNSA2,
        _ => Policy::default(),
    }
}

/// A policy that bounds every password-based derivation so that a hostile parameter set is refused quickly.
fn bounding_policy() -> Policy {
    let mut p = Policy::PERMISSIVE;
    p.kdf_max_iterations = 40;
    p.kdf_max_output_len = 80;
    p.kdf_max_memory_bytes = 1 << 20;
    p
}

// ---- NTLM

#[test]
#[cfg_attr(miri, ignore)]
fn ntlm_functions_on_inputs_of_any_shape() {
    let mut rng = Rng::new(0x12_0100);
    for _ in 0..iters(300) {
        let pw = text(&mut rng, 40);
        let user = text(&mut rng, 20);
        let dom = text(&mut rng, 20);
        let v1 = guard("ntowf_v1", || ntlm::ntowf_v1(&pw));
        assert_eq!(v1.len(), 16);
        assert_eq!(v1.as_bytes(), ntlm::ntowf_v1(&pw).as_bytes());
        let v2 = guard("ntowf_v2", || ntlm::ntowf_v2(&pw, &user, &dom));
        assert_eq!(v2.len(), 16);
        let up = ntlm::uppercase_user_unicode(&user);
        assert_eq!(
            ntlm::ntowf_v2_with_uppercased_user(
                &pw,
                &up.encode_utf16().collect::<Vec<u16>>(),
                &dom
            )
            .as_bytes(),
            v2.as_bytes(),
            "ntowf_v2 against its uppercased form"
        );
        // another password, another hash
        if !pw.is_empty() {
            let mut pw2 = pw.clone();
            pw2.push('x');
            assert_ne!(ntlm::ntowf_v1(&pw2).as_bytes(), v1.as_bytes());
        }
        // the LM hash on OEM passwords of any length
        let oem = rng.vec_below(40);
        let lm = guard("lmowf_v1", || ntlm::lmowf_v1(&oem));
        if let Ok(k) = &lm {
            assert_eq!(k.len(), 16);
        }
        // DES with keys of any length
        let data: [u8; 8] = rng.array();
        let kl = rng.below(20);
        let key = rng.bytes(kl);
        let d7 = guard("des_7", || ntlm::des_7(&key, &data));
        assert_eq!(d7.is_ok(), kl == 7, "des_7 key of {kl}");
        // the responses
        let sc: [u8; 8] = rng.array();
        let cc: [u8; 8] = rng.array();
        let t: [u8; 8] = rng.array();
        let name = rng.vec_below(200);
        let r1 = guard("response_v1", || ntlm::response_v1(&v1, &sc)).unwrap();
        assert_eq!(r1, ntlm::response_v1(&v1, &sc).unwrap());
        let (nt, lmr) = ntlm::response_v1_ess(&v1, &sc, &cc).unwrap();
        assert_eq!(&lmr[..8], &cc);
        assert!(lmr[8..].iter().all(|&b| b == 0));
        assert_ne!(nt, r1);
        let r2 = guard("response_v2", || {
            ntlm::response_v2(&v2, &v2, &sc, &cc, &t, &name)
        });
        assert_eq!(r2.temp.len(), 32 + name.len());
        assert_eq!(r2.nt_challenge_response().len(), 16 + 32 + name.len());
        assert_eq!(&r2.lm_challenge_response[16..], &cc);
        // a flipped server name changes the proof
        if !name.is_empty() {
            let r3 = ntlm::response_v2(&v2, &v2, &sc, &cc, &t, &mutate(&mut rng, &name));
            assert_ne!(r3.nt_proof_str, r2.nt_proof_str);
        }
        // the key exchange keys: bad lengths are errors, never panics
        let bl = *rng.pick(&[0usize, 1, 15, 17, 100]);
        let bad = ntlm::Key::new(&rng.bytes(bl));
        assert!(ntlm::response_v1(&bad, &sc).is_err());
        assert!(ntlm::response_v1_ess(&bad, &sc, &cc).is_err());
        for lm_key in [false, true] {
            for non_nt in [false, true] {
                let _ = guard("kxkey_v1", || {
                    ntlm::kxkey_v1(&r2.session_base_key, &bad, &lmr, lm_key, non_nt)
                });
                let _ = guard("kxkey_v1", || {
                    ntlm::kxkey_v1(&r2.session_base_key, &v1, &lmr, lm_key, non_nt)
                });
            }
        }
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn ntlm_signing_and_sealing_agree_with_each_other() {
    let mut rng = Rng::new(0x12_0101);
    for _ in 0..iters(300) {
        let exported: [u8; 16] = rng.array();
        for mode in [ntlm::Mode::Client, ntlm::Mode::Server] {
            let sign = ntlm::sign_key(&exported, mode);
            for strength in [
                ntlm::Strength::Bits128,
                ntlm::Strength::Bits56,
                ntlm::Strength::Bits40,
            ] {
                let seal = ntlm::seal_key_ess(&exported, strength, mode);
                assert!(!seal.is_empty());
            }
            let n = pick_len(&mut rng, 16, 400);
            let msg = rng.bytes(n);
            let seq = rng.u64() as u32;
            let seed = rng.u64() | 1;
            // mac_ess is a function of key, sequence number and message, and detects each change
            let m1 = ntlm::mac_ess(&sign, seq, &msg);
            assert_eq!(m1, ntlm::mac_ess(&sign, seq, &msg));
            assert_eq!(&m1[..4], &1u32.to_le_bytes());
            assert_eq!(&m1[12..], &seq.to_le_bytes());
            assert_ne!(m1, ntlm::mac_ess(&sign, seq ^ 1, &msg));
            if let Some(b) = flip_bit(&mut rng, &msg) {
                assert_ne!(
                    m1,
                    ntlm::mac_ess(&sign, seq, &b),
                    "mac_ess missed a flipped bit"
                );
            }
            // the encrypted checksum is the plain one with the keystream over the HMAC half
            let mut ks = Toy(seed);
            let me = ntlm::mac_ess_encrypted(&mut ks, &sign, seq, &msg);
            let mut half = m1;
            Toy(seed).apply_keystream(&mut half[4..12]);
            assert_eq!(me, half);
            // seal_ess: the message is encrypted by the stream, the signature is the one of the plaintext
            for kx in [false, true] {
                let mut sealed = msg.clone();
                let mut c = Toy(seed);
                let sig = ntlm::seal_ess(&mut c, &sign, seq, &mut sealed, kx);
                let mut back = sealed.clone();
                let mut c2 = Toy(seed);
                c2.apply_keystream(&mut back);
                assert_eq!(back, msg, "seal_ess is not undone by the same stream");
                let mut want = m1;
                if kx {
                    // the signature's HMAC half is encrypted with the stream after the message
                    let mut c3 = Toy(seed);
                    let mut scratch = msg.clone();
                    c3.apply_keystream(&mut scratch);
                    c3.apply_keystream(&mut want[4..12]);
                }
                assert_eq!(sig, want, "seal_ess signature, key exchange {kx}");
            }
            // the legacy forms
            let pad: [u8; 4] = rng.array();
            let mut a = msg.clone();
            let s_seal = ntlm::seal_legacy(&mut Toy(seed), seq, pad, &mut a);
            let mut c = Toy(seed);
            let mut b = msg.clone();
            c.apply_keystream(&mut b);
            assert_eq!(a, b, "seal_legacy encrypts first");
            let s_mac = ntlm::mac_legacy(&mut Toy(seed), seq, pad, &msg);
            assert_eq!(&s_seal[..4], &s_mac[..4]);
            // the signature of the legacy forms covers the CRC of the message: a flipped bit changes the checksum bytes
            // (the keystream is the same, so the encrypted CRC differs as the CRC does)
            if let Some(bm) = flip_bit(&mut rng, &msg) {
                let s2 = ntlm::mac_legacy(&mut Toy(seed), seq, pad, &bm);
                assert_ne!(s_mac[8..12], s2[8..12]);
            }
        }
    }
    for l in 0..16usize {
        let bad = ntlm::Key::new(&rng.bytes(l));
        let _ = guard("sign", || ntlm::mac_ess(&bad, 1, b"m"));
    }
    ntlm::check_policy(&Policy::PERMISSIVE).unwrap();
    for _ in 0..iters(20) {
        let p = random_policy(&mut rng);
        let _ = ntlm::check_policy(&p);
        let _ = rdpsec::check_policy(&p);
        let _ = kerberos::check_policy(&p);
    }
}

// ---- RDP Standard Security

#[test]
#[cfg_attr(miri, ignore)]
fn rdpsec_keys_signatures_and_the_parity_of_the_expansion() {
    let mut rng = Rng::new(0x12_0102);
    for _ in 0..iters(200) {
        let cr: [u8; 32] = rng.array();
        let sr: [u8; 32] = rng.array();
        for strength in [
            KeyStrength::Bits40,
            KeyStrength::Bits56,
            KeyStrength::Bits128,
        ] {
            let c = rdpsec::session_keys(Side::Client, &cr, &sr, strength).unwrap();
            let s = rdpsec::session_keys(Side::Server, &cr, &sr, strength).unwrap();
            // the two sides agree: what the client encrypts, the server decrypts
            assert_eq!(c.mac_key.as_bytes(), s.mac_key.as_bytes());
            assert_eq!(c.encrypt_key.as_bytes(), s.decrypt_key.as_bytes());
            assert_eq!(c.decrypt_key.as_bytes(), s.encrypt_key.as_bytes());
            let want = if strength == KeyStrength::Bits128 {
                16
            } else {
                8
            };
            assert_eq!(c.encrypt_key.len(), want);
            assert_eq!(c.mac_key.len(), want);
            // a changed random changes the keys
            let mut cr2 = cr;
            cr2[rng.below(32)] ^= 1 << rng.below(8);
            let c2 = rdpsec::session_keys(Side::Client, &cr2, &sr, strength).unwrap();
            // the first 24 octets of each random feed the master secret; the others only the final hash
            assert_ne!(
                [
                    c2.mac_key.as_bytes(),
                    c2.encrypt_key.as_bytes(),
                    c2.decrypt_key.as_bytes()
                ]
                .concat(),
                [
                    c.mac_key.as_bytes(),
                    c.encrypt_key.as_bytes(),
                    c.decrypt_key.as_bytes()
                ]
                .concat()
            );
            // key update: wrong lengths are errors
            let new_cipher = |k: &[u8]| {
                Toy(k.iter().fold(0x9E37u64, |a, &b| {
                    a.wrapping_mul(31).wrapping_add(u64::from(b))
                }) | 1)
            };
            let updated = rdpsec::update_key(&c.encrypt_key, &c.encrypt_key, strength, new_cipher);
            assert_eq!(updated.map(|k| k.len()), Ok(want));
            // a key of the other strength's length is refused
            let other = if strength == KeyStrength::Bits128 {
                KeyStrength::Bits40
            } else {
                KeyStrength::Bits128
            };
            assert!(rdpsec::update_key(&c.encrypt_key, &c.encrypt_key, other, new_cipher).is_err());
        }
        // the MAC signature: with and without the encryption count, every bit of the data and every length
        let mk = rdpsec::session_keys(Side::Client, &cr, &sr, KeyStrength::Bits128)
            .unwrap()
            .mac_key;
        let n = pick_len(&mut rng, 16, 400);
        let data = rng.bytes(n);
        let count = rng.u64() as u32;
        let a = rdpsec::mac_signature(&mk, &data, None);
        let b = rdpsec::mac_signature(&mk, &data, Some(count));
        assert_ne!(a, b);
        assert_ne!(b, rdpsec::mac_signature(&mk, &data, Some(count ^ 1)));
        if let Some(m) = flip_bit(&mut rng, &data) {
            assert_ne!(a, rdpsec::mac_signature(&mk, &m, None));
        }
        let m2 = mutate(&mut rng, &data);
        assert_ne!(a, rdpsec::mac_signature(&mk, &m2, None));
        // the FIPS keys
        let fc = rdpsec::fips_keys(Side::Client, &cr, &sr).unwrap();
        let fs = rdpsec::fips_keys(Side::Server, &cr, &sr).unwrap();
        assert_eq!(fc.encrypt_key.as_bytes(), fs.decrypt_key.as_bytes());
        assert_eq!(fc.decrypt_key.as_bytes(), fs.encrypt_key.as_bytes());
        assert_eq!(fc.hmac_key.len(), 20);
        for k in [&fc.encrypt_key, &fc.decrypt_key] {
            assert_eq!(k.len(), 24);
            for &byte in k.as_bytes() {
                assert_eq!(
                    byte.count_ones() % 2,
                    1,
                    "a Triple DES key octet without odd parity"
                );
            }
        }
        let fm = rdpsec::fips_mac_signature(&fc.hmac_key, &data, count);
        assert_ne!(
            fm,
            rdpsec::fips_mac_signature(&fc.hmac_key, &data, count ^ 1)
        );
        assert_ne!(fm, rdpsec::fips_mac_signature(&fc.hmac_key, &m2, count));
        // expand_168_to_192 on any 21 octets: odd parity everywhere, and the step list of 5.3.5.2 as the reference
        let k21: [u8; 21] = rng.array();
        let e = rdpsec::expand_168_to_192(&k21);
        assert_eq!(e.len(), 24);
        for &byte in e.as_bytes() {
            assert_eq!(byte.count_ones() % 2, 1);
        }
        // the steps of MS-RDPBCGR 5.3.5.2 as a bit-stream reference: reverse every byte, a zero bit after every seventh
        // bit, reverse every byte, then the least significant bit of each octet made so that the octet has odd parity (the
        // lowest bit of each group of seven is thereby discarded: the 24 parity positions replace 24 key bits, which is
        // what the section's own example does)
        let mut stream: Vec<u8> = Vec::new();
        for b in k21 {
            let r = b.reverse_bits();
            stream.extend((0..8).map(|i| (r >> (7 - i)) & 1));
        }
        let mut with_zeros: Vec<u8> = Vec::new();
        for chunk in stream.chunks(7) {
            with_zeros.extend_from_slice(chunk);
            with_zeros.push(0);
        }
        assert_eq!(with_zeros.len(), 192);
        let reference: Vec<u8> = with_zeros
            .chunks(8)
            .map(|bits| {
                let b = bits.iter().fold(0u8, |a, &x| (a << 1) | x).reverse_bits();
                if b.count_ones() % 2 == 1 { b } else { b ^ 1 }
            })
            .collect();
        assert_eq!(
            e.as_bytes(),
            &reference[..],
            "expand_168_to_192 against the step list, key {}",
            hex(&k21)
        );
    }
}

// ---- Kerberos string-to-key and key usage, on inputs of any length

#[test]
#[cfg_attr(miri, ignore)]
fn kerberos_string_to_key_and_key_usage_on_any_length() {
    let mut rng = Rng::new(0x12_0103);
    for _ in 0..iters(80) {
        let pwl = pick_len(&mut rng, 8, 120);
        let sll = pick_len(&mut rng, 8, 120);
        let pw = rng.bytes(pwl);
        let salt = rng.bytes(sll);
        // des3: n-fold of the concatenation; empty input is an n-fold of nothing
        let k = guard("des3_s2k", || kerberos::des3_string_to_key(&pw, &salt));
        if let Ok(k) = &k {
            assert_eq!(k.len(), 24);
            assert_eq!(
                k.as_bytes(),
                kerberos::des3_string_to_key(&pw, &salt).unwrap().as_bytes()
            );
        }
        // aes with a small iteration count (the parameter is four octets from the KDC: 0 means 2^32, tested under a policy)
        let iters_param = Some((1 + rng.below(3) as u32).to_be_bytes());
        for kl in [16usize, 32] {
            let k1 = guard("aes_s2k", || {
                kerberos::aes_sha1_string_to_key(&pw, &salt, iters_param, kl)
            })
            .unwrap();
            assert_eq!(k1.len(), kl);
        }
        for kl in [0usize, 8, 15, 17, 24, 31, 33, 64] {
            assert!(kerberos::aes_sha1_string_to_key(&pw, &salt, iters_param, kl).is_err());
        }
        for kind in [AesSha2::Aes128Sha256, AesSha2::Aes256Sha384] {
            let k2 = guard("aes_sha2_s2k", || {
                kerberos::aes_sha2_string_to_key(kind, &pw, &salt, iters_param)
            })
            .unwrap();
            assert_eq!(
                k2.len(),
                if kind == AesSha2::Aes128Sha256 {
                    16
                } else {
                    32
                }
            );
            // the PRF on any input
            let input = rng.vec_below(100);
            let p = kerberos::aes_sha2_prf(kind, &k2, &input).unwrap();
            assert_eq!(
                p.as_bytes(),
                kerberos::aes_sha2_prf(kind, &k2, &input)
                    .unwrap()
                    .as_bytes()
            );
            if !input.is_empty() {
                assert_ne!(
                    p.as_bytes(),
                    kerberos::aes_sha2_prf(kind, &k2, &mutate(&mut rng, &input))
                        .unwrap()
                        .as_bytes()
                );
            }
        }
        // rc4-hmac string-to-key on any text
        let s = text(&mut rng, 40);
        assert_eq!(kerberos::rc4_hmac_string_to_key(&s).unwrap().len(), 16);
        // key usage on every enctype: right key length, any usage number; wrong lengths are errors
        for et in [
            Enctype::Des3CbcSha1Kd,
            Enctype::Aes128CtsSha1,
            Enctype::Aes256CtsSha1,
            Enctype::Aes128CtsSha256,
            Enctype::Aes256CtsSha384,
        ] {
            let base = kerberos::Key::new(&rng.bytes(et.key_len()));
            let rand_usage = rng.u64() as u32;
            let usage = *rng.pick(&[0u32, 1, 3, 7, 1024, u32::MAX, rand_usage]);
            let uk = guard("usage_keys", || kerberos::usage_keys(et, &base, usage));
            // des3 needs weak-key-safe bytes; whatever it does, it does not panic
            if let Ok(uk) = &uk {
                assert_eq!(uk.ke.len(), et.key_len());
            }
            let msg = rng.vec_below(200);
            if let Ok(ck) = guard("checksum", || kerberos::checksum(et, &base, usage, &msg)) {
                assert_eq!(ck.len(), et.mac_len());
                assert_eq!(ck, kerberos::checksum(et, &base, usage, &msg).unwrap());
                let m2 = mutate(&mut rng, &msg);
                assert_ne!(ck, kerberos::checksum(et, &base, usage, &m2).unwrap());
                assert_ne!(ck, kerberos::checksum(et, &base, usage ^ 1, &msg).unwrap());
            }
            let wl = *rng.pick(&[0usize, 1, 15, 17, 23, 25, 31, 33, 100]);
            if wl != et.key_len() {
                assert!(
                    kerberos::usage_keys(et, &kerberos::Key::new(&rng.bytes(wl)), usage).is_err()
                );
            }
        }
        // rc4-hmac checksum on data of any length
        let key = kerberos::rc4_hmac_string_to_key("x").unwrap();
        let data = rng.vec_below(300);
        let t = rng.u64() as u32;
        let c = kerberos::rc4_hmac_checksum(&key, t, &data).unwrap();
        assert_ne!(c, kerberos::rc4_hmac_checksum(&key, t ^ 1, &data).unwrap());
    }
}

// ---- PBES1, PBES2, PBMAC1 and PKCS #12 on hostile parameters

#[test]
#[cfg_attr(miri, ignore)]
fn password_based_derivations_refuse_hostile_parameters_under_a_bounding_policy() {
    let mut rng = Rng::new(0x12_0104);
    let bound = bounding_policy();
    let hostile_iters = [
        0u64,
        1,
        2,
        39,
        40,
        41,
        1 << 20,
        1 << 32,
        (1 << 32) + 1,
        1 << 62,
        u64::MAX,
    ];
    let hostile_lens = [
        0usize,
        1,
        16,
        64,
        80,
        81,
        1 << 16,
        1 << 20,
        1 << 40,
        usize::MAX,
    ];
    for _ in 0..iters(60) {
        let pwl = rng.below(40);
        let sll = rng.below(40);
        let pw = rng.bytes(pwl);
        let salt = rng.bytes(sll);
        let it = *rng.pick(&hostile_iters);
        let ol = *rng.pick(&hostile_lens);
        let prf = *rng.pick(&[
            Prf::HmacSha256,
            Prf::HmacSha384,
            Prf::HmacSha512,
            Prf::HmacSha224,
        ]);
        let kl = *rng.pick(&[None, Some(16usize), Some(32), Some(ol)]);
        let params = Pbkdf2Params {
            salt: &salt,
            iterations: it,
            key_length: kl,
            prf,
        };
        // PBES2: the policy refuses a hostile count or output before the work or the allocation
        let mut out = vec![0u8; ol.min(100)];
        let res = guard("pbes2", || {
            pbes::pbes2_key_under_policy(&params, &pw, &mut out, &bound)
        });
        if it > 40 || out.len() > 80 {
            assert!(
                matches!(res, Err(Error::Policy(_))),
                "pbes2 it {it} out {}: {res:?}",
                out.len()
            );
        }
        // PBMAC1: a hostile keyLength is refused before the allocation, under the policy and without it (the bound)
        let r = guard("pbmac1", || {
            pbes::pbmac1_pkcs12_under_policy(&params, prf, 20, &pw, b"message", &bound)
        });
        if it > 40 || kl.is_some_and(|l| l > 80) {
            assert!(r.is_err(), "pbmac1 accepted it {it} keyLength {kl:?}");
        }
        if it <= 40 {
            let plain = guard("pbmac1", || {
                pbes::pbmac1_pkcs12(&params, prf, 20, &pw, b"message")
            });
            if let (Ok(a), Ok(b)) = (&plain, &r) {
                assert_eq!(a.as_bytes(), b.as_bytes());
                // verify accepts the right tag and refuses every mutation of it
                pbes::pbmac1_pkcs12_verify(&params, prf, 20, &pw, b"message", a.as_bytes())
                    .unwrap();
                let bad = mutate(&mut rng, a.as_bytes());
                assert!(
                    pbes::pbmac1_pkcs12_verify(&params, prf, 20, &pw, b"message", &bad).is_err()
                );
                assert!(
                    pbes::pbmac1_pkcs12_verify_under_policy(
                        &params, prf, 20, &pw, b"message", &bad, &bound
                    )
                    .is_err()
                );
            }
            if kl.is_none() {
                assert!(plain.is_err(), "PBMAC1 without keyLength");
            }
        }
        // PBES1: eight-octet salt only; a hostile count is refused by the policy form of PKCS #12, and the plain forms
        // are tested on small counts only
        let s8: [u8; 8] = rng.array();
        if it <= 40 {
            let r1 = guard("pbes1", || pbes::pbes1_key_iv::<Sha1>(&pw, &s8, it));
            if it == 0 {
                // a count of zero is not a derivation
                let _ = r1;
            } else {
                let r1 = r1.unwrap();
                assert_eq!(r1.key().len() + r1.iv().len(), 16);
            }
        }
        assert!(pbes::pbes1_key_iv::<Sha1>(&pw, &salt, 1).is_err() || salt.len() == 8);
        // PKCS #12 derivation under the bounding policy
        let mut o = vec![0u8; ol.min(100)];
        let r = guard("pkcs12", || {
            pkcs12::derive_under_policy::<Sha256>(
                *rng.pick(&[1u8, 2, 3, 0, 255]),
                &pw,
                &salt,
                it,
                &mut o,
                &bound,
            )
        });
        if it > 40 || o.len() > 80 {
            assert!(matches!(r, Err(Error::Policy(_))), "pkcs12 it {it}: {r:?}");
        }
        let r = guard("pkcs12-mac", || {
            pkcs12::mac_under_policy::<Sha1>(&pw, &salt, it, b"data", &bound)
        });
        if it > 40 {
            assert!(matches!(r, Err(Error::Policy(_))));
        } else if it >= 1 {
            let plain = pkcs12::mac::<Sha1>(&pw, &salt, it, b"data").unwrap();
            assert_eq!(r.unwrap().as_bytes(), plain.as_bytes());
        }
        // the BMP password on any text never panics, and is the UTF-16BE of the text with a terminator
        let t = text(&mut rng, 30);
        let bmp = pkcs12::BmpPassword::new(&t);
        let want: usize = 2 * t.encode_utf16().count() + 2;
        assert_eq!(bmp.as_bytes().len(), want);
    }
    // a count of zero in the plain forms, small output
    for it in [0u64, 1] {
        let mut o = [0u8; 20];
        let _ = guard("pkcs12", || {
            pkcs12::derive::<Sha1>(1, b"pw", b"salt", it, &mut o)
        });
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn argon2_and_scrypt_under_a_bounding_policy_on_hostile_parameters() {
    let mut rng = Rng::new(0x12_0105);
    let bound = bounding_policy();
    let m_choices = [0u32, 7, 8, 16, 64, 1024, 1 << 20, 1 << 31, u32::MAX];
    let ptc = [0u32, 1, 2, 3, 40, 41, 1 << 24, u32::MAX];
    let ol = [0usize, 3, 4, 32, 80, 81, 1 << 20];
    for _ in 0..iters(120) {
        let m = *rng.pick(&m_choices);
        let t = *rng.pick(&ptc);
        let p = *rng.pick(&ptc);
        let params = argon2::Params::new(m, t, p);
        let out_len = *rng.pick(&ol);
        let pw = rng.vec_below(40);
        let salt = rng.vec_below(40);
        let inputs = Inputs::new(&pw, &salt);
        let variant = *rng.pick(&[Variant::Argon2d, Variant::Argon2i, Variant::Argon2id]);
        let Ok(params) = params else { continue };
        let mut out = vec![0u8; out_len.min(100)];
        let r = guard("argon2", || {
            argon2::argon2_under_policy(variant, &inputs, &params, &mut out, &bound)
        });
        let mem = params.memory_bytes();
        if mem.is_none_or(|m| m > (1 << 20)) || t > 40 {
            assert!(
                r.is_err(),
                "argon2 m {m} t {t} p {p} accepted under the bound"
            );
        }
        if r.is_ok() {
            // the bounded plain form gives the same tag
            let mut again = vec![0u8; out.len()];
            argon2::argon2_bounded(variant, &inputs, &params, 1 << 20, &mut again).unwrap();
            assert_eq!(out, again);
            // another variant or salt gives another tag
            let other = mutate(&mut rng, &salt);
            let mut o2 = vec![0u8; out.len()];
            argon2::argon2_bounded(
                variant,
                &Inputs::new(&pw, &other),
                &params,
                1 << 20,
                &mut o2,
            )
            .unwrap();
            assert_ne!(out, o2);
        } else if let Some(mem) = mem {
            // the bound alone refuses what is over it
            let r = guard("argon2", || {
                argon2::argon2_bounded(variant, &inputs, &params, mem.saturating_sub(1), &mut out)
            });
            assert!(r.is_err());
        }
    }
    let n_choices = [
        0u64,
        1,
        2,
        4,
        16,
        1 << 10,
        1 << 14,
        1 << 20,
        1 << 40,
        1 << 63,
        u64::MAX,
    ];
    let rc = [0u32, 1, 2, 8, 16, 1 << 16, u32::MAX];
    let pc = [0u32, 1, 2, 4, 1 << 10, u32::MAX];
    for _ in 0..iters(200) {
        let n = *rng.pick(&n_choices);
        let r = *rng.pick(&rc);
        let p = *rng.pick(&pc);
        let Ok(params) = scrypt::Params::new(n, r, p) else {
            continue;
        };
        let out_len = *rng.pick(&ol);
        let pw = rng.vec_below(40);
        let salt = rng.vec_below(40);
        let mut out = vec![0u8; out_len.min(100)];
        let res = guard("scrypt", || {
            scrypt::scrypt_under_policy(&pw, &salt, &params, &mut out, &bound)
        });
        let mem = params.memory_bytes();
        if mem.is_none_or(|m| m > (1 << 20)) || n.saturating_mul(u64::from(p)) > 40 {
            assert!(
                res.is_err(),
                "scrypt n {n} r {r} p {p} accepted under the bound"
            );
        }
        if res.is_ok() {
            let mut again = vec![0u8; out.len()];
            scrypt::scrypt_bounded(&pw, &salt, &params, 1 << 20, &mut again).unwrap();
            assert_eq!(out, again);
            let mut o2 = vec![0u8; out.len()];
            let pw2 = mutate(&mut rng, &pw);
            scrypt::scrypt(&pw2, &salt, &params, &mut o2).unwrap();
            // the password is the HMAC key of PBKDF2-HMAC-SHA256 and a key is zero-padded to the block (RFC 2104): two
            // passwords that differ only in trailing zero octets are one key (found by the soak, seeds 8, 2 and 4)
            let trim = |v: &[u8]| v.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
            let same_key = pw[..trim(&pw)] == pw2[..trim(&pw2)];
            assert_eq!(
                out == o2,
                same_key,
                "scrypt, passwords {} and {}",
                hex(&pw),
                hex(&pw2)
            );
        }
    }
}
