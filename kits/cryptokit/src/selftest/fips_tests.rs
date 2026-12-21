//! The FIPS mode's run-on-first-use and error state. The switch is one way and the error state has no way back, so each
//! of these tests runs itself again in a process of its own. They live here to reach the self-tests' vectors and the
//! latch: the crate gives no public way to make a self-test fail.

#![allow(
    clippy::needless_pass_by_value,
    clippy::too_many_lines,
    clippy::unnecessary_wraps,
    reason = "results are made to be looked at; one list of every gated service; the shape the key functions take"
)]

extern crate std;

use core::sync::atomic::Ordering;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::Command;
use std::string::String;
use std::vec::Vec;
use std::{env, format, vec};

use super::{TESTS, Test, vectors};
use crate::aead::Aead;
use crate::error::Error;
use crate::fips::{self, HmacSha256, ModuleHasher};
use crate::kbkdf::{self, Layout};
use crate::mldsa::{MlDsaKey, PreHash};
use crate::mlkem::{MlKemError, ParameterSet};
use crate::prf::HmacPrf;
use crate::random::{Random, RandomError};
use crate::rsa::{HashAlg, RsaPrivateKey};
use crate::sha2::Sha256;
use crate::sp80056c::{self, Expansion};
use crate::{
    aes, cbc, ccm, cmac, cshake, ctr, dsa, ecdsa, ed448, ed25519, ffdhe, gcm, hkdf, hmac, ikeprf,
    keywrap, lms, mldsa, mlkem, p224, p256, pbkdf2, sha1, sha2, sha3, slhdsa, sshkdf, tlsprf, xmss,
};
use slhdsa::SlhDsaKey;

const CHILD: &str = "CRYPTOKIT_FIPS_CHILD";

/// Runs `body` in a new process of this test binary that runs the test `name` and nothing else.
fn alone(name: &str, body: impl FnOnce()) {
    if env::var(CHILD).is_ok_and(|child| child == name) {
        body();
        return;
    }
    let output = Command::new(env::current_exe().expect("the test binary"))
        .args(["--exact", &format!("selftest::fips_tests::{name}")])
        .env(CHILD, name)
        .output()
        .expect("the test binary runs");
    let printed = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{printed}");
    assert!(
        printed.contains("1 passed"),
        "the child ran nothing: {printed}"
    );
}

struct Zeros;

impl Random for Zeros {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        out.fill(0);
        Ok(())
    }
}

fn zeros(out: &mut [u8]) -> crate::error::Result<()> {
    out.fill(0);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore = "starts a process")]
fn each_service_runs_its_self_test_before_first_use() {
    alone("each_service_runs_its_self_test_before_first_use", || {
        // a key made with the mode off, so that signing with it is what needs the signing test
        let ed_before = ed25519::SecretKey::from_seed([1; 32]);
        let ed448_before = ed448::SecretKey::from_seed([1; 57]);
        fips::enable();
        assert!(TESTS.iter().all(|&test| !fips::passed(test)));
        // each step: what it is the first to need, then the service
        let first = |new: &[Test], service: &dyn Fn()| {
            for &test in new {
                assert!(!fips::passed(test), "{} already ran", test.name());
            }
            service();
            for &test in new {
                assert!(fips::passed(test), "{} did not run", test.name());
            }
        };
        first(&[Test::Sha256], &|| {
            let _ = sha2::sha256(b"");
        });
        first(&[Test::Sha1], &|| {
            let _ = sha1::sha1(b"");
        });
        first(&[Test::Sha512], &|| {
            let _ = sha2::sha384(b"");
        });
        first(&[Test::Shake256], &|| {
            let _ = sha3::sha3_256(b"");
        });
        first(&[Test::Hmac], &|| {
            let _ = hmac::Hmac::<Sha256>::mac(&[1; 32], b"");
        });
        first(&[Test::Hkdf], &|| {
            let _ = hkdf::extract::<Sha256>(b"", &[1; 32]);
        });
        let prf = HmacPrf::<Sha256>::new(&[1; 32]);
        first(&[Test::Pbkdf2], &|| {
            pbkdf2::pbkdf2::<Sha256>(b"password", &[2; 16], 2, &mut [0; 16]).unwrap();
        });
        first(&[Test::Kbkdf], &|| {
            kbkdf::counter_mode(&prf, &Layout::SP800_108, b"l", b"c", &mut [0; 16]).unwrap();
        });
        first(&[Test::KdfOneStep], &|| {
            sp80056c::one_step_hash::<Sha256>(&[1; 32], b"info", &mut [0; 16]).unwrap();
        });
        first(&[Test::KdfX963], &|| {
            crate::x963kdf::derive::<Sha256>(&[1; 32], b"info", &mut [0; 16]).unwrap();
        });
        first(&[Test::KdfX942], &|| {
            let info = crate::x942kdf::OtherInfo::new(&[0x60, 0x86, 0x48, 0x01, 0x65, 3, 4, 1, 5])
                .unwrap();
            crate::x942kdf::derive_asn1::<Sha256>(&[1; 32], &info, &mut [0; 16]).unwrap();
        });
        first(&[Test::KdfTwoStep], &|| {
            let args = (&Expansion::Counter, &Layout::SP800_108);
            sp80056c::two_step_hmac::<Sha256>(
                &[1; 32],
                b"",
                args.0,
                args.1,
                b"l",
                b"c",
                &mut [0; 16],
            )
            .unwrap();
        });
        first(&[Test::TlsPrf12], &|| {
            tlsprf::prf_tls12::<Sha256>(&[1; 48], b"label", &[b"seed"], &mut [0; 16]).unwrap();
        });
        first(&[Test::IkePrfPlus], &|| {
            ikeprf::prf_plus(&prf, b"seed", &mut [0; 16]).unwrap();
        });
        // the SSH KDF and SP 800-185 have no test of their own (IG 10.3.A Note18 and item 3): SHA-1 and SHAKE256 are
        // theirs, and ran before
        sshkdf::derive::<Sha256>(&[1; 32], b"h", b'A', b"sid", &mut [0; 16]).unwrap();
        cshake::cshake128(b"data", b"N", b"S", &mut [0; 16]);
        let ed = &vectors::ED25519;
        let public = ed.public.try_into().unwrap();
        let signature = ed.signature.try_into().unwrap();
        first(&[Test::Ed25519Verify], &|| {
            ed25519::verify(public, ed.message, signature).unwrap();
        });
        first(&[Test::Ed25519Sign], &|| {
            let _ = ed_before.sign(ed.message);
        });
        let x448 = &vectors::ED448;
        let public = x448.public.try_into().unwrap();
        let signature = x448.signature.try_into().unwrap();
        first(&[Test::Ed448Verify], &|| {
            ed448::verify(public, x448.message, signature).unwrap();
        });
        first(&[Test::Ed448Sign], &|| {
            let _ = ed448_before.sign(x448.message);
        });
        let key = aes::Aes::new(&[1; 16]).unwrap();
        first(&[Test::AesEncrypt], &|| key.encrypt_block(&mut [0; 16]));
        first(&[Test::AesDecrypt], &|| key.decrypt_block(&mut [0; 16]));
        first(&[Test::GcmDecrypt], &|| {
            let v = &vectors::AES128_GCM;
            let mut data = v.ciphertext.to_vec();
            let cipher = gcm::Aes128Gcm::new(v.key).unwrap();
            cipher
                .open_detached(v.nonce, v.aad, &mut data, v.tag)
                .unwrap();
        });
        first(&[Test::CmacAes], &|| {
            let _ = cmac::Cmac::new(&key).unwrap();
        });
        let c = &vectors::AES128_CCM;
        first(&[Test::CcmEncrypt], &|| {
            let ccm = ccm::Ccm::from_aes_key(c.key).unwrap();
            let mut data = c.plaintext.to_vec();
            let mut tag = vec![0; c.tag.len()];
            ccm.seal_detached(c.nonce, c.aad, &mut data, &mut tag)
                .unwrap();
        });
        first(&[Test::CcmDecrypt], &|| {
            let ccm = ccm::Ccm::from_aes_key(c.key).unwrap();
            let mut data = c.ciphertext.to_vec();
            ccm.open_detached(c.nonce, c.aad, &mut data, c.tag).unwrap();
        });
        let w = &vectors::AES_KEY_WRAP;
        first(&[Test::KwWrap], &|| {
            let kek = aes::Aes::new(w.kek).unwrap();
            let _ = keywrap::wrap(&kek, w.key).unwrap();
        });
        first(&[Test::KwUnwrap], &|| {
            let kek = aes::Aes::new(w.kek).unwrap();
            let _ = keywrap::unwrap(&kek, w.wrapped).unwrap();
        });
        // RSAES-OAEP rests on the signature tests (IG D.G): encryption on verification, decryption on generation
        let rsa_key = {
            let v = &vectors::RSA2048;
            RsaPrivateKey::from_be_bytes(v.n, v.e, v.d).unwrap()
        };
        let oaep = std::cell::RefCell::new(Vec::new());
        first(&[Test::RsaVerify], &|| {
            let seed = [3; 32];
            let c = rsa_key
                .public_key()
                .encrypt_oaep(
                    &ModuleHasher,
                    HashAlg::Sha256,
                    HashAlg::Sha256,
                    b"",
                    b"m",
                    &seed,
                )
                .unwrap();
            *oaep.borrow_mut() = c;
        });
        first(&[Test::RsaSign], &|| {
            let m = rsa_key
                .decrypt_oaep(
                    &ModuleHasher,
                    HashAlg::Sha256,
                    HashAlg::Sha256,
                    b"",
                    &oaep.borrow(),
                )
                .unwrap();
            assert_eq!(m, b"m");
        });
        first(&[], &|| {
            let v = &vectors::RSA2048;
            let key = RsaPrivateKey::from_be_bytes(v.n, v.e, v.d).unwrap();
            let signature = key.sign_pkcs1_v15(HashAlg::Sha256, v.digest).unwrap();
            key.public_key()
                .verify_pkcs1_v15(HashAlg::Sha256, v.digest, &signature)
                .unwrap();
        });
        first(&[Test::DsaVerify], &|| {
            let v = &vectors::DSA_VERIFY;
            let params = dsa::Parameters::new(v.p, v.q, v.g).unwrap();
            let key = dsa::PublicKey::from_bytes(&params, v.y).unwrap();
            dsa::verify(&key, v.digest, v.signature).unwrap();
        });
        first(&[Test::Ecdh], &|| {
            let _ = p256::SecretKey::from_random_octets(&[1; 32]).unwrap();
        });
        // P-224 and P-192 rest on their own test, on top of the P-256 ones
        first(&[Test::EcSmall], &|| {
            let _ = p224::SecretKey::from_random_octets(&[1; 28]).unwrap();
        });
        first(&[Test::EcdsaSignDeterministic, Test::EcdsaVerify], &|| {
            let key = p256::SecretKey::from_random_octets(&[1; 32]).unwrap();
            let signature = ecdsa::p256::sign_deterministic(&key, &[2; 32], &HmacSha256).unwrap();
            ecdsa::p256::verify(&key.public_key(), &[2; 32], &signature).unwrap();
        });
        first(&[Test::Ffdh], &|| {
            let group = ffdhe::Group::Ffdhe2048;
            let octets = vec![1; group.exponent_len()];
            let _ = ffdhe::SecretKey::from_random_octets(group, &octets).unwrap();
        });
        first(
            &[Test::MlKemKeyGen, Test::MlKemEncaps, Test::MlKemDecaps],
            &|| {
                let _ = mlkem::generate(ParameterSet::MlKem512, &mut Zeros).unwrap();
            },
        );
        first(
            &[Test::MlDsaKeyGen, Test::MlDsaSign, Test::MlDsaVerify],
            &|| {
                let _ = MlDsaKey::generate(mldsa::ParameterSet::MlDsa44, &mut zeros).unwrap();
            },
        );
        first(&[Test::SlhDsaSign, Test::SlhDsaVerify], &|| {
            let _ = SlhDsaKey::generate(slhdsa::ParameterSet::Sha2_128f, &mut zeros).unwrap();
        });
        first(&[Test::SlhDsaShakeSign, Test::SlhDsaShakeVerify], &|| {
            let _ = SlhDsaKey::generate(slhdsa::ParameterSet::Shake128f, &mut zeros).unwrap();
        });
        first(&[Test::LmsVerify], &|| {
            let v = &vectors::HSS_VERIFY;
            lms::verify(v.public_key, v.message, v.signature).unwrap();
        });
        first(&[Test::XmssVerify], &|| {
            let v = &vectors::XMSSMT_VERIFY;
            xmss::verify_mt(v.public_key, v.message, v.signature).unwrap();
        });
        assert_eq!(fips::status(), Ok(()));
    });
}

#[test]
#[cfg_attr(miri, ignore = "starts a process")]
fn every_generated_key_pair_is_tested_before_it_is_returned() {
    alone(
        "every_generated_key_pair_is_tested_before_it_is_returned",
        || {
            fips::enable();
            let tested = |what: &str, generate: &dyn Fn()| {
                let before = fips::PAIRWISE_RUNS.load(Ordering::SeqCst);
                generate();
                let after = fips::PAIRWISE_RUNS.load(Ordering::SeqCst);
                assert_eq!(after, before + 1, "{what}");
            };
            // the one constructor, for a new key and an imported one: its first use runs both self-tests
            assert!(!fips::passed(Test::Ed25519Sign) && !fips::passed(Test::Ed25519Verify));
            tested("Ed25519", &|| {
                let _ = ed25519::SecretKey::from_seed([1; 32]);
            });
            assert!(fips::passed(Test::Ed25519Sign) && fips::passed(Test::Ed25519Verify));
            assert!(!fips::passed(Test::Ed448Sign) && !fips::passed(Test::Ed448Verify));
            tested("Ed448", &|| {
                let _ = ed448::SecretKey::from_seed([1; 57]);
            });
            assert!(fips::passed(Test::Ed448Sign) && fips::passed(Test::Ed448Verify));
            tested("P-256", &|| {
                let _ = p256::SecretKey::from_random_octets(&[1; 32]).unwrap();
            });
            tested("P-384", &|| {
                let _ = crate::p384::SecretKey::from_random_octets(&[1; 48]).unwrap();
            });
            tested("P-521", &|| {
                let _ = crate::p521::SecretKey::from_random_octets(&[1; 66]).unwrap();
            });
            tested("FFDH", &|| {
                let group = ffdhe::Group::Ffdhe2048;
                let octets = vec![1; group.exponent_len()];
                let _ = ffdhe::SecretKey::from_random_octets(group, &octets).unwrap();
            });
            tested("ML-KEM", &|| {
                let _ = mlkem::generate(ParameterSet::MlKem768, &mut Zeros).unwrap();
            });
            tested("ML-DSA", &|| {
                let _ = MlDsaKey::generate(mldsa::ParameterSet::MlDsa65, &mut zeros).unwrap();
            });
            tested("SLH-DSA-SHA2", &|| {
                let _ = SlhDsaKey::generate(slhdsa::ParameterSet::Sha2_128f, &mut zeros).unwrap();
            });
            tested("SLH-DSA-SHAKE", &|| {
                let _ = SlhDsaKey::generate(slhdsa::ParameterSet::Shake192f, &mut zeros).unwrap();
            });
        },
    );
}

fn refused<T>(what: &str, result: Result<T, Error>) {
    match result {
        Err(Error::Fips(why)) => assert!(why.contains("error state"), "{what}: {why}"),
        Err(other) => panic!("{what}: {other}"),
        Ok(_) => panic!("{what} produced output"),
    }
}

fn panics<T>(what: &str, call: impl FnOnce() -> T) {
    let Err(panic) = catch_unwind(AssertUnwindSafe(call)) else {
        panic!("{what} produced output");
    };
    let message = panic
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| panic.downcast_ref::<&str>().copied())
        .unwrap_or_default();
    assert!(message.contains("error state"), "{what}: {message}");
}

fn refused_kem<T>(what: &str, result: Result<T, MlKemError>) {
    refused(what, result.map_err(Error::from));
}

#[test]
#[cfg_attr(miri, ignore = "starts a process")]
fn a_failed_pair_wise_test_blocks_every_operation() {
    alone("a_failed_pair_wise_test_blocks_every_operation", || {
        // made with the mode off, so that what is refused afterwards is the use and not the making
        let aes = aes::Aes::new(&[1; 16]).unwrap();
        let prf = HmacPrf::<Sha256>::new(&[1; 32]);
        let mut kmac_started = cshake::Kmac128::new(&[1; 32], b"");
        kmac_started.update(b"data");
        let dv = &vectors::DSA_VERIFY;
        let dsa_params = dsa::Parameters::new(dv.p, dv.q, dv.g).unwrap();
        let dsa_key = dsa::PublicKey::from_bytes(&dsa_params, dv.y).unwrap();
        let mut started_hmac = hmac::Hmac::<Sha256>::new(&[1; 32]);
        started_hmac.update(b"data");
        let mut xof_input = sha3::Shake128::new();
        xof_input.absorb(b"data");
        let mut xof = xof_input.finalize_xof();
        let g = &vectors::AES128_GCM;
        let gcm = gcm::Aes128Gcm::new(g.key).unwrap();
        let r = &vectors::RSA2048;
        let rsa = RsaPrivateKey::from_be_bytes(r.n, r.e, r.d).unwrap();
        let rsa_signature = rsa.sign_pkcs1_v15(HashAlg::Sha256, r.digest).unwrap();
        let ec = p256::SecretKey::from_bytes(vectors::ECDH_P256.private).unwrap();
        let ec_peer = p256::PublicKey::from_sec1_uncompressed(vectors::ECDH_P256.peer).unwrap();
        let group = ffdhe::Group::Ffdhe2048;
        let dh = ffdhe::SecretKey::from_random_octets(group, vectors::FFDHE2048.private).unwrap();
        let dh_peer = ffdhe::PublicKey::from_bytes(group, vectors::FFDHE2048.peer).unwrap();
        let (ek, dk) = mlkem::generate_from_seed(ParameterSet::MlKem512, &[1; 32], &[2; 32]);
        let (ciphertext, _) = mlkem::encapsulate_with_message(&ek, &[3; 32]);
        let dsa = MlDsaKey::from_seed(mldsa::ParameterSet::MlDsa44, &[4; 32]);
        let dsa_signature = dsa.sign_deterministic(b"message", b"").unwrap();
        let slh = SlhDsaKey::from_seeds(
            slhdsa::ParameterSet::Shake128f,
            &[1; 16],
            &[2; 16],
            &[3; 16],
        )
        .unwrap();
        let slh_signature = slh.sign_deterministic(b"message", b"").unwrap();
        let ed = &vectors::ED25519;
        let ed_public = ed.public.try_into().unwrap();
        let ed_signature = ed.signature.try_into().unwrap();
        let ed_key = ed25519::SecretKey::from_seed([1; 32]);
        let x448 = &vectors::ED448;
        let x448_public = x448.public.try_into().unwrap();
        let x448_signature = x448.signature.try_into().unwrap();
        let x448_key = ed448::SecretKey::from_seed([1; 57]);
        let l = &vectors::HSS_VERIFY;
        let mut lms_started = lms::Verifier::hss(l.public_key, l.signature).unwrap();
        lms_started.update(l.message);
        let x = &vectors::XMSSMT_VERIFY;
        let mut xmss_started = xmss::Verifier::xmss_mt(x.public_key, x.signature).unwrap();
        xmss_started.update(x.message);

        fips::enable();
        // a working module first, so that the refusals below are the error state and nothing else
        let _ = sha2::sha256(b"");
        refused(
            "the pair-wise test",
            fips::pairwise(Test::MlKemKeyGen, false),
        );
        assert_eq!(fips::status().unwrap_err().test(), Test::MlKemKeyGen);

        panics("sha1", || sha1::sha1(b""));
        panics("sha256", || sha2::sha256(b""));
        panics("sha512", || sha2::sha512(b""));
        panics("sha3_256", || sha3::sha3_256(b""));
        panics("shake128", || sha3::shake128(b"", &mut [0; 8]));
        panics("a XOF already started", || xof.squeeze(&mut [0; 8]));
        panics("HMAC", || hmac::Hmac::<Sha256>::new(&[1; 32]));
        panics("an HMAC already started", || started_hmac.finalize());
        panics("HKDF extract", || hkdf::extract::<Sha256>(b"", &[1; 32]));
        refused(
            "HKDF expand",
            hkdf::expand::<Sha256>(&[1; 32], b"", &mut [0; 8]),
        );
        panics("AES encrypt", || aes.encrypt_block(&mut [0; 16]));
        panics("AES decrypt", || aes.decrypt_block(&mut [0; 16]));
        refused(
            "CBC encrypt",
            cbc::encrypt_in_place(&aes, &[0; 16], &mut [0; 16]),
        );
        refused(
            "CBC decrypt",
            cbc::decrypt_in_place(&aes, &[0; 16], &mut [0; 16]),
        );
        let mut data = g.ciphertext.to_vec();
        refused(
            "GCM decrypt",
            gcm.open_detached(g.nonce, g.aad, &mut data, g.tag),
        );
        assert_eq!(data, g.ciphertext, "no plaintext");
        refused("GCM key setup", gcm::Aes128Gcm::new(g.key));
        refused(
            "PBKDF2",
            pbkdf2::pbkdf2::<Sha256>(b"password", &[2; 16], 2, &mut [0; 16]),
        );
        let layout = &Layout::SP800_108;
        refused(
            "KBKDF counter mode",
            kbkdf::counter_mode(&prf, layout, b"l", b"c", &mut [0; 16]),
        );
        refused(
            "KBKDF feedback mode",
            kbkdf::feedback_mode(&prf, layout, b"", b"l", b"c", &mut [0; 16]),
        );
        refused(
            "KBKDF double pipeline",
            kbkdf::double_pipeline_mode(&prf, layout, b"l", b"c", &mut [0; 16]),
        );
        refused("IKEv2 prf+", ikeprf::prf_plus(&prf, b"seed", &mut [0; 16]));
        refused(
            "TLS 1.2 PRF",
            tlsprf::prf_tls12::<Sha256>(&[1; 48], b"label", &[b"seed"], &mut [0; 16]),
        );
        refused(
            "P_hash",
            tlsprf::p_hash::<Sha256>(&[1; 48], &[b"seed"], &mut [0; 16]),
        );
        refused(
            "SSH KDF",
            sshkdf::derive::<Sha256>(&[1; 32], b"h", b'A', b"sid", &mut [0; 16]),
        );
        refused(
            "one-step hash",
            sp80056c::one_step_hash::<Sha256>(&[1; 32], b"i", &mut [0; 16]),
        );
        refused(
            "one-step HMAC",
            sp80056c::one_step_hmac::<Sha256>(&[1; 32], b"", b"i", &mut [0; 16]),
        );
        refused(
            "one-step KMAC",
            sp80056c::one_step_kmac(
                sp80056c::KmacVariant::Kmac128,
                &[1; 32],
                b"",
                b"i",
                16,
                &mut [0; 16],
            ),
        );
        refused(
            "two-step extraction",
            sp80056c::extract_hmac::<Sha256>(b"", &[1; 32]),
        );
        refused(
            "two-step with HMAC",
            sp80056c::two_step_hmac::<Sha256>(
                &[1; 32],
                b"",
                &Expansion::Counter,
                layout,
                b"l",
                b"c",
                &mut [0; 16],
            ),
        );
        refused(
            "two-step with AES-CMAC",
            sp80056c::two_step_aes_cmac(
                &[1; 32],
                b"",
                &Expansion::Counter,
                layout,
                b"l",
                b"c",
                &mut [0; 16],
            ),
        );
        panics("cSHAKE", || cshake::CShake128::new(b"N", b"S"));
        panics("KMAC", || cshake::Kmac128::new(&[1; 32], b""));
        panics("a KMAC already started", || {
            kmac_started.finalize_into(&mut [0; 16]);
        });
        panics("TupleHash", || cshake::TupleHash128::new(b""));
        refused("DSA verify", dsa::verify(&dsa_key, dv.digest, dv.signature));
        refused(
            "RSA-OAEP encrypt",
            rsa.public_key().encrypt_oaep(
                &ModuleHasher,
                HashAlg::Sha256,
                HashAlg::Sha256,
                b"",
                b"m",
                &[0; 32],
            ),
        );
        refused(
            "RSA-OAEP decrypt",
            rsa.decrypt_oaep(
                &ModuleHasher,
                HashAlg::Sha256,
                HashAlg::Sha256,
                b"",
                &[0; 256],
            ),
        );
        refused("CMAC key setup", cmac::Cmac::new(&aes));
        let ccm_key = ccm::Ccm::new(&aes);
        refused(
            "CCM seal",
            ccm_key.seal_detached(&[0; 12], b"", &mut [0; 16], &mut [0; 16]),
        );
        refused(
            "CCM open",
            ccm_key.open_detached(&[0; 12], b"", &mut [0; 16], &[0; 16]),
        );
        refused("key wrap", keywrap::wrap(&aes, &[0; 16]));
        refused("key unwrap", keywrap::unwrap(&aes, &[0; 24]));
        refused("padded key wrap", keywrap::wrap_with_padding(&aes, &[0; 5]));
        refused(
            "CTR",
            ctr::apply_in_place(&aes, &[0; 16], 128, &mut [0; 16]),
        );

        refused("RSA sign", rsa.sign_pkcs1_v15(HashAlg::Sha256, r.digest));
        refused(
            "RSA verify",
            rsa.public_key()
                .verify_pkcs1_v15(HashAlg::Sha256, r.digest, &rsa_signature),
        );
        let pss = rsa.sign_pss(
            &ModuleHasher,
            HashAlg::Sha256,
            HashAlg::Sha256,
            r.digest,
            &[0; 32],
        );
        refused("PSS sign", pss);
        refused(
            "PSS verify",
            rsa.public_key().verify_pss(
                &ModuleHasher,
                HashAlg::Sha256,
                HashAlg::Sha256,
                32,
                r.digest,
                &rsa_signature,
            ),
        );
        refused("RSA check_pair", rsa.check_pair());

        refused(
            "ECDSA sign",
            ecdsa::p256::sign_deterministic(&ec, &[2; 32], &HmacSha256),
        );
        refused(
            "ECDSA verify",
            ecdsa::p256::verify(&ec_peer, &[2; 32], &[1; 64]),
        );
        refused("ECDH", p256::ecdh(&ec, &ec_peer));
        refused(
            "EC key generation",
            p256::SecretKey::from_random_octets(&[1; 32]),
        );
        panics("EC public key", || ec.public_key());
        refused(
            "FFDH key generation",
            ffdhe::SecretKey::from_random_octets(group, vectors::FFDHE2048.private),
        );
        panics("FFDH public key", || dh.public_key());
        refused("FFDH", ffdhe::agree(&dh, &dh_peer));

        refused_kem(
            "ML-KEM key generation",
            mlkem::generate(ParameterSet::MlKem512, &mut Zeros),
        );
        refused_kem(
            "decapsulation key import",
            mlkem::DecapsulationKey::from_bytes(ParameterSet::MlKem512, dk.as_bytes()),
        );
        refused_kem("encapsulation", mlkem::encapsulate(&ek, &mut Zeros));
        refused_kem("decapsulation", mlkem::decapsulate(&dk, &ciphertext));

        let public = dsa.public_key();
        refused(
            "ML-DSA private key import",
            MlDsaKey::from_private_key_bytes(mldsa::ParameterSet::MlDsa44, dsa.private_key_bytes()),
        );
        refused("mu", mldsa::compute_mu(&[0; 64], b"", b"m"));
        refused(
            "prehash mu",
            mldsa::compute_mu_prehash(&[0; 64], b"", b"m", PreHash::Sha256),
        );
        refused(
            "ML-DSA key generation",
            MlDsaKey::generate(mldsa::ParameterSet::MlDsa44, &mut zeros),
        );
        refused("ML-DSA sign", dsa.sign(b"m", b"", &mut zeros));
        refused("deterministic sign", dsa.sign_deterministic(b"m", b""));
        refused(
            "HashML-DSA sign",
            dsa.sign_prehash(b"m", b"", PreHash::Sha256, &[0; 32]),
        );
        refused("sign_mu", dsa.sign_mu(&[0; 64], &[0; 32]));
        refused(
            "ML-DSA verify",
            public.verify(b"message", b"", &dsa_signature),
        );
        refused(
            "HashML-DSA verify",
            public.verify_prehash(b"m", b"", PreHash::Sha256, &dsa_signature),
        );
        refused("verify_mu", public.verify_mu(&[0; 64], &dsa_signature));

        refused(
            "SLH-DSA key generation",
            SlhDsaKey::generate(slhdsa::ParameterSet::Shake128f, &mut zeros),
        );
        refused(
            "SLH-DSA private key import",
            SlhDsaKey::from_private_key_bytes(
                slhdsa::ParameterSet::Shake128f,
                slh.private_key_bytes(),
            ),
        );
        refused("SLH-DSA sign", slh.sign(b"m", b"", &mut zeros));
        refused(
            "SLH-DSA deterministic sign",
            slh.sign_deterministic(b"m", b""),
        );
        refused(
            "HashSLH-DSA sign",
            slh.sign_prehash(b"m", b"", slhdsa::PreHash::Sha512, None),
        );
        refused(
            "SLH-DSA verify",
            slh.public_key().verify(b"message", b"", &slh_signature),
        );
        refused(
            "HashSLH-DSA verify",
            slh.public_key()
                .verify_prehash(b"m", b"", slhdsa::PreHash::Sha512, &slh_signature),
        );

        panics("Ed25519 key from a seed", || {
            ed25519::SecretKey::from_seed([1; 32])
        });
        panics("Ed25519 sign", || ed_key.sign(b"m"));
        refused(
            "Ed25519 verify",
            ed25519::verify(ed_public, ed.message, ed_signature),
        );

        panics("Ed448 key from a seed", || {
            ed448::SecretKey::from_seed([1; 57])
        });
        panics("Ed448 sign", || x448_key.sign(b"m"));
        panics("Ed448 sign with a context", || {
            x448_key.sign_with_context(b"c", b"m")
        });
        refused(
            "Ed448 verify",
            ed448::verify(x448_public, x448.message, x448_signature),
        );

        refused("LMS", lms::verify(l.public_key, l.message, l.signature));
        let parsed = lms::HssPublicKey::parse(l.public_key).unwrap();
        refused("HSS public key", parsed.verify(l.message, l.signature));
        refused(
            "LMS verifier",
            lms::Verifier::hss(l.public_key, l.signature),
        );
        refused(
            "single-tree LMS verifier",
            lms::Verifier::lms(l.public_key, l.signature),
        );
        refused("an LMS verification already started", lms_started.finish());
        refused(
            "XMSS^MT",
            xmss::verify_mt(x.public_key, x.message, x.signature),
        );
        refused("XMSS", xmss::verify(x.public_key, x.message, x.signature));
        refused(
            "an XMSS verification already started",
            xmss_started.finish(),
        );

        let after: Vec<bool> = TESTS
            .iter()
            .map(|&test| super::run(test).is_err())
            .collect();
        assert!(
            after.iter().all(|&failed| failed),
            "the state does not clear"
        );
    });
}

/// A self-test that panics (a bug, or a fault, in the code under test) is a failed self-test: the guard in
/// `ErrorState::run` latches it while the panic unwinds, so the module ends in the error state and not outside it.
#[test]
#[cfg_attr(miri, ignore = "starts a process")]
fn a_self_test_that_panics_latches_the_error_state() {
    alone("a_self_test_that_panics_latches_the_error_state", || {
        fips::enable();
        super::fault::arm(Test::Sha256);
        // the first use of SHA-256 runs its test, which panics
        let Err(panic) = catch_unwind(|| sha2::sha256(b"")) else {
            panic!("the injected fault did not panic");
        };
        let message = panic
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| panic.downcast_ref::<&str>().copied())
            .unwrap_or_default();
        assert!(message.contains("injected fault"), "{message}");
        // the test did not pass, and the state is the failure of that test
        assert!(!fips::passed(Test::Sha256));
        assert_eq!(
            super::status().map_err(super::SelfTestError::test),
            Err(Test::Sha256)
        );
        assert_eq!(
            fips::status().map_err(super::SelfTestError::test),
            Err(Test::Sha256)
        );
        // nothing is produced from here on, by this or by any other algorithm, and no test runs
        panics("SHA-256 again", || sha2::sha256(b""));
        panics("SHA-1", || sha1::sha1(b""));
        refused("HKDF", hkdf::expand::<Sha256>(&[1; 32], b"", &mut [0; 16]));
        assert!(!fips::passed(Test::Sha1));
        assert!(super::run(Test::Sha1).is_err());
    });
}

#[test]
#[cfg_attr(miri, ignore = "lattice key generation is slow under Miri")]
fn the_pair_wise_tests_fail_for_keys_that_do_not_match() {
    let params = ParameterSet::MlKem512;
    let (ek_a, dk_a) = mlkem::generate_from_seed(params, &[1; 32], &[2; 32]);
    let (_, dk_b) = mlkem::generate_from_seed(params, &[3; 32], &[4; 32]);
    assert!(mlkem::pairwise_consistent(&ek_a, &dk_a, &[5; 32]));
    assert!(!mlkem::pairwise_consistent(&ek_a, &dk_b, &[5; 32]));

    let set = mldsa::ParameterSet::MlDsa44;
    let a = MlDsaKey::from_seed(set, &[6; 32]);
    let b = MlDsaKey::from_seed(set, &[7; 32]);
    assert!(a.signs_for(a.public_key()));
    assert!(!a.signs_for(b.public_key()));

    let a = ed25519::SecretKey::from_seed([8; 32]);
    let b = ed25519::SecretKey::from_seed([9; 32]);
    assert!(a.signs_for(&a.public_key()));
    assert!(!a.signs_for(&b.public_key()));

    let a = ed448::SecretKey::from_seed([8; 57]);
    let b = ed448::SecretKey::from_seed([9; 57]);
    assert!(a.signs_for(&a.public_key()));
    assert!(!a.signs_for(&b.public_key()));
}

#[test]
fn without_the_switch_the_feature_changes_nothing() {
    // this process never calls `enable`
    assert!(!fips::is_enabled());
    assert!(fips::require(&[Test::Sha256]).is_ok());
    assert!(fips::restrict(false, "").is_ok());
    assert!(!fips::passed(Test::Sha256));
}
