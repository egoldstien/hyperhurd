//! The FIPS mode (`fips-mode`), entered for real. This is its own test binary because the switch is one way: nothing
//! here can run with the mode off. What the mode does with the feature on and the switch off is what every other test
//! binary of an `--all-features` run exercises. The error state is tested inside the crate (`src/fips.rs`).
//!
//! **The mode is not a FIPS 140-3 validation** (`docs/notes/fips-selftests.md`).
#![cfg(all(feature = "fips-mode", feature = "full"))]

#[path = "common/public_key_support.rs"]
mod common;
#[path = "common/json.rs"]
mod json;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Mutex, OnceLock};

use common::{Rng, TestKey, gen_key};
use cryptokit::aead::Aead;
use cryptokit::aes::Aes;
use cryptokit::error::Error;
use cryptokit::fips::{self, HmacSha256, HmacSha384, HmacSha512, ModuleHasher};
use cryptokit::hash::{Digest, Hash};
use cryptokit::hmac::Hmac;
use cryptokit::random::{Random, RandomError};
use cryptokit::rsa::{HashAlg, RsaPrivateKey, RsaPublicKey};
use cryptokit::sha2::{Sha256, Sha384, sha256};
use cryptokit::{chacha, ecdsa, ffdhe, gcm, hkdf, lms, md5, mldsa, mlkem, p256, p384, p521};
use cryptokit::{ed448, ed25519, slhdsa, x25519, xmss};

struct Counter(u64);

impl lms::StateStore for Counter {
    fn reserve(&mut self, count: u64) -> Result<u64, lms::StoreError> {
        let first = self.0;
        self.0 += count;
        Ok(first)
    }
}

struct Source(Rng);

impl Random for Source {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        for chunk in out.chunks_mut(8) {
            let word = self.0.next_u64().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        Ok(())
    }
}

fn octets(rng: &mut Rng) -> impl FnMut(&mut [u8]) -> Result<(), Error> + '_ {
    |out| {
        for byte in out {
            *byte = rng.next_u64().to_le_bytes()[0];
        }
        Ok(())
    }
}

/// Everything that only exists with the mode off: made once, before the switch is thrown.
struct Setup {
    gcm: (Vec<u8>, [u8; 16]),
    lms: (Vec<u8>, Vec<u8>),
    lms_key: Mutex<lms::HssPrivateKey<Counter>>,
    xmss: (Vec<u8>, Vec<u8>),
    xmss_key: Mutex<xmss::PrivateKey<Counter>>,
    poly1305: Mutex<Option<chacha::Poly1305>>,
    chacha: chacha::ChaCha20Poly1305,
    x25519: x25519::SecretKey,
    ed25519: (ed25519::SecretKey, [u8; 64]),
    ed448: (ed448::SecretKey, [u8; 114]),
    short_hmac: Hmac<Sha256>,
    outside_hmac: Hmac<OutsideHash>,
    des: cryptokit::des::Des,
    tdes: cryptokit::des::TripleDes,
    camellia: cryptokit::camellia::Camellia,
    aria: cryptokit::aria::Aria,
    seed: cryptokit::seed::Seed,
    kuznyechik: cryptokit::kuznyechik::Kuznyechik,
    magma: cryptokit::magma::Magma,
    rc2: cryptokit::rc2::Rc2,
    cast128: cryptokit::cast128::Cast128,
    rc5: cryptokit::rc5::Rc5,
    rdp_key: cryptokit::rdpsec::Key,
    rc4: cryptokit::rc4::Rc4,
    blowfish: cryptokit::blowfish::Blowfish,
    twofish: cryptokit::twofish::Twofish,
    serpent: cryptokit::serpent::Serpent,
    idea: cryptokit::idea::Idea,
    ssh_chacha: cryptokit::sshchacha::SshChaCha20Poly1305,
}

/// SHA-256 reached through a `Hash` of a caller: the same digests, but not a hash of the module.
#[derive(Clone)]
struct OutsideHash(Sha256);

impl Hash for OutsideHash {
    const BLOCK_LEN: usize = Sha256::BLOCK_LEN;
    const OUTPUT_LEN: usize = Sha256::OUTPUT_LEN;

    fn new() -> Self {
        Self(Sha256::new())
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn finalize(self) -> Digest {
        self.0.finalize()
    }
}

const KEY: [u8; 32] = [7; 32];
const NONCE: [u8; 12] = [9; 12];
const MESSAGE: &[u8] = b"a message signed outside the mode";

fn build() -> Setup {
    let mut data = b"sealed outside the mode".to_vec();
    let mut tag = [0u8; 16];
    gcm::Aes256Gcm::new(&KEY)
        .unwrap()
        .seal_detached(&NONCE, b"", &mut data, &mut tag)
        .unwrap();

    let level = lms::LevelParams {
        lms_type: 5,
        lmots_type: 4,
    };
    let mut lms_key = lms::HssPrivateKey::from_level_seeds(
        &[level],
        vec![lms::LevelSeed::new(&[1; 32], [2; 16])],
        Counter(0),
        1,
    )
    .unwrap();
    let lms_signature = lms_key.sign(MESSAGE, &mut Source(Rng(1))).unwrap();
    let lms_public = lms_key.public_key().to_bytes();

    let mut xmss_key =
        xmss::PrivateKey::generate(true, 2, &[1; 32], &[2; 32], &[3; 32], Counter(0), 1).unwrap();
    let xmss_signature = xmss_key.sign(MESSAGE).unwrap();
    let xmss_public = xmss_key.public_key();

    Setup {
        gcm: (data, tag),
        lms: (lms_public, lms_signature),
        lms_key: Mutex::new(lms_key),
        xmss: (xmss_public, xmss_signature),
        xmss_key: Mutex::new(xmss_key),
        poly1305: Mutex::new(Some(chacha::Poly1305::new(&KEY))),
        chacha: chacha::ChaCha20Poly1305::new(&KEY).unwrap(),
        x25519: x25519::SecretKey::from_random_octets(KEY),
        ed25519: {
            let key = ed25519::SecretKey::from_seed(KEY);
            let signature = key.sign(MESSAGE);
            (key, signature)
        },
        ed448: {
            let key = ed448::SecretKey::from_seed([7; 57]);
            let signature = key.sign(MESSAGE);
            (key, signature)
        },
        short_hmac: Hmac::new(&[0; 13]),
        outside_hmac: Hmac::new(&KEY),
        des: cryptokit::des::Des::new(&KEY[..8]).unwrap(),
        tdes: cryptokit::des::TripleDes::new(&KEY[..24]).unwrap(),
        camellia: cryptokit::camellia::Camellia::new(&KEY[..16]).unwrap(),
        aria: cryptokit::aria::Aria::new(&KEY[..16]).unwrap(),
        seed: cryptokit::seed::Seed::new(&KEY[..16]).unwrap(),
        kuznyechik: cryptokit::kuznyechik::Kuznyechik::new(&KEY).unwrap(),
        magma: cryptokit::magma::Magma::new(&KEY).unwrap(),
        rc2: cryptokit::rc2::Rc2::new(&KEY[..16], 128).unwrap(),
        cast128: cryptokit::cast128::Cast128::new(&KEY[..16]).unwrap(),
        rc5: cryptokit::rc5::Rc5::new(&KEY[..16], 12).unwrap(),
        rdp_key: cryptokit::rdpsec::session_keys(
            cryptokit::rdpsec::Side::Client,
            &[1; 32],
            &[2; 32],
            cryptokit::rdpsec::KeyStrength::Bits128,
        )
        .unwrap()
        .mac_key,
        rc4: cryptokit::rc4::Rc4::new(&KEY[..16]).unwrap(),
        blowfish: cryptokit::blowfish::Blowfish::new(&KEY[..16]).unwrap(),
        twofish: cryptokit::twofish::Twofish::new(&KEY[..16]).unwrap(),
        serpent: cryptokit::serpent::Serpent::new(&KEY[..16]).unwrap(),
        idea: cryptokit::idea::Idea::new(&KEY[..16]).unwrap(),
        ssh_chacha: cryptokit::sshchacha::SshChaCha20Poly1305::new(&[7u8; 64]).unwrap(),
    }
}

fn enter() -> &'static Setup {
    static SETUP: OnceLock<Setup> = OnceLock::new();
    let setup = SETUP.get_or_init(build);
    fips::enable();
    assert!(fips::is_enabled());
    setup
}

#[allow(clippy::needless_pass_by_value)] // the result is made to be looked at here
fn refused<T: std::fmt::Debug>(result: Result<T, Error>) {
    assert!(matches!(result, Err(Error::Fips(_))), "{result:?}");
}

fn panics<T>(what: &str, call: impl FnOnce() -> T) {
    let Err(panic) = catch_unwind(AssertUnwindSafe(call)) else {
        panic!("{what} was not refused");
    };
    let message = panic
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| panic.downcast_ref::<&str>().copied())
        .unwrap_or_default();
    assert!(
        message.starts_with("cryptokit: FIPS mode:"),
        "{what}: {message}"
    );
}

fn key_2048() -> &'static TestKey {
    static KEY: OnceLock<TestKey> = OnceLock::new();
    KEY.get_or_init(|| gen_key(0x5eed_2048, 2048, 65537))
}

fn private(k: &TestKey) -> RsaPrivateKey {
    RsaPrivateKey::from_be_bytes(&k.n, &k.e, &k.d).unwrap()
}

fn public(k: &TestKey) -> RsaPublicKey {
    RsaPublicKey::from_be_bytes(&k.n, &k.e).unwrap()
}

#[test]
fn approved_hashes_macs_and_ciphers_work() {
    let setup = enter();
    let digest = sha256(b"abc");
    assert_eq!(digest[..4], [0xba, 0x78, 0x16, 0xbf]); // FIPS 180-4 example "abc"
    let _ = cryptokit::sha1::sha1(b"abc"); // not for signatures, but approved for other uses
    let _ = cryptokit::sha2::sha512(b"abc");
    let _ = cryptokit::sha3::sha3_256(b"abc");
    let mut out = [0u8; 32];
    cryptokit::sha3::shake128(b"abc", &mut out);

    let tag = Hmac::<Sha256>::mac(&KEY, b"data");
    let mut hmac = Hmac::<Sha256>::new(&KEY);
    hmac.update(b"data");
    assert!(hmac.verify(tag.as_bytes()));
    let prk = hkdf::extract::<Sha256>(b"", &KEY);
    hkdf::expand::<Sha256>(prk.as_bytes(), b"info", &mut out).unwrap();

    let aes = Aes::new(&KEY).unwrap();
    let mut block = [5u8; 16];
    aes.encrypt_block(&mut block);
    aes.decrypt_block(&mut block);
    assert_eq!(block, [5; 16]);
    let mut data = [6u8; 32];
    cryptokit::cbc::encrypt_in_place(&aes, &[0; 16], &mut data).unwrap();
    cryptokit::cbc::decrypt_in_place(&aes, &[0; 16], &mut data).unwrap();
    assert_eq!(data, [6; 32]);

    let (mut data, tag) = setup.gcm.clone();
    gcm::Aes256Gcm::new(&KEY)
        .unwrap()
        .open_detached(&NONCE, b"", &mut data, &tag)
        .unwrap();
    assert_eq!(data, b"sealed outside the mode");
    assert_eq!(fips::status(), Ok(()));
}

#[test]
fn hash_based_signatures_verify_and_are_not_made() {
    let setup = enter();
    lms::verify(&setup.lms.0, MESSAGE, &setup.lms.1).unwrap();
    lms::HssPublicKey::parse(&setup.lms.0)
        .unwrap()
        .verify(MESSAGE, &setup.lms.1)
        .unwrap();
    xmss::verify_mt(&setup.xmss.0, MESSAGE, &setup.xmss.1).unwrap();

    let level = lms::LevelParams {
        lms_type: 5,
        lmots_type: 4,
    };
    let generated = lms::HssPrivateKey::from_level_seeds(
        &[level],
        vec![lms::LevelSeed::new(&[1; 32], [2; 16])],
        Counter(0),
        1,
    );
    assert!(matches!(generated, Err(lms::SignError::Unsupported(_))));
    let drawn = lms::HssPrivateKey::generate(&[level], &[1; 32], Counter(0), 1);
    assert!(matches!(drawn, Err(lms::SignError::Unsupported(_))));
    let mut key = setup.lms_key.lock().unwrap();
    let signed = key.sign(MESSAGE, &mut Source(Rng(3)));
    assert!(matches!(signed, Err(lms::SignError::Unsupported(_))));
    let signed = key.sign_with_randomizer(MESSAGE, &[0; 32]);
    assert!(matches!(signed, Err(lms::SignError::Unsupported(_))));

    let generated =
        xmss::PrivateKey::generate(true, 2, &[1; 32], &[2; 32], &[3; 32], Counter(0), 1);
    assert!(matches!(generated, Err(lms::SignError::Unsupported(_))));
    let signed = setup.xmss_key.lock().unwrap().sign(MESSAGE);
    assert!(matches!(signed, Err(lms::SignError::Unsupported(_))));

    // the components of the schemes are not services of their own
    refused(lms::verify_lmots(&[0; 56], MESSAGE, &[0; 64]));
    refused(lms::lmots_public_key_candidate(
        4, &[0; 16], 0, MESSAGE, &[0; 64],
    ));
    panics("xmss::keyed_hash", || {
        xmss::keyed_hash(
            xmss::Family::Sha256,
            xmss::KeyedFunction::Prf,
            &[0; 32],
            &[0; 32],
        )
    });

    // XMSS-SHA2_10_512, a set of RFC 8391 that SP 800-208 does not approve
    let params = xmss::xmss_params(4).unwrap();
    assert!(!params.sp800_208_approved());
    let mut public_key = vec![0u8; params.public_key_len()];
    public_key[3] = 4;
    let signature = vec![0u8; params.signature_len()];
    refused(xmss::verify(&public_key, MESSAGE, &signature));
}

#[test]
fn algorithms_that_are_not_approved_are_refused() {
    let setup = enter();
    panics("md5", || md5::md5(b"abc"));
    panics("chacha20_block", || chacha::chacha20_block(&KEY, 0, &NONCE));
    let mut data = [0u8; 8];
    refused(chacha::chacha20_xor(&KEY, 0, &NONCE, &mut data));
    panics("Poly1305::new", || chacha::Poly1305::new(&KEY));
    let started = setup.poly1305.lock().unwrap().take().unwrap();
    panics("Poly1305::finalize", || started.finalize());
    panics("poly1305", || chacha::poly1305(&KEY, b"abc"));
    panics("poly1305_key_gen", || {
        chacha::poly1305_key_gen(&KEY, &NONCE)
    });
    assert!(matches!(
        chacha::ChaCha20Poly1305::new(&KEY),
        Err(Error::Fips(_))
    ));
    // a cipher made before the mode was entered
    let mut tag = [0u8; 16];
    refused(setup.chacha.seal_detached(&NONCE, b"", &mut data, &mut tag));
    refused(setup.chacha.open_detached(&NONCE, b"", &mut data, &tag));
    panics("x25519", || x25519::x25519(&KEY, &KEY));
    panics("x25519 public_key", || setup.x25519.public_key());
    assert!(matches!(
        x25519::diffie_hellman(&setup.x25519, &KEY),
        Err(Error::Fips(_))
    ));
}

/// DES and Triple DES are refused: a key is not made, and one made before the mode is entered is refused when it is used,
/// by the block functions (which cannot return an error and panic) and by every mode. SP 800-67 Rev. 2 is withdrawn and
/// SP 800-131A Rev. 2 allows two-key TDEA no encryption and three-key TDEA none after 2023 (decryption of old data only,
/// "legacy use"); this crate has no self-test for DES and no decrypt-only key, so the mode refuses it all.
#[test]
fn des_and_triple_des_are_refused() {
    use cryptokit::blockcipher::BlockCipher;
    use cryptokit::des::{Des, TripleDes};
    let setup = enter();
    assert!(matches!(Des::new(&KEY[..8]), Err(Error::Fips(_))));
    assert!(matches!(TripleDes::new(&KEY[..24]), Err(Error::Fips(_))));
    assert!(matches!(TripleDes::new(&KEY[..16]), Err(Error::Fips(_))));
    // a key of the wrong length is refused for that reason first only outside the mode; here the mode answers
    assert!(matches!(Des::new(&KEY[..7]), Err(Error::Fips(_))));
    let mut block = [[1u8; 8]];
    panics("DES encrypt", || setup.des.encrypt_blocks(&mut block));
    panics("DES decrypt", || setup.des.decrypt_blocks(&mut block));
    panics("3DES encrypt", || setup.tdes.encrypt_blocks(&mut block));
    panics("3DES decrypt", || setup.tdes.decrypt_blocks(&mut block));
    // the modes ask the cipher first, so they return the refusal and do not panic
    let mut data = [0u8; 16];
    refused(cryptokit::cbc::encrypt_in_place(
        &setup.tdes,
        &[0; 8],
        &mut data,
    ));
    refused(cryptokit::cbc::decrypt_in_place(
        &setup.des, &[0; 8], &mut data,
    ));
    refused(cryptokit::ctr::apply_in_place(
        &setup.tdes,
        &[0; 8],
        64,
        &mut data,
    ));
    refused(cryptokit::cmac::Cmac::new(&setup.tdes));
}

/// Camellia, ARIA, SEED, Kuznyechik, Magma, RC2, CAST-128, RC5 and MGM are not approved (SP 800-131A Rev. 2 names the AES
/// and Triple DES only) and have no self-test here: a key is not made, a key made before the mode is entered panics in
/// its block functions, and every mode over it returns the refusal.
#[test]
fn the_other_block_ciphers_and_mgm_are_refused() {
    use cryptokit::blockcipher::BlockCipher;
    let setup = enter();
    macro_rules! refuse_ctor {
        ($($e:expr),* $(,)?) => { $( refused($e); )* };
    }
    refuse_ctor!(
        cryptokit::camellia::Camellia::new(&KEY[..16]),
        cryptokit::aria::Aria::new(&KEY[..16]),
        cryptokit::seed::Seed::new(&KEY[..16]),
        cryptokit::kuznyechik::Kuznyechik::new(&KEY),
        cryptokit::magma::Magma::new(&KEY),
        cryptokit::rc2::Rc2::new(&KEY[..16], 128),
        cryptokit::cast128::Cast128::new(&KEY[..16]),
        cryptokit::rc5::Rc5::new(&KEY[..16], 12),
    );
    let mut b16 = [[1u8; 16]];
    panics("Camellia", || setup.camellia.encrypt_blocks(&mut b16));
    panics("Camellia decrypt", || {
        setup.camellia.decrypt_blocks(&mut b16);
    });
    panics("ARIA", || setup.aria.encrypt_blocks(&mut b16));
    panics("ARIA decrypt", || setup.aria.decrypt_blocks(&mut b16));
    panics("SEED", || setup.seed.encrypt_blocks(&mut b16));
    panics("SEED decrypt", || setup.seed.decrypt_blocks(&mut b16));
    panics("Kuznyechik", || setup.kuznyechik.encrypt_blocks(&mut b16));
    panics("Kuznyechik decrypt", || {
        setup.kuznyechik.decrypt_blocks(&mut b16);
    });
    let mut b8 = [[1u8; 8]];
    panics("Magma", || setup.magma.encrypt_blocks(&mut b8));
    panics("Magma decrypt", || setup.magma.decrypt_blocks(&mut b8));
    panics("RC2", || setup.rc2.encrypt_blocks(&mut b8));
    panics("RC2 decrypt", || setup.rc2.decrypt_blocks(&mut b8));
    panics("CAST-128", || setup.cast128.encrypt_blocks(&mut b8));
    panics("CAST-128 decrypt", || setup.cast128.decrypt_blocks(&mut b8));
    panics("RC5", || setup.rc5.encrypt_blocks(&mut b8));
    panics("RC5 decrypt", || setup.rc5.decrypt_blocks(&mut b8));
    // the modes ask the cipher first
    let mut data = [0u8; 16];
    refused(cryptokit::cbc::encrypt_in_place(
        &setup.camellia,
        &[0; 16],
        &mut data,
    ));
    refused(cryptokit::cbc::decrypt_in_place(
        &setup.magma,
        &[0; 8],
        &mut data,
    ));
    refused(cryptokit::ctr::apply_in_place(
        &setup.aria,
        &[0; 16],
        128,
        &mut data,
    ));
    refused(cryptokit::cmac::Cmac::new(&setup.seed));
    refused(cryptokit::gcm::GcmWith::new(&setup.camellia));
    refused(cryptokit::mgm::Mgm::new(&setup.kuznyechik));
    refused(cryptokit::mgm::Mgm::new(&setup.magma));
}

/// CMAC, CCM and key wrap over AES are approved (SP 800-38B, SP 800-38C, SP 800-38F) and each runs its self-test; CTR and
/// the three variants of ciphertext stealing rest on the AES tests. A caller's nonce is accepted for CCM: the IG that
/// forbids it for GCM (C.H) was read for GCM only (`docs/notes/fips-selftests.md`).
#[test]
fn cmac_ccm_key_wrap_ctr_and_cts_work_over_aes() {
    use cryptokit::{ccm, cmac, ctr, cts, keywrap};
    let _ = enter();
    let aes = Aes::new(&KEY).unwrap();
    let mac = cmac::Cmac::new(&aes).unwrap();
    assert_eq!(mac.mac(b"abc").len(), 16);
    let ccm = ccm::Ccm::new(&aes);
    let mut data = *b"sixteen bytes!!!";
    let mut tag = [0u8; 8];
    ccm.seal_detached(&NONCE, b"hdr", &mut data, &mut tag)
        .unwrap();
    ccm.open_detached(&NONCE, b"hdr", &mut data, &tag).unwrap();
    assert_eq!(&data, b"sixteen bytes!!!");
    let wrapped = keywrap::wrap(&aes, &KEY[..16]).unwrap();
    assert_eq!(keywrap::unwrap(&aes, &wrapped).unwrap(), &KEY[..16]);
    let padded = keywrap::wrap_with_padding(&aes, &KEY[..13]).unwrap();
    assert_eq!(
        keywrap::unwrap_with_padding(&aes, &padded).unwrap(),
        &KEY[..13]
    );
    let mut stream = [3u8; 40];
    ctr::apply_in_place(&aes, &[1; 16], 128, &mut stream).unwrap();
    ctr::apply_in_place(&aes, &[1; 16], 128, &mut stream).unwrap();
    assert_eq!(stream, [3; 40]);
    let mut text = [4u8; 21];
    cts::encrypt_in_place(&aes, &[0; 16], cts::Variant::Cs3, &mut text).unwrap();
    cts::decrypt_in_place(&aes, &[0; 16], cts::Variant::Cs3, &mut text).unwrap();
    assert_eq!(text, [4; 21]);
    assert_eq!(fips::status(), Ok(()));
}

#[test]
fn ed25519_in_the_mode() {
    let (before, signature) = &enter().ed25519;
    ed25519::verify(&before.public_key(), MESSAGE, signature).unwrap();
    // loading the same seed passes the pair-wise consistency test; signing is deterministic
    let key = ed25519::SecretKey::from_seed(KEY);
    assert_eq!(&key.sign(MESSAGE), signature);
    assert_eq!(before.sign(MESSAGE), *signature);
    assert!(matches!(
        ed25519::verify(&key.public_key(), b"another message", signature),
        Err(Error::Invalid(_))
    ));
    assert_eq!(fips::status(), Ok(()));
}

#[test]
fn ed448_in_the_mode() {
    let (before, signature) = &enter().ed448;
    ed448::verify(&before.public_key(), MESSAGE, signature).unwrap();
    // loading the same seed passes the pair-wise consistency test; signing is deterministic
    let key = ed448::SecretKey::from_seed([7; 57]);
    assert_eq!(&key.sign(MESSAGE), signature);
    assert_eq!(before.sign(MESSAGE), *signature);
    let with_context = key.sign_with_context(b"context", MESSAGE).unwrap();
    ed448::verify_with_context(&key.public_key(), b"context", MESSAGE, &with_context).unwrap();
    assert!(matches!(
        ed448::verify(&key.public_key(), b"another message", signature),
        Err(Error::Invalid(_))
    ));
    assert_eq!(fips::status(), Ok(()));
}

#[test]
fn uses_that_are_not_approved_are_refused() {
    let setup = enter();
    // AES-GCM encryption with a nonce of the caller's (IG C.H); a truncated tag
    let gcm = gcm::Aes256Gcm::new(&KEY).unwrap();
    let (mut data, mut tag) = setup.gcm.clone();
    refused(gcm.seal_detached(&NONCE, b"", &mut data, &mut tag));
    assert_eq!(data, setup.gcm.0, "a refused call produces no output");
    refused(gcm.open_detached(&NONCE, b"", &mut data, &tag[..12]));
    // keys under 112 bits, and hashes that are not approved
    panics("a short HMAC key", || Hmac::<Sha256>::new(&[0; 13]));
    let _ = Hmac::<Sha256>::new(&[0; 14]).finalize(); // 112 bits is enough, to the end
    panics("HMAC-MD5", || Hmac::<md5::Md5>::new(&KEY));
    panics("short HKDF keying material", || {
        hkdf::extract::<Sha256>(b"salt", &[0; 13])
    });
    panics("HKDF-MD5", || hkdf::extract::<md5::Md5>(b"salt", &KEY));
    let mut okm = [0u8; 16];
    refused(hkdf::expand::<md5::Md5>(&KEY, b"", &mut okm));
    assert_eq!(okm, [0; 16]);
    // the RFC 5869 section 2.3 floor is the mode's, not the primitive's: HKDF-Expand takes a key of at least HashLen octets
    // in the mode (and any length outside it, `tests/audit_hash.rs`)
    refused(hkdf::expand::<Sha256>(&KEY[..31], b"", &mut okm));
    assert_eq!(okm, [0; 16]);
    hkdf::expand::<Sha256>(&KEY, b"", &mut okm).unwrap();
}

#[test]
fn a_mac_keyed_before_the_mode_is_judged_when_it_is_used() {
    let setup = enter();
    panics("a short key from before the mode, finalize", || {
        setup.short_hmac.clone().finalize()
    });
    panics("a short key from before the mode, verify", || {
        setup.short_hmac.clone().verify(&[0; 32])
    });
    panics("a hash from outside, keyed before the mode", || {
        setup.outside_hmac.clone().finalize()
    });
}

#[test]
fn hash_ml_dsa_mu_is_not_made_with_a_hash_too_weak_for_every_set() {
    enter();
    for weak in [
        mldsa::PreHash::Sha224,
        mldsa::PreHash::Sha512_224,
        mldsa::PreHash::Sha3_224,
    ] {
        refused(mldsa::compute_mu_prehash(&[0; 64], b"", b"m", weak));
    }
    mldsa::compute_mu_prehash(&[0; 64], b"", b"m", mldsa::PreHash::Sha256).unwrap();
}

#[test]
fn deterministic_ecdsa_takes_the_hmac_of_the_hash_of_the_digest() {
    enter();
    let key = p256::SecretKey::from_random_octets(&[5; 32]).unwrap();
    // RFC 6979's HMAC_DRBG uses the hash that made the digest; their lengths show a mismatch
    refused(ecdsa::p256::sign_deterministic(&key, &[1; 32], &HmacSha384));
    refused(ecdsa::p256::sign_deterministic(&key, &[1; 32], &HmacSha512));
    ecdsa::p256::sign_deterministic(&key, &[1; 48], &HmacSha384).unwrap();
}

#[test]
fn rsa_does_not_sign_with_a_modulus_of_odd_length() {
    enter();
    // 2^2048 + 1: 2049 bits. Nothing is computed with it, the refusal comes first.
    let mut n = vec![0u8; 257];
    (n[0], n[256]) = (1, 1);
    let key = RsaPrivateKey::from_be_bytes(&n, &[1, 0, 1], &[3]).unwrap();
    let digest = sha256(b"message");
    refused(key.sign_pkcs1_v15(HashAlg::Sha256, &digest));
    refused(key.sign_pss(
        &ModuleHasher,
        HashAlg::Sha256,
        HashAlg::Sha256,
        &digest,
        &[3; 32],
    ));
}

#[test]
fn rsa_signs_with_approved_keys_and_hashes_only() {
    enter();
    let key = private(key_2048());
    let digest = sha256(b"message");
    let signature = key.sign_pkcs1_v15(HashAlg::Sha256, &digest).unwrap();
    public(key_2048())
        .verify_pkcs1_v15(HashAlg::Sha256, &digest, &signature)
        .unwrap();
    let pss = key
        .sign_pss(
            &ModuleHasher,
            HashAlg::Sha256,
            HashAlg::Sha256,
            &digest,
            &[3; 32],
        )
        .unwrap();
    public(key_2048())
        .verify_pss(
            &ModuleHasher,
            HashAlg::Sha256,
            HashAlg::Sha256,
            32,
            &digest,
            &pss,
        )
        .unwrap();

    refused(key.sign_pkcs1_v15(HashAlg::Sha1, &[0; 20]));
    refused(key.sign_pkcs1_v15_raw(&digest));
    refused(public(key_2048()).verify_pkcs1_v15_raw(&digest, &signature));
    refused(key.sign_pss(&ModuleHasher, HashAlg::Sha1, HashAlg::Sha1, &[0; 20], &[]));
    refused(key.sign_pss(
        &ModuleHasher,
        HashAlg::Sha256,
        HashAlg::Sha256,
        &digest,
        &[3; 33],
    ));
    // a hasher from outside the module, although it computes the same digests
    refused(key.sign_pss(
        &common::TestHasher,
        HashAlg::Sha256,
        HashAlg::Sha256,
        &digest,
        &[3; 32],
    ));
    refused(public(key_2048()).verify_pss(
        &common::TestHasher,
        HashAlg::Sha256,
        HashAlg::Sha256,
        32,
        &digest,
        &pss,
    ));

    let ps = [1u8; 221];
    refused(public(key_2048()).encrypt_pkcs1_v15(&digest, &ps));
    refused(key.decrypt_pkcs1_v15(&signature));
    panics("decrypt_pkcs1_v15_fixed", || {
        key.decrypt_pkcs1_v15_fixed(&signature, &[0; 48])
    });

    // under 2048 bits, or with an exponent under 2^16: nothing is signed
    let small = gen_key(0x5eed_0001, 1024, 65537);
    refused(private(&small).sign_pkcs1_v15(HashAlg::Sha256, &digest));
    let e3 = gen_key(0x5eed_0003, 2048, 3);
    refused(private(&e3).sign_pkcs1_v15(HashAlg::Sha256, &digest));
}

macro_rules! curve {
    ($name:ident, $curve:ident, $hmac:ident, $hash:ty) => {
        #[test]
        fn $name() {
            enter();
            let mut rng = Rng(11);
            let mut key = || {
                let mut o = [0u8; $curve::SCALAR_LEN];
                octets(&mut rng)(&mut o).unwrap();
                o[0] &= 1; // within the order of P-521; harmless on the others
                $curve::SecretKey::from_random_octets(&o).unwrap()
            };
            // each new key has passed its pair-wise consistency test
            let (a, b) = (key(), key());
            let ab = $curve::ecdh(&a, &b.public_key()).unwrap();
            let ba = $curve::ecdh(&b, &a.public_key()).unwrap();
            assert_eq!(ab.as_bytes(), ba.as_bytes());

            let digest = <$hash>::digest(b"message");
            let digest = digest.as_bytes();
            let signature = ecdsa::$curve::sign_deterministic(&a, digest, &$hmac).unwrap();
            ecdsa::$curve::verify(&a.public_key(), digest, &signature).unwrap();

            refused(ecdsa::$curve::sign_with_nonce(&a, digest, &[1; 32]));
            refused(ecdsa::$curve::sign_deterministic(&a, &digest[..20], &$hmac));
            refused(ecdsa::$curve::verify(
                &a.public_key(),
                &digest[..19],
                &signature,
            ));
        }
    };
}

curve!(p256_in_the_mode, p256, HmacSha256, Sha256);
curve!(p384_in_the_mode, p384, HmacSha384, Sha384);
curve!(p521_in_the_mode, p521, HmacSha512, cryptokit::sha2::Sha512);

#[test]
fn ecdsa_refuses_an_hmac_from_outside_the_module() {
    struct Outside;
    impl ecdsa::Hmac for Outside {
        fn output_len(&self) -> usize {
            32
        }
        fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
            ecdsa::Hmac::mac(&HmacSha256, key, parts)
        }
    }
    enter();
    let key = p256::SecretKey::from_random_octets(&[5; 32]).unwrap();
    refused(ecdsa::p256::sign_deterministic(&key, &[1; 32], &Outside));
}

#[test]
fn ffdh_agrees_with_new_keys() {
    enter();
    let group = ffdhe::Group::Ffdhe2048;
    let mut rng = Rng(12);
    let mut key = || {
        let mut o = vec![0u8; group.exponent_len()];
        octets(&mut rng)(&mut o).unwrap();
        ffdhe::SecretKey::from_random_octets(group, &o).unwrap()
    };
    let (a, b) = (key(), key());
    let ab = ffdhe::agree(&a, &b.public_key()).unwrap();
    let ba = ffdhe::agree(&b, &a.public_key()).unwrap();
    assert_eq!(ab.as_bytes(), ba.as_bytes());
}

#[test]
fn ml_kem_generates_and_agrees_without_its_internal_functions() {
    enter();
    let params = mlkem::ParameterSet::MlKem768;
    let mut rng = Source(Rng(13));
    let (ek, dk) = mlkem::generate(params, &mut rng).unwrap();
    let (ciphertext, sent) = mlkem::encapsulate(&ek, &mut rng).unwrap();
    let received = mlkem::decapsulate(&dk, &ciphertext).unwrap();
    assert_eq!(sent.as_bytes(), received.as_bytes());
    panics("generate_from_seed", || {
        mlkem::generate_from_seed(params, &KEY, &KEY)
    });
    panics("encapsulate_with_message", || {
        mlkem::encapsulate_with_message(&ek, &KEY)
    });
}

#[test]
fn ml_dsa_generates_and_signs_without_its_internal_functions() {
    enter();
    let set = mldsa::ParameterSet::MlDsa87;
    let mut rng = Rng(14);
    let key = mldsa::MlDsaKey::generate(set, &mut octets(&mut rng)).unwrap();
    let public = key.public_key();
    let hedged = key.sign(b"message", b"", &mut octets(&mut rng)).unwrap();
    public.verify(b"message", b"", &hedged).unwrap();
    let fixed = key.sign_deterministic(b"message", b"").unwrap();
    mldsa::verify(public.as_bytes(), b"message", b"", &fixed).unwrap();
    let strong = mldsa::PreHash::Sha512;
    let signed = key.sign_prehash(b"message", b"", strong, &[0; 32]).unwrap();
    public
        .verify_prehash(b"message", b"", strong, &signed)
        .unwrap();

    panics("from_seed", || mldsa::MlDsaKey::from_seed(set, &KEY));
    assert!(matches!(
        mldsa::MlDsaKey::try_from_seed(set, &KEY),
        Err(Error::Fips(_))
    ));
    refused(key.sign_internal(b"message", &[0; 32]));
    refused(key.sign_internal_bounded(b"message", &[0; 32], 100));
    refused(public.verify_internal(b"message", &fixed));
    // signing randomness chosen by the caller
    refused(key.sign_with_rnd(b"message", b"", &[1; 32]));
    refused(key.sign_prehash(b"message", b"", strong, &[1; 32]));
    refused(key.sign_mu(&[0; 64], &[1; 32]));
    // a pre-hash weaker than the parameter set
    let weak = mldsa::PreHash::Sha256;
    refused(key.sign_prehash(b"message", b"", weak, &[0; 32]));
    refused(public.verify_prehash(b"message", b"", weak, &signed));
}

#[test]
fn slh_dsa_generates_and_signs_without_its_internal_functions() {
    enter();
    for set in [
        slhdsa::ParameterSet::Sha2_128f,
        slhdsa::ParameterSet::Shake128f,
    ] {
        let mut rng = Rng(15);
        let key = slhdsa::SlhDsaKey::generate(set, &mut octets(&mut rng)).unwrap();
        let public = key.public_key();
        let hedged = key.sign(b"message", b"", &mut octets(&mut rng)).unwrap();
        public.verify(b"message", b"", &hedged).unwrap();
        let fixed = key.sign_deterministic(b"message", b"").unwrap();
        slhdsa::verify(set, public.as_bytes(), b"message", b"", &fixed).unwrap();
        let strong = slhdsa::PreHash::Sha512;
        let signed = key.sign_prehash(b"message", b"", strong, None).unwrap();
        public
            .verify_prehash(b"message", b"", strong, &signed)
            .unwrap();
        // a key imported from its octets is a key like any other
        let again =
            slhdsa::SlhDsaKey::from_private_key_bytes(set, key.private_key_bytes()).unwrap();
        assert_eq!(again.public_key().as_bytes(), public.as_bytes());
        let n = set.n();
        refused(slhdsa::SlhDsaKey::from_seeds(
            set,
            &KEY[..n],
            &KEY[..n],
            &KEY[..n],
        ));
        refused(key.sign_internal(b"message", None));
        // signing randomness chosen by the caller
        refused(key.sign_with_rand(b"message", b"", &KEY[..n]));
        refused(key.sign_prehash(b"message", b"", strong, Some(&KEY[..n])));
        // a pre-hash weaker than the parameter set
        let weak = slhdsa::PreHash::Sha224;
        refused(key.sign_prehash(b"message", b"", weak, None));
        refused(public.verify_prehash(b"message", b"", weak, &signed));
    }
}

/// `Policy::FIPS` says the same as the mode about the input limits it renders: a case the mode refuses, the policy
/// refuses, and a case the mode lets through, the policy lets through. (The mode adds self-tests and the error state;
/// the policy is only the limits.)
#[test]
fn the_fips_policy_agrees_with_the_mode_on_rsa_limits() {
    use cryptokit::error::Error;
    use cryptokit::policy::Policy;
    enter();
    let digest = sha256(b"message");
    let policy = Policy::FIPS;
    let mode_refuses = |r: Result<Vec<u8>, Error>| matches!(r, Err(Error::Fips(_)));

    let good = private(key_2048());
    assert!(!mode_refuses(good.sign_pkcs1_v15(HashAlg::Sha256, &digest)));
    assert!(
        good.sign_pkcs1_v15_under_policy(HashAlg::Sha256, &digest, &policy)
            .is_ok()
    );

    let small = private(&gen_key(0x5eed_0001, 1024, 65537));
    assert!(mode_refuses(small.sign_pkcs1_v15(HashAlg::Sha256, &digest)));
    assert!(matches!(
        small.sign_pkcs1_v15_under_policy(HashAlg::Sha256, &digest, &policy),
        Err(Error::Policy(_))
    ));
    // 1024 bits still verifies in both (legacy use), SHA-1 verifies in the policy
    assert!(small.public_key().check_under_policy(&policy).is_ok());

    let e3 = private(&gen_key(0x5eed_0003, 2048, 3));
    assert!(mode_refuses(e3.sign_pkcs1_v15(HashAlg::Sha256, &digest)));
    assert!(matches!(
        e3.sign_pkcs1_v15_under_policy(HashAlg::Sha256, &digest, &policy),
        Err(Error::Policy(_))
    ));

    let mut n = vec![0u8; 257];
    (n[0], n[256]) = (1, 1);
    let odd = RsaPrivateKey::from_be_bytes(&n, &[1, 0, 1], &[3]).unwrap();
    assert!(mode_refuses(odd.sign_pkcs1_v15(HashAlg::Sha256, &digest)));
    assert!(matches!(
        odd.sign_pkcs1_v15_under_policy(HashAlg::Sha256, &digest, &policy),
        Err(Error::Policy(_))
    ));

    assert!(mode_refuses(good.sign_pkcs1_v15(HashAlg::Sha1, &[0; 20])));
    assert!(matches!(
        good.sign_pkcs1_v15_under_policy(HashAlg::Sha1, &[0; 20], &policy),
        Err(Error::Policy(_))
    ));
    assert!(mode_refuses(good.sign_pkcs1_v15_raw(&digest)));
    assert!(matches!(
        good.sign_pkcs1_v15_raw_under_policy(&digest, &policy),
        Err(Error::Policy(_))
    ));
    assert!(mode_refuses(good.sign_pss(
        &ModuleHasher,
        HashAlg::Sha256,
        HashAlg::Sha256,
        &digest,
        &[3; 33]
    )));
    assert!(matches!(
        good.sign_pss_under_policy(
            &ModuleHasher,
            HashAlg::Sha256,
            HashAlg::Sha256,
            &digest,
            &[3; 33],
            &policy
        ),
        Err(Error::Policy(_))
    ));
    assert!(
        good.sign_pss_under_policy(
            &ModuleHasher,
            HashAlg::Sha256,
            HashAlg::Sha256,
            &digest,
            &[3; 32],
            &policy
        )
        .is_ok()
    );
    assert!(matches!(
        public(key_2048()).encrypt_pkcs1_v15_under_policy(&digest, &[1u8; 221], &policy),
        Err(Error::Policy(_))
    ));
    // X25519 is refused by both
    assert!(matches!(
        cryptokit::x25519::diffie_hellman_under_policy(
            &cryptokit::x25519::SecretKey::from_random_octets([7; 32]),
            &[9; 32],
            &policy
        ),
        Err(Error::Policy(_))
    ));
}

/// A [`Prf`](cryptokit::prf::Prf) from outside the crate, which the mode cannot tell from any function and so refuses
/// before it is called (the PRFs of the module are `HmacPrf` and AES-CMAC). If it were called it would give zeros.
struct OutsidePrf;

impl cryptokit::prf::Prf for OutsidePrf {
    fn output_len(&self) -> usize {
        32
    }

    fn compute(&self, _parts: &[&[u8]], out: &mut [u8]) {
        out.fill(0);
    }
}

/// The hashes and derivations added with `md4`, `md2`, `blake2`, `pbkdf2`, `kbkdf`, `ikeprf`, `tlsprf`, `sshkdf`, `sp80056c`
/// and `cshake`: the hashes that are not approved are refused as MD5 is, PBKDF1 and the TLS 1.0 PRF are refused, and the
/// approved derivations and the SHA-3 based functions work in the mode, each after its self-test, against the published
/// vector where there is one. HMAC over SHA-3 and SHA-512/224 and /256 are approved and work.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one pass over every derivation, each with its refusals"
)]
fn the_derivations_and_extra_hashes_in_the_mode() {
    use cryptokit::blake2::{Blake2b512, Blake2s256};
    use cryptokit::cshake::{CShake128, Kmac128, TupleHash256};
    use cryptokit::kbkdf::{Layout, counter_mode, double_pipeline_mode, feedback_mode};
    use cryptokit::prf::HmacPrf;
    use cryptokit::sha1::Sha1;
    use cryptokit::sha2::{Sha512T, sha512_t};
    use cryptokit::sha3::Sha3_256;
    use cryptokit::sp80056c::{self, Expansion};
    use cryptokit::{ikeprf, md2, md4, pbkdf2, sshkdf, tlsprf};

    let _ = enter();
    panics("md4", || md4::md4(b"abc"));
    panics("md2", || md2::md2(b"abc"));
    panics("blake2b", || Blake2b512::digest(b"abc"));
    panics("blake2s", || Blake2s256::digest(b"abc"));
    panics("HMAC-MD4", || Hmac::<md4::Md4>::new(&KEY));
    panics("HMAC-BLAKE2b", || Hmac::<Blake2b512>::new(&KEY));
    let mut out = [0u8; 32];

    // PBKDF2: Wycheproof pbkdf2_hmacsha256_test.json case 6 (a 16-octet salt, 4096 iterations, a 16-octet key)
    let (password, salt) = (
        unhex("6b6f67583748447a"),
        unhex("0a8fbd0232a3a7f6e60d6564c92ea35f"),
    );
    let mut dk = [0u8; 16];
    pbkdf2::pbkdf2::<Sha256>(&password, &salt, 4096, &mut dk).unwrap();
    assert_eq!(dk.to_vec(), unhex("c81676dbeb95582c66c3fc2636f1cb7f"));
    // the iteration count is a deployment's choice (SP 800-132 5.2 only recommends 1000)
    pbkdf2::pbkdf2::<Sha256>(&password, &salt, 1, &mut dk).unwrap();
    // a salt under 128 bits, a key under 112, a hash that is not approved or not this crate's
    refused(pbkdf2::pbkdf2::<Sha256>(
        &password,
        &salt[..15],
        4096,
        &mut dk,
    ));
    refused(pbkdf2::pbkdf2::<Sha256>(
        &password,
        &salt,
        4096,
        &mut dk[..13],
    ));
    refused(pbkdf2::pbkdf2::<md5::Md5>(&password, &salt, 4096, &mut dk));
    refused(pbkdf2::pbkdf2::<OutsideHash>(
        &password, &salt, 4096, &mut dk,
    ));
    refused(pbkdf2::pbkdf1::<Sha1>(&KEY, b"salt", 1000, &mut out[..16]));

    // SP 800-108: RFC 8009 appendix A, Kc, with the PRF of the module
    let base = unhex("3705d96080c17728a0e800eab6e0d23c");
    let prf = HmacPrf::<Sha256>::new(&base);
    let mut kc = [0u8; 16];
    counter_mode(&prf, &Layout::SP800_108, &unhex("0000000299"), b"", &mut kc).unwrap();
    assert_eq!(kc.to_vec(), unhex("b31a018a48f54776f403e9a396325dc3"));
    // the other two modes run the same self-test and the same PRF
    feedback_mode(&prf, &Layout::SP800_108, b"", b"l", b"c", &mut out).unwrap();
    double_pipeline_mode(&prf, &Layout::SP800_108, b"l", b"c", &mut out).unwrap();
    // a PRF from outside the crate is not the module's
    let outside = OutsidePrf;
    refused(counter_mode(
        &outside,
        &Layout::SP800_108,
        b"l",
        b"c",
        &mut out,
    ));
    refused(feedback_mode(
        &outside,
        &Layout::SP800_108,
        b"",
        b"l",
        b"c",
        &mut out,
    ));
    refused(double_pipeline_mode(
        &outside,
        &Layout::SP800_108,
        b"l",
        b"c",
        &mut out,
    ));
    refused(ikeprf::prf_plus(&outside, b"s", &mut out));

    // IKEv2 prf+ over the PRF of the module
    ikeprf::prf_plus(&prf, b"seed", &mut out).unwrap();
    let mut longer = [0u8; 100];
    ikeprf::prf_plus(&prf, b"seed", &mut longer).unwrap();
    assert_eq!(longer[..32], out, "prf+ is a prefix-consistent stream");

    // the TLS 1.2 PRF: SHA-256, SHA-384 and SHA-512 only (SP 800-135 Rev. 1 4.2.2), a secret of 112 bits or more
    tlsprf::prf_tls12::<Sha256>(&KEY, b"key expansion", &[b"s"], &mut out).unwrap();
    tlsprf::prf_tls12::<Sha384>(&KEY, b"key expansion", &[b"s"], &mut out).unwrap();
    tlsprf::p_hash::<Sha256>(&KEY, &[b"key expansion", b"s"], &mut longer).unwrap();
    assert_eq!(
        longer[..32],
        out_sha256_of_tls12(&KEY),
        "p_hash is the PRF with the label in the seed"
    );
    refused(tlsprf::prf_tls12::<Sha1>(&KEY, b"l", &[b"s"], &mut out));
    refused(tlsprf::prf_tls12::<cryptokit::sha2::Sha224>(
        &KEY,
        b"l",
        &[b"s"],
        &mut out,
    ));
    refused(tlsprf::prf_tls12::<Sha3_256>(&KEY, b"l", &[b"s"], &mut out));
    refused(tlsprf::prf_tls12::<md5::Md5>(&KEY, b"l", &[b"s"], &mut out));
    refused(tlsprf::prf_tls12::<Sha256>(
        &KEY[..13],
        b"l",
        &[b"s"],
        &mut out,
    ));
    refused(tlsprf::prf_tls10::<md5::Md5, Sha1>(
        &KEY,
        b"l",
        &[b"s"],
        &mut out,
    ));

    // the SSH key derivation: a hash of FIPS 180 of the module (IG 10.3.A Note18: the hash tests are its tests)
    sshkdf::derive::<Sha256>(&KEY, b"h", b'A', b"sid", &mut out).unwrap();
    sshkdf::derive::<Sha1>(&KEY, b"h", b'A', b"sid", &mut out).unwrap();
    refused(sshkdf::derive::<md5::Md5>(
        &KEY, b"h", b'A', b"sid", &mut out,
    ));
    refused(sshkdf::derive::<Sha3_256>(
        &KEY, b"h", b'A', b"sid", &mut out,
    ));
    refused(sshkdf::derive::<OutsideHash>(
        &KEY, b"h", b'A', b"sid", &mut out,
    ));

    // SP 800-56C: the Concat KDF of RFC 7518 appendix C (one-step, hash), then the other forms
    let z = [
        158, 86, 217, 29, 129, 113, 53, 211, 114, 131, 66, 131, 191, 132, 38, 156, 251, 49, 110,
        163, 218, 128, 106, 72, 246, 218, 167, 121, 140, 254, 144, 196,
    ];
    let info = sp80056c::jwa_concat_fixed_info(b"A128GCM", b"Alice", b"Bob", 16).unwrap();
    let mut okm = [0u8; 16];
    sp80056c::concat_kdf::<Sha256>(&z, &info, &mut okm).unwrap();
    assert_eq!(okm.to_vec(), unhex("56aa8deaf8236d205c2228cd71a7101a"));
    sp80056c::one_step_hmac::<Sha256>(&z, b"", &info, &mut okm).unwrap();
    sp80056c::one_step_kmac(sp80056c::KmacVariant::Kmac128, &z, b"", &info, 16, &mut okm).unwrap();
    let kdk = sp80056c::extract_hmac::<Sha256>(b"", &z).unwrap();
    assert_eq!(kdk.len(), 32);
    sp80056c::two_step_hmac::<Sha256>(
        &z,
        b"",
        &Expansion::Counter,
        &Layout::SP800_108,
        b"label",
        b"context",
        &mut okm,
    )
    .unwrap();
    sp80056c::two_step_hmac::<Sha256>(
        &z,
        &KEY,
        &Expansion::Feedback { iv: b"" },
        &Layout::SP800_108,
        b"label",
        b"context",
        &mut okm,
    )
    .unwrap();
    sp80056c::two_step_aes_cmac(
        &z,
        &KEY[..16],
        &Expansion::DoublePipeline,
        &Layout::SP800_108,
        b"label",
        b"context",
        &mut okm,
    )
    .unwrap();
    // a shared secret or a salt under 112 bits, a hash that is not approved
    refused(sp80056c::concat_kdf::<Sha256>(&z[..13], &info, &mut okm));
    refused(sp80056c::one_step_hmac::<Sha256>(
        &z,
        &KEY[..13],
        &info,
        &mut okm,
    ));
    refused(sp80056c::concat_kdf::<md5::Md5>(&z, &info, &mut okm));
    refused(sp80056c::concat_kdf::<OutsideHash>(&z, &info, &mut okm));
    refused(sp80056c::extract_hmac::<md5::Md5>(b"", &z));
    refused(sp80056c::two_step_hmac::<md5::Md5>(
        &z,
        b"",
        &Expansion::Counter,
        &Layout::SP800_108,
        b"l",
        b"c",
        &mut okm,
    ));

    // SP 800-185 rests on the SHAKE256 test (IG 10.3.A item 3): cSHAKE with no name and no customization is SHAKE
    let mut shake = [0u8; 32];
    cryptokit::sha3::shake128(b"abc", &mut shake);
    let mut cshake = [0u8; 32];
    cryptokit::cshake::cshake128(b"abc", b"", b"", &mut cshake);
    assert_eq!(shake, cshake);
    cryptokit::cshake::cshake128(b"abc", b"N", b"S", &mut cshake);
    assert_ne!(shake, cshake);
    drop(CShake128::new(b"N", b"S"));
    // KMAC128: Wycheproof kmac128_no_customization_test.json case 2 (a 256-bit key, L = 128)
    let mut tag = [0u8; 16];
    let mut kmac = Kmac128::new(
        &unhex("e754076ceab3fdaf4f9bcab7d4f0df0cbbafbc87731b8f9b7cd2166472e8eebc"),
        b"",
    );
    kmac.update(&[0x40]);
    kmac.finalize_into(&mut tag);
    assert_eq!(tag.to_vec(), unhex("a4a86a652420378ae002bf0a5fed089a"));
    // a KMAC key under 112 bits is not a key
    panics("a short KMAC key", || Kmac128::new(&KEY[..13], b""));
    let mut tuple = TupleHash256::new(b"");
    tuple.push(b"a");
    tuple.push(b"b");
    let mut tuple_out = [0u8; 32];
    tuple.finalize_into(&mut tuple_out);
    assert_ne!(tuple_out, [0u8; 32]);

    // approved, and with their own self-tests
    assert_eq!(Hmac::<Sha3_256>::mac(&KEY, b"abc").len(), 32);
    assert!(sha512_t(224, b"abc").is_ok());
    assert!(sha512_t(256, b"abc").is_ok());
    assert!(matches!(Sha512T::new(160).err(), Some(Error::Fips(_))));
    assert!(matches!(Sha512T::new(384).err(), Some(Error::Invalid(_))));
}

/// The TLS 1.2 PRF with the label `"key expansion"` and the seed `"s"`, 32 octets, written out with the HMAC of the module:
/// `A(1) = HMAC (secret, label + seed)`, `HMAC (secret, A(1) + label + seed)`.
fn out_sha256_of_tls12(secret: &[u8]) -> Vec<u8> {
    let seed = b"key expansions";
    let a1 = Hmac::<Sha256>::mac(secret, seed);
    let mut m = Hmac::<Sha256>::new(secret);
    m.update(a1.as_bytes());
    m.update(seed);
    m.finalize().as_bytes().to_vec()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// RSAES-OAEP in the mode (SP 800-56B Rev. 2, IG D.G): Wycheproof `rsa_oaep_2048_sha256_mgf1sha256_test.json` decrypts, a
/// message encrypted with the key's public part decrypts again, and what is refused is refused: a hasher from outside the
/// crate, a hash that the module hasher does not make (SHA-3, MD5), a modulus under 2048 bits.
#[test]
fn rsa_oaep_works_with_the_module_hasher_and_a_2048_bit_key() {
    let _ = enter();
    let file = json::parse_file("tests/data/wycheproof/rsa_oaep_2048_sha256_mgf1sha256_test.json");
    let group = &file.field("testGroups").arr()[0];
    let key = group.field("privateKey");
    let key = RsaPrivateKey::from_be_bytes(
        &key.hex("modulus"),
        &key.hex("publicExponent"),
        &key.hex("privateExponent"),
    )
    .unwrap();
    let (mut valid, mut invalid) = (0, 0);
    for case in group.field("tests").arr() {
        let (label, ct) = (case.hex("label"), case.hex("ct"));
        let plain = key.decrypt_oaep(&ModuleHasher, HashAlg::Sha256, HashAlg::Sha256, &label, &ct);
        if case.field("result").str() == "valid" {
            assert_eq!(
                plain.unwrap(),
                case.hex("msg"),
                "tcId {}",
                case.field("tcId").int()
            );
            valid += 1;
        } else {
            // an invalid ciphertext is the one decryption error, not an `Error::Fips`
            assert!(matches!(plain, Err(Error::Invalid(_))));
            invalid += 1;
        }
    }
    assert_eq!((valid, invalid), (18, 19));
    let public = key.public_key();
    for (alg, mgf) in [
        (HashAlg::Sha256, HashAlg::Sha256),
        (HashAlg::Sha1, HashAlg::Sha256),
        (HashAlg::Sha384, HashAlg::Sha512),
    ] {
        let seed = vec![0x5a; alg.digest_len()];
        let ct = public
            .encrypt_oaep(
                &ModuleHasher,
                alg,
                mgf,
                b"label",
                b"a key to transport",
                &seed,
            )
            .unwrap();
        assert_eq!(
            key.decrypt_oaep(&ModuleHasher, alg, mgf, b"label", &ct)
                .unwrap(),
            b"a key to transport"
        );
    }
    // not the hasher of the module, not a hash of it
    let outside = common::TestHasher;
    refused(public.encrypt_oaep(
        &outside,
        HashAlg::Sha256,
        HashAlg::Sha256,
        b"",
        b"m",
        &[0; 32],
    ));
    refused(key.decrypt_oaep(&outside, HashAlg::Sha256, HashAlg::Sha256, b"", &[0; 256]));
    for weak in [HashAlg::Md5, HashAlg::Sha3_256, HashAlg::Sha512_256] {
        let seed = vec![0; weak.digest_len()];
        refused(public.encrypt_oaep(&ModuleHasher, weak, HashAlg::Sha256, b"", b"m", &seed));
        refused(public.encrypt_oaep(&ModuleHasher, HashAlg::Sha256, weak, b"", b"m", &[0; 32]));
        refused(key.decrypt_oaep(&ModuleHasher, weak, HashAlg::Sha256, b"", &[0; 256]));
    }
    // a 1024-bit modulus is no key transport key (it still verifies: legacy use)
    let small = json::parse_file("tests/data/wycheproof/rsa_pkcs1_1024_sig_gen_test.json");
    let small = small.field("testGroups").arr()[0]
        .field("privateKey")
        .clone();
    let small = RsaPrivateKey::from_be_bytes(
        &small.hex("modulus"),
        &small.hex("publicExponent"),
        &small.hex("privateExponent"),
    )
    .unwrap();
    refused(small.public_key().encrypt_oaep(
        &ModuleHasher,
        HashAlg::Sha1,
        HashAlg::Sha1,
        b"",
        b"m",
        &[0; 20],
    ));
    refused(small.decrypt_oaep(&ModuleHasher, HashAlg::Sha1, HashAlg::Sha1, b"", &[0; 128]));
    // RSAES-PKCS1-v1_5 and the bare primitives stay refused
    refused(public.encrypt_raw(&[1]));
    refused(key.decrypt_raw(&[1]));
}

/// Generic finite-field DH in the mode: only the safe-prime groups of SP 800-56A appendix D (the RFC 7919 groups, MODP 2048
/// to 8192), with a pair-wise consistency test of a new key; the Oakley, RFC 5114 and caller-made groups are refused.
#[test]
fn generic_ffdh_is_refused_outside_the_approved_groups() {
    use cryptokit::dh::{self, Group};
    use cryptokit::modp::NamedGroup;
    enter();
    let key = |group: &Group, fill: u8| {
        let mut o = vec![fill; group.exponent_len()];
        o[0] = 0x01;
        dh::SecretKey::from_random_octets(group, &o)
    };
    for named in [NamedGroup::Modp2048, NamedGroup::Modp3072] {
        let group = named.group().with_exponent_bits(256).unwrap();
        let (a, b) = (key(&group, 0x31).unwrap(), key(&group, 0x77).unwrap());
        let ab = dh::agree(&a, &b.public_key()).unwrap();
        let ba = dh::agree(&b, &a.public_key()).unwrap();
        assert_eq!(ab.as_bytes(), ba.as_bytes());
    }
    let ffdhe_group = Group::from(ffdhe::Group::Ffdhe3072);
    key(&ffdhe_group, 0x44).unwrap();
    for named in [
        NamedGroup::Oakley768,
        NamedGroup::Oakley1024,
        NamedGroup::Modp1536,
        NamedGroup::Rfc5114_1024_160,
        NamedGroup::Rfc5114_2048_224,
        NamedGroup::Rfc5114_2048_256,
    ] {
        refused(key(&named.group(), 0x55));
    }
    // the approved prime with another generator, and with no q, is not the approved group
    let p = NamedGroup::Modp2048.prime_be();
    refused(key(&Group::new(&p, &[3], None).unwrap(), 0x66));
    refused(key(
        &Group::new(&p, &[5], Some(&NamedGroup::Modp2048.subgroup_order_be())).unwrap(),
        0x66,
    ));
}

/// DSA in the mode: verification only (FIPS 186-5 4). Signing with a nonce, deterministic signing and key generation are refused;
/// the RFC 6979 A.2.1 signature still verifies (1024/160 is legacy use), and a wrong one does not. The verification runs the
/// DSA self-test first (RFC 6979 A.2.2) and takes the four `(L, N)` pairs of FIPS 186-4 only.
#[cfg(feature = "dsa")]
#[test]
fn dsa_only_verifies() {
    use cryptokit::dsa::{HmacOf, Parameters, PublicKey, SecretKey};
    enter();
    let text = include_str!("data/rfc6979_dsa.tsv");
    let field = |name: &str| -> Vec<u8> {
        let hex = text
            .lines()
            .find_map(|l| {
                let f: Vec<&str> = l.split('\t').collect();
                (f.len() == 4 && f[1] == "dsa1024_160" && f[2] == name).then(|| f[3].to_owned())
            })
            .unwrap();
        (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    };
    let params = Parameters::new(&field("p"), &field("q"), &field("g")).unwrap();
    let key = SecretKey::from_bytes(&params, &field("x")).unwrap();
    let public = key.public_key();
    assert_eq!(public, PublicKey::from_bytes(&params, &field("y")).unwrap());
    // RFC 6979 A.2.1, SHA-256, "sample"
    let digest = sha256(b"sample");
    let hex = |s: &str| {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect::<Vec<u8>>()
    };
    let sig =
        hex("81F2F5850BE5BC123C43F71A3033E9384611C5454CDD914B65EB6C66A8AAAD27299BEE6B035F5E89");
    cryptokit::dsa::verify(&public, &digest, &sig).unwrap();
    cryptokit::dsa::verify_der(&public, &digest, &cryptokit::dsa::encode_der(&sig).unwrap())
        .unwrap();
    let mut bad = sig.clone();
    bad[3] ^= 1;
    assert!(cryptokit::dsa::verify(&public, &digest, &bad).is_err());
    // parameters of a size that FIPS 186-4 does not have: p = 23, q = 11, g = 4, y = g^3 = 18
    let tiny = Parameters::new(&[23], &[11], &[4]).unwrap();
    let tiny_public = PublicKey::from_bytes(&tiny, &[18]).unwrap();
    refused(cryptokit::dsa::verify(&tiny_public, &digest, &[1, 1]));
    refused(cryptokit::dsa::verify_integer(&tiny_public, &[1], &[1, 1]));
    refused(cryptokit::dsa::sign_with_nonce(&key, &digest, &[1; 20]));
    refused(cryptokit::dsa::sign_integer_with_nonce(
        &key, &[1; 20], &[1; 20],
    ));
    refused(cryptokit::dsa::sign_deterministic(
        &key,
        &digest,
        &HmacOf::<Sha256>::default(),
    ));
    refused(SecretKey::from_random_octets(&params, &[0; 20]));
    // the static policy says the same
    assert!(
        cryptokit::dsa::verify_under_policy(
            &public,
            &digest,
            &sig,
            &cryptokit::policy::Policy::FIPS
        )
        .is_ok()
    );
    assert!(
        cryptokit::dsa::sign_deterministic_under_policy(
            &key,
            &digest,
            &HmacOf::<Sha256>::default(),
            &cryptokit::policy::Policy::FIPS
        )
        .is_err()
    );
}

/// Streebog and GOST R 34.10 are not approved: the hash panics where it finishes, HMAC over it where it is keyed, and every
/// GOST R 34.10 operation that returns a `Result` is refused with the FIPS error (key import, public-key validation,
/// signing, verification, agreement and the VKO/KEG outputs); `public_key()` has no `Result` and panics.
#[cfg(all(feature = "streebog", feature = "gost3410"))]
#[test]
fn streebog_and_gost3410_are_refused() {
    use cryptokit::gost3410::{ParamSet, PublicKey, SecretKey, Signature};
    use cryptokit::streebog::{Streebog256, Streebog512, streebog256, streebog512};
    enter();
    panics("streebog256", || streebog256(b"abc"));
    panics("streebog512", || streebog512(b"abc"));
    panics("Streebog256::finish", || Streebog256::new().finalize());
    panics("HMAC-Streebog-256", || Hmac::<Streebog256>::new(&[7u8; 32]));
    panics("HMAC-Streebog-512", || Hmac::<Streebog512>::new(&[7u8; 64]));
    for set in ParamSet::ALL {
        let len = set.scalar_len();
        let mut d = vec![0u8; len];
        d[len - 1] = 5;
        refused(SecretKey::from_be_bytes(set, &d));
        refused(SecretKey::from_le_bytes(set, &d));
        let xy = [set.base_x(), set.base_y()].concat();
        refused(PublicKey::from_xy_be_bytes(set, &xy));
        refused(PublicKey::from_xy_le(set, &xy));
    }
    // No key can be made in the mode, so signing, verification and agreement cannot be reached from a test of this
    // binary (the switch is one way and the binary is shared): their `fips_gate()` is read, not run. Recorded in
    // `docs/notes/gost.md`.
    assert!(
        Signature::from_r_s_be(ParamSet::Test, &[1u8; 64]).is_ok(),
        "a signature is only integers"
    );
}

/// The modes and AEADs of the OCB, SIV and XCBC family in the mode: OCB, AES-SIV, AES-GCM-SIV and AES-XCBC are not in any
/// SP 800-38 part, so no key is made. GMAC is GCM without plaintext (SP 800-38D): it is checked, and a caller's IV is
/// not accepted for generating, as for GCM. ECB, CFB and OFB (SP 800-38A) run over AES on the AES self-tests, as CBC and
/// CTR do, and are refused over DES like every other mode.
#[test]
fn ocb_siv_gcm_siv_and_xcbc_are_refused_and_gmac_follows_gcm() {
    use cryptokit::cfb::Segment;
    let setup = enter();
    refused(cryptokit::ocb::AesOcb::new(&KEY[..16], 16));
    refused(cryptokit::siv::Siv::new(&KEY));
    refused(cryptokit::siv::S2v::new(&KEY[..16]));
    refused(cryptokit::siv::AesSivAead::new(&KEY));
    refused(cryptokit::gcmsiv::AesGcmSiv::new(&KEY[..16]));
    refused(cryptokit::xcbc::Xcbc::new(&KEY[..16]));
    let g = cryptokit::gcm::Gmac::new(&KEY[..16]).unwrap();
    refused(g.compute(&[0; 12], b"aad", &mut [0u8; 16]));
    // a tag made before the mode would still be checked, but only a 128-bit one
    refused(g.verify(&[0; 12], b"aad", &[0u8; 12]));
    assert!(g.verify(&[0; 12], b"aad", &[0u8; 16]).is_err());
    assert!(!matches!(
        g.verify(&[0; 12], b"aad", &[0u8; 16]),
        Err(Error::Fips(_))
    ));
    let aes = Aes::new(&KEY[..16]).unwrap();
    let mut data = [3u8; 32];
    cryptokit::ecb::encrypt_in_place(&aes, &mut data).unwrap();
    cryptokit::ecb::decrypt_in_place(&aes, &mut data).unwrap();
    cryptokit::cfb::encrypt_in_place(&aes, &[0; 16], &mut data, Segment::Block).unwrap();
    cryptokit::cfb::decrypt_in_place(&aes, &[0; 16], &mut data, Segment::Octet).unwrap();
    cryptokit::ofb::apply_in_place(&aes, &[0; 16], &mut data).unwrap();
    refused(cryptokit::ecb::encrypt_in_place(&setup.tdes, &mut data));
    refused(cryptokit::cfb::encrypt_in_place(
        &setup.des,
        &[0; 8],
        &mut data,
        Segment::Block,
    ));
    refused(cryptokit::ofb::apply_in_place(
        &setup.tdes,
        &[0; 8],
        &mut data,
    ));
}

/// The key-derivation and legacy-protocol modules of round 8. None has a self-test in this crate and none is an
/// approved construction (scrypt, Argon2, PKCS #12, Kerberos, NTLM, RDP Standard Security), or it has none yet
/// (SP 800-56C), so each entry point says so in the mode. The PBES helpers are refused through PBKDF1 and PBKDF2.
#[test]
fn scrypt_argon2_sp80056c_pkcs12_pbes_and_the_legacy_protocols_in_the_mode() {
    use cryptokit::argon2::{Inputs, Variant};
    use cryptokit::sha1::Sha1;
    use cryptokit::{argon2, kerberos, ntlm, pbes, pkcs12, rdpsec, scrypt, sp80056c};

    let _ = enter();
    let mut out = [0u8; 32];
    refused(scrypt::scrypt(
        b"pw",
        b"salt",
        &scrypt::Params::new(16, 1, 1).unwrap(),
        &mut out,
    ));
    refused(argon2::argon2(
        Variant::Argon2id,
        &Inputs {
            password: b"pw",
            salt: b"saltsalt",
            secret: b"",
            associated_data: b"",
        },
        &argon2::Params::new(8, 1, 1).unwrap(),
        &mut out,
    ));
    refused(sp80056c::one_step_hash::<Sha256>(b"z", b"info", &mut out));
    refused(sp80056c::concat_kdf::<Sha256>(b"z", b"info", &mut out));
    refused(pkcs12::derive::<Sha1>(
        pkcs12::ID_KEY,
        b"pw",
        b"salt",
        1,
        &mut out,
    ));
    refused(pbes::pbes1_key_iv::<Sha1>(b"pw", &[1; 8], 1000));
    refused(kerberos::des3_string_to_key(b"pw", b"salt"));
    refused(kerberos::rc4_hmac_string_to_key("pw"));
    refused(rdpsec::session_keys(
        rdpsec::Side::Client,
        &[1; 32],
        &[2; 32],
        rdpsec::KeyStrength::Bits128,
    ));
    refused(rdpsec::fips_keys(rdpsec::Side::Client, &[1; 32], &[2; 32]));
    // NTLM is built on MD4 and DES, which panic in the mode
    panics("NTOWFv1", || ntlm::ntowf_v1("pw"));
    refused(ntlm::lmowf_v1(b"PW"));
    // the policy says the same before the call
    assert!(kerberos::check_policy(&cryptokit::policy::Policy::FIPS).is_err());
    assert!(ntlm::check_policy(&cryptokit::policy::Policy::FIPS).is_err());
    assert!(rdpsec::check_policy(&cryptokit::policy::Policy::FIPS).is_err());
}

/// Round 12 (RDP, PKINIT, CredSSP): the licensing schedule, MAC and RC4 wrapper, the RSA of the RDP exchange, the
/// certificate hash and the PKINIT `octetstring2key` are refused (MD5, SHA-1, RC4 and unpadded RSA have no approved use
/// here); the `CredSSP` binding hashes are SHA-256 over public values and work.
#[test]
fn rdp_licensing_rdp_rsa_and_pkinit_are_refused_and_credssp_binding_works_in_the_mode() {
    use cryptokit::policy::Policy;
    use cryptokit::{credssp, kerberos, rdplic, rdpsec};

    struct Nop;
    impl rdplic::StreamCipher for Nop {
        fn apply_keystream(&mut self, _data: &mut [u8]) {}
    }

    let setup = enter();
    refused(rdplic::licensing_keys(&[1; 32], &[2; 32], &[3; 48]));
    panics("licensing MAC", || rdplic::mac(&setup.rdp_key, b"data"));
    panics("licensing MAC verify", || {
        rdplic::verify_mac(&setup.rdp_key, b"data", &[0; 16])
    });
    refused(rdplic::apply_rc4(&setup.rdp_key, |_| Nop, &mut [0u8; 4]));
    panics("proprietary certificate hash", || {
        rdpsec::proprietary_certificate_hash(b"fields")
    });
    let n = [0x25u8; 64];
    refused(rdpsec::encrypt_client_random(&n, &[1, 0, 1, 0], &[7; 32]));
    refused(rdpsec::decrypt_client_random(
        &n,
        &[1, 0, 1, 0],
        &n,
        &[1; 64],
    ));
    refused(rdpsec::sign_proprietary_certificate(
        &[0; 16],
        &n,
        &[1, 0, 1, 0],
        &n,
    ));
    refused(rdpsec::verify_proprietary_certificate(
        &[0; 16],
        &[1; 64],
        &n,
        &[1, 0, 1, 0],
    ));
    refused(kerberos::octetstring2key_seed(b"x", 16));
    refused(kerberos::octetstring2key(
        b"x",
        kerberos::Enctype::Aes128CtsSha1,
    ));
    refused(kerberos::pkinit_dh_reply_key(
        b"z",
        &[],
        &[],
        kerberos::Enctype::Aes256CtsSha1,
    ));
    // the policy says the same before the call
    assert!(rdplic::check_policy(&Policy::FIPS).is_err());
    // CredSSP: SHA-256 of the three parts, approved, no refusal
    let mut data = credssp::CLIENT_SERVER_HASH_MAGIC.to_vec();
    data.extend_from_slice(&[5; 32]);
    data.extend_from_slice(b"public key");
    assert_eq!(
        credssp::client_server_hash(&[5; 32], b"public key"),
        sha256(&data)
    );
}

#[test]
fn unpadded_rsa_is_refused_in_the_mode() {
    // RSAES-OAEP is not: `rsa_oaep_works_with_the_module_hasher_and_a_2048_bit_key`
    enter();
    let k = key_2048();
    let (public, private) = (public(k), private(k));
    refused(public.encrypt_raw(&[1]));
    refused(private.decrypt_raw(&[1]));
    // MD5 and MD2 do not make signatures either (the digest is the caller's, so the algorithm name is what is checked)
    for alg in [HashAlg::Md5, HashAlg::Md2] {
        refused(private.sign_pkcs1_v15(alg, &[0; 16]));
    }
    // a hash `ModuleHasher` has no implementation of gives no digest, so there is nothing to sign (an `Invalid`, not a
    // `Fips`: the module does not know these hashes at all)
    for alg in [HashAlg::Sha3_256, HashAlg::Shake128, HashAlg::Md2] {
        assert!(
            private
                .sign_pss(&ModuleHasher, alg, alg, &[0; 32], &[])
                .is_err()
        );
    }
}

#[test]
fn rsa_key_generation_in_the_mode() {
    use cryptokit::rsa::RsaKeyGenError;
    enter();
    let mut rng = Source(Rng(0x6b65_7967));
    let fips_refusal = |r: Result<RsaPrivateKey, RsaKeyGenError>| {
        assert!(
            matches!(r, Err(RsaKeyGenError::Parameters(Error::Fips(_)))),
            "{:?}",
            r.map(|_| ())
        );
    };
    // under 2048 bits, an exponent that is even, 2^16 or smaller, or longer than 256 bits
    fips_refusal(RsaPrivateKey::generate(1024, &[1, 0, 1], &mut rng));
    fips_refusal(RsaPrivateKey::generate(2047, &[1, 0, 1], &mut rng));
    fips_refusal(RsaPrivateKey::generate(2048, &[3], &mut rng));
    fips_refusal(RsaPrivateKey::generate(2048, &[1, 0, 0], &mut rng));
    fips_refusal(RsaPrivateKey::generate(2048, &[1, 0, 2], &mut rng));
    let mut too_long = vec![0u8; 33];
    (too_long[0], too_long[32]) = (1, 1);
    fips_refusal(RsaPrivateKey::generate(4096, &too_long, &mut rng));
    // 2048 bits and 65537: allowed, and the pair-wise test passes
    let key = RsaPrivateKey::generate(2048, &[1, 0, 1], &mut rng).unwrap();
    assert_eq!(key.public_key().modulus_bits(), 2048);
    let digest = sha256(b"message");
    let signature = key.sign_pkcs1_v15(HashAlg::Sha256, &digest).unwrap();
    key.public_key()
        .verify_pkcs1_v15(HashAlg::Sha256, &digest, &signature)
        .unwrap();
    // an odd exponent above 2^16 is allowed (65539), and the rules of the policy are those of the mode
    assert!(RsaPrivateKey::generate(2048, &[1, 0, 3], &mut rng).is_ok());
    assert_eq!(fips::status(), Ok(()));
}

#[test]
fn the_prehash_and_context_forms_of_eddsa_are_refused_in_the_mode() {
    enter();
    let k25 = ed25519::SecretKey::from_seed(KEY);
    let mut seed = [0u8; 57];
    seed.copy_from_slice(&KEY.iter().cycle().take(57).copied().collect::<Vec<u8>>());
    let k448 = ed448::SecretKey::from_seed(seed);
    refused(k25.sign_ctx(b"c", MESSAGE));
    refused(k25.sign_ph(b"c", MESSAGE));
    refused(ed25519::verify_ctx(
        &k25.public_key(),
        b"c",
        MESSAGE,
        &[0; 64],
    ));
    refused(ed25519::verify_ph(
        &k25.public_key(),
        b"c",
        MESSAGE,
        &[0; 64],
    ));
    refused(k448.sign_ph(b"c", MESSAGE));
    refused(ed448::verify_ph(
        &k448.public_key(),
        b"c",
        MESSAGE,
        &[0; 114],
    ));
    // the pure forms are unaffected
    assert!(k25.sign(MESSAGE).len() == 64 && k448.sign(MESSAGE).len() == 114);
}

/// GOST R 34.11-94, GOST 28147-89 and the GOST symmetric protocols (CTR-ACPKM, OMAC-ACPKM, TLSTREE, `KExp15`, KTREE) and the
/// Camellia Kerberos types are not approved: a key is refused with the FIPS error, the hash and the key-less derivations
/// panic. The protocol functions take a cipher that cannot be made in the mode or call the gate themselves.
#[cfg(all(
    feature = "gost28147",
    feature = "gost341194",
    feature = "gostsym",
    feature = "kerberos-camellia"
))]
#[test]
fn gost_symmetric_and_kerberos_camellia_are_refused() {
    use cryptokit::gost28147::{self, Gost28147, ParamSet};
    use cryptokit::gostsym::{self, KtreeCipher, KtreeSa, TLSTREE_KUZNYECHIK};
    use cryptokit::{gost341194, kerberos, kerberos_camellia as kc};
    enter();
    for set in ParamSet::ALL {
        refused(Gost28147::new(&[7u8; 32], set));
    }
    panics("GOST R 34.11-94 CryptoPro", || {
        gost341194::gost341194_cryptopro(b"abc")
    });
    panics("GOST R 34.11-94 test set", || {
        gost341194::gost341194_test(b"abc")
    });
    panics("CPDivers", || {
        gost28147::cryptopro_kek_diversify(&[1; 32], &[2; 8], ParamSet::Tc26Z)
    });
    panics("CryptoPro wrap", || {
        gost28147::cryptopro_wrap(&[1; 32], &[2; 8], &[3; 32], ParamSet::Tc26Z)
    });
    refused(gost28147::cryptopro_unwrap(
        &[1; 32],
        &[0; 44],
        ParamSet::Tc26Z,
    ));
    refused(gost28147::cryptopro_diversify(
        &[1; 32],
        &[0; 8],
        ParamSet::Tc26Z,
    ));
    refused(gostsym::acpkm::<cryptokit::kuznyechik::Kuznyechik>(
        &[1; 32],
    ));
    refused(gostsym::tlstree(&[1; 32], 5, TLSTREE_KUZNYECHIK));
    refused(KtreeSa::new(KtreeCipher::Kuznyechik, &[1; 44]));
    refused(gostsym::kexp15::<cryptokit::kuznyechik::Kuznyechik>(
        &[1; 32], &[2; 32], &[3; 32], &[4; 8],
    ));
    let k = kerberos::Key::new(&[9; 16]);
    refused(kc::usage_keys(
        kc::CamelliaEnctype::Camellia128CtsCmac,
        &k,
        1,
    ));
    refused(kc::string_to_key(
        kc::CamelliaEnctype::Camellia128CtsCmac,
        b"p",
        b"s",
        Some([0, 0, 0, 1]),
    ));
    refused(kc::checksum(
        kc::CamelliaEnctype::Camellia128CtsCmac,
        &k,
        1,
        b"m",
    ));
}

/// UMAC, Ascon, BLAKE3 and XAES-256-GCM (round 10) in the mode. UMAC, BLAKE3 and XAES-256-GCM are in no NIST publication.
/// Ascon is in SP 800-232, but SP 800-232 has no example to build a known-answer self-test from, so this module refuses
/// it with a message that says so (the same rule as the SHA-3 based functions and the derivations).
#[test]
fn umac_ascon_blake3_and_xaes_are_refused_in_the_mode() {
    use cryptokit::ascon::{AsconAead128, AsconCxof128, AsconHash256, AsconXof128};
    use cryptokit::blake3::Blake3;
    use cryptokit::umac::Umac;
    use cryptokit::xaes::Xaes256Gcm;

    let _ = enter();
    refused(Umac::new(&KEY[..16], 8).map(|_| ()));
    refused(AsconAead128::new(&KEY[..16], 16).map(|_| ()));
    refused(AsconAead128::new_with_nonce_masking(&KEY, 16).map(|_| ()));
    refused(Xaes256Gcm::new(&KEY).map(|_| ()));
    panics("ascon-hash256", AsconHash256::new);
    panics("ascon-xof128", AsconXof128::new);
    panics("ascon-cxof128", || AsconCxof128::new(b"custom"));
    panics("blake3", Blake3::new);
    panics("blake3 keyed", || Blake3::new_keyed(&KEY));
    panics("blake3 derive_key", || Blake3::new_derive_key(b"context"));
}

/// XChaCha20-Poly1305, SM3, SM4, the RIPEMD family and Whirlpool (round 13) are in no NIST publication and are refused in the
/// mode; AES-XTS is approved (SP 800-38E) but only with two different keys (IG C.I), which the mode enforces and the primitive does not.
#[test]
fn round_13_algorithms_in_the_mode() {
    use cryptokit::ripemd::{Ripemd128, Ripemd160, Ripemd256, Ripemd320};
    use cryptokit::sm3::Sm3;
    use cryptokit::sm4::Sm4;
    use cryptokit::whirlpool::Whirlpool;
    use cryptokit::xchacha::{XChaCha20Poly1305, hchacha20, xchacha20_xor};
    use cryptokit::xts::Xts;

    let _ = enter();
    refused(XChaCha20Poly1305::new(&KEY).map(|_| ()));
    refused(Sm4::new(&KEY[..16]).map(|_| ()));
    panics("hchacha20", || hchacha20(&[1u8; 32], &[2u8; 16]));
    refused(xchacha20_xor(&[1u8; 32], 0, &[2u8; 24], &mut [0u8; 8]));
    panics("sm3", || Sm3::digest(b"abc"));
    panics("ripemd160", || Ripemd160::digest(b"abc"));
    panics("ripemd128", || Ripemd128::digest(b"abc"));
    panics("ripemd256", || Ripemd256::digest(b"abc"));
    panics("ripemd320", || Ripemd320::digest(b"abc"));
    panics("whirlpool", || Whirlpool::digest(b"abc"));
    // AES-XTS: two different keys are accepted (the AES self-test runs), two equal ones are refused by the mode
    let mut k = [3u8; 32];
    k[0] = 4;
    let x = Xts::<Aes>::aes(&k).unwrap();
    let mut b = [0u8; 32];
    x.encrypt_data_unit(&[0u8; 16], &mut b).unwrap();
    refused(Xts::<Aes>::aes(&[3u8; 32]).map(|_| ()));
}

/// RC4 is not approved (SP 800-131A Rev. 2 does not list it) and has no self-test: a key is not made, and a stream keyed
/// before the mode was entered panics when it is used, in every method that moves it.
#[test]
fn rc4_is_refused() {
    use cryptokit::streamcipher::StreamCipher;
    let setup = enter();
    refused(cryptokit::rc4::Rc4::new(&KEY[..16]));
    refused(cryptokit::rc4::Rc4::with_discard(
        &KEY[..16],
        cryptokit::rc4::SSH_DISCARD,
    ));
    let mut data = [1u8; 8];
    let mut rc4 = setup.rc4.clone();
    panics("RC4", || rc4.apply_keystream(&mut data));
    panics("RC4 keystream", || rc4.keystream(&mut data));
    panics("RC4 discard", || rc4.discard(1));
    assert_eq!(data, [1; 8], "a refused call produces no output");
}

/// ANSI X9.63 and X9.42 (ASN.1) KDFs: approved with a FIPS 180 hash (SP 800-135 Rev. 1 section 5.1), after their CASTs, with a
/// secret of 14 octets or more; MD5 and a hash from outside the module are refused. The expected bytes are the self-test
/// vectors (`src/selftest/vectors.rs`: computed with Python `hashlib` and agreed by OpenSSL; no published vector exists).
#[test]
fn x9_kdfs_in_the_mode() {
    use cryptokit::x942kdf::{self, OtherInfo};
    use cryptokit::x963kdf;

    let _ = enter();
    let z: Vec<u8> = (0x80..=0x9f).collect();
    let mut okm = [0u8; 42];
    x963kdf::derive::<Sha256>(&z, b"cryptokit X9.63 self-test", &mut okm).unwrap();
    assert_eq!(
        okm.to_vec(),
        unhex(
            "8419fb7bb09601243f1b92a2c06b2cb7712469e80ffeb00e4400190eddaf54a5c65943942b32b3b588f8"
        )
    );
    refused(x963kdf::derive::<Sha256>(&z[..13], b"", &mut okm));
    x963kdf::derive::<Sha256>(&z[..14], b"", &mut okm).unwrap();
    refused(x963kdf::derive::<md5::Md5>(&z, b"", &mut okm));
    refused(x963kdf::derive::<OutsideHash>(&z, b"", &mut okm));

    let party_a: Vec<u8> = (0..64).collect();
    let (oid, pub_info) = (unhex("608648016503040105"), [0u8, 0, 1, 0x40]);
    let info = OtherInfo::new(&oid)
        .unwrap()
        .party_a_info(&party_a)
        .supp_pub_info(&pub_info);
    let mut okm = [0u8; 40];
    x942kdf::derive_asn1::<Sha256>(&z, &info, &mut okm).unwrap();
    assert_eq!(
        okm.to_vec(),
        unhex("d09ac561dea4963f2aad810ab9b3205ce2b2e1cadfc50b6d28a00201bf3d91295b009e71632584d5")
    );
    refused(x942kdf::derive_asn1::<Sha256>(&z[..13], &info, &mut okm));
    refused(x942kdf::derive_asn1::<md5::Md5>(&z, &info, &mut okm));
    refused(x942kdf::derive_asn1::<OutsideHash>(&z, &info, &mut okm));
}

/// Blowfish, Twofish, Serpent, IDEA, `bcrypt_pbkdf` and the SSH ChaCha20-Poly1305 are not approved and have no self-test: a key
/// is not made, a cipher keyed before the mode panics in every method that moves it (and so does a mode over it), and
/// `bcrypt_pbkdf` is refused.
#[test]
fn ssh_legacy_ciphers_are_refused() {
    use cryptokit::blockcipher::BlockCipher;
    let setup = enter();
    refused(cryptokit::blowfish::Blowfish::new(&KEY[..16]));
    refused(cryptokit::twofish::Twofish::new(&KEY[..16]));
    refused(cryptokit::serpent::Serpent::new(&KEY[..16]));
    refused(cryptokit::idea::Idea::new(&KEY[..16]));
    refused(cryptokit::sshchacha::SshChaCha20Poly1305::new(&[7u8; 64]));
    let mut okm = [0u8; 32];
    refused(cryptokit::bcrypt_pbkdf::bcrypt_pbkdf(
        b"pw", b"salt", 1, &mut okm,
    ));
    assert_eq!(okm, [0; 32], "a refused derivation produces no output");
    let mut b8 = [[1u8; 8]];
    let mut b16 = [[1u8; 16]];
    panics("Blowfish", || setup.blowfish.encrypt_blocks(&mut b8));
    panics("Blowfish decrypt", || {
        setup.blowfish.decrypt_blocks(&mut b8);
    });
    panics("IDEA", || setup.idea.encrypt_blocks(&mut b8));
    panics("IDEA decrypt", || setup.idea.decrypt_blocks(&mut b8));
    panics("Twofish", || setup.twofish.encrypt_blocks(&mut b16));
    panics("Twofish decrypt", || setup.twofish.decrypt_blocks(&mut b16));
    panics("Serpent", || setup.serpent.encrypt_blocks(&mut b16));
    panics("Serpent decrypt", || setup.serpent.decrypt_blocks(&mut b16));
    // the modes ask the cipher first
    let mut data = [0u8; 16];
    refused(cryptokit::cbc::encrypt_in_place(
        &setup.twofish,
        &[0; 16],
        &mut data,
    ));
    refused(cryptokit::cbc::decrypt_in_place(
        &setup.blowfish,
        &[0; 8],
        &mut data,
    ));
    // the ChaCha20 behind the SSH construction: refused with an error in every method, and nothing is moved
    let mut pkt = [3u8; 20];
    refused(setup.ssh_chacha.seal(0, 4, &mut pkt));
    refused(setup.ssh_chacha.open(0, 4, &mut pkt, &[0; 16]));
    refused(setup.ssh_chacha.decrypt_length(0, &[3; 4]));
    assert_eq!(pkt, [3; 20], "a refused call produces no output");
}
