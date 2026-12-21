//! Ed25519ctx, Ed25519ph and Ed448ph (RFC 8032): the published vectors of section 7.2, 7.3 and 7.5, the separation of
//! the instances (a signature of one never verifies as another), contexts of 0, 1, 255 and 256 octets, the digest forms
//! and the policy switches.
#![cfg(all(feature = "ed25519", feature = "ed448"))]

use cryptokit::error::Error;
use cryptokit::policy::{Alg, AlgSet, Policy};
use cryptokit::{ed448, ed25519};

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn arr<const N: usize>(s: &str) -> [u8; N] {
    unhex(s).try_into().unwrap()
}

/// RFC 8032 section 7.2: `(secret key, public key, message, context, signature)` of Ed25519ctx, in the order of the
/// section ("foo", "bar", "foo2", "foo3").
const CTX: [[&str; 5]; 4] = [
    [
        "0305334e381af78f141cb666f6199f57bc3495335a256a95bd2a55bf546663f6",
        "dfc9425e4f968f7f0c29f0259cf5f9aed6851c2bb4ad8bfb860cfee0ab248292",
        "f726936d19c800494e3fdaff20b276a8",
        "666f6f",
        "55a4cc2f70a54e04288c5f4cd1e45a7bb520b36292911876cada7323198dd87a8b36950b95130022907a7fb7c4e9b2d5f6cca685a587b4b21f4b888e4e7edb0d",
    ],
    [
        "0305334e381af78f141cb666f6199f57bc3495335a256a95bd2a55bf546663f6",
        "dfc9425e4f968f7f0c29f0259cf5f9aed6851c2bb4ad8bfb860cfee0ab248292",
        "f726936d19c800494e3fdaff20b276a8",
        "626172",
        "fc60d5872fc46b3aa69f8b5b4351d5808f92bcc044606db097abab6dbcb1aee3216c48e8b3b66431b5b186d1d28f8ee15a5ca2df6668346291c2043d4eb3e90d",
    ],
    [
        "0305334e381af78f141cb666f6199f57bc3495335a256a95bd2a55bf546663f6",
        "dfc9425e4f968f7f0c29f0259cf5f9aed6851c2bb4ad8bfb860cfee0ab248292",
        "508e9e6882b979fea900f62adceaca35",
        "666f6f",
        "8b70c1cc8310e1de20ac53ce28ae6e7207f33c3295e03bb5c0732a1d20dc64908922a8b052cf99b7c4fe107a5abb5b2c4085ae75890d02df26269d8945f84b0b",
    ],
    [
        "ab9c2853ce297ddab85c993b3ae14bcad39b2c682beabc27d6d4eb20711d6560",
        "0f1d1274943b91415889152e893d80e93275a1fc0b65fd71b4b0dda10ad7d772",
        "f726936d19c800494e3fdaff20b276a8",
        "666f6f",
        "21655b5f1aa965996b3f97b3c849eafba922a0a62992f73b3d1b73106a84ad85e9b86a7b6005ea868337ff2d20a7f5fbd4cd10b0be49a68da2b2e0dc0ad8960f",
    ],
];

/// RFC 8032 section 7.3, "TEST abc".
const PH25519: [&str; 4] = [
    "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
    "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
    "616263",
    "98a70222f0b8121aa9d30f813d683f809e462b469c7ff87639499bb94e6dae4131f85042463c2a355a2003d062adf5aaa10b8c61e636062aaad11c2a26083406",
];

const PH448_KEY: &str = "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42ef7822e0d5104127dc05d6dbefde69e3ab2cec7c867c6e2c49";
const PH448_PUBLIC: &str = "259b71c19f83ef77a7abd26524cbdb3161b590a48f7d17de3ee0ba9c52beb743c09428a131d6b1b57303d90d8132c276d5ed3d5d01c0f53880";
/// RFC 8032 section 7.5: the message "abc", with no context and with the context "foo".
const PH448: [(&str, &str); 2] = [
    (
        "",
        "822f6901f7480f3d5f562c592994d9693602875614483256505600bbc281ae381f54d6bce2ea911574932f52a4e6cadd78769375ec3ffd1b801a0d9b3f4030cd433964b6457ea39476511214f97469b57dd32dbc560a9a94d00bff07620464a3ad203df7dc7ce360c3cd3696d9d9fab90f00",
    ),
    (
        "666f6f",
        "c32299d46ec8ff02b54540982814dce9a05812f81962b649d528095916a2aa481065b1580423ef927ecf0af5888f90da0f6a9a85ad5dc3f280d91224ba9911a3653d00e484e2ce232521481c8658df304bb7745a73514cdb9bf3e15784ab71284f8d0704a608c54a6b62d97beb511d132100",
    ),
];

#[test]
fn ed25519ctx_vectors_of_rfc_8032_section_7_2() {
    for [sk, pk, msg, ctx, sig] in CTX {
        let key = ed25519::SecretKey::from_seed(arr(sk));
        assert_eq!(key.public_key().to_vec(), unhex(pk));
        let (msg, ctx, sig) = (unhex(msg), unhex(ctx), arr::<64>(sig));
        assert_eq!(key.sign_ctx(&ctx, &msg).unwrap(), sig);
        ed25519::verify_ctx(&key.public_key(), &ctx, &msg, &sig).unwrap();
    }
}

#[test]
fn ed25519ph_vector_of_rfc_8032_section_7_3() {
    let [sk, pk, msg, sig] = PH25519;
    let key = ed25519::SecretKey::from_seed(arr(sk));
    assert_eq!(key.public_key().to_vec(), unhex(pk));
    let (msg, sig) = (unhex(msg), arr::<64>(sig));
    assert_eq!(key.sign_ph(&[], &msg).unwrap(), sig);
    ed25519::verify_ph(&key.public_key(), &[], &msg, &sig).unwrap();
    // the digest forms are the same signature
    let digest = cryptokit::sha2::sha512(&msg);
    assert_eq!(key.sign_ph_digest(&[], &digest).unwrap(), sig);
    ed25519::verify_ph_digest(&key.public_key(), &[], &digest, &sig).unwrap();
}

#[test]
fn ed448ph_vectors_of_rfc_8032_section_7_5() {
    let key = ed448::SecretKey::from_seed(arr(PH448_KEY));
    assert_eq!(key.public_key().to_vec(), unhex(PH448_PUBLIC));
    let msg = b"abc";
    for (ctx, sig) in PH448 {
        let (ctx, sig) = (unhex(ctx), arr::<114>(sig));
        assert_eq!(key.sign_ph(&ctx, msg).unwrap(), sig);
        ed448::verify_ph(&key.public_key(), &ctx, msg, &sig).unwrap();
        let mut shake = [0u8; 64];
        cryptokit::sha3::shake256(msg, &mut shake);
        assert_eq!(key.sign_ph_digest(&ctx, &shake).unwrap(), sig);
        ed448::verify_ph_digest(&key.public_key(), &ctx, &shake, &sig).unwrap();
    }
}

/// A signature of one instance never verifies as another, and a context must match octet for octet.
#[test]
fn the_instances_do_not_verify_as_each_other() {
    let key = ed25519::SecretKey::from_seed([7; 32]);
    let public = key.public_key();
    let msg = b"message";
    let pure = key.sign(msg);
    let ctx = key.sign_ctx(b"ctx", msg).unwrap();
    let empty_ctx = key.sign_ctx(b"", msg).unwrap();
    let ph = key.sign_ph(b"ctx", msg).unwrap();
    let ph_empty = key.sign_ph(b"", msg).unwrap();
    let all = [pure, ctx, empty_ctx, ph, ph_empty];
    for (i, a) in all.iter().enumerate() {
        for b in &all[i + 1..] {
            assert_ne!(a, b, "two instances signed the same octets");
        }
    }
    assert!(ed25519::verify(&public, msg, &pure).is_ok());
    assert!(ed25519::verify(&public, msg, &ctx).is_err());
    assert!(ed25519::verify(&public, msg, &ph).is_err());
    assert!(ed25519::verify_ctx(&public, b"ctx", msg, &ctx).is_ok());
    assert!(ed25519::verify_ctx(&public, b"ctx", msg, &pure).is_err());
    assert!(ed25519::verify_ctx(&public, b"ctx", msg, &ph).is_err());
    assert!(ed25519::verify_ctx(&public, b"cty", msg, &ctx).is_err());
    assert!(ed25519::verify_ctx(&public, b"", msg, &ctx).is_err());
    assert!(ed25519::verify_ctx(&public, b"", msg, &empty_ctx).is_ok());
    assert!(ed25519::verify_ph(&public, b"ctx", msg, &ph).is_ok());
    assert!(ed25519::verify_ph(&public, b"ctx", msg, &ctx).is_err());
    assert!(ed25519::verify_ph(&public, b"cty", msg, &ph).is_err());
    assert!(ed25519::verify_ph(&public, b"ctx", b"other", &ph).is_err());

    let key = ed448::SecretKey::from_seed([9; 57]);
    let public = key.public_key();
    let pure = key.sign(msg);
    let with_ctx = key.sign_with_context(b"ctx", msg).unwrap();
    let ph = key.sign_ph(b"ctx", msg).unwrap();
    let ph_empty = key.sign_ph(b"", msg).unwrap();
    assert!(ed448::verify(&public, msg, &pure).is_ok());
    assert!(ed448::verify(&public, msg, &ph_empty).is_err());
    assert!(ed448::verify_with_context(&public, b"ctx", msg, &ph).is_err());
    assert!(ed448::verify_ph(&public, b"ctx", msg, &ph).is_ok());
    assert!(ed448::verify_ph(&public, b"ctx", msg, &with_ctx).is_err());
    assert!(ed448::verify_ph(&public, b"", msg, &pure).is_err());
    assert!(ed448::verify_ph(&public, b"cty", msg, &ph).is_err());
    assert!(ed448::verify_ph(&public, b"ctx", b"other", &ph).is_err());
    assert!(ed448::verify_ph(&public, b"", msg, &ph_empty).is_ok());
}

#[test]
fn the_context_is_at_most_255_octets() {
    let key = ed25519::SecretKey::from_seed([1; 32]);
    let long = [0x41u8; 255];
    let too_long = [0x41u8; 256];
    let sig = key.sign_ctx(&long, b"m").unwrap();
    ed25519::verify_ctx(&key.public_key(), &long, b"m", &sig).unwrap();
    let sig = key.sign_ph(&long, b"m").unwrap();
    ed25519::verify_ph(&key.public_key(), &long, b"m", &sig).unwrap();
    let bad = Error::Invalid("Ed25519 context longer than 255 octets");
    assert_eq!(key.sign_ctx(&too_long, b"m"), Err(bad));
    assert_eq!(key.sign_ph(&too_long, b"m"), Err(bad));
    assert_eq!(
        ed25519::verify_ctx(&key.public_key(), &too_long, b"m", &[0; 64]),
        Err(bad)
    );
    assert_eq!(
        ed25519::verify_ph(&key.public_key(), &too_long, b"m", &[0; 64]),
        Err(bad)
    );

    let key = ed448::SecretKey::from_seed([1; 57]);
    let sig = key.sign_ph(&long, b"m").unwrap();
    ed448::verify_ph(&key.public_key(), &long, b"m", &sig).unwrap();
    let bad = Error::Invalid("Ed448 context longer than 255 octets");
    assert_eq!(key.sign_ph(&too_long, b"m"), Err(bad));
    assert_eq!(
        ed448::verify_ph(&key.public_key(), &too_long, b"m", &[0; 114]),
        Err(bad)
    );
}

#[test]
fn the_policy_names_each_instance() {
    let key25 = ed25519::SecretKey::from_seed([2; 32]);
    let key448 = ed448::SecretKey::from_seed([2; 57]);
    let p = Policy::PERMISSIVE;
    let sig = key25.sign_ctx_under_policy(b"c", b"m", &p).unwrap();
    ed25519::verify_ctx_under_policy(&key25.public_key(), b"c", b"m", &sig, &p).unwrap();
    let sig = key25.sign_ph_under_policy(b"c", b"m", &p).unwrap();
    ed25519::verify_ph_under_policy(&key25.public_key(), b"c", b"m", &sig, &p).unwrap();
    let sig = key448.sign_ph_under_policy(b"c", b"m", &p).unwrap();
    ed448::verify_ph_under_policy(&key448.public_key(), b"c", b"m", &sig, &p).unwrap();
    let sig = key448.sign_under_policy(b"m", &p).unwrap();
    ed448::verify_under_policy(&key448.public_key(), b"m", &sig, &p).unwrap();

    let mut none = Policy::PERMISSIVE;
    none.algs = AlgSet::NONE;
    let refused = Error::Policy("algorithm not allowed");
    assert_eq!(key25.sign_ctx_under_policy(b"c", b"m", &none), Err(refused));
    assert_eq!(key25.sign_ph_under_policy(b"c", b"m", &none), Err(refused));
    assert_eq!(key448.sign_ph_under_policy(b"c", b"m", &none), Err(refused));
    assert_eq!(key448.sign_under_policy(b"m", &none), Err(refused));
    // only the named instance is switched on
    let mut only_ph = Policy::PERMISSIVE;
    only_ph.algs = AlgSet::of(&[Alg::Ed25519Ph, Alg::Ed448Ph]);
    assert!(key25.sign_ph_under_policy(b"c", b"m", &only_ph).is_ok());
    assert_eq!(
        key25.sign_ctx_under_policy(b"c", b"m", &only_ph),
        Err(refused)
    );
    assert_eq!(key448.sign_under_policy(b"m", &only_ph), Err(refused));
    // the FIPS profile has no Ed25519ctx and does have the `ph` forms and Ed448
    assert_eq!(
        key25.sign_ctx_under_policy(b"c", b"m", &Policy::FIPS),
        Err(refused)
    );
    assert!(
        key25
            .sign_ph_under_policy(b"c", b"m", &Policy::FIPS)
            .is_ok()
    );
    assert!(
        key448
            .sign_ph_under_policy(b"c", b"m", &Policy::FIPS)
            .is_ok()
    );
    assert!(key448.sign_under_policy(b"m", &Policy::FIPS).is_ok());
    // CNSA 2.0 has none of them
    assert_eq!(key448.sign_under_policy(b"m", &Policy::CNSA2), Err(refused));
}
