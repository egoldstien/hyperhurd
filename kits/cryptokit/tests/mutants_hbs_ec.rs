//! Tests added for mutants of `src/lms.rs`, `src/xmss.rs`, `src/weier.rs` and `src/x25519.rs` that the rest of the suite
//! let through (`cargo mutants`). Each test names the mutants it kills.
//!
//! The inputs are the test cases of RFC 9858 Appendix A under `tests/data/lms/`, or hand-built octets whose verdict
//! follows from the layouts of RFC 8554.

#![cfg(all(feature = "lms", feature = "xmss"))]

use cryptokit::Error;
use cryptokit::lms::{self, HssPublicKey, LmsPublicKey};

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// One value of `tests/data/lms/rfc_vectors.txt`.
fn vector(name: &str) -> Vec<u8> {
    let line = include_str!("data/lms/rfc_vectors.txt")
        .lines()
        .find_map(|l| l.split_once('\t').filter(|(k, _)| *k == name))
        .unwrap_or_else(|| panic!("missing {name}"));
    unhex(line.1)
}

/// `LmsPublicKey`'s `Debug` names both parameter sets.
///
/// Kills: `lms.rs` `<impl fmt::Debug for LmsPublicKey>::fmt -> Ok(Default::default())`.
#[test]
fn an_lms_public_key_debug_names_its_parameter_sets() {
    // RFC 9858 A.1: LMS_SHA256_M24_H5 with LMOTS_SHA256_N24_W8
    let public = vector("rfc9858_a1_pub");
    let key = LmsPublicKey::parse(&public[4..]).unwrap();
    let text = format!("{key:?}");
    assert!(text.contains("LMS_SHA256_M24_H5"), "{text}");
    assert!(text.contains("LMOTS_SHA256_N24_W8"), "{text}");
}

/// A key that is exactly as long as its fixed header is past the "too short for the header" refusal.
///
/// Kills: `lms.rs` `< with <=` in `LmsPublicKey::parse_prefix` and in `HssPublicKey::parse` (the length checks).
#[test]
fn a_public_key_of_exactly_its_header_length_is_judged_on_its_header() {
    // eight octets: both typecodes are there, and typecode 0 is unassigned
    assert!(matches!(
        LmsPublicKey::parse(&[0u8; 8]),
        Err(Error::Unsupported(_))
    ));
    // four octets: the level count is there, and 0 is not a level count
    assert_eq!(
        HssPublicKey::parse(&[0u8; 4]).unwrap_err(),
        Error::Invalid("hss: level count outside 1 to 8")
    );
}

/// RFC 8554 section 6: an HSS key has 1 to 8 levels, so 8 is accepted.
///
/// Kills: `lms.rs` `> with >=` in `HssPublicKey::parse`.
#[test]
fn an_hss_public_key_of_eight_levels_parses() {
    let mut public = vector("rfc9858_a1_pub");
    public[..4].copy_from_slice(&8u32.to_be_bytes());
    let key = HssPublicKey::parse(&public).unwrap();
    assert_eq!(key.levels(), 8);
    assert_eq!(key.to_bytes(), public);
}

/// `HssPublicKey::verify` refuses another message.
///
/// Kills: `lms.rs` `HssPublicKey::verify -> Ok(())`.
#[test]
fn the_parsed_hss_key_refuses_a_message_it_did_not_sign() {
    let key = HssPublicKey::parse(&vector("rfc9858_a1_pub")).unwrap();
    let message = vector("rfc9858_a1_msg");
    let signature = vector("rfc9858_a1_sig");
    key.verify(&message, &signature).unwrap();
    let mut other = message.clone();
    other[0] ^= 1;
    assert!(matches!(
        key.verify(&other, &signature),
        Err(Error::Invalid(_))
    ));
}

/// The refusals of RFC 8554 Algorithm 6a name the first part that is missing, at exactly the boundary lengths.
///
/// Kills: `lms.rs` `< with <=` at both length checks in `parse_lms_signature`.
#[test]
fn a_signature_cut_at_a_part_boundary_is_refused_for_the_part_that_follows() {
    // RFC 9858 A.1: q (4), LM-OTS signature (4 + 24 * 27 = 652), LMS typecode (4), path (5 * 24)
    let public = vector("rfc9858_a1_pub");
    let public = &public[4..];
    let message = vector("rfc9858_a1_msg");
    let signature = vector("rfc9858_a1_sig");
    let signature = &signature[4..];
    let ots_len = lms::lmots_params(8).unwrap().signature_len();
    assert_eq!(ots_len, 4 + 24 * 27);
    // q and the LM-OTS typecode are there, the rest of the one-time signature is not
    assert_eq!(
        lms::verify_lms(public, &message, &signature[..8]),
        Err(Error::Invalid(
            "lms: signature shorter than its LM-OTS signature"
        ))
    );
    // q, the one-time signature and the LMS typecode are there, the path is not
    assert_eq!(
        lms::verify_lms(public, &message, &signature[..8 + ots_len]),
        Err(Error::Invalid(
            "lms: signature shorter than its authentication path"
        ))
    );
}

/// Four octets of HSS signature are a complete level count; what is missing is the LMS signature behind it.
///
/// Kills: `lms.rs` `< with <=` in `Verifier::hss_with_key`.
#[test]
fn an_hss_signature_of_only_its_level_count_is_refused_for_the_missing_lms_signature() {
    let public = vector("rfc9858_a1_pub");
    assert_eq!(
        lms::verify(&public, b"m", &0u32.to_be_bytes()),
        Err(Error::Invalid("lms: signature shorter than its header"))
    );
}

/// The `Debug` of a streaming verifier shows which key it verifies under.
///
/// Kills: `lms.rs` `<impl fmt::Debug for Verifier<'_>>::fmt -> Ok(Default::default())`.
#[test]
fn an_lms_verifier_debug_names_the_parameter_set_of_its_key() {
    let public = vector("rfc9858_a1_pub");
    let signature = vector("rfc9858_a1_sig");
    let verifier = lms::Verifier::hss(&public, &signature).unwrap();
    let text = format!("{verifier:?}");
    assert!(text.contains("LMS_SHA256_M24_H5"), "{text}");
}

/// A level seed's `Debug` says it holds a redacted secret, and how long it is.
///
/// Kills: `lms.rs` `<impl fmt::Debug for Secret>::fmt` and `<impl fmt::Debug for LevelSeed>::fmt`.
#[test]
fn a_level_seed_debug_reports_a_redacted_secret_of_its_length() {
    let text = format!("{:?}", lms::LevelSeed::new(&[0xAB; 24], [0xCD; 16]));
    assert!(text.contains("LevelSeed"), "{text}");
    assert!(
        text.contains("24 bytes") && text.contains("redacted"),
        "{text}"
    );
}

/// A signing error says something, and carries the reason it was given.
///
/// Kills: `lms.rs` `<impl fmt::Display for SignError>::fmt -> Ok(Default::default())`.
#[test]
fn a_sign_error_is_displayed_with_its_reason() {
    for error in [
        lms::SignError::Store("disk on fire"),
        lms::SignError::Unsupported("disk on fire"),
        lms::SignError::Invalid("disk on fire"),
    ] {
        assert!(error.to_string().contains("disk on fire"), "{error:?}");
    }
    for error in [
        lms::SignError::Exhausted,
        lms::SignError::Rollback,
        lms::SignError::Random,
    ] {
        assert!(!error.to_string().is_empty(), "{error:?}");
    }
}

/// A state store that hands out the indices from 0.
struct Counter(u64);

impl lms::StateStore for Counter {
    fn reserve(&mut self, count: u64) -> Result<u64, lms::StoreError> {
        let first = self.0;
        self.0 += count;
        Ok(first)
    }
}

/// `LMS_SHA256_M24_H5` with `LMOTS_SHA256_N24_W2`.
const H5: lms::LevelParams = lms::LevelParams {
    lms_type: 0x0A,
    lmots_type: 0x06,
};
/// `LMS_SHA256_M24_H20` with `LMOTS_SHA256_N24_W2`.
const H20: lms::LevelParams = lms::LevelParams {
    lms_type: 0x0D,
    lmots_type: 0x06,
};

fn seeds(levels: usize) -> Vec<lms::LevelSeed> {
    (0..levels)
        .map(|_| lms::LevelSeed::new(&[0x17; 24], [0x2B; 16]))
        .collect()
}

/// RFC 8554 section 6: eight levels are allowed to the signer too. Its `Debug` says which key shape it is.
///
/// Kills: `lms.rs` `> with >=` in the level count check of `from_level_seeds` and
/// `<impl fmt::Debug for HssPrivateKey<S>>::fmt -> Ok(Default::default())`.
#[test]
fn an_hss_private_key_of_eight_levels_is_accepted() {
    let key = lms::HssPrivateKey::from_level_seeds(&[H5; 8], seeds(8), Counter(0), 1).unwrap();
    assert_eq!(key.public_key().levels(), 8);
    assert_eq!(key.capacity(), 1 << 40);
    let text = format!("{key:?}");
    assert!(text.contains("HssPrivateKey"), "{text}");
    assert!(text.contains("index_bits: 40"), "{text}");
}

/// A tree of height 20 (`MAX_SIGNING_HEIGHT`) passes the height check. The second level is unassigned, so the call is
/// refused for that before any of the 2^20 leaves is built.
///
/// Kills: `lms.rs` `> with >=` in the tree height check of `from_level_seeds`.
#[test]
fn a_tree_of_the_largest_signing_height_is_not_refused_for_its_height() {
    let unassigned = lms::LevelParams {
        lms_type: 0x99,
        lmots_type: 0x06,
    };
    assert_eq!(
        lms::HssPrivateKey::from_level_seeds(&[H20, unassigned], seeds(2), Counter(0), 1).err(),
        Some(lms::SignError::Invalid("unassigned LMS typecode"))
    );
}

/// Heights of 20 + 20 + 20 + 5 are 65 index bits, more than the global index holds. The top seed is also wrong, which
/// is checked later, so that no 2^20-leaf tree is built whatever the answer.
///
/// Kills: `lms.rs` `> with ==` in the index bits check of `from_level_seeds`.
#[test]
fn more_than_62_index_bits_are_refused() {
    let mut seeds = seeds(4);
    seeds[0] = lms::LevelSeed::new(&[0x17; 24], [0x2B; 16]).at_tree(1);
    assert!(matches!(
        lms::HssPrivateKey::from_level_seeds(&[H20, H20, H20, H5], seeds, Counter(0), 1),
        Err(lms::SignError::Unsupported(_))
    ));
}

/// RFC 8554 section 6: a level's tree is signed by a leaf of the tree above it, so the leaf number is bounded by the
/// height of the parent, not of the child. Only levels of different heights tell the two apart: here the parent has
/// height 10 and the child height 5, and bottom tree 33 is signed by leaf 33 of the parent.
///
/// Kills: `lms.rs` `- with /` in the parent height index of `HssPrivateKey::enter`.
#[test]
fn a_child_tree_is_signed_by_the_parent_leaf_its_number_selects_when_the_parent_is_taller() {
    // LMS_SHA256_M24_H10 with LMOTS_SHA256_N24_W1 on top of H5
    let top = lms::LevelParams {
        lms_type: 0x0B,
        lmots_type: 0x05,
    };
    let start = 33 * 32 + 3;
    let mut key =
        lms::HssPrivateKey::from_level_seeds(&[top, H5], seeds(2), Counter(start), 1).unwrap();
    let public = key.public_key().to_bytes();
    let signature = key.sign_with_randomizer(b"m", &[0x5C; 24]).unwrap();
    // Nspk (4), then the signature on the child key: q (4) first
    assert_eq!(signature[4..8], 33u32.to_be_bytes());
    lms::verify(&public, b"m", &signature).unwrap();
}

/// RFC 8391 section 4.2: an XMSS^MT key of total height `h` with `d` layers is made of trees of height `h / d`
/// (`XMSSMT-SHA2_20/2_256`: two layers of height 10).
///
/// Kills: `xmss.rs` `/ with *` (and `%`) in `XmssParams::tree_height`. The rest of the suite only notices `*` by never
/// finishing, as it then builds and walks trees of the wrong height.
#[test]
fn the_tree_height_of_a_multi_tree_set_is_the_total_height_over_the_layers() {
    let set = cryptokit::xmss::xmssmt_params(1).unwrap();
    assert_eq!((set.h, set.d), (20, 2));
    assert_eq!(set.tree_height(), 10);
}

/// The `Debug` of an XMSS verifier shows the parameter set it verifies under.
///
/// Kills: `xmss.rs` `<impl fmt::Debug for Verifier<'_>>::fmt -> Ok(Default::default())`.
#[test]
fn an_xmss_verifier_debug_names_its_parameter_set() {
    // XMSS-SHA2_10_256 (identifier 1): public key OID || root || SEED; a signature of RFC 8391 Table 3's 2500 octets.
    // Only the structure is checked before `finish`.
    let mut public = [0u8; 68];
    public[3] = 1;
    let signature = [0u8; 2500];
    let verifier = cryptokit::xmss::Verifier::xmss(&public, &signature).unwrap();
    let text = format!("{verifier:?}");
    assert!(text.contains("XMSS-SHA2_10_256"), "{text}");
}

/// The `Debug` of an XMSS private key names its parameter set and nothing secret.
///
/// Kills: `xmss.rs` `<impl fmt::Debug for PrivateKey<S>>::fmt -> Ok(Default::default())`.
#[test]
fn an_xmss_private_key_debug_names_its_parameter_set() {
    // identifier 2 of XMSS^MT is SHA2_20/4_256: the top tree has only 32 leaves
    let key =
        cryptokit::xmss::PrivateKey::generate(true, 2, &[1; 32], &[2; 32], &[3; 32], Counter(0), 1)
            .unwrap();
    let text = format!("{key:?}");
    assert!(text.contains("XMSSMT-SHA2_20/4_256"), "{text}");
}
