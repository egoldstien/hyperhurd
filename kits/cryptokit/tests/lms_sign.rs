//! LMS and HSS key generation and signing (RFC 8554, SP 800-208) and the state discipline that keeps a one-time key from
//! ever signing twice (RFC 10033, SP 800-208 sections 8 and 9.1): advance, then sign.
//!
//! Evidence independent of `src/lms.rs`: the NIST ACVP `LMS-keyGen-1.0` vectors (a `seed` and an `I` give the public key), and
//! the private keys and signatures printed in RFC 9858 Appendix A.1 to A.3 and RFC 8554 Appendix F test case 2, which this
//! signer reproduces **byte for byte** (the randomizer `C` is taken from the vector through the hidden
//! `sign_with_randomizer`). RFC 9858 A.4 (a tree of height 20) is not reproduced: building 2^20 leaves is out of reach of
//! a test. Everything about the state store is the crate's own contract and is tested with stores that fail in the ways a
//! device does (`StateStore` has no outside oracle).

#![cfg(feature = "lms")]
#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::cast_possible_truncation,
    clippy::items_after_statements,
    reason = "test code mirrors the notation of the RFCs"
)]

use cryptokit::lms::{
    self, HssPrivateKey, HssPublicKey, LevelParams, LevelSeed, SignError, StateStore, StoreError,
};
use cryptokit::random::{Random, RandomError};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn rfc() -> HashMap<String, Vec<u8>> {
    include_str!("data/lms/rfc_vectors.txt")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let (k, v) = l.split_once('\t').unwrap();
            (k.to_string(), unhex(v))
        })
        .collect()
}

/// A durable counter that survives "restarts" (the shared cell is the non-volatile memory) and logs its calls.
#[derive(Clone)]
struct Durable {
    next: Rc<Cell<u64>>,
    log: Rc<RefCell<Vec<String>>>,
}

impl Durable {
    fn starting_at(first: u64) -> Self {
        Self {
            next: Rc::new(Cell::new(first)),
            log: Rc::new(RefCell::new(Vec::new())),
        }
    }
}

impl StateStore for Durable {
    fn reserve(&mut self, count: u64) -> Result<u64, StoreError> {
        let first = self.next.get();
        self.next.set(first + count); // durable before it returns
        self.log
            .borrow_mut()
            .push(format!("reserve({count}) -> {first}"));
        Ok(first)
    }
}

/// A random source that records what the durable counter said when signing began.
struct Witness {
    durable: Rc<Cell<u64>>,
    log: Rc<RefCell<Vec<String>>>,
    seen: Rc<RefCell<Vec<u64>>>,
    counter: u8,
}

impl Witness {
    fn new(store: &Durable) -> Self {
        Self {
            durable: store.next.clone(),
            log: store.log.clone(),
            seen: Rc::new(RefCell::new(Vec::new())),
            counter: 0,
        }
    }
}

impl Random for Witness {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        self.seen.borrow_mut().push(self.durable.get());
        self.log.borrow_mut().push("random".to_string());
        for b in out.iter_mut() {
            self.counter = self.counter.wrapping_add(1);
            *b = self.counter;
        }
        Ok(())
    }
}

const SHA256_24_H5_W2: LevelParams = LevelParams {
    lms_type: 0x0A,
    lmots_type: 0x06,
};

fn master24() -> Vec<u8> {
    (0..24u8)
        .map(|i| i.wrapping_mul(7).wrapping_add(1))
        .collect()
}

// ---------------------------------------------------------------------------------------------------------------------
// vectors

/// A tiny JSON reader for the ACVP keyGen files.
fn json_strings(text: &str, key: &str) -> Vec<String> {
    let needle = format!("\"{key}\": \"");
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find(&needle) {
        let start = i + needle.len();
        let end = rest[start..].find('"').unwrap() + start;
        out.push(rest[start..end].to_string());
        rest = &rest[end..];
    }
    out
}

#[test]
fn acvp_lms_keygen_public_keys_match() {
    let prompt = include_str!("data/lms/acvp/keygen_1.0_prompt.json");
    let expected = include_str!("data/lms/acvp/keygen_1.0_expected.json");
    let seeds = json_strings(prompt, "seed");
    let ids = json_strings(prompt, "i");
    let keys = json_strings(expected, "publicKey");
    assert_eq!(seeds.len(), 9);
    assert_eq!(ids.len(), 9);
    assert_eq!(keys.len(), 9);
    // test groups: tcId 1 to 5 are LMS_SHA256_M24_H5 with LMOTS_SHA256_N24_W2, 6 to 9 LMS_SHA256_M24_H10 with N24_W1
    for (n, ((seed, id), want)) in seeds.iter().zip(&ids).zip(&keys).enumerate() {
        let params = if n < 5 {
            LevelParams {
                lms_type: 0x0A,
                lmots_type: 0x06,
            }
        } else {
            LevelParams {
                lms_type: 0x0B,
                lmots_type: 0x05,
            }
        };
        let id: [u8; 16] = unhex(id).try_into().unwrap();
        let key = HssPrivateKey::from_level_seeds(
            &[params],
            vec![LevelSeed::new(&unhex(seed), id)],
            Durable::starting_at(0),
            1,
        )
        .unwrap();
        assert_eq!(
            key.public_key().top().to_bytes(),
            unhex(want),
            "ACVP keyGen tcId {}",
            n + 1
        );
    }
}

fn seeds_of(v: &HashMap<String, Vec<u8>>, stem: &str) -> LevelSeed {
    LevelSeed::new(
        &v[&format!("{stem}_seed")],
        v[&format!("{stem}_i")].clone().try_into().unwrap(),
    )
}

#[test]
fn rfc9858_appendix_a_signatures_are_reproduced_byte_for_byte() {
    // A.1 SHA-256/192 W8 H5, A.2 SHAKE256/192 W8 H5, A.3 SHAKE256/256 W8 H5: one level, so the HSS signature is
    // u32str(0) || the LMS signature, whose q and C the vector prints
    let v = rfc();
    for (stem, lms_type, ots_type) in [
        ("rfc9858_a1", 0x0Au32, 0x08u32),
        ("rfc9858_a2", 0x14, 0x10),
        ("rfc9858_a3", 0x0F, 0x0C),
    ] {
        let sig = &v[&format!("{stem}_sig")];
        let n = if stem == "rfc9858_a3" { 32 } else { 24 };
        let q = u64::from(u32::from_be_bytes(sig[4..8].try_into().unwrap()));
        let c = &sig[12..12 + n];
        let store = Durable::starting_at(q);
        let mut key = HssPrivateKey::from_level_seeds(
            &[LevelParams {
                lms_type,
                lmots_type: ots_type,
            }],
            vec![seeds_of(&v, stem)],
            store,
            1,
        )
        .unwrap();
        assert_eq!(
            key.public_key().to_bytes(),
            v[&format!("{stem}_pub")],
            "{stem} public key"
        );
        let got = key
            .sign_with_randomizer(&v[&format!("{stem}_msg")], c)
            .unwrap();
        assert_eq!(&got, sig, "{stem} signature");
    }
}

#[test]
fn rfc8554_test_case_2_second_level_signature_is_reproduced_byte_for_byte() {
    // HSS with two levels: level 0 LMS_SHA256_M32_H10 / LMOTS_SHA256_N32_W4, level 1 the types of pub[1] in the signature. The
    // second tree is the one the first tree's leaf 3 signed, so its number is 3.
    let v = rfc();
    let sig = &v["rfc8554_tc2_sig"];
    let pub_key = &v["rfc8554_tc2_pub"];
    let level0_sig_len = 4 + lms::lmots_params(3).unwrap().signature_len() + 4 + 32 * 10;
    let pub1_at = 4 + level0_sig_len;
    let pub1 = &sig[pub1_at..pub1_at + 56];
    let lms1 = u32::from_be_bytes(pub1[..4].try_into().unwrap());
    let ots1 = u32::from_be_bytes(pub1[4..8].try_into().unwrap());
    let sig1 = &sig[pub1_at + 56..];
    let q1 = u32::from_be_bytes(sig1[..4].try_into().unwrap());
    let c1 = &sig1[8..8 + 32];
    let h1 = lms::lms_params(lms1).unwrap().h;
    let level_seeds = vec![
        LevelSeed::new(
            &v["rfc8554_tc2_seed0"],
            v["rfc8554_tc2_i0"].clone().try_into().unwrap(),
        ),
        LevelSeed::new(
            &v["rfc8554_tc2_seed1"],
            v["rfc8554_tc2_i1"].clone().try_into().unwrap(),
        )
        .at_tree(3),
    ];
    let g = (3u64 << h1) | u64::from(q1);
    let mut key = HssPrivateKey::from_level_seeds(
        &[
            LevelParams {
                lms_type: 6,
                lmots_type: 3,
            },
            LevelParams {
                lms_type: lms1,
                lmots_type: ots1,
            },
        ],
        level_seeds,
        Durable::starting_at(g),
        1,
    )
    .unwrap();
    assert_eq!(&key.public_key().to_bytes(), pub_key);
    let got = key.sign_with_randomizer(&v["rfc8554_tc2_msg"], c1).unwrap();
    // the whole signature is Nspk || sig[0] || pub[1] || sig[1]: pub[1] and sig[1] (and so the second level's private key
    // derivation, chains and path) are the RFC's octets; sig[0] signs pub[1] with this signer's own deterministic
    // randomizer, so it differs from the RFC's, and it must verify
    assert_eq!(&got[4 + level0_sig_len..], &sig[4 + level0_sig_len..]);
    lms::verify(pub_key, &v["rfc8554_tc2_msg"], &got).unwrap();
    assert_eq!(got.len(), sig.len());
}

// ---------------------------------------------------------------------------------------------------------------------
// round trips, exhaustion, hash functions

fn key_with<S: StateStore>(levels: &[LevelParams], store: S, batch: u64) -> HssPrivateKey<S> {
    HssPrivateKey::generate(levels, &master24(), store, batch).unwrap()
}

#[test]
fn signatures_verify_for_one_two_and_three_levels_across_tree_boundaries() {
    // heights 5 + 5 + 5: start the counter in the middle of the hypertree so that every level enters a new tree
    let h5 = [SHA256_24_H5_W2; 3];
    for (levels, start) in [(1usize, 24u64), (2, 30), (3, 5 * 1024 + 7 * 32 + 30)] {
        let store = Durable::starting_at(start);
        let mut rng = Witness::new(&store);
        let mut key = key_with(&h5[..levels], store, 1);
        let public = key.public_key().to_bytes();
        let mut firsts = BTreeSet::new();
        for i in 0..6u32 {
            let msg = vec![i as u8; 1 + i as usize * 37];
            let sig = key.sign(&msg, &mut rng).unwrap();
            lms::verify(&public, &msg, &sig)
                .unwrap_or_else(|e| panic!("levels {levels} signature {i}: {e}"));
            // a different message does not verify
            assert!(lms::verify(&public, b"other", &sig).is_err());
            // no two signatures are the same octets (a one-time key never signs twice)
            assert!(
                firsts.insert(sig.clone()),
                "levels {levels}: a signature repeated"
            );
            // the signature is `u32str(levels - 1)` then the signed keys and the message signature
            assert_eq!(
                u32::from_be_bytes(sig[..4].try_into().unwrap()) as usize,
                levels - 1
            );
        }
    }
}

#[test]
fn every_parameter_family_signs_and_verifies() {
    // LMS_SHA256_M32_H5 + N32_W4, SHA-256/192 W8, SHAKE256/256 W2, SHAKE256/192 W1
    for (lms_type, lmots_type) in [(0x05u32, 0x03u32), (0x0A, 0x08), (0x0F, 0x0A), (0x14, 0x0D)] {
        let function = lms::lms_params(lms_type).unwrap();
        let master: Vec<u8> = (0..function.m as u8).collect();
        let store = Durable::starting_at(3);
        let mut rng = Witness::new(&store);
        let mut key = HssPrivateKey::generate(
            &[LevelParams {
                lms_type,
                lmots_type,
            }],
            &master,
            store,
            1,
        )
        .unwrap();
        let public = key.public_key().to_bytes();
        for msg in [&b""[..], &b"firmware image"[..], &[0xA5u8; 700][..]] {
            let sig = key.sign(msg, &mut rng).unwrap();
            lms::verify(&public, msg, &sig).unwrap_or_else(|e| panic!("{}: {e}", function.name));
        }
    }
}

#[test]
fn a_key_signs_exactly_its_capacity_and_then_refuses_for_ever() {
    let store = Durable::starting_at(0);
    let log = store.log.clone();
    let counter = store.next.clone();
    let mut rng = Witness::new(&store);
    let mut key = key_with(&[SHA256_24_H5_W2], store, 8);
    assert_eq!(key.capacity(), 32);
    let public = key.public_key().to_bytes();
    let mut leaves = BTreeSet::new();
    for i in 0..32u32 {
        let sig = key.sign(&[i as u8], &mut rng).unwrap();
        lms::verify(&public, &[i as u8], &sig).unwrap();
        leaves.insert(u32::from_be_bytes(sig[4..8].try_into().unwrap()));
    }
    assert_eq!(leaves.len(), 32, "every leaf exactly once");
    for _ in 0..3 {
        assert_eq!(key.sign(b"one more", &mut rng), Err(SignError::Exhausted));
    }
    // the store was asked four times for eight, never again once the key was used up
    assert_eq!(
        log.borrow()
            .iter()
            .filter(|e| e.starts_with("reserve"))
            .count(),
        4
    );
    assert_eq!(counter.get(), 32);
}

// ---------------------------------------------------------------------------------------------------------------------
// the state discipline

#[test]
fn the_index_is_durable_before_any_signing_work_starts() {
    for batch in [1u64, 4] {
        let store = Durable::starting_at(0);
        let mut rng = Witness::new(&store);
        let seen = rng.seen.clone();
        let log = store.log.clone();
        let mut key = key_with(&[SHA256_24_H5_W2], store, batch);
        for i in 0..6u64 {
            let sig = key.sign(b"m", &mut rng).unwrap();
            let q = u64::from(u32::from_be_bytes(sig[4..8].try_into().unwrap()));
            assert_eq!(q, i, "indices are consecutive from the store");
            // when the randomizer was drawn, i.e. when signing began, the durable counter already covered this index
            assert!(
                seen.borrow()[i as usize] > q,
                "durable counter {} at index {q}",
                seen.borrow()[i as usize]
            );
        }
        // the first event of every window is the reservation, then the randomizer
        let log = log.borrow();
        assert!(log[0].starts_with("reserve"), "{log:?}");
        assert_eq!(log[1], "random");
        let reserves = log.iter().filter(|e| e.starts_with("reserve")).count();
        assert_eq!(reserves, if batch == 1 { 6 } else { 2 }, "{log:?}");
    }
}

/// A store that fails.
struct Failing {
    calls: usize,
    fail_from: usize,
    advance_first: bool,
    durable: Rc<Cell<u64>>,
}

impl StateStore for Failing {
    fn reserve(&mut self, count: u64) -> Result<u64, StoreError> {
        self.calls += 1;
        let first = self.durable.get();
        if self.calls >= self.fail_from {
            if self.advance_first {
                self.durable.set(first + count); // written, then the power goes
            }
            return Err(StoreError::Failed("flush failed"));
        }
        self.durable.set(first + count);
        Ok(first)
    }
}

struct Panics;

impl Random for Panics {
    fn fill(&mut self, _: &mut [u8]) -> Result<(), RandomError> {
        panic!("signing work started although the store failed");
    }
}

#[test]
fn a_store_that_fails_yields_no_signature_and_no_signing_work() {
    let durable = Rc::new(Cell::new(0));
    let store = Failing {
        calls: 0,
        fail_from: 1,
        advance_first: false,
        durable: durable.clone(),
    };
    let mut key = key_with(&[SHA256_24_H5_W2], store, 1);
    // `Panics` is the random source: it is only called after a reservation, so reaching it would fail the test
    assert_eq!(
        key.sign(b"m", &mut Panics),
        Err(SignError::Store("flush failed"))
    );
    assert_eq!(
        key.sign(b"m", &mut Panics),
        Err(SignError::Store("flush failed"))
    );
}

#[test]
fn a_crash_after_the_reservation_loses_the_index_and_never_repeats_it() {
    let durable = Rc::new(Cell::new(0));
    // first run: two good signatures, then the store writes the reservation and the machine dies
    let mut used = BTreeSet::new();
    let store = Failing {
        calls: 0,
        fail_from: 3,
        advance_first: true,
        durable: durable.clone(),
    };
    let reserve_log = Durable::starting_at(0);
    let mut rng = Witness::new(&reserve_log);
    let mut key = key_with(&[SHA256_24_H5_W2], store, 1);
    let public = key.public_key().to_bytes();
    for _ in 0..2 {
        let sig = key.sign(b"before", &mut rng).unwrap();
        lms::verify(&public, b"before", &sig).unwrap();
        used.insert(u32::from_be_bytes(sig[4..8].try_into().unwrap()));
    }
    assert!(key.sign(b"lost", &mut rng).is_err());
    drop(key);
    assert_eq!(
        durable.get(),
        3,
        "the third index was spent by the failed call"
    );
    // restart: a new key from the same seeds on the same durable counter continues after the lost index
    let store = Durable {
        next: durable.clone(),
        log: Rc::new(RefCell::new(Vec::new())),
    };
    let mut key = key_with(&[SHA256_24_H5_W2], store, 1);
    assert_eq!(key.public_key().to_bytes(), public);
    for _ in 0..3 {
        let sig = key.sign(b"after", &mut rng).unwrap();
        lms::verify(&public, b"after", &sig).unwrap();
        let q = u32::from_be_bytes(sig[4..8].try_into().unwrap());
        assert!(used.insert(q), "index {q} was used twice");
    }
    assert_eq!(
        used,
        BTreeSet::from([0, 1, 3, 4, 5]),
        "index 2 is lost, none is repeated"
    );
}

#[test]
fn an_unused_part_of_a_window_is_lost_on_a_restart_not_reused() {
    let durable = Durable::starting_at(0);
    let mut rng = Witness::new(&durable);
    let mut key = key_with(&[SHA256_24_H5_W2], durable.clone(), 8);
    let public = key.public_key().to_bytes();
    let first = key.sign(b"a", &mut rng).unwrap();
    drop(key); // 7 indices of the window were never used
    let mut key = key_with(&[SHA256_24_H5_W2], durable.clone(), 8);
    let second = key.sign(b"b", &mut rng).unwrap();
    let (q1, q2) = (
        u32::from_be_bytes(first[4..8].try_into().unwrap()),
        u32::from_be_bytes(second[4..8].try_into().unwrap()),
    );
    assert_eq!((q1, q2), (0, 8));
    lms::verify(&public, b"a", &first).unwrap();
    lms::verify(&public, b"b", &second).unwrap();
}

/// A store that forgets: it hands out the counter but never keeps it, as a device does that caches its writes.
struct Forgetful;

impl StateStore for Forgetful {
    fn reserve(&mut self, _count: u64) -> Result<u64, StoreError> {
        Ok(0)
    }
}

#[test]
fn a_store_that_loses_writes_makes_a_restarted_signer_reuse_an_index_which_is_why_the_contract_demands_durability()
 {
    // Not a defence: a demonstration. The signer cannot see a store that lies. Two runs on a store that does not keep its
    // counter sign two different messages with leaf 0, and the second signature is a different one-time signature for the
    // same key: exactly what the contract of `StateStore::reserve` forbids and what RFC 8554 section 5.4.1 warns of.
    let mut rng = Witness::new(&Durable::starting_at(0));
    let mut key = key_with(&[SHA256_24_H5_W2], Forgetful, 1);
    let first = key.sign(b"first message", &mut rng).unwrap();
    drop(key);
    let mut key = key_with(&[SHA256_24_H5_W2], Forgetful, 1);
    let second = key.sign(b"second message", &mut rng).unwrap();
    assert_eq!(first[4..8], second[4..8], "the same leaf signed twice");
    assert_ne!(first, second);
}

/// A store that goes backwards after its first answer.
struct GoesBackwards {
    calls: u64,
}

impl StateStore for GoesBackwards {
    fn reserve(&mut self, _count: u64) -> Result<u64, StoreError> {
        self.calls += 1;
        Ok(if self.calls == 1 { 8 } else { 2 })
    }
}

#[test]
fn a_store_that_goes_backwards_within_a_run_is_refused() {
    let mut rng = Witness::new(&Durable::starting_at(0));
    let mut key = key_with(&[SHA256_24_H5_W2], GoesBackwards { calls: 0 }, 1);
    assert!(key.sign(b"first", &mut rng).is_ok());
    assert_eq!(key.sign(b"second", &mut rng), Err(SignError::Rollback));
    // the same index again is a rollback too
    struct Repeats;
    impl StateStore for Repeats {
        fn reserve(&mut self, _count: u64) -> Result<u64, StoreError> {
            Ok(4)
        }
    }
    let mut key = key_with(&[SHA256_24_H5_W2], Repeats, 1);
    assert!(key.sign(b"first", &mut rng).is_ok());
    assert_eq!(key.sign(b"second", &mut rng), Err(SignError::Rollback));
}

#[test]
fn a_store_that_is_exhausted_or_beyond_the_capacity_ends_the_key() {
    struct Spent;
    impl StateStore for Spent {
        fn reserve(&mut self, _count: u64) -> Result<u64, StoreError> {
            Err(StoreError::Exhausted)
        }
    }
    let mut rng = Witness::new(&Durable::starting_at(0));
    let mut key = key_with(&[SHA256_24_H5_W2], Spent, 1);
    assert_eq!(key.sign(b"m", &mut rng), Err(SignError::Exhausted));
    // an index at or beyond 2^5
    let mut key = key_with(&[SHA256_24_H5_W2], Durable::starting_at(32), 1);
    assert_eq!(key.sign(b"m", &mut rng), Err(SignError::Exhausted));
    // a window that straddles the end is clipped: 30, 31 are usable, 32 is not
    let mut key = key_with(&[SHA256_24_H5_W2], Durable::starting_at(30), 8);
    assert!(key.sign(b"a", &mut rng).is_ok());
    assert!(key.sign(b"b", &mut rng).is_ok());
    assert_eq!(key.sign(b"c", &mut rng), Err(SignError::Exhausted));
}

struct BrokenRandom;

impl Random for BrokenRandom {
    fn fill(&mut self, _: &mut [u8]) -> Result<(), RandomError> {
        Err(RandomError)
    }
}

#[test]
fn a_failing_random_source_yields_no_signature_and_burns_the_index() {
    let store = Durable::starting_at(0);
    let counter = store.next.clone();
    let mut key = key_with(&[SHA256_24_H5_W2], store, 1);
    assert_eq!(key.sign(b"m", &mut BrokenRandom), Err(SignError::Random));
    assert_eq!(counter.get(), 1, "the index is spent, which is safe");
    let mut rng = Witness::new(&Durable::starting_at(0));
    let sig = key.sign(b"m", &mut rng).unwrap();
    assert_eq!(u32::from_be_bytes(sig[4..8].try_into().unwrap()), 1);
}

#[test]
fn keys_and_seeds_are_redacted_in_debug_and_refuse_bad_parameters() {
    let seed = LevelSeed::new(&[0xAB; 24], [0xCD; 16]);
    let text = format!("{seed:?}");
    assert!(
        !text.to_lowercase().contains("ab, ab") && !text.contains("171"),
        "{text}"
    );
    let key = key_with(&[SHA256_24_H5_W2], Durable::starting_at(0), 1);
    let text = format!("{key:?}");
    assert!(!text.contains("171") && !text.contains("seed"), "{text}");
    // refusals
    let d = || Durable::starting_at(0);
    let bad = |levels: &[LevelParams], master: &[u8], batch: u64| {
        HssPrivateKey::generate(levels, master, d(), batch).err()
    };
    assert!(matches!(
        bad(&[], &master24(), 1),
        Some(SignError::Invalid(_))
    ));
    assert!(matches!(
        bad(&[SHA256_24_H5_W2], &master24(), 0),
        Some(SignError::Invalid(_))
    ));
    assert!(matches!(
        bad(&[SHA256_24_H5_W2], &[0u8; 32], 1),
        Some(SignError::Invalid(_))
    ));
    assert!(matches!(
        bad(
            &[LevelParams {
                lms_type: 0x99,
                lmots_type: 6
            }],
            &master24(),
            1
        ),
        Some(SignError::Invalid(_))
    ));
    // mixed hash functions (SHA-256/192 tree with SHAKE one-time keys; two levels of different hashes)
    assert!(matches!(
        bad(
            &[LevelParams {
                lms_type: 0x0A,
                lmots_type: 0x0E
            }],
            &master24(),
            1
        ),
        Some(SignError::Invalid(_))
    ));
    assert!(matches!(
        bad(
            &[
                SHA256_24_H5_W2,
                LevelParams {
                    lms_type: 0x14,
                    lmots_type: 0x0E
                }
            ],
            &master24(),
            1
        ),
        Some(SignError::Invalid(_))
    ));
    // nine levels
    assert!(matches!(
        bad(&[SHA256_24_H5_W2; 9], &master24(), 1),
        Some(SignError::Invalid(_))
    ));
    // a tree taller than the in-memory signer builds, and more than 62 index bits
    assert!(matches!(
        bad(
            &[LevelParams {
                lms_type: 0x0E,
                lmots_type: 0x06
            }],
            &master24(),
            1
        ),
        Some(SignError::Unsupported(_))
    ));
}

#[test]
fn the_public_key_is_the_hss_key_of_rfc_9802_and_verifies_through_every_entry_point() {
    let store = Durable::starting_at(0);
    let mut rng = Witness::new(&store);
    let mut key = key_with(&[SHA256_24_H5_W2, SHA256_24_H5_W2], store, 1);
    let bytes = key.public_key().to_bytes();
    let parsed = HssPublicKey::parse(&bytes).unwrap();
    assert_eq!(parsed.levels(), 2);
    let sig = key.sign(b"the image", &mut rng).unwrap();
    let mut v = lms::Verifier::hss(&bytes, &sig).unwrap();
    v.update(b"the ");
    v.update(b"image");
    v.finish().unwrap();
    parsed.verify(b"the image", &sig).unwrap();
}

// ---------------------------------------------------------------------------------------------------------------------
// the owner-defined parts: the derivation of the per-level seeds and of the randomizer of a tree-root signature

fn sha256_24(parts: &[&[u8]]) -> Vec<u8> {
    use cryptokit::hash::Hash;
    let mut h = cryptokit::sha2::Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().as_bytes()[..24].to_vec()
}

#[test]
fn the_randomizer_of_a_tree_root_signature_is_outside_the_inputs_of_the_key_derivation() {
    // Level 0 of a two-level key signs the public key of its child with leaf 0 and a deterministic randomizer
    // C = H(I || q || 0xFFFF || 0xFF || SEED). RFC 8554 Appendix A derives the one-time key elements as
    // x_q[i] = H(I || q || u16str(i) || 0xFF || SEED) for i below p, so a C equal to one of them would publish a secret.
    let seed = [0x6Du8; 24];
    let id = [0x2Bu8; 16];
    let levels = [SHA256_24_H5_W2, SHA256_24_H5_W2];
    let seeds = vec![
        LevelSeed::new(&seed, id),
        LevelSeed::new(&[0x11; 24], [0x22; 16]),
    ];
    let mut key =
        HssPrivateKey::from_level_seeds(&levels, seeds, Durable::starting_at(0), 1).unwrap();
    let mut rng = Witness::new(&Durable::starting_at(0));
    let sig = key.sign(b"m", &mut rng).unwrap();
    // HSS signature: Nspk, then sig[0] = q (4), OTS type (4), C (24), ...
    let q = u32::from_be_bytes(sig[4..8].try_into().unwrap());
    assert_eq!(q, 0);
    let c = &sig[12..36];
    let want = sha256_24(&[
        &id,
        &0u32.to_be_bytes(),
        &0xFFFFu16.to_be_bytes(),
        &[0xFF],
        &seed,
    ]);
    assert_eq!(c, &want[..]);
    for i in 0..101u16 {
        let x = sha256_24(&[&id, &0u32.to_be_bytes(), &i.to_be_bytes(), &[0xFF], &seed]);
        assert_ne!(c, &x[..], "C equals the private element {i}");
    }
}

#[test]
fn generate_derives_its_seeds_in_a_pinned_way() {
    // `generate` is this crate's construction (hash of the master secret with a tag and the level), not a standard's: pin
    // the public keys it yields so that a change of the derivation is a visible decision and the levels stay distinct.
    let one = HssPrivateKey::generate(&[SHA256_24_H5_W2], &master24(), Durable::starting_at(0), 1)
        .unwrap();
    let two = HssPrivateKey::generate(
        &[SHA256_24_H5_W2, SHA256_24_H5_W2],
        &master24(),
        Durable::starting_at(0),
        1,
    )
    .unwrap();
    // the top level is the same tree whatever follows it
    assert_eq!(
        one.public_key().top().to_bytes(),
        two.public_key().top().to_bytes()
    );
    let other: Vec<u8> = (0..24u8)
        .map(|i| i.wrapping_mul(7).wrapping_add(2))
        .collect();
    let three =
        HssPrivateKey::generate(&[SHA256_24_H5_W2], &other, Durable::starting_at(0), 1).unwrap();
    assert_ne!(
        one.public_key().top().to_bytes(),
        three.public_key().top().to_bytes()
    );
    assert_eq!(
        one.public_key().top().to_bytes(),
        PINNED_ONE_LEVEL,
        "the derivation of the level seeds changed"
    );
}

const PINNED_ONE_LEVEL: [u8; 48] = [
    0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x06, 0xef, 0x90, 0x38, 0x25, 0xa4, 0x3f, 0xb2, 0x58,
    0x5a, 0x46, 0xac, 0x7c, 0xc4, 0x1c, 0xb5, 0x24, 0x77, 0xc4, 0x06, 0x4f, 0x1b, 0xa6, 0x2f, 0xd8,
    0x23, 0xd2, 0x97, 0x6e, 0x4f, 0xb2, 0x75, 0x91, 0x21, 0x69, 0xdf, 0xd9, 0x41, 0x17, 0x31, 0x3e,
];

// ---------------------------------------------------------------------------------------------------------------------
// the trees of a hypertree: which one-time key signs what

/// Offsets inside an HSS signature of two levels made of `LMS_SHA256_M24_H5` and `LMOTS_SHA256_N24_W2`.
const LMS_SIG_24_H5_W2: usize = 4 + (4 + 24 * 102) + 4 + 5 * 24;
const PUB_24: usize = 48;

#[test]
fn every_tree_of_a_two_level_key_has_its_own_identifier_and_is_signed_by_the_leaf_its_number_selects()
 {
    let store = Durable::starting_at(29);
    let mut rng = Witness::new(&store);
    let mut key = key_with(&[SHA256_24_H5_W2, SHA256_24_H5_W2], store, 1);
    let mut seen = BTreeSet::new();
    let mut ids = Vec::new();
    for g in 29u64..(29 + 40) {
        let sig = key.sign(b"m", &mut rng).unwrap();
        let top_leaf = u32::from_be_bytes(sig[4..8].try_into().unwrap());
        let pub1 = 4 + LMS_SIG_24_H5_W2;
        let id = sig[pub1 + 8..pub1 + 24].to_vec();
        let q = u32::from_be_bytes(sig[pub1 + PUB_24..pub1 + PUB_24 + 4].try_into().unwrap());
        // global index g: bottom leaf g mod 32, bottom tree g / 32, signed by leaf (g / 32) mod 32 of the top tree
        assert_eq!(u64::from(q), g % 32, "bottom leaf at {g}");
        assert_eq!(u64::from(top_leaf), (g / 32) % 32, "top leaf at {g}");
        assert!(seen.insert((id.clone(), q)), "(I, q) repeated at {g}");
        ids.push((g / 32, id));
    }
    // one identifier per bottom tree, all different
    let mut per_tree = std::collections::BTreeMap::new();
    for (tree, id) in ids {
        assert_eq!(per_tree.entry(tree).or_insert_with(|| id.clone()), &id);
    }
    let distinct: BTreeSet<_> = per_tree.values().cloned().collect();
    assert_eq!(distinct.len(), per_tree.len());
    assert!(per_tree.len() >= 2);
}

#[test]
fn the_second_level_tree_of_generate_is_pinned() {
    let mut key = key_with(
        &[SHA256_24_H5_W2, SHA256_24_H5_W2],
        Durable::starting_at(0),
        1,
    );
    let sig = key
        .sign(b"m", &mut Witness::new(&Durable::starting_at(0)))
        .unwrap();
    let pub1 = &sig[4 + LMS_SIG_24_H5_W2..4 + LMS_SIG_24_H5_W2 + PUB_24];
    assert_eq!(
        pub1, PINNED_LEVEL_1,
        "the derivation of the level 1 seed and identifier changed"
    );
}

#[test]
fn level_seeds_are_checked() {
    let params = [SHA256_24_H5_W2];
    let d = || Durable::starting_at(0);
    assert!(matches!(
        HssPrivateKey::from_level_seeds(&params, vec![LevelSeed::new(&[1u8; 23], [0; 16])], d(), 1)
            .err(),
        Some(SignError::Invalid(_))
    ));
    assert!(matches!(
        HssPrivateKey::from_level_seeds(
            &params,
            vec![LevelSeed::new(&[1u8; 24], [0; 16]).at_tree(1)],
            d(),
            1
        )
        .err(),
        Some(SignError::Invalid(_))
    ));
    assert!(matches!(
        HssPrivateKey::from_level_seeds(&params, vec![], d(), 1).err(),
        Some(SignError::Invalid(_))
    ));
}

const PINNED_LEVEL_1: [u8; 48] = [
    0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x06, 0x8c, 0x54, 0x00, 0x9a, 0x2b, 0x9f, 0xad, 0xaf,
    0xe0, 0x6d, 0x75, 0x84, 0x2b, 0xc0, 0x15, 0x55, 0x2f, 0x8a, 0x42, 0x9d, 0xbd, 0x15, 0x85, 0xc4,
    0x25, 0x3f, 0x0b, 0x0a, 0xfd, 0xd2, 0xb0, 0x41, 0x17, 0xb1, 0x80, 0xe8, 0x44, 0xdf, 0x72, 0x31,
];

#[test]
fn a_derived_tree_of_generate_is_pinned() {
    // tree number 1 of level 1 (global index 32) is derived from the level seed: its public key pins the derivation
    let mut key = key_with(
        &[SHA256_24_H5_W2, SHA256_24_H5_W2],
        Durable::starting_at(32),
        1,
    );
    let sig = key
        .sign(b"m", &mut Witness::new(&Durable::starting_at(0)))
        .unwrap();
    let pub1 = &sig[4 + LMS_SIG_24_H5_W2..4 + LMS_SIG_24_H5_W2 + PUB_24];
    assert_eq!(
        pub1, PINNED_DERIVED_TREE,
        "the derivation of a child tree changed: {pub1:02x?}"
    );
}

const PINNED_DERIVED_TREE: [u8; 48] = [
    0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x06, 0xd0, 0x10, 0x48, 0x34, 0xb3, 0x62, 0x56, 0xb3,
    0x72, 0xe3, 0xa7, 0x95, 0xab, 0xa1, 0xec, 0xa2, 0x2b, 0x63, 0x7c, 0x1f, 0x79, 0xe7, 0xba, 0x5c,
    0x26, 0x45, 0x0b, 0x30, 0x9f, 0x80, 0x7e, 0x32, 0xd6, 0x98, 0x4b, 0x50, 0x7b, 0x04, 0xd2, 0x35,
];

#[test]
#[ignore = "not implemented: a file-backed StateStore with fsync belongs in an I/O crate over cryptokit (owner decision on platforms and rollback-resistant counters)"]
fn file_backed_state_store_in_an_io_crate() {}

#[test]
#[ignore = "not implemented: trees of height 25 need a BDS-style treehash; the in-memory signer stops at height 20 (RFC 9858 A.4 is h = 20 and 2^20 leaves)"]
fn trees_of_height_25_and_rfc9858_a4() {}
