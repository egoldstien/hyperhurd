//! XMSS and XMSS^MT key generation and signing at the standard parameter sets (RFC 8391, SP 800-208), through the public API.
//!
//! The signer is checked by the public verifier, which in turn is checked against the third-party signatures of RFC 9802
//! (`tests/xmss.rs`). That gives the signer's octets an outside anchor only through those two parameter sets at leaf index 0;
//! the rest (a leaf index above 0, the XMSS^MT index split, SHA2-512, SHAKE and the 192-bit sets) rests on the signer and
//! the verifier being separate code that agree (the unit tests inside `src/xmss.rs` run every family at small heights).
//! `docs/notes/pq.md` says so. The state discipline is tested with the same stores as `tests/lms_sign.rs`.

#![cfg(feature = "xmss")]
#![allow(
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    reason = "test code"
)]

use cryptokit::lms::{SignError, StateStore, StoreError};
use cryptokit::xmss::{self, PrivateKey, Verifier};
use std::cell::Cell;
use std::rc::Rc;

/// A durable counter that survives restarts (the shared cell is the non-volatile memory).
#[derive(Clone)]
struct Durable(Rc<Cell<u64>>);

impl StateStore for Durable {
    fn reserve(&mut self, count: u64) -> Result<u64, StoreError> {
        let first = self.0.get();
        self.0.set(first + count);
        Ok(first)
    }
}

fn bytes(n: usize, tag: u8) -> Vec<u8> {
    (0..n)
        .map(|i| tag.wrapping_add(i as u8).wrapping_mul(5))
        .collect()
}

fn index_of(sig: &[u8], index_len: usize) -> u64 {
    sig[..index_len]
        .iter()
        .fold(0u64, |acc, b| (acc << 8) | u64::from(*b))
}

#[test]
fn xmss_sha2_10_256_signs_from_a_nonzero_leaf_and_the_public_verifier_accepts() {
    let counter = Rc::new(Cell::new(5));
    let mut key = PrivateKey::generate(
        false,
        1,
        &bytes(32, 1),
        &bytes(32, 2),
        &bytes(32, 3),
        Durable(counter.clone()),
        1,
    )
    .unwrap();
    assert_eq!(key.params().name, "XMSS-SHA2_10_256");
    let public = key.public_key();
    assert_eq!(&public[..4], &1u32.to_be_bytes());
    assert_eq!(public.len(), 68);
    for (i, msg) in [&b"first"[..], &b"second"[..]].into_iter().enumerate() {
        let sig = key.sign(msg).unwrap();
        assert_eq!(sig.len(), 2500);
        assert_eq!(index_of(&sig, 4), 5 + i as u64);
        xmss::verify(&public, msg, &sig).unwrap();
        let mut v = Verifier::xmss(&public, &sig).unwrap();
        v.update(&msg[..2]);
        v.update(&msg[2..]);
        v.finish().unwrap();
        assert!(xmss::verify(&public, b"other", &sig).is_err());
    }
    assert_eq!(counter.get(), 7, "two indices reserved");
}

#[test]
fn xmssmt_sha2_20_2_256_signs_across_both_layers_and_the_public_verifier_accepts() {
    // h = 20, d = 2: layer 0 trees of 1024 leaves, one top tree; index 1024 + 1023 is the last leaf of bottom tree 1,
    // so the top layer signs with its leaf 1 and the next signature moves to bottom tree 2
    let counter = Rc::new(Cell::new((1 << 10) + 1023));
    let mut key = PrivateKey::generate(
        true,
        1,
        &bytes(32, 1),
        &bytes(32, 2),
        &bytes(32, 3),
        Durable(counter.clone()),
        1,
    )
    .unwrap();
    assert_eq!(key.params().name, "XMSSMT-SHA2_20/2_256");
    let public = key.public_key();
    let sig = key.sign(b"the last leaf of tree 1").unwrap();
    assert_eq!(sig.len(), 4963);
    assert_eq!(index_of(&sig, 3), (1 << 10) + 1023);
    xmss::verify_mt(&public, b"the last leaf of tree 1", &sig).unwrap();
    let sig = key.sign(b"the first leaf of tree 2").unwrap();
    assert_eq!(index_of(&sig, 3), 2 << 10);
    xmss::verify_mt(&public, b"the first leaf of tree 2", &sig).unwrap();
    assert!(xmss::verify_mt(&public, b"x", &sig).is_err());
    assert!(xmss::verify(&public, b"the first leaf of tree 2", &sig).is_err());
}

#[test]
fn the_state_is_reserved_before_signing_and_a_restart_never_repeats_an_index() {
    let counter = Rc::new(Cell::new(0));
    let make = || {
        PrivateKey::generate(
            false,
            1,
            &bytes(32, 1),
            &bytes(32, 2),
            &bytes(32, 3),
            Durable(counter.clone()),
            4,
        )
        .unwrap()
    };
    let mut key = make();
    let public = key.public_key();
    let a = key.sign(b"a").unwrap();
    assert_eq!(
        counter.get(),
        4,
        "a window of four was reserved before the first signature existed"
    );
    drop(key);
    let mut key = make();
    assert_eq!(key.public_key(), public);
    let b = key.sign(b"b").unwrap();
    assert_eq!(index_of(&a, 4), 0);
    assert_eq!(
        index_of(&b, 4),
        4,
        "the unused part of the first window is lost, not reused"
    );
    xmss::verify(&public, b"a", &a).unwrap();
    xmss::verify(&public, b"b", &b).unwrap();
}

#[test]
fn a_key_past_its_capacity_refuses_and_a_bad_identifier_is_refused() {
    // one signature left at the end of XMSS-SHA2_10_256
    let mut key = PrivateKey::generate(
        false,
        1,
        &bytes(32, 1),
        &bytes(32, 2),
        &bytes(32, 3),
        Durable(Rc::new(Cell::new(1023))),
        8,
    )
    .unwrap();
    let public = key.public_key();
    let sig = key.sign(b"last").unwrap();
    xmss::verify(&public, b"last", &sig).unwrap();
    assert_eq!(key.sign(b"more"), Err(SignError::Exhausted));
    assert_eq!(key.sign(b"more"), Err(SignError::Exhausted));
    assert!(matches!(
        PrivateKey::generate(
            false,
            0x1234,
            &bytes(32, 1),
            &bytes(32, 2),
            &bytes(32, 3),
            Durable(Rc::new(Cell::new(0))),
            1
        ),
        Err(SignError::Invalid(_))
    ));
    assert_eq!(key.capacity(), 1024);
}
