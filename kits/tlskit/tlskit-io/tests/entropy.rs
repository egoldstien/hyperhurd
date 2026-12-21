//! The `tlskit-io` entropy rows: the operating-system source fills what it is asked to fill, differently each time,
//! and the inputs built from it are fresh. These are sanity checks, not statistical tests: they would catch an
//! unfilled tail, a repeated value or a dropped error, not a weak generator.

use tlskit::tls::{Random, RandomError};
use tlskit::tls13::NamedGroup;
use tlskit_io::os::fill_random;
use tlskit_io::random::{OsRandom, client_inputs, fail_closed, server_inputs};

fn all_zero(b: &[u8]) -> bool {
    b.iter().all(|&x| x == 0)
}

#[test]
fn a_fill_is_not_zero_and_two_fills_differ() {
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    fill_random(&mut a).unwrap();
    fill_random(&mut b).unwrap();
    assert!(!all_zero(&a) && !all_zero(&b));
    assert_ne!(a, b);
}

#[test]
fn an_empty_buffer_is_fine_and_touches_nothing() {
    let mut e: [u8; 0] = [];
    fill_random(&mut e).unwrap();
    let mut guarded = [0xaau8; 8];
    fill_random(&mut guarded[3..3]).unwrap();
    assert_eq!(guarded, [0xaa; 8]);
}

#[test]
fn every_octet_of_every_size_is_filled_and_nothing_beyond() {
    // Around the 256-octet unit of the system calls, and well above it (a megabyte and a bit). Each size is filled
    // twelve times into a zeroed buffer between guard octets; an octet that was never written stays zero in all twelve
    // (a written one is zero with chance 2^-96, so the OR of the twelve has no zero octet), and the guards stay intact.
    for n in [
        1,
        2,
        15,
        16,
        17,
        255,
        256,
        257,
        511,
        512,
        513,
        1000,
        65_537,
        (1 << 20) + 3,
    ] {
        let mut seen = vec![0u8; n];
        for _ in 0..12 {
            let mut buf = vec![0u8; n + 16];
            buf[..8].fill(0xaa);
            buf[8 + n..].fill(0xaa);
            fill_random(&mut buf[8..8 + n]).unwrap();
            assert!(buf[..8].iter().all(|&x| x == 0xaa), "guard before, n={n}");
            assert!(
                buf[8 + n..].iter().all(|&x| x == 0xaa),
                "guard after, n={n}"
            );
            for (s, b) in seen.iter_mut().zip(&buf[8..8 + n]) {
                *s |= *b;
            }
        }
        let missed = seen.iter().position(|&x| x == 0);
        assert_eq!(missed, None, "octet never written, n={n}");
    }
}

#[test]
fn a_large_fill_does_not_repeat_itself() {
    let mut buf = vec![0u8; 4096];
    fill_random(&mut buf).unwrap();
    let (x, y) = buf.split_at(2048);
    assert_ne!(x, y);
    assert_ne!(&buf[..256], &buf[256..512]);
}

#[test]
fn os_random_is_the_random_trait() {
    let mut r = OsRandom;
    let mut a = [0u8; 48];
    let mut b = [0u8; 48];
    Random::fill(&mut r, &mut a).unwrap();
    Random::fill(&mut r, &mut b).unwrap();
    assert!(!all_zero(&a) && a != b);
    let _: Result<(), RandomError> = Random::fill(&mut r, &mut []);
}

#[test]
fn inputs_are_fresh_for_each_connection() {
    let groups = [
        NamedGroup::X25519,
        NamedGroup::SECP256R1,
        NamedGroup::SECP384R1,
    ];
    let a = client_inputs(&groups, true).unwrap();
    let b = client_inputs(&groups, true).unwrap();
    assert_ne!(a.random, b.random);
    assert_eq!(a.legacy_session_id.len(), 32);
    assert_ne!(a.legacy_session_id, b.legacy_session_id);
    assert_ne!(a.x25519_secret, b.x25519_secret);
    assert!(a.x25519_secret.is_some() && a.p256_secret.is_some() && a.p384_secret.is_some());
    let none = client_inputs(&[], false).unwrap().legacy_session_id.clone();
    assert_eq!(none, Vec::<u8>::new());
    let s = server_inputs(&groups).unwrap();
    let t = server_inputs(&groups).unwrap();
    assert_ne!(s.random, t.random);
    assert_ne!(s.p384_secret, t.p384_secret);
}

#[test]
fn the_fail_closed_adapter_over_the_os_source_reports_no_failure() {
    let (adapter, failure) = fail_closed();
    let mut engine_side: Box<dyn tlskit::tls12::Random + Send> = Box::new(adapter);
    let mut buf = [0u8; 64];
    engine_side.fill(&mut buf);
    assert!(!failure.has_failed());
    assert!(!all_zero(&buf));
}
