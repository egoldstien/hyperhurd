//! The temporaries review of `docs/notes/secret-flow.md` ("Wiping of temporaries"), as far as it can be seen from
//! outside the crate.
//!
//! Wiping itself cannot be: that takes a reader of freed memory, which takes `unsafe`, and the lint table forbids it
//! here too. The guards are counted by unit tests inside `src/` (`ct::observe`, built under `cfg(test)` only). What
//! is left for this file is the one change with an outside shape, the size of an `Aes`, and the restructured
//! keystream paths. Everything else that was restructured is pinned by the vector suites.
#![cfg(all(feature = "aes", feature = "chacha"))]

use cryptokit::aes::Aes;
use cryptokit::chacha::{chacha20_block, chacha20_xor};

/// The expanded schedule is behind a pointer, so returning or moving an `Aes` leaves no copy of it on the stack.
#[test]
fn moving_an_aes_does_not_copy_its_key_schedule() {
    assert!(std::mem::size_of::<Aes>() <= 2 * std::mem::size_of::<usize>());
}

/// The same for the other keyed objects that hold a long-lived secret: the GHASH key inside AES-GCM and the
/// `ChaCha20-Poly1305` key.
#[cfg(feature = "gcm")]
#[test]
fn moving_an_aead_does_not_copy_its_key() {
    use cryptokit::chacha::ChaCha20Poly1305;
    use cryptokit::gcm::{Aes128Gcm, Aes256Gcm};
    let word = std::mem::size_of::<usize>();
    // The AES schedule (pointer and round count) and a pointer to the GHASH key.
    assert!(std::mem::size_of::<Aes128Gcm>() <= 3 * word);
    assert!(std::mem::size_of::<Aes256Gcm>() <= 3 * word);
    assert!(std::mem::size_of::<ChaCha20Poly1305>() <= word);
}

/// An LMS seed gives every one-time key of its tree; it is behind a pointer, so passing a `LevelSeed` by value
/// leaves no copy of it on the stack. The rest of the type is the identifier and the tree number.
#[cfg(feature = "lms")]
#[test]
fn moving_a_level_seed_does_not_copy_the_seed() {
    use cryptokit::lms::{ID_LEN, LevelSeed};
    let word = std::mem::size_of::<usize>();
    assert!(std::mem::size_of::<LevelSeed>() <= 2 * word + ID_LEN + std::mem::size_of::<u64>());
}

/// A moved cipher still works: the schedule goes with it.
#[test]
fn a_moved_aes_decrypts_what_it_encrypted() {
    for len in [16, 24, 32] {
        let key: Vec<u8> = (0..len).collect();
        let first = Aes::new(&key).unwrap();
        let mut block = [0x5a; 16];
        first.encrypt_block(&mut block);
        assert_ne!(block, [0x5a; 16]);
        let moved = Box::new(first);
        moved.decrypt_block(&mut block);
        assert_eq!(block, [0x5a; 16], "{len}-octet key");
    }
}

/// The four-block and single-block paths, which now build their states in wiped buffers, give the keystream of the
/// block function at every length around their boundaries, with a counter that is not zero.
#[test]
fn the_keystream_paths_agree_with_the_block_function() {
    let key = core::array::from_fn(|i| u8::try_from(i).unwrap() ^ 0xc3);
    let nonce = [7u8; 12];
    for len in [0, 1, 63, 64, 65, 128, 129, 255, 256, 257, 384, 385, 700] {
        let mut got = vec![0u8; len];
        chacha20_xor(&key, 5, &nonce, &mut got).unwrap();
        let want: Vec<u8> = (5..)
            .flat_map(|counter| chacha20_block(&key, counter, &nonce))
            .take(len)
            .collect();
        assert_eq!(got, want, "{len} octets");
    }
}
