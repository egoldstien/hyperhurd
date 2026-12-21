//! Round-trip, tamper and bound tests over the `Aead` trait for every implementation.

#![cfg(all(feature = "gcm", feature = "chacha"))]

use cryptokit::aead::Aead;
use cryptokit::chacha::{ChaCha20Poly1305, Poly1305};
use cryptokit::gcm::{Aes128Gcm, Aes256Gcm};

fn all_aeads() -> Vec<(&'static str, Box<dyn Aead>)> {
    let k: Vec<u8> = (0..32u8).map(|i| i * 7 + 1).collect();
    vec![
        ("aes128gcm", Box::new(Aes128Gcm::new(&k[..16]).unwrap())),
        ("aes256gcm", Box::new(Aes256Gcm::new(&k).unwrap())),
        (
            "chacha20poly1305",
            Box::new(ChaCha20Poly1305::new(&k).unwrap()),
        ),
    ]
}

#[test]
fn aead_parameters() {
    let want = [(16, 12, 16), (32, 12, 16), (32, 12, 16)];
    for ((name, a), (k, n, t)) in all_aeads().iter().zip(want) {
        assert_eq!(
            (a.key_len(), a.nonce_len(), a.tag_len()),
            (k, n, t),
            "{name}"
        );
    }
}

#[test]
fn aead_round_trip_at_block_boundaries_and_empty() {
    for (name, a) in all_aeads() {
        let nonce = [9u8; 12];
        for len in [
            0usize, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 1000,
        ] {
            for aad_len in [0u8, 1, 16, 17] {
                let aad: Vec<u8> = (0..aad_len).collect();
                let pt: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
                let mut buf = pt.clone();
                buf.extend([0u8; 16]);
                a.seal(&nonce, &aad, &mut buf).unwrap();
                if len > 0 {
                    assert_ne!(&buf[..len], &pt[..], "{name} encrypted");
                }
                let n = a.open(&nonce, &aad, &mut buf).unwrap();
                assert_eq!(n, len);
                assert_eq!(&buf[..n], &pt[..], "{name} len {len} aad {aad_len}");
            }
        }
    }
}

#[test]
fn aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected() {
    for (name, a) in all_aeads() {
        let nonce = [3u8; 12];
        let aad: Vec<u8> = (0..21u8).collect();
        let pt: Vec<u8> = (0..37u8).collect();
        let mut sealed = pt.clone();
        sealed.extend([0u8; 16]);
        a.seal(&nonce, &aad, &mut sealed).unwrap();

        for bit in 0..sealed.len() * 8 {
            let mut bad = sealed.clone();
            bad[bit / 8] ^= 1 << (bit % 8);
            let before = bad.clone();
            assert!(
                a.open(&nonce, &aad, &mut bad).is_err(),
                "{name} ct/tag bit {bit}"
            );
            assert_eq!(bad, before, "{name} buffer must stay ciphertext on failure");
        }
        for bit in 0..aad.len() * 8 {
            let mut bad_aad = aad.clone();
            bad_aad[bit / 8] ^= 1 << (bit % 8);
            let mut buf = sealed.clone();
            assert!(
                a.open(&nonce, &bad_aad, &mut buf).is_err(),
                "{name} aad bit {bit}"
            );
        }
        let mut buf = sealed.clone();
        assert!(
            a.open(&nonce, &aad[..20], &mut buf).is_err(),
            "{name} short aad"
        );
        let mut longer = aad.clone();
        longer.push(0);
        assert!(
            a.open(&nonce, &longer, &mut buf).is_err(),
            "{name} long aad"
        );
        for bit in 0..96 {
            let mut n2 = nonce;
            n2[bit / 8] ^= 1 << (bit % 8);
            let mut buf = sealed.clone();
            assert!(
                a.open(&n2, &aad, &mut buf).is_err(),
                "{name} nonce bit {bit}"
            );
        }
        assert_eq!(a.open(&nonce, &aad, &mut sealed).unwrap(), pt.len());
    }
}

#[test]
fn aead_empty_plaintext_is_authenticated() {
    for (name, a) in all_aeads() {
        let nonce = [1u8; 12];
        let mut tag = [0u8; 16];
        a.seal_detached(&nonce, b"header", &mut [], &mut tag)
            .unwrap();
        a.open_detached(&nonce, b"header", &mut [], &tag).unwrap();
        for i in 0..16 {
            let mut bad = tag;
            bad[i] ^= 0x80;
            assert!(
                a.open_detached(&nonce, b"header", &mut [], &bad).is_err(),
                "{name} {i}"
            );
        }
        assert!(
            a.open_detached(&nonce, b"headeR", &mut [], &tag).is_err(),
            "{name}"
        );
    }
}

#[test]
fn debug_never_prints_key_material() {
    let k = [0xa5u8; 32];
    let shown = [
        format!("{:?}", Aes128Gcm::new(&k[..16]).unwrap()),
        format!("{:?}", Aes256Gcm::new(&k).unwrap()),
        format!("{:?}", ChaCha20Poly1305::new(&k).unwrap()),
        format!("{:?}", Poly1305::new(&k)),
    ];
    for s in shown {
        assert!(s.contains("redacted"), "{s}");
        assert!(!s.to_lowercase().contains("a5"), "{s}");
    }
}

#[test]
fn errors_carry_no_secret() {
    let a = Aes128Gcm::new(&[0x5au8; 16]).unwrap();
    let mut buf = vec![0xc3u8; 32];
    let err = a.open(&[0u8; 12], b"", &mut buf).unwrap_err();
    let text = format!("{err} {err:?}").to_lowercase();
    assert!(!text.contains("5a5a") && !text.contains("c3c3"));
}
