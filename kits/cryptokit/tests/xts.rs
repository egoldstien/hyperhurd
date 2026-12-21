//! XTS (feature `xts`): AES-XTS-128 and AES-XTS-256 against OpenSSL, ciphertext stealing at every partial length from 1 to 15,
//! the SP 800-38E ordering convention, and the policy items (equal key halves, the 2^20-block data unit).
//!
//! **Evidence class: oracle** (`tests/data/xts_oracle.tsv`, OpenSSL 3.5 AES-128-XTS and AES-256-XTS): neither IEEE 1619 nor a
//! vector set of it is served. The IEEE 1619-2007 annex B vector 1 is checked in `src/xts.rs` as recalled.
#![cfg(feature = "xts")]
#![allow(clippy::pedantic)]

use cryptokit::aes::Aes;
use cryptokit::policy::Policy;
use cryptokit::xts::{Xts, from_swapped_order, to_swapped_order, tweak_from_sector};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn rows() -> Vec<Vec<Vec<u8>>> {
    include_str!("data/xts_oracle.tsv")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split('\t').map(unhex).collect())
        .collect()
}

#[test]
fn matches_the_oracle_for_every_length_and_both_key_sizes() {
    let rows = rows();
    assert_eq!(rows.len(), 142);
    let mut partial = 0;
    for r in &rows {
        let x = Xts::<Aes>::aes(&r[0]).unwrap();
        let tweak: [u8; 16] = r[1].clone().try_into().unwrap();
        let mut buf = r[2].clone();
        x.encrypt_data_unit(&tweak, &mut buf).unwrap();
        assert_eq!(
            buf,
            r[3],
            "encrypt, key {} bytes, unit {}",
            r[0].len(),
            r[2].len()
        );
        x.decrypt_data_unit(&tweak, &mut buf).unwrap();
        assert_eq!(buf, r[2]);
        partial += usize::from(r[2].len() % 16 != 0);
    }
    assert!(partial > 60);
}

#[test]
fn the_sector_number_is_a_little_endian_tweak() {
    assert_eq!(tweak_from_sector(1)[0], 1);
    assert_eq!(tweak_from_sector(0x0102)[..2], [2, 1]);
    assert_eq!(tweak_from_sector(u128::MAX), [0xff; 16]);
}

#[test]
fn the_swapped_ordering_of_sp800_38e_section_5_round_trips() {
    let x = Xts::<Aes>::aes(&(0..64).collect::<Vec<u8>>()).unwrap();
    let pt: Vec<u8> = (0..37).collect();
    let mut c = pt.clone();
    x.encrypt_data_unit(&[9u8; 16], &mut c).unwrap();
    let ieee = c.clone();
    to_swapped_order(&mut c).unwrap();
    // partial block first: C_m (5 octets), then C_{m-1} (16 octets), after the leading full block
    assert_eq!(c[16..21], ieee[32..37]);
    assert_eq!(c[21..37], ieee[16..32]);
    from_swapped_order(&mut c).unwrap();
    assert_eq!(c, ieee);
    assert!(to_swapped_order(&mut [0u8; 32]).is_err());
    assert!(to_swapped_order(&mut [0u8; 16]).is_err());
}

#[test]
fn equal_halves_and_long_units_are_policy_not_primitive() {
    let equal = [0x11u8; 32];
    let x = Xts::<Aes>::aes(&equal).unwrap(); // the primitive computes it
    assert!(x.keys_equal());
    let mut b = [0u8; 48];
    x.encrypt_data_unit(&[0u8; 16], &mut b).unwrap();
    // the profile refuses it
    assert!(Xts::<Aes>::aes_under_policy(&equal, &Policy::PERMISSIVE).is_ok());
    assert!(Xts::<Aes>::aes_under_policy(&equal, &Policy::FIPS).is_err());
    let mut k = equal;
    k[31] = 0;
    assert!(Xts::<Aes>::aes_under_policy(&k, &Policy::FIPS).is_ok());
    // 2^20 blocks: SP 800-38E section 4
    let fips = Xts::<Aes>::aes(&k).unwrap();
    let limit = (1usize << 20) * 16;
    assert!(Xts::<Aes>::check_data_unit_under_policy(limit, &Policy::FIPS).is_ok());
    assert!(Xts::<Aes>::check_data_unit_under_policy(limit + 1, &Policy::FIPS).is_err());
    assert!(Xts::<Aes>::check_data_unit_under_policy(limit + 1, &Policy::PERMISSIVE).is_ok());
    let mut big = vec![0u8; limit + 16];
    assert!(
        fips.encrypt_data_unit_under_policy(&[0u8; 16], &mut big, &Policy::FIPS)
            .is_err()
    );
    assert!(
        fips.encrypt_data_unit_under_policy(&[0u8; 16], &mut big[..limit], &Policy::FIPS)
            .is_ok()
    );
    // an AES-128 key under a 256-bit floor
    let mut p = Policy::PERMISSIVE;
    p.aes_min_key_len = 32;
    assert!(Xts::<Aes>::aes_under_policy(&k, &p).is_err());
}

#[test]
fn key_sizes_and_short_units() {
    assert!(Xts::<Aes>::aes(&[0u8; 16]).is_err());
    assert!(Xts::<Aes>::aes(&[0u8; 33]).is_err());
    let x192 = Xts::<Aes>::aes(&(0..48).collect::<Vec<u8>>()).unwrap(); // 2 x AES-192, no standard names it
    let mut b = [7u8; 20];
    x192.encrypt_data_unit(&[1u8; 16], &mut b).unwrap();
    x192.decrypt_data_unit(&[1u8; 16], &mut b).unwrap();
    assert_eq!(b, [7u8; 20]);
    assert!(x192.encrypt_data_unit(&[1u8; 16], &mut [0u8; 15]).is_err());
}

/// Different tweaks and different positions give different ciphertext for the same plaintext block.
#[test]
fn tweak_and_position_matter() {
    let x = Xts::<Aes>::aes(&(0..32).collect::<Vec<u8>>()).unwrap();
    let mut a = [0u8; 64];
    x.encrypt_data_unit(&tweak_from_sector(1), &mut a).unwrap();
    let blocks: Vec<&[u8]> = a.chunks(16).collect();
    for i in 0..4 {
        for j in i + 1..4 {
            assert_ne!(blocks[i], blocks[j]);
        }
    }
    let mut b = [0u8; 64];
    x.encrypt_data_unit(&tweak_from_sector(2), &mut b).unwrap();
    assert_ne!(a, b);
}
