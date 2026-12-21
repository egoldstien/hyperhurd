//! RDP Standard Security key derivation and MAC (MS-RDPBCGR 5.3.5 to 5.3.7).
//!
//! Evidence: the key expansion example of 5.3.5.2 (`D1 5E C4 7E DA` becomes `51 3D 10 76 26`) is a published value. The
//! rest is **oracle data**: an independent Python implementation (hashlib) written from the same section text, over the
//! randoms `00 01 .. 1f` (client) and `64 65 .. 83` (server), for 40, 56 and 128 bits. The RC4 used by the key update is
//! a small test-only implementation (the crate has none), checked by the oracle values.
#![allow(clippy::doc_markdown, clippy::too_many_lines, clippy::type_complexity)]
#![cfg(feature = "rdpsec")]

use cryptokit::Error;
use cryptokit::rdpsec::{
    FIPS_IV, KeyStrength, Side, StreamCipher, check_policy, expand_168_to_192, fips_keys,
    fips_mac_signature, mac_signature, session_keys, update_key,
};

fn h(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    fn new(key: &[u8]) -> Self {
        let mut s = [0u8; 256];
        for (i, x) in s.iter_mut().enumerate() {
            *x = u8::try_from(i).unwrap();
        }
        let mut j = 0u8;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, usize::from(j));
        }
        Self { s, i: 0, j: 0 }
    }
}

impl StreamCipher for Rc4 {
    fn apply_keystream(&mut self, data: &mut [u8]) {
        for b in data {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(self.s[usize::from(self.i)]);
            self.s.swap(usize::from(self.i), usize::from(self.j));
            let k = self.s[usize::from(
                self.s[usize::from(self.i)].wrapping_add(self.s[usize::from(self.j)]),
            )];
            *b ^= k;
        }
    }
}

fn randoms() -> ([u8; 32], [u8; 32]) {
    (
        core::array::from_fn(|i| u8::try_from(i).unwrap()),
        core::array::from_fn(|i| u8::try_from(100 + i).unwrap()),
    )
}

/// (bits, MACKey, server encryption key = client decryption key, server decryption key = client encryption key, MAC of
/// "hello rdp" plain, MAC salted with 42, first key update from the initial key, second update).
const TABLE: &[(KeyStrength, &str, &str, &str, &str, &str, &str, &str)] = &[
    (
        KeyStrength::Bits40,
        "d1269efe445bf79c",
        "d1269efa3c1766b9",
        "d1269eefe19fe0c4",
        "033349beb6eb3f21",
        "2cdae503d9c16507",
        "d1269eb4311d3fb4",
        "d1269e2050a50ead",
    ),
    (
        KeyStrength::Bits56,
        "d1a25bfe445bf79c",
        "d17eebfa3c1766b9",
        "d1f38defe19fe0c4",
        "94ec0910f8c2f5ea",
        "46f83de908a55388",
        "d19c28e1cd3428c6",
        "d107b902d19dfd31",
    ),
    (
        KeyStrength::Bits128,
        "45a25bfe445bf79ca30d377a0e382862",
        "ed7eebfa3c1766b967c9337725d71347",
        "95f38defe19fe0c437c6aa460023311a",
        "80a9cc68b9081e25",
        "2a0d4b3a60e90b63",
        "c38d5e71fc5f0f3bc53c0eb82e2dd7df",
        "4732f6819cf4d3b4cea170b77ca582c5",
    ),
];

#[test]
fn non_fips_keys_mac_and_update() {
    let (cr, sr) = randoms();
    for &(strength, mac, server_enc, server_dec, plain, salted, upd1, upd2) in TABLE {
        let srv = session_keys(Side::Server, &cr, &sr, strength).unwrap();
        let cli = session_keys(Side::Client, &cr, &sr, strength).unwrap();
        assert_eq!(srv.mac_key.as_bytes(), h(mac), "{strength:?}");
        assert_eq!(cli.mac_key.as_bytes(), h(mac));
        assert_eq!(srv.encrypt_key.as_bytes(), h(server_enc));
        assert_eq!(srv.decrypt_key.as_bytes(), h(server_dec));
        // the client's keys are the server's, swapped
        assert_eq!(cli.decrypt_key.as_bytes(), h(server_enc));
        assert_eq!(cli.encrypt_key.as_bytes(), h(server_dec));
        assert_eq!(
            mac_signature(&srv.mac_key, b"hello rdp", None),
            h(plain)[..]
        );
        assert_eq!(
            mac_signature(&srv.mac_key, b"hello rdp", Some(42)),
            h(salted)[..]
        );
        let first = update_key(&srv.encrypt_key, &srv.encrypt_key, strength, Rc4::new).unwrap();
        assert_eq!(first.as_bytes(), h(upd1));
        let second = update_key(&srv.encrypt_key, &first, strength, Rc4::new).unwrap();
        assert_eq!(second.as_bytes(), h(upd2));
    }
}

#[test]
fn update_key_rejects_wrong_lengths() {
    let (cr, sr) = randoms();
    let k = session_keys(Side::Server, &cr, &sr, KeyStrength::Bits128).unwrap();
    assert!(matches!(
        update_key(
            &k.encrypt_key,
            &k.encrypt_key,
            KeyStrength::Bits40,
            Rc4::new
        ),
        Err(Error::Invalid(_))
    ));
    let k = session_keys(Side::Server, &cr, &sr, KeyStrength::Bits40).unwrap();
    assert!(update_key(&k.encrypt_key, &k.mac_key, KeyStrength::Bits128, Rc4::new).is_err());
}

/// 5.3.5.2: the example of the expansion, and the FIPS keys and MAC (oracle data).
#[test]
fn fips_variant() {
    let mut k = [0u8; 21];
    k[..5].copy_from_slice(&[0xd1, 0x5e, 0xc4, 0x7e, 0xda]);
    assert_eq!(
        &expand_168_to_192(&k).as_bytes()[..5],
        [0x51, 0x3d, 0x10, 0x76, 0x26]
    );
    for b in expand_168_to_192(&[0xff; 21]).as_bytes() {
        assert_eq!(b.count_ones() % 2, 1, "odd parity");
    }
    assert_eq!(FIPS_IV, [0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef]);
    let (cr, sr) = randoms();
    let c = fips_keys(Side::Client, &cr, &sr).unwrap();
    let s = fips_keys(Side::Server, &cr, &sr).unwrap();
    assert_eq!(
        c.encrypt_key.as_bytes(),
        h("4f2a622c430e7c13430d3d2c4323261368206b135b195b67")
    );
    assert_eq!(
        c.decrypt_key.as_bytes(),
        h("79371c022a0264626d0e2657520b577c755d584f5d613d3d")
    );
    assert_eq!(s.encrypt_key.as_bytes(), c.decrypt_key.as_bytes());
    assert_eq!(s.decrypt_key.as_bytes(), c.encrypt_key.as_bytes());
    assert_eq!(
        c.hmac_key.as_bytes(),
        h("4d5932b5d8607d9e8a09f0cfa05653ce4d6e58fd")
    );
    assert_eq!(s.hmac_key.as_bytes(), c.hmac_key.as_bytes());
    assert_eq!(
        fips_mac_signature(&c.hmac_key, b"hello rdp", 7),
        h("aef261cc36e2792a")[..]
    );
}

#[test]
fn policy_and_debug() {
    use cryptokit::policy::{Alg, AlgSet, Policy};
    check_policy(&Policy::PERMISSIVE).unwrap();
    let mut off = Policy::PERMISSIVE;
    off.algs = AlgSet::ALL.without(Alg::RdpStandardSecurity);
    assert!(check_policy(&off).is_err());
    assert!(check_policy(&Policy::FIPS).is_err());
    let (cr, sr) = randoms();
    let k = session_keys(Side::Client, &cr, &sr, KeyStrength::Bits128).unwrap();
    assert_eq!(format!("{k:?}"), "SessionKeys { .. }");
    assert_eq!(format!("{:?}", k.mac_key), "Key { .. }");
    assert_eq!(
        format!("{:?}", fips_keys(Side::Client, &cr, &sr).unwrap()),
        "FipsKeys { .. }"
    );
}
