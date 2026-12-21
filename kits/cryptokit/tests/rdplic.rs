//! The RDP licensing key schedule and MAC (MS-RDPELE 5.1.2, 5.1.3, 5.1.4, 5.1.5).
//!
//! **Evidence, honestly.** MS-RDPELE prints no key or MAC computed by the schedule that reproduces. Its 4.1 and 4.2
//! examples print the server random, the client random and the decrypted premaster secret; its 4.4 and 4.5 examples print
//! an encrypted blob, its decrypted form and a `MACData`. No combination of the label sets (`A`/`BB`/`CCC` or
//! `X`/`YY`/`ZZZ`) for the second pass, the order of the randoms in each pass and in the final hash, and the byte order of
//! the premaster secret (4 * 2 * 2 * 2 * 2 variants) decrypts the printed 4.4 blob to the printed plaintext or reproduces
//! the printed MAC, so the examples are most likely cut from different sessions (the 4.x dumps cannot test the schedule:
//! rdpkit's notes say the same). The values below are **oracle data**: an independent Python implementation (hashlib) of the
//! text of 5.1.2 and 5.1.5, over the printed randoms and premaster secret of 4.1 and 4.2, with RC4 as test scaffolding
//! (the crate has none; checked by the values it produces).
#![cfg(feature = "rdplic")]
#![allow(clippy::doc_markdown, clippy::too_many_lines)]

use cryptokit::Error;
use cryptokit::policy::{Alg, AlgSet, Policy};
use cryptokit::rdplic::{
    StreamCipher, apply_rc4, check_policy, crypt_rc4, licensing_keys, mac, verify_mac,
};
use cryptokit::rdpsec::{KeyStrength, Side, session_keys};

fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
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

/// MS-RDPELE 4.1: the server random.
fn server_random() -> [u8; 32] {
    h("84efae20b1d59e36491ae82e0a9989ac49a6474f339b5ab99503a6c6c23c3f61")
        .try_into()
        .unwrap()
}

/// MS-RDPELE 4.2: the client random.
fn client_random() -> [u8; 32] {
    h("dc73a0c869256b18af0b947aa9a520af8bbc0dcca395b7b9eb815dbe0a109cd8")
        .try_into()
        .unwrap()
}

/// MS-RDPELE 4.2: the decrypted premaster secret.
fn premaster() -> [u8; 48] {
    h(
        "cf7adbcbfb0e1523871c8481ba9d4e15bbd256bdd8f7f316cc353be1934278dd
       929ae47ae299d473b1aa6f55943bc9bc",
    )
    .try_into()
    .unwrap()
}

/// The schedule of 5.1.2, as computed by the Python oracle.
const MAC_SALT_KEY: &str = "74cca2098e38f01d3eddf0b495c56968";
const ENCRYPTION_KEY: &str = "6e1891432db6e14ce25985fba5c6f36d";

#[test]
fn the_keys_of_5_1_2() {
    let keys = licensing_keys(&client_random(), &server_random(), &premaster()).unwrap();
    assert_eq!(keys.mac_salt_key.as_bytes(), h(MAC_SALT_KEY));
    assert_eq!(keys.encryption_key.as_bytes(), h(ENCRYPTION_KEY));
    assert_eq!(keys.mac_salt_key.len(), 16);
    assert_eq!(keys.encryption_key.len(), 16);
}

/// 5.1.2 is not 5.3.5.1: the second pass swaps the randoms and keeps the labels `A`, `BB`, `CCC`; the Standard Security
/// schedule over the same inputs gives other keys (and `rdpsec` is unchanged).
#[test]
fn the_schedule_is_not_the_standard_security_schedule() {
    let (cr, sr) = (client_random(), server_random());
    let keys = licensing_keys(&cr, &sr, &premaster()).unwrap();
    let std = session_keys(Side::Server, &cr, &sr, KeyStrength::Bits128).unwrap();
    assert_ne!(keys.mac_salt_key.as_bytes(), std.mac_key.as_bytes());
    assert_ne!(keys.encryption_key.as_bytes(), std.encrypt_key.as_bytes());
    // the randoms are not interchangeable: swapping them gives different keys (the swap is inside the schedule)
    let swapped = licensing_keys(&sr, &cr, &premaster()).unwrap();
    assert_ne!(
        swapped.mac_salt_key.as_bytes(),
        keys.mac_salt_key.as_bytes()
    );
    assert_ne!(
        swapped.encryption_key.as_bytes(),
        keys.encryption_key.as_bytes()
    );
    // and every input matters
    for i in [0usize, 47] {
        let mut p = premaster();
        p[i] ^= 1;
        let k = licensing_keys(&cr, &sr, &p).unwrap();
        assert_ne!(k.mac_salt_key.as_bytes(), keys.mac_salt_key.as_bytes());
        assert_ne!(k.encryption_key.as_bytes(), keys.encryption_key.as_bytes());
    }
    let mut c2 = cr;
    c2[31] ^= 1;
    let k = licensing_keys(&c2, &sr, &premaster()).unwrap();
    assert_ne!(k.encryption_key.as_bytes(), keys.encryption_key.as_bytes());
}

#[test]
fn the_mac_of_5_1_5() {
    let keys = licensing_keys(&client_random(), &server_random(), &premaster()).unwrap();
    // MS-RDPELE 4.4: the decrypted platform challenge, "TEST" in UTF-16LE with its terminator
    let challenge = h("54004500530054000000");
    // oracle data
    assert_eq!(
        mac(&keys.mac_salt_key, &challenge).to_vec(),
        h("e452a73830b396466bda2a6dcada4558")
    );
    assert_eq!(
        mac(&keys.mac_salt_key, &[]).to_vec(),
        h("a2284ff49e75af813c1d7ff6a5985dc7")
    );
    assert!(verify_mac(
        &keys.mac_salt_key,
        &challenge,
        &mac(&keys.mac_salt_key, &challenge)
    ));
    // the MAC covers the length: the same octets as a prefix do not collide, and one flipped bit changes the MAC
    let mut other = challenge.clone();
    other[3] ^= 0x80;
    assert!(!verify_mac(
        &keys.mac_salt_key,
        &other,
        &mac(&keys.mac_salt_key, &challenge)
    ));
    assert!(!verify_mac(&keys.mac_salt_key, &challenge, &[0u8; 16]));
    assert!(!verify_mac(
        &keys.mac_salt_key,
        &challenge,
        &mac(&keys.mac_salt_key, &challenge)[..15]
    ));
    // the key matters
    assert_ne!(
        mac(&keys.encryption_key, &challenge),
        mac(&keys.mac_salt_key, &challenge)
    );
}

#[test]
fn rc4_of_licensing_data() {
    let keys = licensing_keys(&client_random(), &server_random(), &premaster()).unwrap();
    let challenge = h("54004500530054000000");
    let enc = crypt_rc4(&keys.encryption_key, Rc4::new, &challenge).unwrap();
    // oracle data
    assert_eq!(enc, h("bf9720b954b30c27dc7b"));
    // the same operation decrypts, in place, with a fresh state each call
    let mut buf = enc.clone();
    apply_rc4(&keys.encryption_key, Rc4::new, &mut buf).unwrap();
    assert_eq!(buf, challenge);
    // the order of the two steps of 3.1.5.1: the MAC is over the plaintext; the receiver decrypts and then checks
    let m = mac(&keys.mac_salt_key, &challenge);
    let mut received = enc;
    apply_rc4(&keys.encryption_key, Rc4::new, &mut received).unwrap();
    assert!(verify_mac(&keys.mac_salt_key, &received, &m));
    // a key that is not the 16 octets of the licensing encryption key is refused
    let std = session_keys(
        Side::Server,
        &client_random(),
        &server_random(),
        KeyStrength::Bits40,
    )
    .unwrap();
    assert!(matches!(
        apply_rc4(&std.mac_key, Rc4::new, &mut buf),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn policy_and_debug() {
    check_policy(&Policy::PERMISSIVE).unwrap();
    let mut off = Policy::PERMISSIVE;
    off.algs = AlgSet::ALL.without(Alg::RdpLicensing);
    assert!(matches!(check_policy(&off), Err(Error::Policy(_))));
    assert!(check_policy(&Policy::FIPS).is_err());
    // Standard Security stays allowed when only licensing is off
    cryptokit::rdpsec::check_policy(&off).unwrap();
    let keys = licensing_keys(&client_random(), &server_random(), &premaster()).unwrap();
    assert_eq!(format!("{keys:?}"), "LicensingKeys { .. }");
    assert_eq!(format!("{:?}", keys.encryption_key), "Key { .. }");
}
