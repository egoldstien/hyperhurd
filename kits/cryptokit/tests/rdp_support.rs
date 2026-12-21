//! The calls rdpkit makes for an RDP connection, strung together: the plumbing, not new values (the values are in
//! `tests/rdpsec.rs`, `tests/rdpsec_rsa.rs`, `tests/rdplic.rs` and `tests/credssp.rs`). `docs/notes/rdp-support.md` is the
//! map from protocol steps to these calls.
#![cfg(feature = "rdpsec")]
#![allow(
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::many_single_char_names
)]

#[cfg(any(feature = "des", feature = "rsa"))]
fn randoms() -> ([u8; 32], [u8; 32]) {
    (
        core::array::from_fn(|i| u8::try_from(i * 5 + 1).unwrap()),
        core::array::from_fn(|i| u8::try_from(200 - i).unwrap()),
    )
}

/// The FIPS encryption level: the Triple DES key of `fips_keys` in `des::TripleDes`, CBC from the `cbc` module with
/// `FIPS_IV`, and the HMAC signature over the plaintext. `cbc` is reachable with `des` alone (it is compiled when any
/// block cipher feature is).
#[cfg(feature = "des")]
#[test]
fn the_fips_level_chain_client_to_server() {
    use cryptokit::cbc;
    use cryptokit::des::TripleDes;
    use cryptokit::rdpsec::{FIPS_IV, Side, fips_keys, fips_mac_signature};
    let (cr, sr) = randoms();
    let client = fips_keys(Side::Client, &cr, &sr).unwrap();
    let server = fips_keys(Side::Server, &cr, &sr).unwrap();
    let enc = TripleDes::new(client.encrypt_key.as_bytes()).unwrap();
    let dec = TripleDes::new(server.decrypt_key.as_bytes()).unwrap();
    let plain: Vec<u8> = (0..48u8).collect();
    let mut buf = plain.clone();
    cbc::encrypt_in_place(&enc, &FIPS_IV, &mut buf).unwrap();
    assert_ne!(buf, plain);
    let sig = fips_mac_signature(&client.hmac_key, &plain, 0);
    cbc::decrypt_in_place(&dec, &FIPS_IV, &mut buf).unwrap();
    assert_eq!(buf, plain);
    assert_eq!(fips_mac_signature(&server.hmac_key, &buf, 0), sig);
}

/// The exchange of 5.3.4: the client encrypts its random with the server's public key, the server decrypts it, and both
/// derive the same keys from the two randoms.
#[cfg(feature = "rsa")]
#[test]
fn the_security_exchange_gives_both_sides_the_same_keys() {
    use cryptokit::rdpsec::{
        KeyStrength, Side, decrypt_client_random, encrypt_client_random, session_keys,
    };
    let n = hex::decode_ws(
        "37a870fe9ab9a854cb9879447ab9eb3806ea26a147ea19705df352887021b59e50b4e1f51ad82d514d1aad797c8946b0cc667402d8285d9dd7cafc600f38f9b3",
    );
    let d = hex::decode_ws(
        "c107e7d4d3388d36f59e8b960d5565082825a32ec768d644852d32f672a89bba5e8282f05c0ceb6b126aa74515ce41e003e5e66ddffd58610b07a47bb3f37194",
    );
    let e = [0x01, 0x00, 0x01, 0x00];
    let (cr, sr) = randoms();
    let wire = encrypt_client_random(&n, &e, &cr).unwrap();
    let got = decrypt_client_random(&n, &e, &d, &wire).unwrap();
    let got: [u8; 32] = got.as_bytes().try_into().unwrap();
    assert_eq!(got, cr);
    for strength in [
        KeyStrength::Bits40,
        KeyStrength::Bits56,
        KeyStrength::Bits128,
    ] {
        let c = session_keys(Side::Client, &cr, &sr, strength).unwrap();
        let s = session_keys(Side::Server, &got, &sr, strength).unwrap();
        assert_eq!(c.mac_key.as_bytes(), s.mac_key.as_bytes());
        assert_eq!(c.encrypt_key.as_bytes(), s.decrypt_key.as_bytes());
        assert_eq!(c.decrypt_key.as_bytes(), s.encrypt_key.as_bytes());
    }
}

#[cfg(feature = "rsa")]
mod hex {
    pub fn decode_ws(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }
}
