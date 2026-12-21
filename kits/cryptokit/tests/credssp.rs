//! The public-key binding of `CredSSP` (MS-CSSP 3.1.5).
//!
//! MS-CSSP prints no hash value (its section 4 is an `authInfo` dump), so the expected values are **oracle data**: an
//! independent Python implementation (hashlib) of the text of 3.1.5 over the nonce `00 01 .. 1f` and the 270-octet RSA
//! public key (`RSAPublicKey`, the contents of a `SubjectPublicKeyInfo` BIT STRING) printed in MS-RDPELE 4.1. The
//! hash is also recomputed here from the `sha2` module over the three parts concatenated in the order of the text.
#![cfg(feature = "credssp")]
#![allow(clippy::doc_markdown)]

use cryptokit::Error;
use cryptokit::credssp::{
    CLIENT_SERVER_HASH_MAGIC, NONCE_LEN, SERVER_CLIENT_HASH_MAGIC, client_server_hash,
    legacy_server_echo, server_client_hash, verify_client_server_hash, verify_legacy_server_echo,
    verify_server_client_hash,
};
use cryptokit::sha2::sha256;

fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// MS-RDPELE 4.1: the RSA public key of the server certificate, 270 octets.
const SPK: &str = "3082010a028201010088ad7c8f8b82765abd8f6f6218e1d9aa41fded6801c63435b02904ca4a4a1c7e8014f78e77b825ff16476fbde2343d2e02b953e43375ad732880a04dfc6cc022531b2cf8f50160197e7919398db5ce3958dd55243b557b43c17f142fb0643a54952b88490c612dacf845f5da88185fae42f875c7266db5bb396fcc551b3211388de4e944841136a26176aa4cb4e3550fe4778edee3a9eab741940058aac934a298c6011a761401a8dc307c775a20715aa23faf137ee8fd84a25bcf25e9c78fa8f28b84c7045e53734e0e89a33ce7685c24b780533c54c8c153aa71713d3615d66a9d7ddeaef9e6af57aeb901965de04dcdedc8d7f301033810be7c426701a7230203010001";

fn spk() -> Vec<u8> {
    h(SPK)
}

fn nonce() -> [u8; NONCE_LEN] {
    core::array::from_fn(|i| u8::try_from(i).unwrap())
}

#[test]
fn the_magic_strings() {
    assert_eq!(CLIENT_SERVER_HASH_MAGIC.len(), 38);
    assert_eq!(
        &CLIENT_SERVER_HASH_MAGIC[..37],
        b"CredSSP Client-To-Server Binding Hash"
    );
    assert_eq!(
        CLIENT_SERVER_HASH_MAGIC[37], 0,
        "the terminator is part of the hash"
    );
    assert_eq!(
        &SERVER_CLIENT_HASH_MAGIC[..37],
        b"CredSSP Server-To-Client Binding Hash"
    );
    assert_eq!(SERVER_CLIENT_HASH_MAGIC[37], 0);
}

#[test]
fn the_binding_hashes() {
    let spk = spk();
    assert_eq!(spk.len(), 270);
    assert_eq!(spk[..4], [0x30, 0x82, 0x01, 0x0a]);
    // oracle data
    assert_eq!(
        client_server_hash(&nonce(), &spk).to_vec(),
        h("21ecbdcd03f9e478aaa61be25e7979000781d487b6c422a632eac8eaecc539cf")
    );
    assert_eq!(
        server_client_hash(&nonce(), &spk).to_vec(),
        h("9eba13cb0865827dcf8f254d3b50179c5e0ee9deff4a82d477858e8e1381a1ed")
    );
    // the text: SHA256 (Magic, Nonce, SubjectPublicKey), the three strings in that order
    let mut data = b"CredSSP Client-To-Server Binding Hash\0".to_vec();
    data.extend_from_slice(&nonce());
    data.extend_from_slice(&spk);
    assert_eq!(client_server_hash(&nonce(), &spk), sha256(&data));
    let mut data = b"CredSSP Server-To-Client Binding Hash\0".to_vec();
    data.extend_from_slice(&nonce());
    data.extend_from_slice(&spk);
    assert_eq!(server_client_hash(&nonce(), &spk), sha256(&data));
}

#[test]
fn the_hashes_bind_every_input_and_differ_by_direction() {
    let spk = spk();
    let base = client_server_hash(&nonce(), &spk);
    assert_ne!(base, server_client_hash(&nonce(), &spk), "the direction");
    let mut n2 = nonce();
    n2[31] ^= 1;
    assert_ne!(base, client_server_hash(&n2, &spk), "the nonce");
    let mut k2 = spk.clone();
    k2[269] ^= 1;
    assert_ne!(base, client_server_hash(&nonce(), &k2), "the key");
    assert_ne!(
        base,
        client_server_hash(&nonce(), &spk[..269]),
        "the length"
    );
}

#[test]
fn verification_is_exact() {
    let spk = spk();
    let c = client_server_hash(&nonce(), &spk);
    let s = server_client_hash(&nonce(), &spk);
    assert!(verify_client_server_hash(&nonce(), &spk, &c));
    assert!(verify_server_client_hash(&nonce(), &spk, &s));
    // a hash of the other direction does not verify (the reflection the two strings prevent)
    assert!(!verify_client_server_hash(&nonce(), &spk, &s));
    assert!(!verify_server_client_hash(&nonce(), &spk, &c));
    // truncation, extension, one bit
    assert!(!verify_client_server_hash(&nonce(), &spk, &c[..31]));
    let mut longer = c.to_vec();
    longer.push(0);
    assert!(!verify_client_server_hash(&nonce(), &spk, &longer));
    let mut bad = c;
    bad[0] ^= 1;
    assert!(!verify_client_server_hash(&nonce(), &spk, &bad));
    assert!(!verify_client_server_hash(&nonce(), &spk, &[]));
}

#[test]
fn the_echo_of_versions_2_to_4() {
    let spk = spk();
    let echo = legacy_server_echo(&spk).unwrap();
    assert_eq!(echo.len(), spk.len());
    assert_eq!(echo[0], 0x31, "0x30 plus one");
    assert_eq!(echo[1..], spk[1..]);
    assert!(verify_legacy_server_echo(&spk, &echo));
    // the client's own message (the key itself) is not the echo: the replay the addition prevents
    assert!(!verify_legacy_server_echo(&spk, &spk));
    let mut bad = echo.clone();
    bad[100] ^= 1;
    assert!(!verify_legacy_server_echo(&spk, &bad));
    assert!(!verify_legacy_server_echo(&spk, &echo[..269]));
    // modulo 256
    assert_eq!(legacy_server_echo(&[0xff, 1, 2]).unwrap(), [0x00, 1, 2]);
    assert!(matches!(legacy_server_echo(&[]), Err(Error::Invalid(_))));
    assert!(!verify_legacy_server_echo(&[], &[]));
}
