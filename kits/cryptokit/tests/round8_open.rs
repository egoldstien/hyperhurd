//! Stubs for the round-8 obligations that are not built (`ROADMAP.md`, `docs/notes/kdf-round8.md`). Each is `#[ignore]`d
//! until its row is built; none is to be deleted.

// `ascon` was built in round 10 (`src/ascon.rs`, `tests/ascon.rs`): the SP 800-232 text is readable; the row moved to
// `src/ascon.rs::initialization_matches_table_12` and the missing AEAD vectors have their own stub in `tests/ascon.rs`.

/// RFC 6803, built in round 9 (`src/kerberos_camellia.rs`, feature `kerberos-camellia`): the full vectors are in
/// `tests/kerberos_camellia.rs`; this is the first string-to-key sample of section 10.
#[test]
fn kerberos_camellia() {
    #[cfg(feature = "kerberos-camellia")]
    {
        use cryptokit::kerberos_camellia::{CamelliaEnctype, string_to_key};
        let k = string_to_key(
            CamelliaEnctype::Camellia128CtsCmac,
            b"password",
            b"ATHENA.MIT.EDUraeburn",
            Some([0, 0, 0, 1]),
        )
        .unwrap();
        assert_eq!(
            k.as_bytes(),
            &[
                0x57, 0xD0, 0x29, 0x72, 0x98, 0xFF, 0xD9, 0xD3, 0x5D, 0xE5, 0xA4, 0x7F, 0xB4, 0xBD,
                0xE2, 0x4B
            ]
        );
    }
}

#[test]
#[ignore = "the RFC 3961 PRF of des3 and AES-SHA1 has no published vector read; not built"]
fn kerberos_simplified_prf() {
    unimplemented!("PRF of the des3-cbc-sha1-kd and aes-cts-hmac-sha1-96 types");
}
