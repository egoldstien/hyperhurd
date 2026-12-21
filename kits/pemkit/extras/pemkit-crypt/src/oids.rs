//! The object identifiers this package reads, as DER contents octets. Each is checked against the arcs the RFC
//! prints by `tests/oids.rs`, which encodes the arcs with berkit and compares.
//!
//! Sources (RFC 8018 Appendix C, read through `rfc_read`, lines 1888-2131): `pkcs-5` is `{ pkcs 5 }` with
//! `pkcs` = `{ rsadsi 1 }` and `rsadsi` = `1.2.840.113549`; `id-PBKDF2` is `{ pkcs-5 12 }`, `id-PBES2` is
//! `{ pkcs-5 13 }`; `digestAlgorithm` is `{ rsadsi 2 }` and `id-hmacWithSHA1` to `id-hmacWithSHA512-256` are
//! `{ digestAlgorithm 7 }` to `{ digestAlgorithm 13 }`; `encryptionAlgorithm` is `{ rsadsi 3 }`, `rc2CBC` is
//! `{ encryptionAlgorithm 2 }`, `des-EDE3-CBC` is `{ encryptionAlgorithm 7 }`, `rc5-CBC-PAD` is
//! `{ encryptionAlgorithm 9 }`; `desCBC` is `{ oiw secsig(3) algorithms(2) 7 }` with `oiw` = `1.3.14`; `aes` is
//! `{ nistAlgorithms 1 }` with `nistAlgorithms` = `2.16.840.1.101.3.4`, and `aes128-CBC-PAD`, `aes192-CBC-PAD`,
//! `aes256-CBC-PAD` are `{ aes 2 }`, `{ aes 22 }`, `{ aes 42 }`. The PBES1 arcs `{ pkcs-5 1 3 4 6 10 11 }` are in
//! the same module.

/// `id-PBES2`, 1.2.840.113549.1.5.13.
pub const ID_PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
/// `id-PBKDF2`, 1.2.840.113549.1.5.12.
pub const ID_PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
/// The `pkcs-5` arc (1.2.840.113549.1.5) as a prefix of the PBES1 identifiers `pkcs-5 1`, `3`, `4`, `6`, `10`, `11`.
pub const PKCS5_PREFIX: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05];
/// The last arc of each PBES1 identifier (RFC 8018 Appendix C¶19).
pub const PBES1_ARCS: [u8; 6] = [1, 3, 4, 6, 10, 11];

/// `id-hmacWithSHA1`, 1.2.840.113549.2.7.
pub const HMAC_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x07];
/// `id-hmacWithSHA224`, 1.2.840.113549.2.8.
pub const HMAC_SHA224: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x08];
/// `id-hmacWithSHA256`, 1.2.840.113549.2.9.
pub const HMAC_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
/// `id-hmacWithSHA384`, 1.2.840.113549.2.10.
pub const HMAC_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0a];
/// `id-hmacWithSHA512`, 1.2.840.113549.2.11.
pub const HMAC_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0b];

/// `aes128-CBC-PAD`, 2.16.840.1.101.3.4.1.2.
pub const AES128_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02];
/// `aes192-CBC-PAD`, 2.16.840.1.101.3.4.1.22.
pub const AES192_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x16];
/// `aes256-CBC-PAD`, 2.16.840.1.101.3.4.1.42.
pub const AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];

/// `des-EDE3-CBC`, 1.2.840.113549.3.7 (legacy, refused).
pub const DES_EDE3_CBC: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x07];
/// `rc2CBC`, 1.2.840.113549.3.2 (legacy, refused).
pub const RC2_CBC: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x02];
/// `rc5-CBC-PAD`, 1.2.840.113549.3.9 (legacy, refused).
pub const RC5_CBC_PAD: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x09];
/// `desCBC`, 1.3.14.3.2.7 (legacy, refused).
pub const DES_CBC: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x07];
