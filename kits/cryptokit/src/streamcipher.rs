//! The stream cipher the legacy protocol modules ask the caller for.
//!
//! NTLM (MS-NLMP), RDP Standard Security (MS-RDPBCGR) and the RC4-HMAC Kerberos types (RFC 4757) are defined over RC4, which
//! RFC 7465 prohibits for TLS and RFC 8429 deprecates for Kerberos. Their key schedules, key derivations and MACs are here; the
//! stream goes through this trait. The `rc4` feature implements it with `rc4::Rc4`; a caller may implement it over an RC4 of
//! its own, keyed with the octets the module says. `tests/ntlm.rs`, `tests/rdpsec.rs` and `tests/kerberos.rs` keep their own
//! small RC4 as test scaffolding, independent of the crate's.

/// One keyed stream: the next octets of the keystream are combined by XOR into the data, in place.
pub trait StreamCipher {
    /// XORs the next `data.len ()` octets of the keystream into `data`.
    fn apply_keystream(&mut self, data: &mut [u8]);
}
