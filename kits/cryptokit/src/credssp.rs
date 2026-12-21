//! The public-key binding of CredSSP (MS-CSSP section 3.1.5, steps 3 to 5): the two SHA-256 hashes of protocol versions
//! 5 and 6, and the echo of the public key of versions 2 to 4.
//!
//! The functions return the values the protocol encrypts with the authentication protocol's confidentiality service
//! (`TSRequest.pubKeyAuth` is `Encrypt (hash)`): that encryption is NTLM sealing (`ntlm`) or Kerberos wrapping
//! (`kerberos`), the SPNEGO token handling and the DER of the `TSRequest` are the caller's, and so is the
//! extraction of `SubjectPublicKey`, the **contents** of the BIT STRING of the server certificate's
//! `SubjectPublicKeyInfo` (RFC 3280 section 4.1 per the text; for an RSA key the DER of `RSAPublicKey`).
//!
//! `SHA256 (ClientServerHashMagic, Nonce, SubjectPublicKey)` is the hash over the three byte strings in that order: the
//! magic string **including its null terminator** (the text says the hash MUST include it), the 32-octet nonce of the
//! `TSRequest`, the public key. (The prose of step 3 names the public key first; the defined process, which this module
//! follows, and the note on the terminator name the order above.)
//!
//! No policy knob and no FIPS gate: this is SHA-256 over public values, an approved hash. The comparison of a received
//! value with the expected one is constant time ([`crate::ct::eq`]) although neither value is secret.
//!
//! **Evidence.** MS-CSSP prints no hash value (its section 4 is an `authInfo` dump). The values in `tests/credssp.rs`
//! are oracle data: an independent Python implementation (hashlib) of the text of 3.1.5, over the 270-octet RSA public
//! key printed in MS-RDPELE 4.1 and the nonce `00 01 .. 1f`.

#![allow(
    clippy::doc_markdown,
    reason = "protocol and standard names (CredSSP, MS-CSSP, SPNEGO) are prose, not code"
)]

use crate::ct;
use crate::error::Error;
use crate::hash::Hash;
use crate::sha2::Sha256;
use alloc::vec::Vec;

/// `ClientServerHashMagic`: `"CredSSP Client-To-Server Binding Hash"` and the null terminator.
pub const CLIENT_SERVER_HASH_MAGIC: &[u8; 38] = b"CredSSP Client-To-Server Binding Hash\0";

/// `ServerClientHashMagic`: `"CredSSP Server-To-Client Binding Hash"` and the null terminator.
pub const SERVER_CLIENT_HASH_MAGIC: &[u8; 38] = b"CredSSP Server-To-Client Binding Hash\0";

/// The length of the `TSRequest` nonce in octets.
pub const NONCE_LEN: usize = 32;

fn binding_hash(magic: &[u8; 38], nonce: &[u8; NONCE_LEN], subject_public_key: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(magic);
    h.update(nonce);
    h.update(subject_public_key);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_bytes());
    out
}

/// `ClientServerHash = SHA256 (ClientServerHashMagic, Nonce, SubjectPublicKey)` (versions 5 and 6, step 3): what the
/// client encrypts into `pubKeyAuth`, and what the server recomputes (step 4) to verify.
#[must_use]
pub fn client_server_hash(nonce: &[u8; NONCE_LEN], subject_public_key: &[u8]) -> [u8; 32] {
    binding_hash(CLIENT_SERVER_HASH_MAGIC, nonce, subject_public_key)
}

/// `ServerClientHash = SHA256 (ServerClientHashMagic, Nonce, SubjectPublicKey)` (versions 5 and 6, step 4): what the
/// server encrypts into `pubKeyAuth`, and what the client recomputes (step 5) to verify the server.
#[must_use]
pub fn server_client_hash(nonce: &[u8; NONCE_LEN], subject_public_key: &[u8]) -> [u8; 32] {
    binding_hash(SERVER_CLIENT_HASH_MAGIC, nonce, subject_public_key)
}

/// Whether `received` (the decrypted `pubKeyAuth`) is the client-to-server hash of `nonce` and `subject_public_key`.
#[must_use]
pub fn verify_client_server_hash(
    nonce: &[u8; NONCE_LEN],
    subject_public_key: &[u8],
    received: &[u8],
) -> bool {
    ct::eq(&client_server_hash(nonce, subject_public_key), received)
}

/// Whether `received` (the decrypted `pubKeyAuth`) is the server-to-client hash of `nonce` and `subject_public_key`.
#[must_use]
pub fn verify_server_client_hash(
    nonce: &[u8; NONCE_LEN],
    subject_public_key: &[u8],
    received: &[u8],
) -> bool {
    ct::eq(&server_client_hash(nonce, subject_public_key), received)
}

/// The server's `pubKeyAuth` plaintext of versions 2, 3 and 4 (step 4): the `SubjectPublicKey` with 1 added to its first
/// octet (the ASN.1 identifier octet, `0x30` for an RSA key, so `0x31`), so that the client's message cannot be
/// replayed. The result is generally not valid DER, as the text says. The client's own `pubKeyAuth` of those versions
/// (step 3) is `subject_public_key` itself.
///
/// The addition is modulo 256 (the text does not say what happens to `0xFF`).
///
/// # Errors
///
/// [`Error::Invalid`] for an empty public key.
pub fn legacy_server_echo(subject_public_key: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = subject_public_key.to_vec();
    match out.first_mut() {
        Some(first) => *first = first.wrapping_add(1),
        None => return Err(Error::Invalid("empty SubjectPublicKey")),
    }
    Ok(out)
}

/// Whether `received` (the decrypted `pubKeyAuth` of a version 2, 3 or 4 server, step 5) is [`legacy_server_echo`] of
/// the public key the client saw in the TLS handshake (a binary comparison, constant time).
#[must_use]
pub fn verify_legacy_server_echo(subject_public_key: &[u8], received: &[u8]) -> bool {
    legacy_server_echo(subject_public_key).is_ok_and(|e| ct::eq(&e, received))
}
