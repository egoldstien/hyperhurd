//! CNSA 2.0 for TLS 1.3 and DTLS 1.3: the algorithms of `draft-becker-cnsa2-tls-profile-07` (an Internet-Draft of the
//! Independent Submission stream, **work in progress**, without IETF consensus), what the presets of this crate enforce
//! and what they cannot. `docs/notes/tls-cnsa2.md` is the reading record.
//!
//! # The presets
//!
//! | Role | Constructor | Where the connection starts |
//! |---|---|---|
//! | TLS client | [`crate::tls::Config::cnsa2`] | [`crate::tls::Client::new`] |
//! | TLS server (test peer) | [`crate::tls::ServerTls13::cnsa2`] | [`crate::tls::Server::new`] or [`crate::tls::ServerTls13::into_server`] |
//! | DTLS 1.3 client | [`crate::dtls13_client::Config::cnsa2`] | [`crate::dtls13_client::Client::new_cnsa2`] |
//! | DTLS 1.3 server (test peer) | [`crate::dtls13_server::Config::cnsa2`] | [`crate::dtls13_server::Server::new_cnsa2`] |
//!
//! None of these has a setter for the version, the cipher suite, the group or the signature scheme: the settings a
//! preset type exposes are the ones that cannot weaken it. A method of an engine that could (external PSKs in place of
//! certificates, early data, a `psk_ke` ticket policy, optional client authentication, an empty client Certificate) is
//! an error on a preset engine: either at once, or, where the method returns nothing, as a fatal failure of the
//! connection's next input.
//!
//! # What a preset enforces
//!
//! * TLS 1.3 (DTLS 1.3) only; [`CIPHER_SUITE`] as the only suite; [`GROUP`] (pure ML-KEM-1024, not a hybrid) as the
//!   only group and the client's first key share; [`SIGNATURE_SCHEME`] (ML-DSA-87) as the only scheme, in both the
//!   handshake signature of the peer and the one this side makes.
//! * No early data in either direction: none is offered or accepted, a server preset aborts a `ClientHello` that carries
//!   `early_data` and a client preset aborts a `NewSessionTicket` that carries it.
//! * An external PSK only **together with certificates** (`tls_cert_with_extern_psk`, RFC 9973), on the draft's
//!   section 9: `psk_dhe_ke` with ML-KEM-1024 alone, at least [`MIN_EXTERNAL_PSK_LEN`] octets, SHA-384 (the suite's
//!   hash). A client offers one through [`crate::tls::Cnsa2Builder::external_psks_with_certificate`] or
//!   [`crate::dtls13_client::Client::new_cnsa2_with_psks`], and then requires it; a server takes one through
//!   [`crate::tls13_server::Server::with_external_psks`] or [`crate::dtls13_server::Server::with_psks`] with
//!   [`crate::tls13_server_resume::ExternalPskConfig::certificate`] not `Off`.
//! * Resumption: with `psk_dhe_ke` and ML-KEM-1024 only, from a ticket that a preset connection of the same transport
//!   received (client) or sealed (server). A ticket from any other connection is not offered and does not open. Over
//!   DTLS the client asks for and offers tickets only with [`crate::dtls13_client::Client::new_cnsa2_with_psks`].
//!   Resumption and an external PSK are not combined in one offer (RFC 9973 section 5.1).
//! * A client certificate that is asked for must be answered with one signed with ML-DSA-87, else the client aborts; a
//!   server preset that asks requires one.
//!
//! # What a preset cannot enforce
//!
//! The engines parse no X.509 (decision D8), so all of this is the caller's [`crate::auth::Authenticator`]'s and the
//! caller's credentials':
//!
//! * that the peer's chain is trusted, names the peer, and is within its validity period;
//! * that **every certificate and CRL is signed with ML-DSA-87** and carries an ML-DSA-87 (or ML-KEM-1024) key, with
//!   the extensions of the CNSA 2.0 certificate profile (`draft-jenkins-cnsa2-pkix-profile`, work in progress). The
//!   sibling crate `certpath` has an `AlgorithmProfile::Cnsa2` for this, and `x509kit` a certificate lint;
//! * **revocation status** (the draft requires CRL distribution points or OCSP);
//! * that the handshake signature really verifies under the leaf key: the engine checks the scheme code point, and the
//!   Authenticator verifies (with [`crate::sigverify::verify`], which also requires an ML-DSA-87 sized key for
//!   `mldsa87`). An Authenticator that accepts without verifying voids authentication, preset or not;
//! * that the chain this side sends and the key behind its signer are CNSA conformant;
//! * the quality of the caller's [`crate::tls::Random`], and where an external PSK comes from: the draft wants 256
//!   bits of entropy from an approved generator (it cites NIST SP 800-90C), and only the length can be checked;
//! * anything about FIPS 140 validation, which this crate does not claim.

use crate::auth::{ClientAuthConfig, ClientAuthMode, SignatureScheme};
use crate::error::{Error, Result};

/// `TLS_AES_256_GCM_SHA384` (draft section 4: AES-256-GCM, HKDF over SHA-384).
pub const CIPHER_SUITE: u16 = 0x1302;

/// `MLKEM1024` (draft section 4: ML-KEM-1024 for key establishment).
pub const GROUP: u16 = 0x0202;

/// `mldsa87` (draft section 4: ML-DSA-87 for signatures; HashML-DSA is not permitted).
pub const SIGNATURE_SCHEME: SignatureScheme = SignatureScheme::MLDSA87;

/// The shortest external PSK a preset uses (draft section 9: at least 256 bits; where its entropy comes from is the
/// caller's to answer for).
pub const MIN_EXTERNAL_PSK_LEN: usize = 32;

/// The request for a client certificate a server preset can make: required, ML-DSA-87 only (draft sections 8.3 and
/// 8.4). The caller may add `certificate_authorities` and set `post_handshake_only`.
#[must_use]
pub fn client_auth_request() -> ClientAuthConfig {
    let mut c = ClientAuthConfig::required();
    c.signature_algorithms = alloc::vec![SIGNATURE_SCHEME];
    c
}

/// A preset server accepts no other request than one that requires a certificate and lists ML-DSA-87 alone.
pub(crate) fn check_client_auth(c: &ClientAuthConfig) -> Result<()> {
    if c.mode != ClientAuthMode::Required {
        return Err(Error::Invalid(
            "CNSA 2.0: a requested client certificate is required, not optional",
        ));
    }
    if c.signature_algorithms != [SIGNATURE_SCHEME] {
        return Err(Error::Invalid(
            "CNSA 2.0: the certificate request lists mldsa87 only",
        ));
    }
    Ok(())
}
