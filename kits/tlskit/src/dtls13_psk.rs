//! Pre-shared keys, resumption and early data for the DTLS 1.3 engines (RFC 9147 sections 5.6, 5.9 and 6.1; the
//! rest of the mechanism is RFC 9846 sections 4.3.9 to 4.3.11, 4.7.1, 7.1 and 8, which RFC 9147 section 5 leaves
//! unchanged).
//!
//! What differs from TLS 1.3, and so cannot be borrowed from the TLS 1.3 resumption code or [`crate::resume`] (whose
//! derivations use the `tls13 ` label prefix): every `HKDF-Expand-Label` here uses the prefix `dtls13` (RFC 9147
//! section 5.9), which covers the resumption PSK, the binder key's `finished` key and the early traffic secret.
//! A ticket sealed by [`crate::dtls13_server::Server`] is sealed under its own context
//! (`Resumption13::issue_in`), so it is not a TLS 1.3 ticket under the same key.
//!
//! What is shared: the caller-facing types of [`crate::resume`] ([`Ticket13`], [`ExternalPsk`], `PskStore`), the
//! extension codecs ([`OfferedPsks`], [`decode_offered_psks`]), the server's ticket sealing, anti-replay stores and
//! 0-RTT policy of [`crate::tls13_server_resume`].
//!
//! EndOfEarlyData is omitted from the wire and from the transcript (RFC 9147 section 5.6 paragraph 1): epoch 1 records
//! end the early data, and the client's Finished covers `ClientHello..server Finished` only.
#![allow(clippy::doc_markdown)]

use alloc::vec::Vec;

use crate::ct;
use crate::dtls13_handshake::{derive, expand};
use crate::error::{Alert, Error, Result};
use crate::resume::{
    EarlyDataParams, ExternalPsk, KdfHash, OfferedPsks, PskIdentity, PskKind, Ticket13,
    check_selected_identity, decode_offered_psks,
};
use crate::tls13::CipherSuite;
use crate::tls13_keys::{HashAlg, Secret};
use crate::tls13_msg::{Extension, ext, find};
use crate::tls13_resume::alg_of;
use crate::tls13_server_resume::{
    Accepted, CertificatePsk, EarlyDataPolicy, EarlyOffer, ExternalPskConfig, ReplayDefence,
    ReplayQuery, Resumption13, parse_modes,
};

// ---------------------------------------------------------------------------------------------------------------
// Derivations with the `dtls13` prefix.

/// The KDF hash of a suite hash.
pub(crate) const fn kdf(alg: HashAlg) -> KdfHash {
    match alg {
        HashAlg::Sha256 => KdfHash::Sha256,
        HashAlg::Sha384 => KdfHash::Sha384,
    }
}

/// The Early Secret of a PSK: `HKDF-Extract(0, PSK)` (RFC 9846 section 7.1).
fn early_secret(alg: HashAlg, psk: &[u8]) -> Secret {
    let zeros = Secret::zeros(alg.len());
    alg.extract(zeros.as_bytes(), psk)
}

/// The PSK of a ticket: `HKDF-Expand-Label(resumption_secret, "resumption", ticket_nonce, Hash.length)` with the
/// prefix `dtls13` (RFC 9846 section 4.7.1 with RFC 9147 section 5.9).
pub(crate) fn resumption_psk(
    alg: HashAlg,
    resumption_secret: &[u8],
    nonce: &[u8],
) -> Result<Secret> {
    if resumption_secret.len() != alg.len() {
        return Err(Error::Invalid(
            "resumption secret is not Hash.length octets",
        ));
    }
    expand(alg, resumption_secret, b"resumption", nonce, alg.len())
}

/// The binder of a PSK of `kind` over `Transcript-Hash(prefix || truncated_client_hello)` (RFC 9846 section 4.3.11.2),
/// with the prefix `dtls13` on the binder key's `finished` key.
pub(crate) fn binder(
    alg: HashAlg,
    kind: PskKind,
    psk: &[u8],
    prefix: &[u8],
    truncated: &[u8],
) -> Result<Vec<u8>> {
    if psk.is_empty() || (kind == PskKind::Resumption && psk.len() != alg.len()) {
        return Err(Error::Invalid("PSK length"));
    }
    let early = early_secret(alg, psk);
    let key = derive(alg, early.as_bytes(), kind.binder_label(), &alg.digest(b""))?;
    let finished = expand(alg, key.as_bytes(), b"finished", b"", alg.len())?;
    let mut all = Vec::with_capacity(prefix.len() + truncated.len());
    all.extend_from_slice(prefix);
    all.extend_from_slice(truncated);
    Ok(alg.hmac(finished.as_bytes(), &alg.digest(&all)))
}

/// `client_early_traffic_secret` of the first PSK over the whole first ClientHello message (RFC 9846 section 7.1).
pub(crate) fn early_traffic_secret(
    alg: HashAlg,
    psk: &[u8],
    client_hello: &[u8],
) -> Result<Secret> {
    let early = early_secret(alg, psk);
    derive(
        alg,
        early.as_bytes(),
        b"c e traffic",
        &alg.digest(client_hello),
    )
}

// ---------------------------------------------------------------------------------------------------------------
// The client.

/// The PSKs a DTLS 1.3 client offers (nothing unless this is given). Pass it to
/// [`crate::dtls13_client::Client::new_with_psks`].
// Each flag is one independent choice about the offer.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Default)]
pub struct PskOffer {
    /// The ticket to offer, taken out of a [`crate::resume::SessionStore`] (one use, as in TLS 1.3). It must come from
    /// a DTLS 1.3 handshake: [`crate::dtls13_client::Client::take_tickets`] is where those come from, and a ticket
    /// of a TLS 1.3 connection does not resume here (its PSK was derived under another label prefix, so the binder
    /// fails). Its server name must equal [`crate::dtls13_client::Config::server_name`].
    pub ticket: Option<Ticket13>,
    /// Externally provisioned PSKs, offered after the ticket.
    pub external: Vec<ExternalPsk>,
    /// Offer `early_data` (0-RTT) when the first PSK allows it. It is **off by default**: data sent with it can be
    /// replayed (RFC 9846 section 8 and appendix F.5). The data goes with
    /// [`crate::dtls13_client::Client::send_early_data`].
    pub early_data: bool,
    /// Also list `psk_ke` (no key exchange: no forward secrecy). Off by default: only `psk_dhe_ke` is listed.
    pub allow_psk_ke: bool,
    /// List `psk_key_exchange_modes` even when nothing is offered, so that the server may send tickets to keep for
    /// later (RFC 9846 section 4.2.9: a server sends none to a client that listed no mode). Off by default, which
    /// leaves the ClientHello of a client that does not resume as it was. Implied by offering any PSK.
    pub request_tickets: bool,
    /// Use the external PSKs **together with certificates** (`tls_cert_with_extern_psk`, RFC 9973): the server still
    /// authenticates with its certificate, and the PSK goes into the key schedule beside the (EC)DHE secret. It is
    /// required, not offered: a ServerHello that does not take it up ends the handshake with `handshake_failure`. It
    /// excludes a ticket, `request_tickets`, `early_data`, `allow_psk_ke` and the DTLS 1.2 offer of a dual-stack
    /// client, and each PSK is at least 16 octets (section 7; entropy is the caller's).
    pub with_certificate: bool,
}

enum Offer {
    Ticket(Ticket13),
    External(ExternalPsk),
}

impl Offer {
    const fn kind(&self) -> PskKind {
        match self {
            Self::Ticket(_) => PskKind::Resumption,
            Self::External(_) => PskKind::External,
        }
    }

    fn identity(&self) -> &[u8] {
        match self {
            Self::Ticket(t) => t.identity(),
            Self::External(e) => e.identity(),
        }
    }

    fn psk(&self) -> &[u8] {
        match self {
            Self::Ticket(t) => t.psk(),
            Self::External(e) => e.secret(),
        }
    }

    const fn hash(&self) -> KdfHash {
        match self {
            Self::Ticket(t) => t.hash(),
            Self::External(e) => e.hash(),
        }
    }

    const fn early(&self) -> Option<&EarlyDataParams> {
        match self {
            Self::Ticket(t) => t.early_data(),
            Self::External(e) => e.early_data(),
        }
    }

    fn obfuscated_age(&self, now_ms: u64) -> Result<u32> {
        match self {
            Self::Ticket(t) => t.obfuscated_age(now_ms),
            Self::External(_) => Ok(0),
        }
    }
}

/// The PSK the server selected.
pub(crate) struct Used {
    pub(crate) psk: Secret,
    /// The kind of PSK (a ticket or an external key).
    pub(crate) kind: PskKind,
    /// The position of the PSK in the identities the ClientHello offered (0 for the first).
    pub(crate) index: usize,
}

/// The resumption state of one DTLS 1.3 client association.
pub(crate) struct ClientPsk {
    offers: Vec<Offer>,
    /// Indices into `offers` of the identities of the latest ClientHello, in wire order.
    sent: Vec<usize>,
    /// `message_hash(ClientHello1) || HelloRetryRequest`: the binder transcript prefix of ClientHello2.
    prefix: Vec<u8>,
    early_wanted: bool,
    allow_ke: bool,
    /// [`PskOffer::with_certificate`].
    with_certificate: bool,
    now_ms: u64,
}

impl ClientPsk {
    /// Validates the offer against the configuration. `None` when nothing is to be offered.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when the ticket is for another server name or an external PSK has no offered suite with its
    /// hash, or the early-data parameters name a suite that is not offered or has another hash.
    pub(crate) fn new(
        offer: PskOffer,
        suites: &[CipherSuite],
        server_name: Option<&str>,
        now_ms: u64,
    ) -> Result<Option<Self>> {
        if offer.with_certificate {
            if offer.external.is_empty() {
                return Err(Error::Invalid(
                    "a certificate with an external PSK needs an external PSK",
                ));
            }
            if offer.ticket.is_some() || offer.request_tickets {
                return Err(Error::Invalid(
                    "a ticket is never used beside tls_cert_with_extern_psk (RFC 9973 section 5.1)",
                ));
            }
            if offer.early_data || offer.allow_psk_ke {
                return Err(Error::Invalid(
                    "a certificate with an external PSK excludes early data and psk_ke",
                ));
            }
            if offer
                .external
                .iter()
                .any(|e| e.secret().len() < crate::resume::MIN_CERTIFICATE_PSK_LEN)
            {
                return Err(Error::Invalid(
                    "an external PSK used with certificates is at least 16 octets (RFC 9973 section 7)",
                ));
            }
        }
        let hash_offered = |h: KdfHash| suites.iter().filter_map(|s| s.hash()).any(|a| kdf(a) == h);
        let mut offers = Vec::new();
        if let Some(t) = offer.ticket {
            let name = server_name.ok_or(Error::Invalid("resumption needs a server name"))?;
            if !t.server_name().eq_ignore_ascii_case(name) {
                return Err(Error::Invalid("ticket is for another server name"));
            }
            if hash_offered(t.hash()) {
                offers.push(Offer::Ticket(t));
            }
        }
        for e in offer.external {
            if !hash_offered(e.hash()) {
                return Err(Error::Invalid(
                    "no offered cipher suite has the hash of the external PSK",
                ));
            }
            offers.push(Offer::External(e));
        }
        if offers.is_empty() {
            if !offer.request_tickets {
                return Ok(None);
            }
            return Ok(Some(Self {
                offers,
                sent: Vec::new(),
                prefix: Vec::new(),
                early_wanted: false,
                allow_ke: offer.allow_psk_ke,
                with_certificate: false,
                now_ms,
            }));
        }
        if offer.early_data {
            if let Some(p) = offers.first().and_then(Offer::early) {
                let ok = suites.contains(&CipherSuite(p.suite))
                    && CipherSuite(p.suite)
                        .hash()
                        .is_some_and(|a| kdf(a) == offers[0].hash());
                if !ok {
                    return Err(Error::Invalid(
                        "the early data suite is not offered or has another hash than the PSK",
                    ));
                }
            }
        }
        Ok(Some(Self {
            offers,
            sent: Vec::new(),
            prefix: Vec::new(),
            early_wanted: offer.early_data,
            allow_ke: offer.allow_psk_ke,
            with_certificate: offer.with_certificate,
            now_ms,
        }))
    }

    /// Whether the external PSKs are offered beside certificate authentication.
    pub(crate) const fn with_certificate(&self) -> bool {
        self.with_certificate
    }

    /// The caller's clock: a ticket's age is measured against it when a ClientHello is built (the second
    /// ClientHello after a HelloRetryRequest carries a fresh age, RFC 9846 section 4.3.11.1).
    pub(crate) fn set_time(&mut self, now_ms: u64) {
        self.now_ms = now_ms;
    }

    /// The `extension_data` of `psk_key_exchange_modes`.
    pub(crate) fn modes(&self) -> Vec<u8> {
        if self.allow_ke {
            alloc::vec![2, 0, 1]
        } else {
            alloc::vec![1, 1]
        }
    }

    /// Early data parameters when the caller asked and the first PSK allows it.
    pub(crate) fn early_candidate(&self) -> Option<&EarlyDataParams> {
        if !self.early_wanted {
            return None;
        }
        self.offers.first().and_then(Offer::early)
    }

    /// True when the first PSK is among those of the ClientHello being built.
    pub(crate) fn first_is_offered(&self) -> bool {
        self.sent.first() == Some(&0)
    }

    /// The binder prefix after a HelloRetryRequest (RFC 9846 section 4.3.11.2).
    pub(crate) fn set_retry_prefix(&mut self, h1: &[u8], hrr: &[u8]) -> Result<()> {
        let len = u8::try_from(h1.len()).map_err(|_| Error::TooLong("hash"))?;
        let mut p = Vec::with_capacity(4 + h1.len() + hrr.len());
        p.extend_from_slice(&[crate::tls13_msg::ht::MESSAGE_HASH, 0, 0, len]);
        p.extend_from_slice(h1);
        p.extend_from_slice(hrr);
        self.prefix = p;
        Ok(())
    }

    /// The `pre_shared_key` extension data for the ClientHello being built, binders zeroed, or `None` when no PSK is
    /// left to offer (spent, expired, or of another hash than the one a HelloRetryRequest chose).
    pub(crate) fn offered(&mut self, retry_hash: Option<HashAlg>) -> Result<Option<OfferedPsks>> {
        let mut sent = Vec::new();
        let mut ids = Vec::new();
        let mut lens = Vec::new();
        for (i, o) in self.offers.iter().enumerate() {
            if retry_hash.is_some_and(|h| kdf(h) != o.hash()) {
                continue;
            }
            let Ok(age) = o.obfuscated_age(self.now_ms) else {
                continue;
            };
            ids.push(PskIdentity {
                identity: o.identity(),
                obfuscated_age: age,
            });
            lens.push(alg_of(o.hash()).len());
            sent.push(i);
        }
        self.sent = sent;
        if ids.is_empty() {
            return Ok(None);
        }
        Ok(Some(OfferedPsks::encode(&ids, &lens)?))
    }

    /// Writes the binders into the tail of `msg`, the whole ClientHello message whose last extension is `offer`.
    pub(crate) fn finish_binders(&self, msg: &mut [u8], mut offer: OfferedPsks) -> Result<()> {
        let cut = msg
            .len()
            .checked_sub(offer.binders_wire_len())
            .ok_or(Error::Invalid("binders longer than the message"))?;
        let truncated = &msg[..cut];
        let mut binders = Vec::with_capacity(self.sent.len());
        for &i in &self.sent {
            let o = self.offers.get(i).ok_or(Error::Invalid("no PSK"))?;
            binders.push(binder(
                alg_of(o.hash()),
                o.kind(),
                o.psk(),
                &self.prefix,
                truncated,
            )?);
        }
        let refs: Vec<&[u8]> = binders.iter().map(Vec::as_slice).collect();
        offer.set_binders(&refs)?;
        let tail = &offer.as_bytes()[offer.binders_offset()..];
        msg[cut..].copy_from_slice(tail);
        Ok(())
    }

    /// The early traffic secret of the first PSK over the first ClientHello (binders included), and its hash.
    pub(crate) fn early_secret_of(&self, client_hello: &[u8]) -> Result<(Secret, HashAlg)> {
        let o = self.offers.first().ok_or(Error::Invalid("no PSK"))?;
        let alg = alg_of(o.hash());
        Ok((early_traffic_secret(alg, o.psk(), client_hello)?, alg))
    }

    /// Reads the ServerHello's `pre_shared_key` (`selected`) once the suite hash is known. Every PSK is spent here.
    ///
    /// # Errors
    ///
    /// `illegal_parameter` for a selection when none was offered, out of range, with another hash, or against the
    /// modes offered (a `key_share` with `psk_ke` alone is fine; none without `psk_ke` is not).
    pub(crate) fn on_server_hello(
        &mut self,
        selected: Option<u16>,
        suite_alg: HashAlg,
        key_share_present: bool,
    ) -> Result<Option<Used>> {
        let sent = core::mem::take(&mut self.sent);
        let offers = core::mem::take(&mut self.offers);
        let Some(sel) = selected else {
            return Ok(None);
        };
        if sent.is_empty() {
            return Err(Error::Alert(Alert::IllegalParameter));
        }
        let hashes: Vec<KdfHash> = sent
            .iter()
            .map(|&i| offers.get(i).map(Offer::hash))
            .collect::<Option<_>>()
            .ok_or(Error::Alert(Alert::IllegalParameter))?;
        let idx = check_selected_identity(
            sel,
            &hashes,
            kdf(suite_alg),
            !self.allow_ke,
            key_share_present,
        )?;
        let chosen = offers
            .into_iter()
            .nth(sent[idx])
            .ok_or(Error::Alert(Alert::IllegalParameter))?;
        Ok(Some(Used {
            psk: Secret::from_slice(chosen.psk()),
            kind: chosen.kind(),
            index: idx,
        }))
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The server.

/// What a DTLS 1.3 server decides about PSKs, resumption and early data (nothing unless this is given). Pass it to
/// [`crate::dtls13_server::Server::with_psks`].
///
/// Early data is **off** unless [`ServerPsk::early_data`] is set, and then only for a ClientHello that passes every
/// check of RFC 9846 sections 4.3.10 and 8 (the replay defence is asked last, since asking records the ClientHello).
/// It is never accepted after a HelloRetryRequest (RFC 9846 section 4.2.10 and 4.3.10 allow none), so a server that
/// always runs the cookie exchange never accepts it: [`ServerPsk::skip_cookie_for_psk`] is the choice RFC 9147
/// section 5.1 paragraph 14 gives (with the three-times amplification limit still applied).
#[derive(Default)]
pub struct ServerPsk {
    /// Resumption: the ticket key, lifetime and the per-connection settings of [`Resumption13`].
    pub resumption: Option<Resumption13>,
    /// Externally provisioned PSKs found by identity.
    pub external: Option<ExternalPskConfig>,
    /// 0-RTT policy and replay defence.
    pub early_data: Option<EarlyDataPolicy>,
    /// Do not run the cookie exchange for a ClientHello whose PSK binder verifies (RFC 9147 section 5.1 paragraph 14:
    /// "the server MAY choose not to do a cookie exchange when a session is resumed"). The server then sends at most
    /// three times what the client sent until its Finished verifies. Default false.
    pub skip_cookie_for_psk: bool,
}

impl core::fmt::Debug for ServerPsk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServerPsk")
            .field("resumption", &self.resumption.is_some())
            .field("external", &self.external.is_some())
            .field("early_data", &self.early_data.is_some())
            .field("skip_cookie_for_psk", &self.skip_cookie_for_psk)
            .finish()
    }
}

struct Candidate {
    psk: crate::resume::Secret,
    kind: PskKind,
    early: Option<EarlyOffer>,
    age: Option<(u64, u64)>,
    ke: bool,
    dhe: bool,
}

/// What `ServerPsk::accept` reads.
pub(crate) struct AcceptInput<'a> {
    /// The whole ClientHello message in TLS form.
    pub(crate) raw: &'a [u8],
    pub(crate) extensions: &'a [Extension<'a>],
    pub(crate) alg: HashAlg,
    /// The binder prefix (empty before a HelloRetryRequest).
    pub(crate) prefix: &'a [u8],
    /// A `psk_dhe_ke` exchange is possible with this ClientHello (a usable `key_share`).
    pub(crate) dhe_ok: bool,
    /// Spend the ticket now (false: only look, for the decision to skip the cookie exchange).
    pub(crate) commit: bool,
    /// The ClientHello carries `tls_cert_with_extern_psk`, its companion rules checked.
    pub(crate) offered_certificate: bool,
    /// The shortest external PSK taken beside a certificate.
    pub(crate) min_certificate_psk: usize,
}

impl ServerPsk {
    /// True when no PSK mechanism is configured.
    pub(crate) fn is_off(&self) -> bool {
        self.resumption.is_none() && self.external.is_none()
    }

    /// The caller's clock, for the ticket age checks.
    pub(crate) fn set_time(&mut self, now_ms: u64) {
        if let Some(r) = self.resumption.as_mut() {
            r.now_ms = now_ms;
        }
    }

    /// How the external PSKs are used with certificates.
    pub(crate) fn certificate_psk(&self) -> CertificatePsk {
        self.external
            .as_ref()
            .map_or(CertificatePsk::Off, |x| x.certificate)
    }

    fn candidate(
        &mut self,
        identity: &[u8],
        obfuscated: u32,
        hash: KdfHash,
        offered: bool,
        min: usize,
    ) -> Option<Candidate> {
        if let Some(r) = &self.resumption {
            if let Some(o) = r.open_in(true, identity, obfuscated, hash) {
                return Some(Candidate {
                    psk: o.psk,
                    kind: PskKind::Resumption,
                    early: o.early,
                    age: Some((o.age_ms, o.skew_ms)),
                    ke: r.allow_psk_ke,
                    dhe: true,
                });
            }
        }
        let x = self.external.as_mut()?;
        let beside_certificate = x.certificate != CertificatePsk::Off;
        // PSKs for use beside certificates are never used without one (fail closed).
        if beside_certificate && !offered {
            return None;
        }
        let p = x.store.lookup(identity)?;
        if beside_certificate && p.secret().len() < min {
            return None;
        }
        if p.hash() != hash {
            return None;
        }
        Some(Candidate {
            psk: crate::resume::Secret::new(p.secret().to_vec()),
            kind: PskKind::External,
            early: p.early_data().map(|e| EarlyOffer {
                suite: e.suite,
                alpn: e.alpn.clone(),
                max: e.max_early_data_size,
            }),
            age: None,
            ke: x.psk_ke && !beside_certificate,
            dhe: x.psk_dhe_ke || beside_certificate,
        })
    }

    /// Looks at the `pre_shared_key` of a ClientHello and returns the PSK to use, or `None` for a handshake with a
    /// certificate. The first identity that is known, has the hash of the negotiated suite and a mode both sides allow
    /// is selected and only its binder is validated (RFC 9846 section 4.3.11); a binder that does not match aborts
    /// with `decrypt_error`.
    ///
    /// # Errors
    ///
    /// `illegal_parameter` when `pre_shared_key` is not the last extension, `missing_extension` without
    /// `psk_key_exchange_modes`, `decode_error` for malformed bodies, `decrypt_error` for a wrong binder.
    pub(crate) fn accept(&mut self, i: &AcceptInput<'_>) -> Result<Option<Accepted>> {
        if self.certificate_psk() == CertificatePsk::Required && !i.offered_certificate {
            return Err(Error::Alert(Alert::HandshakeFailure));
        }
        let with_certificate =
            i.offered_certificate && self.certificate_psk() != CertificatePsk::Off;
        if self.is_off() {
            return Ok(None);
        }
        let Some(offer) = find(i.extensions, ext::PRE_SHARED_KEY) else {
            return Ok(None);
        };
        if i.extensions.last().map(|e| e.typ) != Some(ext::PRE_SHARED_KEY) {
            return Err(Error::Alert(Alert::IllegalParameter));
        }
        let Some(modes) = find(i.extensions, ext::PSK_KEY_EXCHANGE_MODES) else {
            return Err(Error::Alert(Alert::MissingExtension));
        };
        let (client_ke, client_dhe) = parse_modes(modes)?;
        if !client_ke && !client_dhe {
            return Ok(None);
        }
        let hash = kdf(i.alg);
        let offered = decode_offered_psks(offer).map_err(|_| Error::Alert(Alert::DecodeError))?;
        let cut = i
            .raw
            .len()
            .checked_sub(offer.len() - offered.binders_offset)
            .ok_or(Error::Alert(Alert::DecodeError))?;
        // RFC 9973 section 5.1: every PSK beside the extension is external; a ticket of ours among them aborts.
        if i.offered_certificate
            && self.resumption.as_ref().is_some_and(|r| {
                offered
                    .identities
                    .iter()
                    .any(|(id, _)| r.is_own_ticket(true, id))
            })
        {
            return Err(Error::Alert(Alert::IllegalParameter));
        }
        for (n, (identity, obfuscated)) in offered.identities.iter().enumerate() {
            let Some(c) = self.candidate(
                identity,
                *obfuscated,
                hash,
                i.offered_certificate,
                i.min_certificate_psk,
            ) else {
                continue;
            };
            let dhe = i.dhe_ok && client_dhe && c.dhe;
            let ke = !dhe && client_ke && c.ke;
            if !dhe && !ke {
                continue;
            }
            let given = &offered.binders[n];
            let expected = binder(i.alg, c.kind, c.psk.as_bytes(), i.prefix, &i.raw[..cut])?;
            if !ct::eq(&expected, given) {
                // RFC 9973 section 5.1 asks for `illegal_parameter` where RFC 9846 leaves `decrypt_error`.
                return Err(Error::Alert(if with_certificate {
                    Alert::IllegalParameter
                } else {
                    Alert::DecryptError
                }));
            }
            if i.commit
                && c.kind == PskKind::Resumption
                && !self.resumption.as_ref().is_some_and(|r| r.spend(identity))
            {
                continue;
            }
            let index = u16::try_from(n).map_err(|_| Error::Alert(Alert::IllegalParameter))?;
            return Ok(Some(Accepted {
                with_certificate: with_certificate && c.kind == PskKind::External,
                index,
                psk: c.psk,
                kind: c.kind,
                ke,
                binder: given.clone(),
                identity: identity.clone(),
                early: c.early,
                age: c.age,
            }));
        }
        Ok(None)
    }

    /// Whether early data is accepted with the selected PSK (RFC 9846 sections 4.3.10 and 8). Any failed test rejects
    /// the early data only; the replay defence is asked last because asking records the ClientHello. Returns the
    /// number of early data octets allowed.
    pub(crate) fn early_decision(
        &mut self,
        offered_early: bool,
        after_retry: bool,
        acc: &Accepted,
        suite: CipherSuite,
        alpn: Option<&[u8]>,
        now_ms: u64,
    ) -> Option<u32> {
        if !offered_early || after_retry {
            return None;
        }
        let single_use = self
            .resumption
            .as_ref()
            .is_some_and(Resumption13::single_use);
        let policy = self.early_data.as_mut()?;
        if acc.index != 0 {
            return None;
        }
        let e = acc.early.as_ref()?;
        if e.suite != suite.0 || e.alpn.as_deref() != alpn {
            return None;
        }
        let limit = e.max.min(policy.max_early_data_size);
        if limit == 0 {
            return None;
        }
        if let Some((_, skew)) = acc.age {
            if skew > policy.freshness_window_ms {
                return None;
            }
        }
        let fresh = match &mut policy.replay {
            ReplayDefence::SingleUseTickets => acc.kind == PskKind::Resumption && single_use,
            ReplayDefence::ClientHelloRecording(store) => store.record(&ReplayQuery {
                binder: &acc.binder,
                identity: &acc.identity,
                now_ms,
                ticket_age_ms: acc.age.map(|(a, _)| a),
                freshness_window_ms: policy.freshness_window_ms,
            }),
        };
        fresh.then_some(limit)
    }

    /// The `NewSessionTicket` bodies to send after the client's Finished, or none when no resumption is configured or
    /// the client listed no mode this server can resume with.
    pub(crate) fn tickets(
        &mut self,
        resumption_secret: &[u8],
        alg: HashAlg,
        suite: CipherSuite,
        alpn: Option<&[u8]>,
        client_modes: Option<(bool, bool)>,
    ) -> Result<Vec<Vec<u8>>> {
        let wants = match (client_modes, self.resumption.as_ref()) {
            (Some((ke, dhe)), Some(r)) => dhe || (ke && r.allow_psk_ke),
            _ => false,
        };
        // A server that requires the external PSK beside the certificate could not take a ticket back.
        if !wants || self.certificate_psk() == CertificatePsk::Required {
            return Ok(Vec::new());
        }
        let early_max = self.early_data.as_ref().and_then(|p| {
            let works = match &p.replay {
                ReplayDefence::SingleUseTickets => self
                    .resumption
                    .as_ref()
                    .is_some_and(Resumption13::single_use),
                ReplayDefence::ClientHelloRecording(_) => true,
            };
            works.then_some(p.max_early_data_size)
        });
        let Some(r) = self.resumption.as_mut() else {
            return Ok(Vec::new());
        };
        let framed = r.issue_in(true, resumption_secret, alg, suite, alpn, early_max)?;
        // `issue_in` returns whole handshake messages; the DTLS flight layer adds its own header.
        Ok(framed.into_iter().map(|m| m[4..].to_vec()).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resume::Secret as PskSecret;
    use crate::tls13_server_resume::{AntiReplay, EarlyDataPolicy, EarlyOffer};
    use alloc::boxed::Box;

    struct Fresh;

    impl AntiReplay for Fresh {
        fn record(&mut self, _: &ReplayQuery<'_>) -> bool {
            true
        }
    }

    fn accepted(index: u16, age: Option<(u64, u64)>, early: Option<EarlyOffer>) -> Accepted {
        Accepted {
            with_certificate: false,
            index,
            psk: PskSecret::new(alloc::vec![1; 32]),
            kind: PskKind::Resumption,
            ke: false,
            binder: alloc::vec![9; 32],
            identity: alloc::vec![8; 4],
            early,
            age,
        }
    }

    #[allow(clippy::unnecessary_wraps)] // the field is an Option
    fn offer(alpn: Option<&[u8]>) -> Option<EarlyOffer> {
        Some(EarlyOffer {
            suite: 0x1301,
            alpn: alpn.map(<[u8]>::to_vec),
            max: 100,
        })
    }

    fn server() -> ServerPsk {
        ServerPsk {
            early_data: Some(EarlyDataPolicy::new(
                50,
                ReplayDefence::ClientHelloRecording(Box::new(Fresh)),
            )),
            ..ServerPsk::default()
        }
    }

    const AES: CipherSuite = CipherSuite::AES_128_GCM_SHA256;

    /// RFC 9846 sections 4.2.10, 4.3.10 and 8.3 (read through `primarysource`): every condition of the 0-RTT decision,
    /// one at a time. The engine tests cover the paths the client can reach; the ones a hostile or buggy client can reach
    /// (early data after a retry, a PSK that is not the first, another suite or ALPN protocol, a stale ticket age) are
    /// decided here.
    #[test]
    fn early_data_is_accepted_only_when_every_condition_holds() {
        let ok = |s: &mut ServerPsk, a: &Accepted, offered: bool, retry: bool, suite, alpn| {
            s.early_decision(offered, retry, a, suite, alpn, 0)
        };
        let fine = accepted(0, Some((1000, 10)), offer(Some(b"h3")));
        assert_eq!(
            ok(&mut server(), &fine, true, false, AES, Some(b"h3")),
            Some(50),
            "the smaller of the ticket's and the policy's size"
        );
        // Not offered, or a second ClientHello after a HelloRetryRequest.
        assert_eq!(
            ok(&mut server(), &fine, false, false, AES, Some(b"h3")),
            None
        );
        assert_eq!(ok(&mut server(), &fine, true, true, AES, Some(b"h3")), None);
        // Not the first PSK.
        let second = accepted(1, Some((1000, 10)), offer(Some(b"h3")));
        assert_eq!(
            ok(&mut server(), &second, true, false, AES, Some(b"h3")),
            None
        );
        // No early data parameters with the PSK, another suite, another ALPN protocol (or none).
        let none = accepted(0, Some((1000, 10)), None);
        assert_eq!(
            ok(&mut server(), &none, true, false, AES, Some(b"h3")),
            None
        );
        assert_eq!(
            ok(
                &mut server(),
                &fine,
                true,
                false,
                CipherSuite::AES_256_GCM_SHA384,
                Some(b"h3")
            ),
            None
        );
        assert_eq!(
            ok(&mut server(), &fine, true, false, AES, Some(b"h2")),
            None
        );
        assert_eq!(ok(&mut server(), &fine, true, false, AES, None), None);
        // A reported age far from the server's own (default freshness window 10 s).
        let stale = accepted(0, Some((1000, 10_001)), offer(Some(b"h3")));
        assert_eq!(
            ok(&mut server(), &stale, true, false, AES, Some(b"h3")),
            None
        );
        let edge = accepted(0, Some((1000, 10_000)), offer(Some(b"h3")));
        assert_eq!(
            ok(&mut server(), &edge, true, false, AES, Some(b"h3")),
            Some(50)
        );
        // No policy: never.
        let mut off = ServerPsk::default();
        assert_eq!(ok(&mut off, &fine, true, false, AES, Some(b"h3")), None);
        // A zero size (ticket or policy) allows nothing.
        let zero = accepted(
            0,
            None,
            Some(EarlyOffer {
                suite: 0x1301,
                alpn: None,
                max: 0,
            }),
        );
        assert_eq!(ok(&mut server(), &zero, true, false, AES, None), None);
    }

    /// RFC 9846 section 4.3.11 paragraph 11 and section 4.3.9: `pre_shared_key` must be the last extension and
    /// `psk_key_exchange_modes` must come with it.
    #[test]
    fn the_offer_must_end_the_extensions_and_come_with_its_modes() {
        let mut s = ServerPsk {
            resumption: Some(Resumption13::new(
                crate::tls13_server_resume::TicketKey::new([1; 32]),
                Box::new(Zero),
            )),
            ..ServerPsk::default()
        };
        let ids = OfferedPsks::encode(
            &[PskIdentity {
                identity: b"x",
                obfuscated_age: 0,
            }],
            &[32],
        )
        .unwrap();
        let modes = [1u8, 1];
        let versions = [0u8, 2, 0xFE, 0xFC];
        let mut input = |exts: &[Extension<'_>], raw: &[u8]| {
            s.accept(&AcceptInput {
                raw,
                extensions: exts,
                alg: HashAlg::Sha256,
                prefix: &[],
                dhe_ok: true,
                commit: false,
                offered_certificate: false,
                min_certificate_psk: 16,
            })
            .map(|o| o.is_some())
        };
        let raw = [0u8; 200];
        let e = |typ, data| Extension { typ, data };
        // Not last.
        assert_eq!(
            input(
                &[
                    e(ext::PSK_KEY_EXCHANGE_MODES, &modes),
                    e(ext::PRE_SHARED_KEY, ids.as_bytes()),
                    e(ext::SUPPORTED_VERSIONS, &versions)
                ],
                &raw
            ),
            Err(Error::Alert(Alert::IllegalParameter))
        );
        // Last, but no modes.
        assert_eq!(
            input(&[e(ext::PRE_SHARED_KEY, ids.as_bytes())], &raw),
            Err(Error::Alert(Alert::MissingExtension))
        );
        // Last, with modes, but an identity this server cannot open: ignored (a full handshake follows).
        assert_eq!(
            input(
                &[
                    e(ext::PSK_KEY_EXCHANGE_MODES, &modes),
                    e(ext::PRE_SHARED_KEY, ids.as_bytes())
                ],
                &raw
            ),
            Ok(false)
        );
        // No offer at all.
        assert_eq!(
            input(&[e(ext::SUPPORTED_VERSIONS, &versions)], &raw),
            Ok(false)
        );
    }

    fn ticket(hash: KdfHash) -> Ticket13 {
        Ticket13::from_parts(
            b"id",
            &alloc::vec![7; hash.len()],
            3600,
            1,
            0,
            0x1301,
            hash,
            "example.test",
        )
        .unwrap()
    }

    fn client(allow_ke: bool) -> ClientPsk {
        let offer = PskOffer {
            ticket: Some(ticket(KdfHash::Sha256)),
            allow_psk_ke: allow_ke,
            ..PskOffer::default()
        };
        let mut c = ClientPsk::new(offer, &[AES], Some("example.test"), 10)
            .unwrap()
            .unwrap();
        c.offered(None).unwrap().unwrap();
        c
    }

    /// RFC 9846 section 4.3.11 paragraph 9: the client aborts with illegal_parameter when the selected identity is
    /// out of range, the suite's hash is not the PSK's, or a `key_share` is missing though only `psk_dhe_ke` was listed.
    #[test]
    fn the_client_checks_the_servers_selection() {
        let bad = Err(Error::Alert(Alert::IllegalParameter));
        let sel = |c: &mut ClientPsk, i, alg, ks| {
            c.on_server_hello(i, alg, ks).map(|u| u.map(|u| u.index))
        };
        assert_eq!(
            sel(&mut client(false), Some(0), HashAlg::Sha256, true),
            Ok(Some(0))
        );
        assert_eq!(
            sel(&mut client(false), None, HashAlg::Sha256, true),
            Ok(None)
        );
        assert_eq!(
            sel(&mut client(false), Some(1), HashAlg::Sha256, true),
            bad,
            "out of range"
        );
        assert_eq!(
            sel(&mut client(false), Some(0), HashAlg::Sha384, true),
            bad,
            "another hash"
        );
        assert_eq!(
            sel(&mut client(false), Some(0), HashAlg::Sha256, false),
            bad,
            "no key_share, psk_dhe_ke only"
        );
        assert_eq!(
            sel(&mut client(true), Some(0), HashAlg::Sha256, false),
            Ok(Some(0)),
            "psk_ke was listed"
        );
        // A selection when nothing was offered (the ClientHello after a retry dropped every PSK).
        let mut none = client(false);
        none.offered(Some(HashAlg::Sha384)).unwrap();
        assert_eq!(sel(&mut none, Some(0), HashAlg::Sha384, true), bad);
    }

    /// A ticket for another server name, or an external PSK whose hash no suite has, is refused at the start; an
    /// expired ticket is dropped from the offer (RFC 9846 section 4.3.11.1).
    #[test]
    fn the_offer_is_checked_against_the_configuration() {
        let mk = |t: Ticket13, name: Option<&str>, now| {
            ClientPsk::new(
                PskOffer {
                    ticket: Some(t),
                    ..PskOffer::default()
                },
                &[AES],
                name,
                now,
            )
        };
        assert!(mk(ticket(KdfHash::Sha256), Some("other.test"), 0).is_err());
        assert!(mk(ticket(KdfHash::Sha256), None, 0).is_err());
        let ext = ExternalPsk::new(b"i", &[1; 48], KdfHash::Sha384).unwrap();
        let offer = PskOffer {
            external: alloc::vec![ext],
            ..PskOffer::default()
        };
        assert!(
            ClientPsk::new(offer, &[AES], None, 0).is_err(),
            "no suite has SHA-384"
        );
        let mut c = mk(ticket(KdfHash::Sha256), Some("example.test"), 0)
            .unwrap()
            .unwrap();
        assert!(c.offered(None).unwrap().is_some());
        c.set_time(3_600_001);
        assert!(
            c.offered(None).unwrap().is_none(),
            "older than its lifetime"
        );
        c.set_time(3_600_000);
        assert!(c.offered(None).unwrap().is_some());
        // A HelloRetryRequest that chose a SHA-384 suite drops the SHA-256 PSK (RFC 9846 section 4.2.2).
        assert!(c.offered(Some(HashAlg::Sha384)).unwrap().is_none());
        assert!(c.offered(Some(HashAlg::Sha256)).unwrap().is_some());
    }

    struct Zero;

    impl crate::tls12::Random for Zero {
        fn fill(&mut self, out: &mut [u8]) {
            out.fill(0);
        }
    }

    /// The replay defence is asked last and its refusal rejects the early data only.
    #[test]
    fn the_replay_defence_has_the_last_word() {
        struct Never;
        impl AntiReplay for Never {
            fn record(&mut self, _: &ReplayQuery<'_>) -> bool {
                false
            }
        }
        let mut s = ServerPsk {
            early_data: Some(EarlyDataPolicy::new(
                50,
                ReplayDefence::ClientHelloRecording(Box::new(Never)),
            )),
            ..ServerPsk::default()
        };
        let a = accepted(0, Some((1, 1)), offer(None));
        assert_eq!(s.early_decision(true, false, &a, AES, None, 0), None);
        // Single-use tickets need a ledger on the resumption settings: without one, nothing is accepted.
        let mut s = ServerPsk {
            early_data: Some(EarlyDataPolicy::new(50, ReplayDefence::SingleUseTickets)),
            ..ServerPsk::default()
        };
        assert_eq!(s.early_decision(true, false, &a, AES, None, 0), None);
    }
}
