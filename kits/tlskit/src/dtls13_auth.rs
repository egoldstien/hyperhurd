//! Client certificates and post-handshake client authentication for the DTLS 1.3 engines (RFC 9147 sections 5.8.4 and
//! 7.1; the message rules are RFC 9846 sections 4.3.3, 4.3.4, 4.3.6, 4.4.2, 4.5.1, 4.5.2 and 4.7.2, which RFC 9147
//! leaves unchanged).
//!
//! What this module holds: the reading of a `CertificateRequest` and the answer to it (the Certificate and
//! CertificateVerify of a client, over a Handshake Context the caller of these functions supplies), the request a
//! server sends, and the server's state for post-handshake responses. The flights, ACKs and retransmission are
//! [`crate::dtls13_flight`]'s; the main-handshake sequencing is in the two engines.
//!
//! # DTLS differences
//!
//! * The transcript has no DTLS fields (RFC 9147 section 5.2 paragraph 4): every message is hashed in its TLS form.
//! * A post-handshake `CertificateRequest` is its own flight, implicitly acknowledged by the client's response (RFC
//!   9147 section 7.1 paragraph 4); the response is a flight of its own (Certificate, CertificateVerify, Finished, or
//!   Certificate and Finished when declining), retransmitted until acknowledged. Several requests may be outstanding
//!   (section 5.8.4 paragraph 4), each with its own Handshake Context, which the `certificate_request_context` of the
//!   response selects (paragraph 6).
//! * The Finished of a post-handshake response is keyed from the current `client_application_traffic_secret_N` with the
//!   `dtls13` prefix (RFC 9846 section 4.5, Table 2; RFC 9147 section 5.9).
#![allow(clippy::doc_markdown)] // protocol message names such as CertificateRequest are not code

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::auth::{
    Authenticator, CertificateRequestPolicy, ClientAuth, ClientAuthConfig, ClientAuthMode,
    ClientCredential, ProtocolVersion, SignatureScheme, Verdict, select_credential,
};
use crate::ct;
use crate::dtls_frag::Message;
use crate::dtls13_handshake::{
    HT_CERTIFICATE, HT_CERTIFICATE_REQUEST, HT_CERTIFICATE_VERIFY, HT_FINISHED, finished_data,
    put_ext, whole,
};
use crate::error::{Alert, Error, Result};
use crate::tls13_keys::{HashAlg, Transcript, certificate_verify_content};
use crate::tls13_msg::{self, ext, find};
use crate::wire::{Reader, Writer};

/// How many post-handshake requests one association keeps outstanding.
pub(crate) const MAX_OUTSTANDING_REQUESTS: usize = 8;

/// Signature schemes a CertificateVerify may carry (RFC 9846 section 4.3.3: the PKCS#1 v1.5 and SHA-1 values are for
/// certificates only).
pub(crate) const fn valid_in_certificate_verify(scheme: u16) -> bool {
    matches!(
        scheme,
        0x0403 | 0x0503 | 0x0603 | 0x0804..=0x080b | 0x0904..=0x0906
    )
}

/// A CertificateRequest as the client reads it (RFC 9846 section 4.4.2).
pub(crate) struct Request {
    pub(crate) context: Vec<u8>,
    /// An (empty) `status_request` extension asked for an OCSP response (section 4.5.1.1).
    pub(crate) wants_ocsp: bool,
    /// The credential and scheme that answer it, `None` for an empty Certificate.
    pub(crate) chosen: Option<(usize, SignatureScheme)>,
}

fn u16_pairs(data: &[u8], what: &'static str) -> Result<Vec<u16>> {
    let mut r = Reader::new(data);
    let mut list = r.vec16()?;
    r.finish()?;
    if list.is_empty() || list.remaining() % 2 != 0 {
        return Err(Error::Invalid(what));
    }
    let mut v = Vec::new();
    while !list.is_empty() {
        v.push(list.u16()?);
    }
    Ok(v)
}

/// Reads a CertificateRequest and picks the credential that answers it: the first whose signer has a scheme the request
/// lists and a CertificateVerify may carry (the shared rules of [`select_credential`]).
///
/// # Errors
///
/// `illegal_parameter` for an extension that does not belong in a CertificateRequest, `missing_extension` without
/// `signature_algorithms`, a decode error for malformed lists; the policy's alert when no credential fits and the
/// policy says abort.
pub(crate) fn read_request(
    body: &[u8],
    credentials: &[ClientCredential],
    policy: CertificateRequestPolicy,
    cnsa2: bool,
) -> Result<Request> {
    let (ctx, exts) = tls13_msg::parse_certificate_request(body)?;
    for e in &exts {
        if !ext::IN_CERTIFICATE_REQUEST.contains(&e.typ) && ext::KNOWN.contains(&e.typ) {
            return Err(Error::Alert(Alert::IllegalParameter));
        }
    }
    let Some(sigalgs) = find(&exts, ext::SIGNATURE_ALGORITHMS) else {
        return Err(Error::Alert(Alert::MissingExtension));
    };
    let signature_algorithms = u16_pairs(sigalgs, "signature_algorithms in CertificateRequest")?;
    let mut authorities = Vec::new();
    if let Some(cas) = find(&exts, ext::CERTIFICATE_AUTHORITIES) {
        let mut r = Reader::new(cas);
        let mut list = r.vec16()?;
        r.finish()?;
        if list.remaining() < 3 {
            return Err(Error::Invalid("certificate_authorities"));
        }
        while !list.is_empty() {
            let name = list.vec16()?.rest();
            if name.is_empty() {
                return Err(Error::Invalid("empty DistinguishedName"));
            }
            authorities.push(name.to_vec());
        }
    }
    let cas: Vec<&[u8]> = authorities.iter().map(Vec::as_slice).collect();
    let cert_schemes: Vec<SignatureScheme> = match find(&exts, ext::SIGNATURE_ALGORITHMS_CERT) {
        Some(d) => u16_pairs(d, "signature_algorithms_cert in CertificateRequest")?
            .into_iter()
            .map(SignatureScheme)
            .collect(),
        None => signature_algorithms
            .iter()
            .map(|s| SignatureScheme(*s))
            .collect(),
    };
    let chosen = select_credential(
        credentials,
        &signature_algorithms,
        &cas,
        Some(&cert_schemes),
        false,
        |s| valid_in_certificate_verify(s.0) && (!cnsa2 || s == crate::cnsa2::SIGNATURE_SCHEME),
    );
    if chosen.is_none() {
        if let CertificateRequestPolicy::Abort(a) = policy {
            return Err(Error::Alert(a));
        }
    }
    Ok(Request {
        context: ctx.to_vec(),
        wants_ocsp: find(&exts, ext::STATUS_REQUEST).is_some(),
        chosen,
    })
}

/// The Certificate (and, for a credential, CertificateVerify) message bodies that answer `request`, with the messages
/// absorbed into `th` (RFC 9846 sections 4.5.1 and 4.5.2). `th` holds the Handshake Context of Table 2 of section 4.5 on
/// entry. Returns `(msg_type, body)` pairs.
pub(crate) fn answer(
    request: &Request,
    credentials: &mut [ClientCredential],
    th: &mut Transcript,
) -> Result<Vec<(u8, Vec<u8>)>> {
    let internal = Error::Alert(Alert::InternalError);
    let ocsp = request
        .chosen
        .filter(|_| request.wants_ocsp)
        .and_then(|(i, _)| credentials[i].ocsp_response.clone());
    let chain: Vec<Vec<u8>> = match request.chosen {
        Some((i, _)) => credentials[i].chain.clone(),
        None => Vec::new(),
    };
    let mut cert = Writer::new();
    cert.vec8(|c| {
        c.bytes(&request.context);
        Ok(())
    })?;
    cert.vec24(|list| {
        for (n, c) in chain.iter().enumerate() {
            list.vec24(|w| {
                w.bytes(c);
                Ok(())
            })?;
            list.vec16(|w| {
                // RFC 9846 section 4.5.1.1: the body of the client's `status_request` is a CertificateStatus.
                if let (0, Some(resp)) = (n, ocsp.as_deref()) {
                    w.u16(ext::STATUS_REQUEST);
                    w.vec16(|s| {
                        s.u8(1);
                        s.vec24(|o| {
                            o.bytes(resp);
                            Ok(())
                        })
                    })?;
                }
                Ok(())
            })?;
        }
        Ok(())
    })?;
    let cert = cert.into_vec();
    th.update(&whole(HT_CERTIFICATE, &cert)?);
    let mut out = alloc::vec![(HT_CERTIFICATE, cert)];
    let Some((i, scheme)) = request.chosen else {
        return Ok(out);
    };
    // Section 4.5.2: the signature covers Transcript-Hash(Handshake Context, Certificate).
    let content = certificate_verify_content(false, &th.current());
    let signature = credentials[i]
        .signer
        .sign(scheme, &content)
        .map_err(|_| internal)?;
    let mut cv = Writer::new();
    cv.u16(scheme.0);
    cv.vec16(|w| {
        w.bytes(&signature);
        Ok(())
    })?;
    let cv = cv.into_vec();
    th.update(&whole(HT_CERTIFICATE_VERIFY, &cv)?);
    out.push((HT_CERTIFICATE_VERIFY, cv));
    Ok(out)
}

/// A CertificateRequest body: the context, `signature_algorithms` (the configured schemes a CertificateVerify may
/// carry), `signature_algorithms_cert` when other schemes were configured, and `certificate_authorities` when listed
/// (RFC 9846 sections 4.4.2, 4.3.3 and 4.3.4).
pub(crate) fn certificate_request_body(
    context: &[u8],
    config: &ClientAuthConfig,
) -> Result<Vec<u8>> {
    let cv: Vec<u16> = config
        .signature_algorithms
        .iter()
        .map(|s| s.0)
        .filter(|s| valid_in_certificate_verify(*s))
        .collect();
    if cv.is_empty() {
        return Err(Error::Invalid(
            "no signature scheme a CertificateVerify may carry",
        ));
    }
    let mut w = Writer::new();
    w.vec8(|c| {
        c.bytes(context);
        Ok(())
    })?;
    w.vec16(|e| {
        put_ext(e, ext::SIGNATURE_ALGORITHMS, |x| {
            x.vec16(|l| {
                for s in &cv {
                    l.u16(*s);
                }
                Ok(())
            })
        })?;
        if cv.len() != config.signature_algorithms.len() {
            put_ext(e, ext::SIGNATURE_ALGORITHMS_CERT, |x| {
                x.vec16(|l| {
                    for s in &config.signature_algorithms {
                        l.u16(s.0);
                    }
                    Ok(())
                })
            })?;
        }
        if !config.certificate_authorities.is_empty() {
            put_ext(e, ext::CERTIFICATE_AUTHORITIES, |x| {
                x.vec16(|l| {
                    for name in &config.certificate_authorities {
                        l.vec16(|n| {
                            n.bytes(name);
                            Ok(())
                        })?;
                    }
                    Ok(())
                })
            })?;
        }
        Ok(())
    })?;
    Ok(w.into_vec())
}

/// The client's Certificate read for the request with `context`: the chain, or `None` for an empty one.
///
/// # Errors
///
/// `illegal_parameter` for another context or more than one entry extension (none was asked for),
/// `unsupported_extension` for any entry extension, `certificate_required` for an empty list under
/// [`ClientAuthMode::Required`].
pub(crate) fn read_client_certificate(
    context: &[u8],
    body: &[u8],
    mode: ClientAuthMode,
) -> Result<Option<Vec<Vec<u8>>>> {
    let c = tls13_msg::parse_certificate(body)?;
    if c.context != context {
        return Err(Error::Alert(Alert::IllegalParameter));
    }
    tls13_msg::refuse_cert_with_extern_psk(&c.entries)?;
    if c.entries.iter().any(|(_, exts)| !exts.is_empty()) {
        return Err(Error::Alert(Alert::UnsupportedExtension));
    }
    if c.entries.is_empty() {
        if mode == ClientAuthMode::Required {
            return Err(Error::Alert(Alert::CertificateRequired));
        }
        return Ok(None);
    }
    Ok(Some(c.entries.iter().map(|(d, _)| d.to_vec()).collect()))
}

/// What a server needs to judge a client: the request's configuration and the caller's trust decision.
pub(crate) struct ServerAuthState {
    pub(crate) config: ClientAuthConfig,
    pub(crate) auth: Box<dyn Authenticator + Send>,
    pub(crate) server_name: Option<alloc::string::String>,
}

impl ServerAuthState {
    /// Hands a client CertificateVerify to the Authenticator (RFC 9846 section 4.5.2). `th` is the Handshake Context
    /// through the client's Certificate. Returns the scheme.
    pub(crate) fn judge(&mut self, th: &Transcript, chain: &[Vec<u8>], body: &[u8]) -> Result<u16> {
        let (scheme, signature) = tls13_msg::parse_certificate_verify(body)?;
        let listed = self
            .config
            .signature_algorithms
            .iter()
            .any(|s| s.0 == scheme);
        if !valid_in_certificate_verify(scheme) || !listed {
            return Err(Error::Alert(Alert::IllegalParameter));
        }
        let content = certificate_verify_content(false, &th.current());
        let certificates: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
        let verdict = self.auth.authenticate_client(&ClientAuth {
            version: ProtocolVersion::Tls13,
            server_name: self.server_name.as_deref(),
            certificates,
            scheme: SignatureScheme(scheme),
            signed_content: &content,
            signature,
        });
        match verdict {
            Verdict::Accept => Ok(scheme),
            Verdict::Reject(a) => Err(Error::Alert(a)),
            Verdict::Defer => Err(Error::Alert(Alert::InternalError)),
        }
    }
}

struct Pending {
    context: Vec<u8>,
    th: Transcript,
    /// `message_seq` of the request: its flight ends when the response begins (section 7.1 paragraph 4).
    seq: u16,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Verify,
    Finish,
}

struct Active {
    th: Transcript,
    chain: Vec<Vec<u8>>,
    step: Step,
    scheme: Option<u16>,
}

/// What the server learned from a post-handshake response.
pub(crate) enum Outcome {
    /// The message was taken; the response is not complete.
    More,
    /// The client declined (an empty Certificate, allowed by [`ClientAuthMode::Optional`]).
    Declined,
    /// The client authenticated: its chain and the scheme of its CertificateVerify.
    Authenticated(Vec<Vec<u8>>, u16),
}

/// The server's state for post-handshake authentication (RFC 9846 section 4.7.2 over RFC 9147 section 5.8.4).
pub(crate) struct PhaServer {
    pub(crate) state: ServerAuthState,
    pending: Vec<Pending>,
    used: Vec<Vec<u8>>,
    active: Option<Active>,
}

impl PhaServer {
    pub(crate) const fn new(state: ServerAuthState) -> Self {
        Self {
            state,
            pending: Vec::new(),
            used: Vec::new(),
            active: None,
        }
    }

    /// A request has been prepared: remember its context and Handshake Context.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` for a context used before or too many outstanding requests.
    pub(crate) fn add_request(
        &mut self,
        context: &[u8],
        mut th: Transcript,
        message: &[u8],
        seq: u16,
    ) -> Result<()> {
        if context.is_empty() || context.len() > 255 {
            return Err(Error::Invalid("certificate_request_context length"));
        }
        if self.used.iter().any(|c| c == context) {
            return Err(Error::Invalid(
                "certificate_request_context was used before",
            ));
        }
        if self.pending.len() >= MAX_OUTSTANDING_REQUESTS {
            return Err(Error::Invalid("too many outstanding requests"));
        }
        th.update(message);
        self.used.push(context.to_vec());
        self.pending.push(Pending {
            context: context.to_vec(),
            th,
            seq,
        });
        Ok(())
    }

    /// True while a response is under way: only its next message is acceptable (section 4.7.2 paragraph 1).
    pub(crate) const fn in_progress(&self) -> bool {
        self.active.is_some()
    }

    /// Reads one message of a response. Returns the outcome and, when a response began, the `message_seq` of the request
    /// it answers (so its flight can be ended).
    ///
    /// # Errors
    ///
    /// `unexpected_message` for a message out of order or a context no request used; the alerts of
    /// [`read_client_certificate`] and the Authenticator; `decrypt_error` for a wrong Finished.
    pub(crate) fn on_message(
        &mut self,
        msg: &Message,
        alg: HashAlg,
        client_secret: &[u8],
    ) -> Result<(Outcome, Option<u16>)> {
        let unexpected = Error::Alert(Alert::UnexpectedMessage);
        let raw = whole(msg.msg_type, &msg.body)?;
        match (self.active.take(), msg.msg_type) {
            (None, HT_CERTIFICATE) => {
                let c = tls13_msg::parse_certificate(&msg.body)?;
                let i = self
                    .pending
                    .iter()
                    .position(|r| r.context == c.context)
                    .ok_or(unexpected)?;
                let chain = read_client_certificate(
                    &self.pending[i].context,
                    &msg.body,
                    self.state.config.mode,
                )?;
                let p = self.pending.remove(i);
                let mut th = p.th;
                th.update(&raw);
                self.active = Some(match chain {
                    Some(chain) => Active {
                        th,
                        chain,
                        step: Step::Verify,
                        scheme: None,
                    },
                    None => Active {
                        th,
                        chain: Vec::new(),
                        step: Step::Finish,
                        scheme: None,
                    },
                });
                Ok((Outcome::More, Some(p.seq)))
            }
            (Some(mut a), HT_CERTIFICATE_VERIFY) if a.step == Step::Verify => {
                a.scheme = Some(self.state.judge(&a.th, &a.chain, &msg.body)?);
                a.th.update(&raw);
                a.step = Step::Finish;
                self.active = Some(a);
                Ok((Outcome::More, None))
            }
            (Some(a), HT_FINISHED) if a.step == Step::Finish => {
                let expected = finished_data(alg, client_secret, &a.th.current())?;
                if !ct::eq(&expected, &msg.body) {
                    return Err(Error::Alert(Alert::DecryptError));
                }
                Ok(match a.scheme {
                    Some(s) => (Outcome::Authenticated(a.chain, s), None),
                    None => (Outcome::Declined, None),
                })
            }
            _ => Err(unexpected),
        }
    }
}

/// The client's side of post-handshake authentication: the credentials it may answer with.
pub(crate) struct PhaClient {
    pub(crate) credentials: Vec<ClientCredential>,
    pub(crate) policy: CertificateRequestPolicy,
    /// A CNSA 2.0 preset client: only `mldsa87` answers.
    pub(crate) cnsa2: bool,
}

impl PhaClient {
    /// The messages that answer a post-handshake CertificateRequest: Certificate, CertificateVerify when a credential
    /// fits, and Finished, all to be sent together (RFC 9846 section 4.7.2). `base` is the transcript through the
    /// client's Finished; `secret` the current `client_application_traffic_secret_N`.
    ///
    /// # Errors
    ///
    /// As [`read_request`] and the signer's failure (`internal_error`).
    pub(crate) fn respond(
        &mut self,
        message: &Message,
        mut base: Transcript,
        alg: HashAlg,
        secret: &[u8],
    ) -> Result<Vec<(u8, Vec<u8>)>> {
        debug_assert_eq!(message.msg_type, HT_CERTIFICATE_REQUEST);
        let request = read_request(&message.body, &self.credentials, self.policy, self.cnsa2)?;
        base.update(&whole(HT_CERTIFICATE_REQUEST, &message.body)?);
        let mut out = answer(&request, &mut self.credentials, &mut base)?;
        let verify = finished_data(alg, secret, &base.current())?;
        out.push((HT_FINISHED, verify));
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Accepting;

    impl Authenticator for Accepting {
        fn authenticate_server(&mut self, _: &crate::auth::ServerAuth<'_>) -> Verdict {
            Verdict::Reject(Alert::InternalError)
        }

        fn authenticate_client(&mut self, _: &ClientAuth<'_>) -> Verdict {
            Verdict::Accept
        }
    }

    fn server(mode: ClientAuthMode) -> PhaServer {
        let mut config = ClientAuthConfig::required();
        config.mode = mode;
        PhaServer::new(ServerAuthState {
            config,
            auth: Box::new(Accepting),
            server_name: None,
        })
    }

    /// RFC 9973 section 5: `tls_cert_with_extern_psk` in a Certificate entry is `illegal_parameter`, where another
    /// extension nobody asked for is `unsupported_extension`.
    #[test]
    fn a_client_certificate_entry_with_the_external_psk_extension_is_illegal_parameter() {
        let body = |typ: u8| [0, 0, 0, 10, 0, 0, 1, 0xaa, 0, 4, 0, typ, 0, 0];
        let alert = |typ| read_client_certificate(&[], &body(typ), ClientAuthMode::Required).err();
        assert_eq!(alert(33), Some(Error::Alert(Alert::IllegalParameter)));
        assert_eq!(alert(5), Some(Error::Alert(Alert::UnsupportedExtension)));
    }

    fn base() -> Transcript {
        let mut t = Transcript::new(HashAlg::Sha256);
        t.update(b"through the client Finished");
        t
    }

    fn certificate(context: &[u8], chain: &[&[u8]]) -> Message {
        let mut w = Writer::new();
        w.vec8(|c| {
            c.bytes(context);
            Ok(())
        })
        .unwrap();
        w.vec24(|l| {
            for c in chain {
                l.vec24(|e| {
                    e.bytes(c);
                    Ok(())
                })?;
                l.vec16(|_| Ok(()))?;
            }
            Ok(())
        })
        .unwrap();
        Message {
            msg_type: HT_CERTIFICATE,
            message_seq: 0,
            body: w.into_vec(),
        }
    }

    fn verify() -> Message {
        // ecdsa_secp256r1_sha256 with a signature the accepting authenticator does not look at.
        Message {
            msg_type: HT_CERTIFICATE_VERIFY,
            message_seq: 0,
            body: alloc::vec![4, 3, 0, 2, 9, 9],
        }
    }

    const SECRET: [u8; 32] = [5; 32];

    fn finished(pha: &PhaServer, ctx: &[u8], chain: &[&[u8]]) -> Message {
        // The Finished over what the response so far hashed.
        let mut th = pha
            .pending
            .iter()
            .find(|p| p.context == ctx)
            .map(|p| p.th.clone())
            .unwrap();
        th.update(&whole(HT_CERTIFICATE, &certificate(ctx, chain).body).unwrap());
        if !chain.is_empty() {
            th.update(&whole(HT_CERTIFICATE_VERIFY, &verify().body).unwrap());
        }
        Message {
            msg_type: HT_FINISHED,
            message_seq: 0,
            body: finished_data(HashAlg::Sha256, &SECRET, &th.current()).unwrap(),
        }
    }

    fn with_request(pha: &mut PhaServer, ctx: &[u8], seq: u16) {
        pha.add_request(ctx, base(), b"the CertificateRequest message", seq)
            .unwrap();
    }

    /// RFC 9846 section 4.7.2 and RFC 9147 section 5.8.4 paragraph 6: a response is matched to its request by
    /// `certificate_request_context`, its messages must follow one another, and the Finished is keyed from the application
    /// secret over the Handshake Context of that request alone.
    #[test]
    fn a_response_is_matched_by_context_and_must_run_to_its_finished() {
        let go = |p: &mut PhaServer, m: &Message| p.on_message(m, HashAlg::Sha256, &SECRET);
        let mut p = server(ClientAuthMode::Required);
        with_request(&mut p, b"one", 4);
        with_request(&mut p, b"two", 5);
        // A context no request used.
        assert_eq!(
            go(&mut p, &certificate(b"three", &[b"c"])).err(),
            Some(Error::Alert(Alert::UnexpectedMessage))
        );
        // The response to "two" first (the client may answer in another order), then the one to "one".
        for (ctx, seq) in [(&b"two"[..], 5u16), (b"one", 4)] {
            let fin = finished(&p, ctx, &[b"leaf"]);
            let (o, began) = go(&mut p, &certificate(ctx, &[b"leaf"])).unwrap();
            assert!(matches!(o, Outcome::More));
            assert_eq!(
                began,
                Some(seq),
                "the request's flight ends when its response begins"
            );
            assert!(p.in_progress());
            assert_eq!(go(&mut p, &verify()).unwrap().1, None);
            assert!(matches!(
                go(&mut p, &fin).unwrap().0,
                Outcome::Authenticated(..)
            ));
            assert!(!p.in_progress());
        }
    }

    #[test]
    fn the_finished_of_a_response_is_checked_against_its_own_context() {
        let mut p = server(ClientAuthMode::Required);
        with_request(&mut p, b"ctx", 1);
        let good = finished(&p, b"ctx", &[b"leaf"]);
        let go = |p: &mut PhaServer, m: &Message| p.on_message(m, HashAlg::Sha256, &SECRET);
        go(&mut p, &certificate(b"ctx", &[b"leaf"])).unwrap();
        go(&mut p, &verify()).unwrap();
        // A Finished over the wrong key (another application secret) is decrypt_error.
        let r = p.on_message(&good, HashAlg::Sha256, &[6; 32]);
        assert_eq!(r.err(), Some(Error::Alert(Alert::DecryptError)));
        // The right one is accepted: authenticated, with the chain.
        let mut p = server(ClientAuthMode::Required);
        with_request(&mut p, b"ctx", 1);
        let good = finished(&p, b"ctx", &[b"leaf"]);
        go(&mut p, &certificate(b"ctx", &[b"leaf"])).unwrap();
        go(&mut p, &verify()).unwrap();
        let (o, _) = go(&mut p, &good).unwrap();
        assert!(matches!(o, Outcome::Authenticated(c, 0x0403) if c == [b"leaf".to_vec()]));
        assert!(!p.in_progress());
    }

    #[test]
    fn out_of_order_messages_and_declines_follow_the_mode() {
        let go = |p: &mut PhaServer, m: &Message| p.on_message(m, HashAlg::Sha256, &SECRET);
        let unexpected = Some(Error::Alert(Alert::UnexpectedMessage));
        // A CertificateVerify or a Finished with no response under way.
        let mut p = server(ClientAuthMode::Required);
        with_request(&mut p, b"ctx", 1);
        assert_eq!(go(&mut p, &verify()).err(), unexpected);
        let fin = Message {
            msg_type: HT_FINISHED,
            message_seq: 0,
            body: alloc::vec![0; 32],
        };
        assert_eq!(go(&mut p, &fin).err(), unexpected);
        // A Finished straight after a non-empty Certificate (the CertificateVerify is missing).
        go(&mut p, &certificate(b"ctx", &[b"leaf"])).unwrap();
        assert_eq!(go(&mut p, &fin).err(), unexpected);
        // An empty Certificate: required is certificate_required, optional goes on to a Finished and is a decline.
        let mut p = server(ClientAuthMode::Required);
        with_request(&mut p, b"ctx", 1);
        assert_eq!(
            go(&mut p, &certificate(b"ctx", &[])).err(),
            Some(Error::Alert(Alert::CertificateRequired))
        );
        let mut p = server(ClientAuthMode::Optional);
        with_request(&mut p, b"ctx", 1);
        let good = finished(&p, b"ctx", &[]);
        go(&mut p, &certificate(b"ctx", &[])).unwrap();
        // A CertificateVerify after an empty Certificate has nothing to verify: unexpected_message.
        let mut again = server(ClientAuthMode::Optional);
        with_request(&mut again, b"ctx", 1);
        go(&mut again, &certificate(b"ctx", &[])).unwrap();
        assert_eq!(go(&mut again, &verify()).err(), unexpected);
        assert!(matches!(go(&mut p, &good).unwrap().0, Outcome::Declined));
    }

    #[test]
    fn request_contexts_are_unique_and_bounded() {
        let mut p = server(ClientAuthMode::Required);
        with_request(&mut p, b"a", 1);
        assert!(
            p.add_request(b"a", base(), b"x", 2).is_err(),
            "a context is used once"
        );
        assert!(
            p.add_request(b"", base(), b"x", 2).is_err(),
            "the empty context is the handshake's"
        );
        for i in 0..(MAX_OUTSTANDING_REQUESTS - 1) {
            p.add_request(&[u8::try_from(i).unwrap() + 10], base(), b"x", 3)
                .unwrap();
        }
        assert!(
            p.add_request(b"z", base(), b"x", 9).is_err(),
            "at most eight outstanding"
        );
    }
}
