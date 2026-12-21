//! Support for the ML-DSA handshake tests and the CNSA 2.0 preset tests: ML-DSA keys and signers, an Authenticator
//! that really verifies, certificate chains of ML-DSA-87 size, an in-memory TLS pump and a DTLS 1.3 datagram pump.
#![allow(dead_code)]
#![allow(clippy::pedantic)]

use std::sync::{Arc, Mutex};

use crate::common::Rng;
use tlskit::auth::{
    Authenticator, ClientAuth, ClientCredential, ProtocolVersion, ServerAuth, SignatureScheme,
    Verdict,
};
use tlskit::mldsa::{MlDsaKey, ParameterSet};
use tlskit::signer::MlDsaSigner;
use tlskit::sigverify::{self, PublicKeyMaterial};
use tlskit::tls::{Random, RandomError};
use tlskit::{Alert, Error};

pub const SETS: [(ParameterSet, u16, usize); 3] = [
    (ParameterSet::MlDsa44, 0x0904, 2420),
    (ParameterSet::MlDsa65, 0x0905, 3309),
    (ParameterSet::MlDsa87, 0x0906, 4627),
];

pub const SERVER_SEED: u8 = 11;
pub const CLIENT_SEED: u8 = 23;

pub struct Rand(pub Rng);

impl Random for Rand {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        let b = self.0.bytes(out.len());
        out.copy_from_slice(&b);
        Ok(())
    }
}

pub fn rng(seed: u64) -> Box<dyn Random + Send> {
    Box::new(Rand(Rng(seed)))
}

pub fn key(set: ParameterSet, seed: u8) -> MlDsaKey {
    MlDsaKey::from_seed(set, &[seed; 32])
}

pub fn public(set: ParameterSet, seed: u8) -> Vec<u8> {
    key(set, seed).public_key().as_bytes().to_vec()
}

pub fn signer(set: ParameterSet, seed: u8) -> MlDsaSigner {
    MlDsaSigner::new(key(set, seed), rng(u64::from(seed) + 1000))
}

/// Three entries of 7500 octets: an ML-DSA-87 certificate is about that (2592 octets of key and 4627 of signature),
/// so the Certificate message is longer than one TLS record. The engines treat the entries as opaque.
pub fn chain(tag: u8) -> Vec<Vec<u8>> {
    (0..3u8)
        .map(|i| {
            let mut c = vec![0x30, 0x82, tag, i];
            c.extend((0..7496u32).map(|k| (k as u8).wrapping_mul(7).wrapping_add(i)));
            c
        })
        .collect()
}

pub fn credential(set: ParameterSet, seed: u8) -> ClientCredential {
    ClientCredential::new(chain(seed), Box::new(signer(set, seed)))
}

/// What an Authenticator was shown.
#[derive(Clone, Debug)]
pub struct Seen {
    pub scheme: u16,
    pub content: Vec<u8>,
    pub signature: Vec<u8>,
    pub certificates: Vec<Vec<u8>>,
}

pub type Log = Arc<Mutex<Vec<Seen>>>;

/// Verifies the handshake signature under a known ML-DSA public key through `sigverify`, as a real Authenticator does
/// after reading the key out of the leaf. It judges no certificate.
pub struct Check {
    pub public_key: Vec<u8>,
    pub seen: Log,
}

impl Check {
    pub fn new(set: ParameterSet, seed: u8) -> (Self, Log) {
        let seen = Log::default();
        (
            Self {
                public_key: public(set, seed),
                seen: seen.clone(),
            },
            seen,
        )
    }

    fn judge(&mut self, seen: Seen, version: ProtocolVersion) -> Verdict {
        let r = sigverify::verify(
            SignatureScheme(seen.scheme),
            &PublicKeyMaterial::MlDsa(&self.public_key),
            &seen.content,
            &seen.signature,
            version,
        );
        self.seen.lock().unwrap().push(seen);
        match r {
            Ok(()) => Verdict::Accept,
            Err(Error::Alert(a)) => Verdict::Reject(a),
            Err(_) => Verdict::Reject(Alert::DecryptError),
        }
    }
}

impl Authenticator for Check {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        self.judge(
            Seen {
                scheme: a.scheme.0,
                content: a.signed_content.to_vec(),
                signature: a.signature.to_vec(),
                certificates: a.certificates.iter().map(|c| c.to_vec()).collect(),
            },
            a.version,
        )
    }

    fn authenticate_client(&mut self, a: &ClientAuth<'_>) -> Verdict {
        self.judge(
            Seen {
                scheme: a.scheme.0,
                content: a.signed_content.to_vec(),
                signature: a.signature.to_vec(),
                certificates: a.certificates.iter().map(|c| c.to_vec()).collect(),
            },
            a.version,
        )
    }
}

/// Accepts anything: for peers whose signature is not what a test is about.
pub struct Accept;

impl Authenticator for Accept {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        Verdict::Accept
    }
    fn authenticate_client(&mut self, _: &ClientAuth<'_>) -> Verdict {
        Verdict::Accept
    }
}

/// One end of a TLS connection over octet streams.
pub trait End {
    fn out(&mut self) -> Vec<u8>;
    fn input(&mut self, data: &[u8]) -> Result<(), Error>;
}

macro_rules! end {
    ($t:ty, $($g:tt)*) => {
        impl<$($g)*> End for $t {
            fn out(&mut self) -> Vec<u8> {
                self.take_output()
            }
            fn input(&mut self, data: &[u8]) -> Result<(), Error> {
                self.handle_input(data)
            }
        }
    };
}

end!(tlskit::tls::Client<A>, A: Authenticator);
end!(tlskit::tls::Server<S>, S: tlskit::tls13_server::Signer);
end!(tlskit::tls13::Client<A>, A: Authenticator);
end!(tlskit::tls13_server::Server<S>, S: tlskit::tls13_server::Signer);

/// What happened when two ends were run against each other until neither had anything to send.
#[derive(Debug, Default)]
pub struct Run {
    pub client: Option<Error>,
    pub server: Option<Error>,
    /// Every octet each side sent.
    pub from_client: Vec<u8>,
    pub from_server: Vec<u8>,
}

impl Run {
    pub fn ok(&self) {
        assert!(
            self.client.is_none() && self.server.is_none(),
            "client {:?}, server {:?}",
            self.client,
            self.server
        );
    }
}

pub fn pump(client: &mut impl End, server: &mut impl End) -> Run {
    let mut run = Run::default();
    for _ in 0..64 {
        let c = client.out();
        run.from_client.extend_from_slice(&c);
        if !c.is_empty() && run.server.is_none() {
            run.server = server.input(&c).err();
        }
        let s = server.out();
        run.from_server.extend_from_slice(&s);
        if !s.is_empty() && run.client.is_none() {
            run.client = client.input(&s).err();
        }
        if c.is_empty() && s.is_empty() {
            return run;
        }
    }
    panic!("the two ends never fell quiet");
}

/// The (content type, fragment length) of every record in a stream.
pub fn records(mut b: &[u8]) -> Vec<(u8, usize)> {
    let mut v = Vec::new();
    while b.len() >= 5 {
        let n = usize::from(u16::from_be_bytes([b[3], b[4]]));
        v.push((b[0], n));
        b = &b[5 + n..];
    }
    v
}

/// The extensions of the ClientHello at the head of a TLS stream, and its cipher suites.
pub fn client_hello(stream: &[u8]) -> (Vec<u16>, Vec<(u16, Vec<u8>)>) {
    let mut msg = Vec::new();
    let mut b = stream;
    loop {
        let n = usize::from(u16::from_be_bytes([b[3], b[4]]));
        msg.extend_from_slice(&b[5..5 + n]);
        b = &b[5 + n..];
        let need = 4 + (usize::from(msg[1]) << 16 | usize::from(msg[2]) << 8 | usize::from(msg[3]));
        if msg.len() >= need {
            break;
        }
    }
    hello_body(&msg[4..], false)
}

/// As [`client_hello`] for a ClientHello body; a DTLS one has a `legacy_cookie` after the session id.
pub fn hello_body(body: &[u8], dtls: bool) -> (Vec<u16>, Vec<(u16, Vec<u8>)>) {
    let u16_at = |b: &[u8], i: usize| u16::from_be_bytes([b[i], b[i + 1]]);
    let mut i = 34;
    i += 1 + usize::from(body[i]);
    if dtls {
        i += 1 + usize::from(body[i]);
    }
    let n = usize::from(u16_at(body, i));
    i += 2;
    let suites = (0..n / 2).map(|k| u16_at(body, i + 2 * k)).collect();
    i += n;
    i += 1 + usize::from(body[i]);
    let end = i + 2 + usize::from(u16_at(body, i));
    i += 2;
    let mut exts = Vec::new();
    while i < end {
        let t = u16_at(body, i);
        let n = usize::from(u16_at(body, i + 2));
        exts.push((t, body[i + 4..i + 4 + n].to_vec()));
        i += 4 + n;
    }
    (suites, exts)
}

pub fn extension(exts: &[(u16, Vec<u8>)], t: u16) -> Option<&[u8]> {
    exts.iter()
        .find(|(x, _)| *x == t)
        .map(|(_, d)| d.as_slice())
}

/// The 16-bit values of a list with a two-octet length in front.
pub fn list16(d: &[u8]) -> Vec<u16> {
    d[2..]
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect()
}

// ---- DTLS 1.3 ---------------------------------------------------------------------------------------------------

/// One end of a DTLS 1.3 association.
pub trait Datagrams {
    fn transmit(&mut self) -> Option<Vec<u8>>;
    fn receive(&mut self, now: u64, d: &[u8]) -> Result<(), Error>;
    fn deadline(&self) -> Option<u64>;
    fn timeout(&mut self, now: u64) -> Result<(), Error>;
    fn up(&self) -> bool;
}

macro_rules! datagrams {
    ($t:ty, $($g:tt)*) => {
        impl<$($g)*> Datagrams for $t {
            fn transmit(&mut self) -> Option<Vec<u8>> {
                self.poll_transmit()
            }
            fn receive(&mut self, now: u64, d: &[u8]) -> Result<(), Error> {
                self.handle_datagram(now, d)
            }
            fn deadline(&self) -> Option<u64> {
                self.next_deadline()
            }
            fn timeout(&mut self, now: u64) -> Result<(), Error> {
                self.handle_timeout(now)
            }
            fn up(&self) -> bool {
                self.is_established()
            }
        }
    };
}

datagrams!(tlskit::dtls13_client::Client<A>, A: Authenticator);
datagrams!(tlskit::dtls13_server::Server<S>, S: tlskit::tls13_server::Signer);

#[derive(Debug, Default)]
pub struct DatagramRun {
    pub client: Option<Error>,
    pub server: Option<Error>,
    /// Every datagram sent, with true for the client's.
    pub sent: Vec<(bool, Vec<u8>)>,
    pub now: u64,
}

impl DatagramRun {
    pub fn longest(&self) -> usize {
        self.sent.iter().map(|(_, d)| d.len()).max().unwrap_or(0)
    }

    pub fn octets(&self, from_client: bool) -> usize {
        self.sent
            .iter()
            .filter(|(c, _)| *c == from_client)
            .map(|(_, d)| d.len())
            .sum()
    }
}

/// Runs the two ends until both are established and quiet, or one fails, or simulated time runs out. Datagrams whose
/// global number is divisible by `lose_every` (when not zero) are lost.
pub fn drive(
    client: &mut impl Datagrams,
    server: &mut impl Datagrams,
    lose_every: usize,
) -> DatagramRun {
    drive_at(client, server, lose_every, 0)
}

/// As [`drive`] with the clock starting at `start`.
pub fn drive_at(
    client: &mut impl Datagrams,
    server: &mut impl Datagrams,
    lose_every: usize,
    start: u64,
) -> DatagramRun {
    let mut run = DatagramRun {
        now: start,
        ..DatagramRun::default()
    };
    for _ in 0..2000 {
        let mut moved = false;
        while let Some(d) = client.transmit() {
            moved = true;
            run.sent.push((true, d.clone()));
            if lose_every != 0 && run.sent.len() % lose_every == 0 {
                continue;
            }
            if run.server.is_none() {
                run.server = server.receive(run.now, &d).err();
            }
        }
        while let Some(d) = server.transmit() {
            moved = true;
            run.sent.push((false, d.clone()));
            if lose_every != 0 && run.sent.len() % lose_every == 0 {
                continue;
            }
            if run.client.is_none() {
                run.client = client.receive(run.now, &d).err();
            }
        }
        if moved {
            continue;
        }
        if run.client.is_some() || run.server.is_some() || (client.up() && server.up()) {
            return run;
        }
        let Some(next) = [client.deadline(), server.deadline()]
            .into_iter()
            .flatten()
            .min()
        else {
            return run;
        };
        run.now = run.now.max(next);
        if run.now > start + 600_000 {
            return run;
        }
        run.client = client.timeout(run.now).err();
        run.server = server.timeout(run.now).err();
    }
    run
}
