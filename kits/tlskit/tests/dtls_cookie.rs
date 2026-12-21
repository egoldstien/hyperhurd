//! The DTLS 1.2 cookie exchange: HelloVerifyRequest codec, client echo and bound, transcript, ClientHello fields,
//! and the stateless server cookie.

#![allow(
    clippy::doc_markdown,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names
)]
#![allow(clippy::manual_assert, clippy::assert_is_empty)]

use tlskit::Error;
use tlskit::dtls_cookie::{
    ClientHelloFields, CookieExchange, CookieGenerator, HelloVerifyRequest, MAX_COOKIE_LEN,
    Transcript, Verdict,
};
use tlskit::sha2::Sha256;

const DTLS12: u16 = 0xFEFD;

/// A ClientHello body built by hand: version, random, session_id, cookie, suites, compression, extensions.
fn hello(cookie: &[u8], session_id: &[u8], suites: &[u8], ext: Option<&[u8]>) -> Vec<u8> {
    let mut b = vec![0xFE, 0xFD];
    b.extend((0..32u8).map(|i| i ^ 0xA5));
    b.push(session_id.len() as u8);
    b.extend_from_slice(session_id);
    b.push(cookie.len() as u8);
    b.extend_from_slice(cookie);
    b.extend_from_slice(&(suites.len() as u16).to_be_bytes());
    b.extend_from_slice(suites);
    b.extend_from_slice(&[1, 0]);
    if let Some(e) = ext {
        b.extend_from_slice(&(e.len() as u16).to_be_bytes());
        b.extend_from_slice(e);
    }
    b
}

fn plain(cookie: &[u8]) -> Vec<u8> {
    hello(
        cookie,
        &[9, 8, 7],
        &[0xC0, 0x2B, 0xC0, 0x2F],
        Some(&[0, 23, 0, 0]),
    )
}

fn gen_() -> CookieGenerator<Sha256> {
    CookieGenerator::new([0x11; 32])
}

const ADDR: &[u8] = &[192, 0, 2, 7, 0x13, 0x88];

fn cookie_for(g: &CookieGenerator<Sha256>, body: &[u8], bucket: u64) -> Vec<u8> {
    let f = ClientHelloFields::parse(body).unwrap();
    g.generate(ADDR, &f, bucket).unwrap()
}

#[test]
fn hello_verify_request_codec() {
    let body = HelloVerifyRequest {
        server_version: DTLS12,
        cookie: &[1, 2, 3],
    }
    .encode()
    .unwrap();
    assert_eq!(body, [0xFE, 0xFD, 3, 1, 2, 3]);
    let back = HelloVerifyRequest::parse(&body).unwrap();
    assert_eq!(
        (back.server_version, back.cookie),
        (DTLS12, &[1u8, 2, 3][..])
    );
    // Empty and maximum cookies are legal; one more is not encodable.
    let max = [7u8; MAX_COOKIE_LEN];
    let enc = HelloVerifyRequest {
        server_version: DTLS12,
        cookie: &max,
    }
    .encode()
    .unwrap();
    assert_eq!(HelloVerifyRequest::parse(&enc).unwrap().cookie, &max[..]);
    assert!(
        HelloVerifyRequest::parse(&[0xFE, 0xFD, 0])
            .unwrap()
            .cookie
            .is_empty()
    );
    let over = [0u8; MAX_COOKIE_LEN + 1];
    assert!(matches!(
        HelloVerifyRequest {
            server_version: DTLS12,
            cookie: &over
        }
        .encode(),
        Err(Error::TooLong(_))
    ));
    // Every truncation fails, trailing octets fail.
    for n in 0..body.len() {
        assert!(HelloVerifyRequest::parse(&body[..n]).is_err(), "prefix {n}");
    }
    let mut long = body.clone();
    long.push(0);
    assert!(matches!(
        HelloVerifyRequest::parse(&long),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn cookie_echo_and_loop_bound() {
    let mut x = CookieExchange::new(2);
    assert!(x.cookie().is_empty());
    let h1 = HelloVerifyRequest {
        server_version: DTLS12,
        cookie: b"one",
    }
    .encode()
    .unwrap();
    let h2 = HelloVerifyRequest {
        server_version: DTLS12,
        cookie: b"two2",
    }
    .encode()
    .unwrap();
    assert_eq!(x.on_hello_verify_request(&h1).unwrap(), b"one");
    // A second HelloVerifyRequest replaces the cookie.
    assert_eq!(x.on_hello_verify_request(&h2).unwrap(), b"two2");
    assert_eq!(x.cookie(), b"two2");
    assert_eq!(x.received(), 2);
    // The third is beyond the bound and does not disturb the stored cookie.
    assert!(matches!(
        x.on_hello_verify_request(&h1),
        Err(Error::Unsupported(_))
    ));
    assert_eq!(x.cookie(), b"two2");
    // A malformed one is an error and is not counted.
    let mut y = CookieExchange::default();
    assert!(y.on_hello_verify_request(&[0xFE]).is_err());
    assert_eq!(y.received(), 0);
    // After the server replied with anything else, a HelloVerifyRequest is refused.
    y.on_hello_verify_request(&h1).unwrap();
    y.server_replied();
    assert!(matches!(
        y.on_hello_verify_request(&h1),
        Err(Error::Invalid(_))
    ));
    // A bound of zero refuses the first.
    assert!(CookieExchange::new(0).on_hello_verify_request(&h1).is_err());
}

#[test]
fn transcript_excludes_first_client_hello_and_hello_verify_request() {
    let (ch1, hvr, ch2, sh) = (
        b"CH1".as_ref(),
        b"HVR".as_ref(),
        b"CH2".as_ref(),
        b"SH".as_ref(),
    );
    let mut t = Transcript::new();
    t.push_client_hello(ch1).unwrap();
    t.on_hello_verify_request().unwrap(); // the HVR itself is never pushed
    let _ = hvr;
    assert!(t.as_bytes().is_empty());
    t.push_client_hello(ch2).unwrap();
    t.push_message(sh).unwrap();
    assert_eq!(t.as_bytes(), b"CH2SH");
    // Several HelloVerifyRequests: only the last ClientHello survives.
    let mut t = Transcript::new();
    for ch in [b"A", b"B", b"C"] {
        t.push_client_hello(ch).unwrap();
        if ch != b"C" {
            t.on_hello_verify_request().unwrap();
        }
    }
    assert_eq!(t.as_bytes(), b"C");
    // Ordering errors.
    assert!(t.push_client_hello(b"D").is_err());
    t.push_message(b"SH").unwrap();
    assert!(
        t.on_hello_verify_request().is_err(),
        "after the first flight"
    );
    assert!(Transcript::new().push_message(b"x").is_err());
    assert!(Transcript::new().on_hello_verify_request().is_err());
}

#[test]
fn client_hello_fields_bounds() {
    let full = plain(b"ck");
    let f = ClientHelloFields::parse(&full).unwrap();
    assert_eq!(f.version, 0xFEFD);
    assert_eq!(f.random.len(), 32);
    assert_eq!(f.session_id, [9, 8, 7]);
    assert_eq!(f.cookie, b"ck");
    assert_eq!(f.cipher_suites, [0xC0, 0x2B, 0xC0, 0x2F]);
    assert_eq!(f.compression_methods, [0]);
    assert_eq!(f.extensions, [0, 23, 0, 0]);
    // Truncation at every length: only the end of compression_methods (no extensions) and the whole body parse.
    let end_of_compression = full.len() - 2 - 4;
    for n in 0..full.len() {
        let r = ClientHelloFields::parse(&full[..n]);
        if n == end_of_compression {
            assert!(r.unwrap().extensions.is_empty());
        } else {
            assert!(r.is_err(), "prefix {n} must fail");
        }
    }
    // Without extensions, every shorter prefix fails.
    let bare = hello(b"", &[], &[0, 0x2F], None);
    assert!(ClientHelloFields::parse(&bare).is_ok());
    for n in 0..bare.len() {
        assert!(
            ClientHelloFields::parse(&bare[..n]).is_err(),
            "bare prefix {n}"
        );
    }
    // Trailing octets after the extensions block.
    let mut extra = full.clone();
    extra.push(0);
    assert!(ClientHelloFields::parse(&extra).is_err());
    // A single stray octet where the extensions length would be.
    let mut stray = bare.clone();
    stray.push(0);
    assert!(ClientHelloFields::parse(&stray).is_err());
    // Value rules.
    assert!(matches!(
        ClientHelloFields::parse(&hello(b"", &[0; 33], &[0, 0x2F], None)),
        Err(Error::Invalid(_))
    ));
    assert!(ClientHelloFields::parse(&hello(b"", &[0; 32], &[0, 0x2F], None)).is_ok());
    assert!(ClientHelloFields::parse(&hello(b"", &[], &[], None)).is_err());
    assert!(ClientHelloFields::parse(&hello(b"", &[], &[0, 0x2F, 1], None)).is_err());
    let mut nocomp = bare.clone();
    let l = nocomp.len();
    nocomp.truncate(l - 2);
    nocomp.extend_from_slice(&[0]); // compression_methods length 0
    assert!(ClientHelloFields::parse(&nocomp).is_err());
    // A 255-octet cookie is accepted.
    assert!(ClientHelloFields::parse(&hello(&[1; 255], &[], &[0, 0x2F], None)).is_ok());
}

#[test]
fn stateless_cookie_covers_the_required_fields() {
    let g = gen_();
    let first = plain(b"");
    let c = cookie_for(&g, &first, 5);
    assert_eq!(c.len(), 32);
    assert!(c.len() <= MAX_COOKIE_LEN);
    let second = plain(&c);
    let f2 = ClientHelloFields::parse(&second).unwrap();
    assert!(g.verify(ADDR, &f2, 5));
    // Wrong address.
    assert!(!g.verify(&[192, 0, 2, 8, 0x13, 0x88], &f2, 5));
    assert!(!g.verify(&ADDR[..5], &f2, 5));
    // Each covered field changed with the cookie kept makes it invalid.
    let mut v = second.clone();
    v[1] ^= 1; // version
    assert!(!g.verify(ADDR, &ClientHelloFields::parse(&v).unwrap(), 5));
    let mut v = second.clone();
    v[2] ^= 1; // random
    assert!(!g.verify(ADDR, &ClientHelloFields::parse(&v).unwrap(), 5));
    let v = hello(
        &c,
        &[9, 8, 6],
        &[0xC0, 0x2B, 0xC0, 0x2F],
        Some(&[0, 23, 0, 0]),
    );
    assert!(
        !g.verify(ADDR, &ClientHelloFields::parse(&v).unwrap(), 5),
        "session_id"
    );
    let v = hello(
        &c,
        &[9, 8, 7],
        &[0xC0, 0x2B, 0xC0, 0x30],
        Some(&[0, 23, 0, 0]),
    );
    assert!(
        !g.verify(ADDR, &ClientHelloFields::parse(&v).unwrap(), 5),
        "cipher_suites"
    );
    let mut v = second.clone();
    let i = v.len() - 2 - 4 - 1; // the compression method octet
    v[i] = 1;
    assert!(
        !g.verify(ADDR, &ClientHelloFields::parse(&v).unwrap(), 5),
        "compression"
    );
    // Extensions are not covered.
    let v = hello(&c, &[9, 8, 7], &[0xC0, 0x2B, 0xC0, 0x2F], None);
    assert!(g.verify(ADDR, &ClientHelloFields::parse(&v).unwrap(), 5));
    // Framing: moving a byte between session_id and the start of the suites cannot collide.
    let a = hello(b"", &[1, 2], &[0, 4], None);
    let b = hello(b"", &[1], &[2, 0, 4], None);
    // (b has an odd-length suites vector and is rejected before it could collide)
    assert!(ClientHelloFields::parse(&b).is_err());
    let _ = a;
    // Bad cookies: every single-octet flip, truncation and extension.
    for i in 0..c.len() {
        let mut bad = c.clone();
        bad[i] ^= 0x80;
        assert!(
            !g.verify(ADDR, &ClientHelloFields::parse(&plain(&bad)).unwrap(), 5),
            "flip {i}"
        );
    }
    for n in 0..c.len() {
        assert!(!g.verify(ADDR, &ClientHelloFields::parse(&plain(&c[..n])).unwrap(), 5));
    }
    let mut longer = c.clone();
    longer.push(0);
    assert!(!g.verify(ADDR, &ClientHelloFields::parse(&plain(&longer)).unwrap(), 5));
    // A different secret does not verify.
    let other = CookieGenerator::<Sha256>::new([0x22; 32]);
    assert!(!other.verify(ADDR, &f2, 5));
}

#[test]
fn cookie_matches_a_hand_computed_hmac() {
    // The documented input layout, built independently with the crate's HMAC.
    use tlskit::hmac::Hmac;
    let body = plain(b"");
    let f = ClientHelloFields::parse(&body).unwrap();
    let mut m = Vec::new();
    m.extend_from_slice(&7u64.to_be_bytes());
    m.extend_from_slice(&(ADDR.len() as u16).to_be_bytes());
    m.extend_from_slice(ADDR);
    m.extend_from_slice(&[0xFE, 0xFD]);
    m.extend_from_slice(f.random);
    m.push(3);
    m.extend_from_slice(&[9, 8, 7]);
    m.extend_from_slice(&[0, 4, 0xC0, 0x2B, 0xC0, 0x2F, 1, 0]);
    let want = Hmac::<Sha256>::mac(&[0x11; 32], &m);
    assert_eq!(gen_().generate(ADDR, &f, 7).unwrap(), want.as_bytes());
}

#[test]
fn cookie_time_bucket_and_secret_rotation() {
    let mut g = gen_();
    let body = plain(b"");
    let c = cookie_for(&g, &body, 10);
    let with = |c: &[u8]| plain(c);
    let ok = |g: &CookieGenerator<Sha256>, c: &[u8], bucket: u64| {
        g.verify(ADDR, &ClientHelloFields::parse(&with(c)).unwrap(), bucket)
    };
    assert!(ok(&g, &c, 10));
    assert!(ok(&g, &c, 11), "one bucket of grace");
    assert!(!ok(&g, &c, 12));
    assert!(!ok(&g, &c, 9), "a cookie from the future is refused");
    assert!(!ok(&g, &c, 0));
    // Rotation: the previous secret still verifies, the one before it does not.
    g.rotate([0x33; 32]);
    assert!(ok(&g, &c, 10));
    let c2 = cookie_for(&g, &body, 10);
    assert_ne!(c, c2);
    assert!(ok(&g, &c2, 10));
    g.rotate([0x44; 32]);
    assert!(!ok(&g, &c, 10), "two rotations ago");
    assert!(ok(&g, &c2, 10));
    // Bucket 0 does not underflow.
    let g0 = gen_();
    let c0 = cookie_for(&g0, &body, 0);
    assert!(ok(&g0, &c0, 0));
    assert!(ok(&g0, &c0, 1));
    // Debug never shows a secret.
    let dbg = format!("{g:?}");
    assert!(
        !dbg.contains("17") && !dbg.contains("0x44") && !dbg.contains("68"),
        "{dbg}"
    );
}

#[test]
fn server_decision_hello_verify_request_then_proceed() {
    let g = gen_();
    let first = plain(b"");
    let v = g.respond(ADDR, &first, DTLS12, 3).unwrap();
    let Verdict::HelloVerifyRequest(hvr) = v else {
        panic!("expected HelloVerifyRequest")
    };
    let parsed = HelloVerifyRequest::parse(&hvr).unwrap();
    assert_eq!(parsed.server_version, DTLS12);
    // The client echoes the cookie and the server proceeds, statelessly.
    let mut client = CookieExchange::default();
    let echo = client.on_hello_verify_request(&hvr).unwrap().to_vec();
    assert_eq!(
        g.respond(ADDR, &plain(&echo), DTLS12, 3).unwrap(),
        Verdict::Proceed
    );
    // A bad cookie is handled like none: a fresh HelloVerifyRequest, not an error.
    let bad = g.respond(ADDR, &plain(&[0xEE; 32]), DTLS12, 3).unwrap();
    assert_eq!(bad, Verdict::HelloVerifyRequest(hvr.clone()));
    // A cookie from another address gets a new one for this address.
    let moved = g
        .respond(&[198, 51, 100, 1, 0, 9], &plain(&echo), DTLS12, 3)
        .unwrap();
    assert!(matches!(moved, Verdict::HelloVerifyRequest(_)));
    // Garbage is an error, never a panic.
    assert!(g.respond(ADDR, &first[..40], DTLS12, 3).is_err());
    assert!(g.respond(&vec![0u8; 70000], &first, DTLS12, 3).is_err());
}
