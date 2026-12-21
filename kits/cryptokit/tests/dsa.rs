//! DSA: RFC 6979 appendix A.2.1 and A.2.2 (the key pairs, the deterministic nonce `k` and `r`, `s` for five hashes and two
//! messages), RFC 6955 appendix C, RFC 2536's layouts, DER and raw signatures, key checks and the policy. Sources are in
//! `docs/sources.md`; the vector files in `docs/vectors.md`. The Wycheproof files are in `tests/wycheproof_dsa.rs`.
#![cfg(all(feature = "dsa", feature = "sha1", feature = "sha2", feature = "hmac"))]
#![allow(clippy::pedantic, clippy::type_complexity)]

use cryptokit::dsa::{
    self, HmacOf, Parameters, PublicKey, SecretKey, Signature, dns, parse_der, sign_deterministic,
    sign_integer_with_nonce, sign_with_nonce, verify, verify_der, verify_integer,
};
use cryptokit::error::Error;
use cryptokit::hash::Hash;
use cryptokit::policy::Policy;
use cryptokit::sha1::Sha1;
use cryptokit::sha2::{Sha224, Sha256, Sha384, Sha512};

const RFC6979: &str = include_str!("data/rfc6979_dsa.tsv");
const RFC6955: &str = include_str!("data/rfc6955_dlsig.tsv");
const ORACLE: &str = include_str!("data/dsa_6979_oracle.tsv");

fn unhex(s: &str) -> Vec<u8> {
    let s = if s.len() % 2 == 1 {
        format!("0{s}")
    } else {
        s.to_owned()
    };
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn digest(name: &str, msg: &[u8]) -> Vec<u8> {
    match name {
        "SHA-1" => Sha1::digest(msg).as_bytes().to_vec(),
        "SHA-224" => Sha224::digest(msg).as_bytes().to_vec(),
        "SHA-256" => Sha256::digest(msg).as_bytes().to_vec(),
        "SHA-384" => Sha384::digest(msg).as_bytes().to_vec(),
        "SHA-512" => Sha512::digest(msg).as_bytes().to_vec(),
        other => panic!("hash {other}"),
    }
}

fn deterministic(name: &str, key: &SecretKey, d: &[u8]) -> Signature {
    match name {
        "SHA-1" => sign_deterministic(key, d, &HmacOf::<Sha1>::default()),
        "SHA-224" => sign_deterministic(key, d, &HmacOf::<Sha224>::default()),
        "SHA-256" => sign_deterministic(key, d, &HmacOf::<Sha256>::default()),
        "SHA-384" => sign_deterministic(key, d, &HmacOf::<Sha384>::default()),
        "SHA-512" => sign_deterministic(key, d, &HmacOf::<Sha512>::default()),
        other => panic!("hash {other}"),
    }
    .unwrap()
}

struct Set {
    p: Vec<u8>,
    q: Vec<u8>,
    g: Vec<u8>,
    x: Vec<u8>,
    y: Vec<u8>,
    /// `(hash, message, k, r, s)`
    sigs: Vec<(String, String, Vec<u8>, Vec<u8>, Vec<u8>)>,
}

fn set(name: &str) -> Set {
    let mut s = Set {
        p: vec![],
        q: vec![],
        g: vec![],
        x: vec![],
        y: vec![],
        sigs: vec![],
    };
    for line in RFC6979.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        if f.get(1) != Some(&name) {
            continue;
        }
        match f[0] {
            "param" => {
                let v = unhex(f[3]);
                match f[2] {
                    "p" => s.p = v,
                    "q" => s.q = v,
                    "g" => s.g = v,
                    "x" => s.x = v,
                    "y" => s.y = v,
                    other => panic!("{other}"),
                }
            }
            "sig" => s.sigs.push((
                f[2].to_owned(),
                f[3].to_owned(),
                unhex(f[4]),
                unhex(f[5]),
                unhex(f[6]),
            )),
            other => panic!("{other}"),
        }
    }
    assert_eq!(s.sigs.len(), 10, "{name}");
    s
}

/// RFC 6979 A.2.1 and A.2.2: the key pair is consistent, and every one of the ten signatures per set is reproduced
/// exactly by deterministic signing, by signing with the RFC's own `k`, verifies raw and DER, and breaks when the message,
/// the signature or the key changes.
#[test]
fn rfc6979_dsa_vectors() {
    for name in ["dsa1024_160", "dsa2048_256"] {
        let s = set(name);
        let params = Parameters::new(&s.p, &s.q, &s.g).unwrap();
        params.validate_strong(8).unwrap();
        assert!(params.is_fips_186_4_size());
        let key = SecretKey::from_bytes(&params, &s.x).unwrap();
        let public = key.public_key();
        assert_eq!(
            public.y_be(),
            {
                let mut y = vec![0; params.prime_len() - s.y.len()];
                y.extend_from_slice(&s.y);
                y
            },
            "{name} y = g^x"
        );
        assert_eq!(PublicKey::from_bytes(&params, &s.y).unwrap(), public);
        key.check_pair(&public).unwrap();
        for (hash, msg, k, r, sv) in &s.sigs {
            let d = digest(hash, msg.as_bytes());
            let want_raw = {
                let n = params.scalar_len();
                let pad = |v: &[u8]| {
                    let mut out = vec![0; n - v.len()];
                    out.extend_from_slice(v);
                    out
                };
                [pad(r), pad(sv)].concat()
            };
            let sig = deterministic(hash, &key, &d);
            assert_eq!(sig.to_bytes(), want_raw, "{name} {hash} {msg}");
            // the RFC's k, supplied as a nonce, gives the same signature
            let mut k_padded = vec![0; params.scalar_len() - k.len()];
            k_padded.extend_from_slice(k);
            assert_eq!(
                sign_with_nonce(&key, &d, &k_padded).unwrap().to_bytes(),
                want_raw
            );
            verify(&public, &d, &want_raw).unwrap();
            verify_der(&public, &d, &sig.to_der()).unwrap();
            // a different message, a flipped bit in r or s, and a different key all fail
            let other = digest(hash, b"samplf");
            assert!(verify(&public, &other, &want_raw).is_err());
            for at in [0, want_raw.len() / 2, want_raw.len() - 1] {
                let mut bad = want_raw.clone();
                bad[at] ^= 0x01;
                assert!(verify(&public, &d, &bad).is_err(), "bit at {at}");
            }
            let other_key = SecretKey::from_bytes(&params, &{
                let mut x = s.x.clone();
                let last = x.len() - 1;
                x[last] ^= 0x02;
                x
            })
            .unwrap();
            assert!(verify(&other_key.public_key(), &d, &want_raw).is_err());
        }
    }
}

/// The bits2int rule for a digest longer than `q` and shorter than `q`: 1024/160 with SHA-512 (512 bits cut to 160) is the
/// RFC 6979 vector above; here a digest shorter than `q` is zero-extended on the left, which `sign` and `verify` share.
#[test]
fn a_short_digest_is_extended_on_the_left_and_a_long_one_cut_on_the_right() {
    let s = set("dsa2048_256");
    let params = Parameters::new(&s.p, &s.q, &s.g).unwrap();
    let key = SecretKey::from_bytes(&params, &s.x).unwrap();
    let public = key.public_key();
    let k = vec![0x42; 32];
    let short = [0x11u8; 20];
    let sig = sign_with_nonce(&key, &short, &k).unwrap();
    verify(&public, &short, &sig.to_bytes()).unwrap();
    let mut padded = vec![0u8; 12];
    padded.extend_from_slice(&short);
    verify(&public, &padded, &sig.to_bytes()).unwrap();
    // a 64-octet digest is cut to its first 32 octets
    let long: Vec<u8> = (0..64).collect();
    let sig = sign_with_nonce(&key, &long, &k).unwrap();
    verify(&public, &long[..32], &sig.to_bytes()).unwrap();
    let mut changed = long.clone();
    changed[40] ^= 1;
    verify(&public, &changed, &sig.to_bytes()).unwrap();
    changed[3] ^= 1;
    assert!(verify(&public, &changed, &sig.to_bytes()).is_err());
}

/// RFC 6955 appendix C: a 1024-bit `p` with a 256-bit `q`, whose value signed is the 255-bit integer the RFC prints
/// (`bits2int` is not what it uses, so the integer goes in directly): the key pair is consistent, the printed `(r, s)`
/// verifies as raw and as the RFC's DER encoding, and a changed `m`, `r` or `s` does not. These parameters have a
/// `q` that is not one of the FIPS 186-4 sizes, which is the case RFC 6955 exists for.
#[test]
fn rfc6955_appendix_c_discrete_log_signature() {
    let field = |name: &str| -> Vec<u8> {
        unhex(
            RFC6955
                .lines()
                .filter(|l| !l.starts_with('#'))
                .find_map(|l| l.strip_prefix(&format!("{name}\t")))
                .unwrap(),
        )
    };
    let params = Parameters::new(&field("p"), &field("q"), &field("g")).unwrap();
    params.validate_strong(16).unwrap();
    assert_eq!((params.l(), params.n()), (1024, 256));
    assert!(!params.is_fips_186_4_size());
    let key = SecretKey::from_bytes(&params, &field("x")).unwrap();
    let public = key.public_key();
    assert_eq!(public.y_be(), field("y"));
    let mut raw = field("r");
    raw.extend_from_slice(&field("s"));
    let m = field("m");
    verify_integer(&public, &m, &raw).unwrap();
    // the RFC prints the DER form: 30 45 02 21 00 r 02 20 s
    let mut der = vec![0x30, 0x45, 0x02, 0x21, 0x00];
    der.extend_from_slice(&field("r"));
    der.extend_from_slice(&[0x02, 0x20]);
    der.extend_from_slice(&field("s"));
    assert_eq!(parse_der(&der, 32).unwrap(), raw);
    assert_eq!(dsa::encode_der(&raw).unwrap(), der);
    // m changed, and m not below q
    let mut bad_m = m.clone();
    bad_m[31] ^= 1;
    assert!(verify_integer(&public, &bad_m, &raw).is_err());
    assert!(verify_integer(&public, &params.q_be(), &raw).is_err());
    assert!(verify_integer(&public, &[0xff; 32], &raw).is_err());
    // signing the same integer with the nonce of the verification below gives a signature that verifies
    let k = vec![0x37; 32];
    let sig = sign_integer_with_nonce(&key, &m, &k).unwrap();
    verify_integer(&public, &m, &sig.to_bytes()).unwrap();
    assert!(sign_integer_with_nonce(&key, &params.q_be(), &k).is_err());
}

fn rfc6979_1024() -> (Parameters, SecretKey, PublicKey) {
    let s = set("dsa1024_160");
    let params = Parameters::new(&s.p, &s.q, &s.g).unwrap();
    let key = SecretKey::from_bytes(&params, &s.x).unwrap();
    let public = key.public_key();
    (params, key, public)
}

/// Nonce rules: the width, the range `[1, q - 1]`, and a refused `r = 0` or `s = 0`.
#[test]
fn nonces_are_range_checked() {
    let (params, key, public) = rfc6979_1024();
    let d = digest("SHA-256", b"sample");
    assert_eq!(
        sign_with_nonce(&key, &d, &[1; 19]).unwrap_err(),
        Error::Truncated
    );
    assert!(matches!(
        sign_with_nonce(&key, &d, &[1; 21]).unwrap_err(),
        Error::TooLong(_)
    ));
    assert!(sign_with_nonce(&key, &d, &[0; 20]).is_err());
    assert!(sign_with_nonce(&key, &d, &params.q_be()).is_err());
    assert!(sign_with_nonce(&key, &d, &[0xff; 20]).is_err());
    let mut q_minus_1 = params.q_be();
    *q_minus_1.last_mut().unwrap() -= 1;
    let sig = sign_with_nonce(&key, &d, &q_minus_1).unwrap();
    verify(&public, &d, &sig.to_bytes()).unwrap();
    let mut one = vec![0u8; 20];
    one[19] = 1;
    let sig = sign_with_nonce(&key, &d, &one).unwrap();
    verify(&public, &d, &sig.to_bytes()).unwrap();
    // k = 1 gives r = g mod q
    let g_mod_q = {
        use cryptokit::bignum::Uint;
        let g = Uint::from_be_bytes(&params.g_be()).unwrap();
        let q = Uint::from_be_bytes(&params.q_be()).unwrap();
        g.rem(&q).unwrap().to_be_bytes_padded(20).unwrap()
    };
    assert_eq!(sig.r(), &g_mod_q[..]);
}

/// Raw and DER encodings: the width, strict DER, and the range of `r` and `s`.
#[test]
fn raw_and_der_forms() {
    let (params, key, public) = rfc6979_1024();
    let d = digest("SHA-1", b"sample");
    let sig = deterministic("SHA-1", &key, &d);
    let raw = sig.to_bytes();
    assert_eq!(raw.len(), 2 * params.scalar_len());
    assert!(matches!(
        verify(&public, &d, &raw[1..]).unwrap_err(),
        Error::Truncated
    ));
    let mut long = raw.clone();
    long.push(0);
    assert!(matches!(
        verify(&public, &d, &long).unwrap_err(),
        Error::TooLong(_)
    ));
    // r = 0, s = 0, r = q, s = q + anything
    let n = params.scalar_len();
    let q = params.q_be();
    for (r, s) in [
        (vec![0; n], raw[n..].to_vec()),
        (raw[..n].to_vec(), vec![0; n]),
        (q.clone(), raw[n..].to_vec()),
        (raw[..n].to_vec(), q.clone()),
        (vec![0xff; n], raw[n..].to_vec()),
    ] {
        let mut bad = r;
        bad.extend_from_slice(&s);
        assert!(verify(&public, &d, &bad).is_err());
    }
    // DER round trip, and what strict DER refuses
    let der = sig.to_der();
    verify_der(&public, &d, &der).unwrap();
    assert_eq!(parse_der(&der, n).unwrap(), raw);
    for bad in [
        vec![],
        vec![0x31, 0x00],
        der[..der.len() - 1].to_vec(),
        [&der[..], &[0u8]].concat(),
        // a non-minimal length: 30 81 LL where LL < 128
        [vec![0x30, 0x81, der[1]], der[2..].to_vec()].concat(),
        // an extra leading zero in r
        {
            let mut v = der.clone();
            v[1] += 1;
            v[3] += 1;
            v.insert(4, 0);
            v
        },
        // a negative r (the pad octet removed from a value whose top bit is set)
        vec![0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01],
        // an empty INTEGER
        vec![0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x01],
        // INTEGER wider than q
        {
            let mut body = vec![0x02, 0x16, 0x01];
            body.extend_from_slice(&[0x55; 21]);
            body.extend_from_slice(&[0x02, 0x01, 0x01]);
            let mut v = vec![0x30, u8::try_from(body.len()).unwrap()];
            v.extend_from_slice(&body);
            v
        },
        // BER indefinite length
        vec![0x30, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00, 0x00],
    ] {
        assert!(verify_der(&public, &d, &bad).is_err(), "{bad:02x?}");
    }
    // the shortest signature (r = 1, s = 1) and one needing the long form of a length: a 2048-bit group
    assert_eq!(
        dsa::encode_der(&[0, 1, 0, 1]).unwrap(),
        vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]
    );
    let mut wide = vec![0x80; 2 * 130];
    wide[0] = 0x7f;
    let der = dsa::encode_der(&wide).unwrap();
    assert_eq!(&der[..3], &[0x30, 0x82, 0x01]);
    assert_eq!(parse_der(&der, 130).unwrap(), wide);
}

/// Key checks: the private range, the public subgroup, and pair consistency.
#[test]
fn keys_are_checked() {
    let s = set("dsa1024_160");
    let params = Parameters::new(&s.p, &s.q, &s.g).unwrap();
    let q = params.q_be();
    assert!(SecretKey::from_bytes(&params, &[]).is_err());
    assert!(SecretKey::from_bytes(&params, &[0; 20]).is_err());
    assert!(SecretKey::from_bytes(&params, &q).is_err());
    assert!(matches!(
        SecretKey::from_bytes(&params, &[1; 21]).unwrap_err(),
        Error::TooLong(_)
    ));
    // a short key is padded: 1 gives y = g
    let one = SecretKey::from_bytes(&params, &[1]).unwrap();
    assert_eq!(one.public_key().y_be(), params.g_be());
    let mut q_minus_1 = q.clone();
    *q_minus_1.last_mut().unwrap() -= 1;
    SecretKey::from_bytes(&params, &q_minus_1).unwrap();
    // public keys: 0, 1, p - 1, p, and a value outside the subgroup
    let p = params.p_be();
    let mut p_minus_1 = p.clone();
    *p_minus_1.last_mut().unwrap() -= 1;
    for bad in [vec![0], vec![1], p_minus_1.clone(), p.clone(), vec![2]] {
        assert!(PublicKey::from_bytes(&params, &bad).is_err(), "{bad:02x?}");
    }
    // key pair consistency
    let key = SecretKey::from_bytes(&params, &s.x).unwrap();
    let other = SecretKey::from_bytes(&params, &s.x[..19]).unwrap();
    key.check_pair(&key.public_key()).unwrap();
    assert!(key.check_pair(&other.public_key()).is_err());
    // random octets: the candidate is tested, then incremented
    let k = SecretKey::from_random_octets(&params, &[0; 20]).unwrap();
    assert_eq!(k.public_key().y_be(), params.g_be(), "c = 0 gives x = 1");
    assert!(SecretKey::from_random_octets(&params, &[0xff; 20]).is_err());
    assert_eq!(
        SecretKey::from_random_octets(&params, &[0; 19]).unwrap_err(),
        Error::Truncated
    );
    let mut q_minus_2 = q.clone();
    *q_minus_2.last_mut().unwrap() -= 2;
    let top = SecretKey::from_random_octets(&params, &q_minus_2).unwrap();
    assert_eq!(
        top.public_key(),
        SecretKey::from_bytes(&params, &q_minus_1)
            .unwrap()
            .public_key()
    );
    assert!(SecretKey::from_random_octets(&params, &q_minus_1).is_err());
    // Debug shows nothing of the key
    assert_eq!(format!("{key:?}"), "DSA SecretKey(..)");
}

/// Parameter checks: structure, order, primality.
#[test]
fn parameters_are_checked() {
    let s = set("dsa1024_160");
    let ok = |p: &[u8], q: &[u8], g: &[u8]| Parameters::new(p, q, g);
    assert!(ok(&s.p, &s.q, &s.g).is_ok());
    // q does not divide p - 1
    let mut q_bad = s.q.clone();
    *q_bad.last_mut().unwrap() ^= 2;
    assert!(ok(&s.p, &q_bad, &s.g).is_err());
    // even p, even q, g = 0, 1, p, and a g of the wrong order
    let mut p_even = s.p.clone();
    *p_even.last_mut().unwrap() ^= 1;
    assert!(ok(&p_even, &s.q, &s.g).is_err());
    let mut q_even = s.q.clone();
    *q_even.last_mut().unwrap() ^= 1;
    assert!(ok(&s.p, &q_even, &s.g).is_err());
    assert!(ok(&s.p, &s.q, &[0]).is_err());
    assert!(ok(&s.p, &s.q, &[1]).is_err());
    assert!(ok(&s.p, &s.q, &s.p).is_err());
    assert!(
        ok(&s.p, &s.q, &[2]).is_err(),
        "2 does not have order q here"
    );
    // a composite p that passes the structural checks and is caught by the primality test: p = 91 = 7 * 13, q = 3
    // divides 90, and 9 has order 3 modulo 91
    let params = Parameters::new(&[91], &[3], &[9]).unwrap();
    assert_eq!(
        params.validate_strong(4).unwrap_err(),
        Error::Invalid("dsa p is not prime")
    );
    // a small real group: p = 23, q = 11, g = 4
    let small = Parameters::new(&[23], &[11], &[4]).unwrap();
    small.validate_strong(4).unwrap();
    assert!(!small.is_fips_186_4_size());
    assert_eq!(format!("{small:?}"), "dsa::Parameters { L: 5, N: 4, .. }");
}

/// A tiny group, p = 23, q = 11, g = 4, against the definition computed with machine integers: every private key,
/// nonce and digest signs to the `(r, s)` the formulas of RFC 6979 2.4 give (or is refused exactly when `r` or `s` is
/// zero), and every `(r, s)` pair in `[0, 12)` verifies exactly when RFC 6955 5.3 says. Deterministic signing finds a
/// nonce for every digest.
#[test]
fn a_tiny_group_agrees_with_the_definition_exhaustively() {
    const P: u64 = 23;
    const Q: u64 = 11;
    const G: u64 = 4;
    let pow = |b: u64, e: u64| (0..e).fold(1u64, |acc, _| acc * b % P);
    let inv = |a: u64| (1..Q).find(|w| a * w % Q == 1).unwrap();
    let params = Parameters::new(&[23], &[11], &[4]).unwrap();
    for x in 1u64..Q {
        let key = SecretKey::from_bytes(&params, &[u8::try_from(x).unwrap()]).unwrap();
        let public = key.public_key();
        let y = pow(G, x);
        assert_eq!(public.y_be(), vec![u8::try_from(y).unwrap()]);
        // a one-octet digest has 8 bits and q has 4: the leftmost 4 bits are the integer (RFC 6979 2.3.2)
        for h in (0u64..256).step_by(7) {
            let m = (h >> 4) % Q;
            for k in 1u64..Q {
                let r = pow(G, k) % Q;
                let s = if r == 0 { 0 } else { inv(k) * (m + x * r) % Q };
                let got = sign_with_nonce(
                    &key,
                    &[u8::try_from(h).unwrap()],
                    &[u8::try_from(k).unwrap()],
                );
                if r == 0 || s == 0 {
                    assert_eq!(
                        got.unwrap_err(),
                        Error::Invalid("nonce gives r or s equal to zero")
                    );
                } else {
                    let got = got.unwrap();
                    assert_eq!(
                        got.to_bytes(),
                        vec![u8::try_from(r).unwrap(), u8::try_from(s).unwrap()]
                    );
                }
            }
            // `r` and `s` past `q` too: `s + q` reduces to a valid `s` and must still be refused (RFC 6955 5.3 step 4)
            for r in 0u64..=2 * Q {
                for s in 0u64..=2 * Q + 2 {
                    let want = if r == 0 || r >= Q || s == 0 || s >= Q {
                        false
                    } else {
                        let w = inv(s);
                        let (u1, u2) = (m * w % Q, r * w % Q);
                        pow(G, u1) * pow(y, u2) % P % Q == r
                    };
                    let sig = [u8::try_from(r).unwrap(), u8::try_from(s).unwrap()];
                    assert_eq!(
                        verify(&public, &[u8::try_from(h).unwrap()], &sig).is_ok(),
                        want,
                        "x {x} h {h} r {r} s {s}"
                    );
                }
            }
            let sig = sign_deterministic(
                &key,
                &[u8::try_from(h).unwrap()],
                &HmacOf::<Sha256>::default(),
            )
            .unwrap();
            verify(&public, &[u8::try_from(h).unwrap()], &sig.to_bytes()).unwrap();
        }
    }
}

/// RFC 2536: the KEY and SIG record layouts, sized from `T`, for a 512-bit `p` (`T = 0`), a 1024-bit `p` (`T = 8`) and the
/// refusals (`T > 8`, wrong lengths, a `Q` that is not 160 bits, a `p` that is not `64 + 8 T` octets).
#[test]
fn rfc2536_layouts() {
    let (params, key, public) = rfc6979_1024();
    let rdata = dns::encode_key(&public).unwrap();
    assert_eq!(rdata.len(), 1 + 20 + 3 * 128);
    assert_eq!(rdata[0], 8, "T for a 1024-bit p");
    assert_eq!(&rdata[1..21], &params.q_be()[..]);
    assert_eq!(&rdata[21..21 + 128], &params.p_be()[..]);
    assert_eq!(dns::decode_key(&rdata).unwrap(), public);
    // refusals
    assert!(matches!(
        dns::decode_key(&[]).unwrap_err(),
        Error::Truncated
    ));
    assert!(matches!(
        dns::decode_key(&rdata[..rdata.len() - 1]).unwrap_err(),
        Error::Truncated
    ));
    let mut long = rdata.clone();
    long.push(0);
    assert!(matches!(
        dns::decode_key(&long).unwrap_err(),
        Error::TooLong(_)
    ));
    let mut t9 = rdata.clone();
    t9[0] = 9;
    assert!(matches!(
        dns::decode_key(&t9).unwrap_err(),
        Error::Unsupported(_)
    ));
    let mut small_q = rdata.clone();
    small_q[1] &= 0x7f;
    assert!(dns::decode_key(&small_q).is_err());
    let mut small_p = rdata.clone();
    small_p[21] &= 0x7f;
    assert!(dns::decode_key(&small_p).is_err());
    // the other parameter sets cannot be written
    let s = set("dsa2048_256");
    let big = Parameters::new(&s.p, &s.q, &s.g).unwrap();
    let big_pub = SecretKey::from_bytes(&big, &s.x).unwrap().public_key();
    assert!(dns::encode_key(&big_pub).is_err());
    // signatures: T || R || S
    let d = digest("SHA-1", b"sample");
    let sig = deterministic("SHA-1", &key, &d);
    let wire = dns::encode_signature(8, &sig).unwrap();
    assert_eq!(wire.len(), 41);
    let (t, raw) = dns::decode_signature(&wire).unwrap();
    assert_eq!(t, 8);
    verify(&public, &d, &raw).unwrap();
    assert!(dns::encode_signature(9, &sig).is_err());
    assert!(dns::decode_signature(&wire[..40]).is_err());
    let mut t9 = wire.clone();
    t9[0] = 9;
    assert!(dns::decode_signature(&t9).is_err());
    assert!(dns::encode_signature(0, &deterministic_2048()).is_err());
}

fn deterministic_2048() -> Signature {
    let s = set("dsa2048_256");
    let params = Parameters::new(&s.p, &s.q, &s.g).unwrap();
    let key = SecretKey::from_bytes(&params, &s.x).unwrap();
    deterministic("SHA-256", &key, &digest("SHA-256", b"sample"))
}

/// RFC 2536 allows a 512-bit `p`: a 512-bit group built here from a 160-bit prime `q` and `p = k q + 1`, with the key
/// written and read back as KEY RDATA with `T = 0`.
#[test]
fn rfc2536_t0_group() {
    use cryptokit::bignum::Uint;
    // q: the RFC 6979 160-bit prime. p: the least prime of the form k * q + 1 above 2^511 with k even.
    let s = set("dsa1024_160");
    let q = Uint::from_be_bytes(&s.q).unwrap();
    let mut k = Uint::one().shl(511).unwrap().divrem(&q).unwrap().0;
    if k.is_odd() {
        k = k.add(&Uint::one()).unwrap();
    }
    let p = loop {
        let cand = k.mul(&q).unwrap().add(&Uint::one()).unwrap();
        if cand.bits() == 512 && cand.is_probable_prime(20) {
            break cand;
        }
        k = k.add(&Uint::from_u64(2)).unwrap();
    };
    // g = h^((p-1)/q) for the least h > 1 that does not give 1
    let e = p.sub(&Uint::one()).unwrap().divrem(&q).unwrap().0;
    let mut h = 2u64;
    let g = loop {
        let g = Uint::from_u64(h).mod_exp(&e, &p).unwrap();
        if !g.is_one() {
            break g;
        }
        h += 1;
    };
    let params = Parameters::new(&p.to_be_bytes(), &s.q, &g.to_be_bytes()).unwrap();
    params.validate_strong(10).unwrap();
    assert_eq!((params.l(), params.n()), (512, 160));
    let key = SecretKey::from_bytes(&params, &s.x).unwrap();
    let public = key.public_key();
    let rdata = dns::encode_key(&public).unwrap();
    assert_eq!(rdata[0], 0);
    assert_eq!(rdata.len(), 1 + 20 + 3 * 64);
    assert_eq!(dns::decode_key(&rdata).unwrap(), public);
    let d = digest("SHA-1", b"sample");
    let sig = deterministic("SHA-1", &key, &d);
    verify(&public, &d, &sig.to_bytes()).unwrap();
}

/// The policy: PERMISSIVE refuses nothing, FIPS refuses every signature but verifies from 512/160, and a custom floor
/// applies to either.
#[test]
fn policy_wrappers() {
    let (params, key, public) = rfc6979_1024();
    let d = digest("SHA-1", b"sample");
    let h = HmacOf::<Sha1>::default();
    let sig = dsa::sign_deterministic_under_policy(&key, &d, &h, &Policy::PERMISSIVE).unwrap();
    dsa::verify_under_policy(&public, &d, &sig.to_bytes(), &Policy::PERMISSIVE).unwrap();
    dsa::verify_der_under_policy(&public, &d, &sig.to_der(), &Policy::FIPS).unwrap();
    assert!(matches!(
        dsa::sign_deterministic_under_policy(&key, &d, &h, &Policy::FIPS).unwrap_err(),
        Error::Policy(_)
    ));
    assert!(matches!(
        dsa::sign_with_nonce_under_policy(&key, &d, &[1; 20], &Policy::FIPS).unwrap_err(),
        Error::Policy(_)
    ));
    let mut floor = Policy::PERMISSIVE;
    floor.dsa_min_verify_l = 2048;
    assert!(matches!(
        dsa::verify_under_policy(&public, &d, &sig.to_bytes(), &floor).unwrap_err(),
        Error::Policy(_)
    ));
    let mut no_dsa = Policy::PERMISSIVE;
    no_dsa.algs = no_dsa.algs.without(cryptokit::policy::Alg::Dsa);
    assert!(dsa::verify_under_policy(&public, &d, &sig.to_bytes(), &no_dsa).is_err());
    assert!(params.check_verify_under_policy(&Policy::CNSA2).is_err());
}

/// The HMAC of 6979 with a hash whose output is shorter and longer than `q`: SHA-1 against the 256-bit `q`, SHA-512
/// against the 160-bit `q` (both in the vectors above), and the same key with a zero-length HMAC refused.
#[test]
fn a_zero_length_hmac_is_refused() {
    struct Nothing;
    impl dsa::Hmac for Nothing {
        fn output_len(&self) -> usize {
            0
        }
        fn mac(&self, _: &[u8], _: &[&[u8]]) -> Vec<u8> {
            vec![]
        }
    }
    let (_, key, _) = rfc6979_1024();
    assert!(matches!(
        sign_deterministic(&key, &[0; 20], &Nothing).unwrap_err(),
        Error::Unsupported(_)
    ));
}

/// Parameter sets RFC 6979 does not publish, signed by `tests/data/dsa_6979_oracle.py` (an independent rendering of RFC 6979
/// 3.2 that first reproduces the 20 vectors of the RFC): a 4-bit `q` and a 170-bit `q` (neither a multiple of 8, so
/// `bits2int` shifts), RFC 5114's 2048/224 and 2048/256, each with SHA-1, -224, -256, -384 and -512 and two messages. The
/// nonce, `r` and `s` all match, and every signature verifies.
#[test]
fn deterministic_signing_matches_the_oracle_on_other_parameter_sets() {
    use std::collections::BTreeMap;
    let mut params: BTreeMap<String, BTreeMap<String, Vec<u8>>> = BTreeMap::new();
    let mut sigs = Vec::new();
    for line in ORACLE.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        if f[0] == "param" {
            params
                .entry(f[1].to_owned())
                .or_default()
                .insert(f[2].to_owned(), unhex(f[3]));
        } else {
            sigs.push(f.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
        }
    }
    assert_eq!(params.len(), 4);
    assert_eq!(sigs.len(), 40);
    for f in sigs {
        let (name, hash, msg) = (&f[1], &f[2], &f[3]);
        let ps = &params[name];
        let params = Parameters::new(&ps["p"], &ps["q"], &ps["g"]).unwrap();
        let key = SecretKey::from_bytes(&params, &ps["x"]).unwrap();
        let public = key.public_key();
        let d = digest(hash, msg.as_bytes());
        let sig = deterministic(hash, &key, &d);
        let n = params.scalar_len();
        let pad = |v: &[u8]| {
            let mut out = vec![0; n - v.len()];
            out.extend_from_slice(v);
            out
        };
        assert_eq!(sig.r(), &pad(&unhex(&f[5]))[..], "{name} {hash} {msg} r");
        assert_eq!(sig.s(), &pad(&unhex(&f[6]))[..], "{name} {hash} {msg} s");
        let mut k = unhex(&f[4]);
        k = pad(&k);
        assert_eq!(sign_with_nonce(&key, &d, &k).unwrap(), sig);
        verify(&public, &d, &sig.to_bytes()).unwrap();
    }
}

/// Hostile input never panics: random and structured byte strings through the DER parser, the verifier, the DNS decoders
/// and the key and parameter constructors, all of which answer with an error.
#[test]
fn hostile_input_is_an_error_not_a_panic() {
    let (params, _, public) = rfc6979_1024();
    let mut state = 0x1234_5678_9abc_def1u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let d = [0x5au8; 20];
    for round in 0..400 {
        let len = usize::try_from(next() % 140).unwrap();
        let junk: Vec<u8> = (0..len).map(|_| next().to_be_bytes()[0]).collect();
        let _ = verify(&public, &d, &junk);
        let _ = verify_der(&public, &d, &junk);
        let _ = parse_der(&junk, 20);
        let _ = dns::decode_key(&junk);
        let _ = dns::decode_signature(&junk);
        let _ = PublicKey::from_bytes(&params, &junk);
        let _ = SecretKey::from_bytes(&params, &junk);
        let _ = Parameters::new(&junk, &junk, &junk);
        let _ = Parameters::new(&params.p_be(), &junk, &junk);
        let mut structured = vec![
            0x30,
            u8::try_from(len % 120).unwrap(),
            0x02,
            u8::try_from(round % 30).unwrap(),
        ];
        structured.extend_from_slice(&junk);
        let _ = verify_der(&public, &d, &structured);
    }
    // an oversized digest and nonce
    assert!(
        sign_with_nonce(
            &SecretKey::from_bytes(&params, &[7]).unwrap(),
            &vec![1; 3000],
            &[1; 20]
        )
        .is_err()
    );
}

/// `pk.dsa.paramgen`: DSA domain parameter generation and validation from the seed (FIPS 186-4 A.1) is not built: the
/// standard is not served (`nist_info("fips186-4")` says unknown) and FIPS 186-5 4 sends the reader to it. Parameters are
/// supplied by the caller and tested with `Parameters::new` and `validate_strong`.
#[test]
#[ignore = "not implemented: pk.dsa.paramgen (FIPS 186-4 is not served)"]
fn paramgen() {
    panic!("not implemented: pk.dsa.paramgen");
}

/// `pk.dlsig.expand`: the digest expansion of RFC 6955 5.1 (a hash shorter than `q` is extended by `m = m | HASH(m)` and
/// cut) is not built: the text prints the width of `q` two ways (its definition of `L` and its worked example disagree by
/// one bit). The value `m` can be given directly (`verify_integer`).
#[test]
#[ignore = "not implemented: pk.dlsig.expand (RFC 6955 5.1 is ambiguous about L)"]
fn dlsig_expand() {
    panic!("not implemented: pk.dlsig.expand");
}
