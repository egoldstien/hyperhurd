//! What the Wycheproof ECDSA and ECDH runners of the extra prime curves (P-224, P-192, Brainpool) share: the digest
//! each file names, the verification of one ECDSA case, and a small `SubjectPublicKeyInfo` reader for the ECDH files that
//! carry keys only as DER.
#![allow(dead_code, reason = "each test crate uses a different subset")]

use cryptokit::sha2::{sha224, sha256, sha384, sha512};
use cryptokit::sha3::{Shake128, Shake256, sha3_224, sha3_256, sha3_384, sha3_512};

pub fn digest(name: &str, msg: &[u8]) -> Vec<u8> {
    match name {
        "SHA-224" => sha224(msg).to_vec(),
        "SHA-256" => sha256(msg).to_vec(),
        "SHA-384" => sha384(msg).to_vec(),
        "SHA-512" => sha512(msg).to_vec(),
        "SHA3-224" => sha3_224(msg).to_vec(),
        "SHA3-256" => sha3_256(msg).to_vec(),
        "SHA3-384" => sha3_384(msg).to_vec(),
        "SHA3-512" => sha3_512(msg).to_vec(),
        "SHAKE128" => {
            let mut out = vec![0; 32];
            let mut h = Shake128::new();
            h.absorb(msg);
            h.finalize_xof().squeeze(&mut out);
            out
        }
        "SHAKE256" => {
            let mut out = vec![0; 64];
            let mut h = Shake256::new();
            h.absorb(msg);
            h.finalize_xof().squeeze(&mut out);
            out
        }
        other => panic!("unexpected hash {other}"),
    }
}

/// The private key as `len` big-endian octets: the files write it with or without leading zero octets.
pub fn pad(mut v: Vec<u8>, len: usize) -> Vec<u8> {
    while v.len() > len && v[0] == 0 {
        v.remove(0);
    }
    assert!(v.len() <= len, "scalar wider than {len} octets");
    let mut out = vec![0; len - v.len()];
    out.extend(v);
    out
}

/// One DER element `(tag, content)` and the rest, under definite minimal lengths only.
fn der_take(input: &[u8]) -> Result<(u8, &[u8], &[u8]), &'static str> {
    let (&tag, rest) = input.split_first().ok_or("empty")?;
    let (&l0, rest) = rest.split_first().ok_or("no length")?;
    let (len, rest) = if l0 < 0x80 {
        (usize::from(l0), rest)
    } else {
        let n = usize::from(l0 & 0x7f);
        if n == 0 || n > 2 || rest.len() < n {
            return Err("length form");
        }
        let len = rest[..n]
            .iter()
            .fold(0usize, |a, b| (a << 8) | usize::from(*b));
        // minimal: the long form only where the short form cannot hold it, with no leading zero octet
        if len < 0x80 || rest[0] == 0 {
            return Err("non-minimal length");
        }
        (len, &rest[n..])
    };
    if rest.len() < len {
        return Err("truncated");
    }
    Ok((tag, &rest[..len], &rest[len..]))
}

/// The point octets of `SubjectPublicKeyInfo { AlgorithmIdentifier { id-ecPublicKey, namedCurve }, BIT STRING }`
/// when the curve is exactly `curve_oid` (the content octets of the OID). Anything else, including explicit curve
/// parameters, a different curve or a loose encoding, is an error.
pub fn spki_point<'a>(der: &'a [u8], curve_oid: &[u8]) -> Result<&'a [u8], &'static str> {
    const ID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    let (tag, spki, rest) = der_take(der)?;
    if tag != 0x30 || !rest.is_empty() {
        return Err("not one SEQUENCE");
    }
    let (tag, alg, bits) = der_take(spki)?;
    if tag != 0x30 {
        return Err("no AlgorithmIdentifier");
    }
    let (tag, oid, params) = der_take(alg)?;
    if tag != 0x06 || oid != ID_EC_PUBLIC_KEY {
        return Err("not id-ecPublicKey");
    }
    let (tag, named, rest) = der_take(params)?;
    if tag != 0x06 || named != curve_oid || !rest.is_empty() {
        return Err("not this named curve");
    }
    let (tag, bitstring, rest) = der_take(bits)?;
    if tag != 0x03 || !rest.is_empty() {
        return Err("no BIT STRING");
    }
    match bitstring.split_first() {
        Some((0, point)) => Ok(point),
        _ => Err("unused bits"),
    }
}
