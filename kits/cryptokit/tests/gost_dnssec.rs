//! DNSSEC algorithm 12 (GOST R 34.10-2001 signatures over GOST R 34.11-94 hashes) and DS digest type 3 end to end, from the
//! examples of RFC 5933 sections 2.2, 3.1 and 4.1 (the RFC is Historic; RFC 9906 deprecates the algorithm). The key tags are
//! the RFC 4034 appendix B checksum and are compared with the `key id` the RFC prints. Nothing is signed here from the
//! RFC's private key except to check that it gives the printed public key: the RFC says the signature value differs
//! between runs, so the printed RRSIG is verified, and a signature made here is verified with the same key.
#![cfg(all(feature = "gost341194", feature = "gost3410"))]
#![allow(clippy::pedantic, clippy::too_many_lines)]

use cryptokit::gost3410::{ParamSet, PublicKey, SecretKey, Signature};
use cryptokit::gost341194::Gost341194CryptoPro;
use cryptokit::hash::Hash;

fn b64(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    let val = |c: u8| match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => unreachable!(),
    };
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for c in s.bytes().take_while(|&c| c != b'=') {
        acc = (acc << 6) | u32::from(val(c));
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// RFC 4034 appendix B.
fn key_tag(rdata: &[u8]) -> u16 {
    let mut ac: u32 = 0;
    for (i, &b) in rdata.iter().enumerate() {
        ac += if i % 2 == 0 {
            u32::from(b) << 8
        } else {
            u32::from(b)
        };
    }
    ac += (ac >> 16) & 0xffff;
    (ac & 0xffff) as u16
}

fn name(labels: &[&str]) -> Vec<u8> {
    let mut v = Vec::new();
    for l in labels {
        v.push(l.len() as u8);
        v.extend_from_slice(l.as_bytes());
    }
    v.push(0);
    v
}

const ZSK: &str =
    "aRS/DcPWGQj2wVJydT8EcAVoC0kXn5pDVm2I MvDDPXeD32dsSKcmq8KNVzigjL4OXZTV+t/6 w4X1gpNrZiC01g==";
const KSK: &str =
    "LMgXRHzSbIJGn6i16K+sDjaDf/k1o9DbxScO gEYqYS/rlh2Mf+BRAY3QHPbwoPh2fkDKBroF SRGR7ZYcx+YIQw==";

fn dnskey_rdata(flags: u16, key: &[u8]) -> Vec<u8> {
    let mut v = flags.to_be_bytes().to_vec();
    v.extend_from_slice(&[3, 12]);
    v.extend_from_slice(key);
    v
}

/// RFC 5933 section 2.2: the private key of the `GostAsn1` field (`04 20` and the 32 octets, little-endian) gives the
/// published DNSKEY, and the key tag is the printed `key id`.
#[test]
fn rfc_5933_dnskey() {
    let asn1 = b64(
        "MEUCAQAwHAYGKoUDAgITMBIGByqFAwICIwEGByqFAwICHgEEIgQg/9MiXtXKg9FDXDN/R9CmVhJDyuzRAIgh4tPwCu4NHIs=",
    );
    // SEQUENCE { 0, SEQUENCE { sign OID, SEQUENCE { CryptoPro-A (1.2.643.2.2.35.1), CryptoPro-A hash (1.2.643.2.2.30.1) } }, OCTET STRING { OCTET STRING key } }
    assert_eq!(asn1[asn1.len() - 34..asn1.len() - 32], [0x04, 0x20]);
    let d = &asn1[asn1.len() - 32..];
    assert_eq!(&asn1[asn1.len() - 36..asn1.len() - 34], [0x04, 0x22]);
    let sk = SecretKey::from_le_bytes(ParamSet::Gc256B, d).unwrap();
    let zsk = b64(ZSK);
    assert_eq!(zsk.len(), 64);
    assert_eq!(sk.public_key().to_xy_be_bytes().len(), 64);
    // the wire form is x then y, each little-endian
    assert_eq!(
        sk.public_key(),
        PublicKey::from_xy_le(ParamSet::Gc256B, &zsk).unwrap()
    );
    assert_eq!(key_tag(&dnskey_rdata(256, &zsk)), 59732);
    assert_eq!(key_tag(&dnskey_rdata(257, &b64(KSK))), 40692);
}

/// RFC 5933 section 3.1: the RRSIG over `www.example.net. 3600 IN A 192.0.2.1`, checked with the DNSKEY of section 2.2.
fn signed_data() -> Vec<u8> {
    // RRSIG RDATA up to the signature (RFC 4034 section 3.1.8.1) | the RR in canonical form (RFC 4034 section 6)
    let signer = name(&["example", "net"]);
    let mut d = Vec::new();
    d.extend_from_slice(&1u16.to_be_bytes()); // type covered: A
    d.extend_from_slice(&[12, 3]); // algorithm, labels
    d.extend_from_slice(&3600u32.to_be_bytes());
    d.extend_from_slice(&1_893_456_000u32.to_be_bytes()); // 2030-01-01 00:00:00 UTC
    d.extend_from_slice(&946_684_800u32.to_be_bytes()); // 2000-01-01 00:00:00 UTC
    d.extend_from_slice(&59732u16.to_be_bytes());
    d.extend_from_slice(&signer);
    d.extend_from_slice(&name(&["www", "example", "net"]));
    d.extend_from_slice(&[0, 1, 0, 1]); // type A, class IN
    d.extend_from_slice(&3600u32.to_be_bytes());
    d.extend_from_slice(&[0, 4, 192, 0, 2, 1]);
    d
}

#[test]
fn rfc_5933_rrsig_verifies_and_a_new_signature_does_too() {
    let q = PublicKey::from_xy_le(ParamSet::Gc256B, &b64(ZSK)).unwrap();
    let sig_wire = b64(
        "7vzzz6iLOmvtjs5FjVjSHT8XnRKFY15ki6KpkNPkUnS8iIns0Kv4APT+D9ibmHhGri6Sfbyyzi67+wBbbW/jrA==",
    );
    assert_eq!(sig_wire.len(), 64);
    // the wire format of RFC 4490: s then r, each big-endian
    let sig = Signature::from_s_r_be(ParamSet::Gc256B, &sig_wire).unwrap();
    let hash = Gost341194CryptoPro::digest(&signed_data());
    // the GOST R 34.11-94 digest is a little-endian number; the signature takes it as such (the byte order the RFC calls
    // "little-endian representation")
    let mut found = Vec::new();
    for (name, h) in [
        ("as printed", hash.as_bytes().to_vec()),
        ("reversed", hash.as_bytes().iter().rev().copied().collect()),
    ] {
        if q.verify(&h, &sig).unwrap() {
            found.push(name);
        }
    }
    assert_eq!(
        found,
        ["as printed"],
        "exactly one byte order of the hash verifies"
    );
    // a signature made here with the RFC's private key verifies with its public key, and not with the other key
    let asn1 = b64(
        "MEUCAQAwHAYGKoUDAgITMBIGByqFAwICIwEGByqFAwICHgEEIgQg/9MiXtXKg9FDXDN/R9CmVhJDyuzRAIgh4tPwCu4NHIs=",
    );
    let sk = SecretKey::from_le_bytes(ParamSet::Gc256B, &asn1[asn1.len() - 32..]).unwrap();
    let mine = sk.sign_with_nonce(hash.as_bytes(), &[0x5a; 32]).unwrap();
    assert!(q.verify(hash.as_bytes(), &mine).unwrap());
    let ksk = PublicKey::from_xy_le(ParamSet::Gc256B, &b64(KSK)).unwrap();
    assert!(!ksk.verify(hash.as_bytes(), &mine).unwrap());
    // a changed TTL, key or signature is refused
    let mut other = signed_data();
    other[7] ^= 1;
    assert!(
        !q.verify(Gost341194CryptoPro::digest(&other).as_bytes(), &sig)
            .unwrap()
    );
}

/// RFC 5933 section 4.1: `DS 40692 12 3`, the digest of the owner name and the DNSKEY RDATA with GOST R 34.11-94.
#[test]
fn rfc_5933_ds_digest_type_3() {
    let mut data = name(&["example", "net"]);
    data.extend_from_slice(&dnskey_rdata(257, &b64(KSK)));
    let digest = Gost341194CryptoPro::digest(&data);
    let want = unhex("22261A8B0E0D799183E35E24E2AD6BB58533CBA7E3B14D659E9CA09B2071398F");
    assert_eq!(digest.as_bytes(), &want[..]);
    assert_eq!(digest.as_bytes().len(), 32);
}
