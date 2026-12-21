//! HKDF against RFC 5869 appendix A and the TLS 1.3 label helpers against RFC 8448 section 3.

mod common;
use common::{hex, unhex};
use tlskit::error::Error;
use tlskit::hash::Hash;
use tlskit::hkdf::{
    DTLS13_PREFIX, derive_secret, derive_secret_from_messages, expand, expand_label,
    expand_label_with_prefix, extract,
};
use tlskit::sha1::Sha1;
use tlskit::sha2::{Sha256, Sha384};

struct Hkdf {
    ikm: Vec<u8>,
    salt: Vec<u8>,
    info: Vec<u8>,
    prk: &'static str,
    okm: &'static str,
}

fn seq(from: u8, n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| from.wrapping_add(u8::try_from(i).unwrap()))
        .collect()
}

fn rfc5869_cases() -> (Vec<Hkdf>, Vec<Hkdf>) {
    let sha256 = vec![
        Hkdf {
            ikm: vec![0x0b; 22],
            salt: seq(0, 13),
            info: seq(0xf0, 10),
            prk: "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
            okm: "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        },
        Hkdf {
            ikm: seq(0, 80),
            salt: seq(0x60, 80),
            info: seq(0xb0, 80),
            prk: "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
            okm: "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87",
        },
        Hkdf {
            ikm: vec![0x0b; 22],
            salt: vec![],
            info: vec![],
            prk: "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
            okm: "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
        },
    ];
    let sha1 = vec![
        Hkdf {
            ikm: vec![0x0b; 11],
            salt: seq(0, 13),
            info: seq(0xf0, 10),
            prk: "9b6c18c432a7bf8f0e71c8eb88f4b30baa2ba243",
            okm: "085a01ea1b10f36933068b56efa5ad81a4f14b822f5b091568a9cdd4f155fda2c22e422478d305f3f896",
        },
        Hkdf {
            ikm: seq(0, 80),
            salt: seq(0x60, 80),
            info: seq(0xb0, 80),
            prk: "8adae09a2a307059478d309b26c4115a224cfaf6",
            okm: "0bd770a74d1160f7c9f12cd5912a06ebff6adcae899d92191fe4305673ba2ffe8fa3f1a4e5ad79f3f334b3b202b2173c486ea37ce3d397ed034c7f9dfeb15c5e927336d0441f4c4300e2cff0d0900b52d3b4",
        },
        Hkdf {
            ikm: vec![0x0b; 22],
            salt: vec![],
            info: vec![],
            prk: "da8c8a73c7fa77288ec6f5e7c297786aa0d32d01",
            okm: "0ac1af7002b3d761d1e55298da9d0506b9ae52057220a306e07b6b87e8df21d0ea00033de03984d34918",
        },
        // A.7: salt not provided, which means HashLen zero octets; an empty slice must do the same.
        Hkdf {
            ikm: vec![0x0c; 22],
            salt: vec![],
            info: vec![],
            prk: "2adccada18779e7c2077ad2eb19d3f3e731385dd",
            okm: "2c91117204d745f3500d636a62f64f0ab3bae548aa53d423b0d1f27ebba6f5e5673a081d70cce7acfc48",
        },
    ];
    (sha256, sha1)
}

fn check_hkdf<H: Hash>(cases: &[Hkdf]) {
    for (n, c) in cases.iter().enumerate() {
        let prk = extract::<H>(&c.salt, &c.ikm);
        assert_eq!(hex(prk.as_bytes()), c.prk, "case {n} PRK");
        let want = unhex(c.okm);
        let mut okm = vec![0u8; want.len()];
        expand::<H>(prk.as_bytes(), &c.info, &mut okm).unwrap();
        assert_eq!(okm, want, "case {n} OKM");
    }
}

#[test]
fn rfc5869_appendix_a() {
    let (sha256, sha1) = rfc5869_cases();
    check_hkdf::<Sha256>(&sha256);
    check_hkdf::<Sha1>(&sha1);
    // A.7 with the salt spelled out as HashLen zero octets.
    let explicit = extract::<Sha1>(&[0; 20], &[0x0c; 22]);
    assert_eq!(
        hex(explicit.as_bytes()),
        "2adccada18779e7c2077ad2eb19d3f3e731385dd"
    );
}

#[test]
fn expand_limits() {
    let prk = [1u8; 32];
    let mut max = vec![0u8; 255 * 32];
    assert!(expand::<Sha256>(&prk, b"", &mut max).is_ok());
    let mut over = vec![0u8; 255 * 32 + 1];
    assert!(matches!(
        expand::<Sha256>(&prk, b"", &mut over),
        Err(cryptokit::Error::TooLong(_))
    ));
    assert!(matches!(
        expand::<Sha256>(&prk[..31], b"", &mut [0; 8]),
        Err(cryptokit::Error::Invalid(_))
    ));
    // Zero-length output is allowed and writes nothing.
    assert!(expand::<Sha256>(&prk, b"", &mut []).is_ok());
}

const EMPTY_HASH: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const TRANSCRIPT: &str = "860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8";

/// RFC 8448 section 3: the server side of the simple 1-RTT key schedule, step by step.
#[test]
fn rfc8448_key_schedule() {
    let zeros = [0u8; 32];
    let early = extract::<Sha256>(&zeros, &zeros);
    assert_eq!(
        hex(early.as_bytes()),
        "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"
    );
    // The trace's `info` for "tls13 derived" with the empty-string hash, byte for byte.
    let info = unhex(&format!(
        "00 20 0d 74 6c 73 31 33 20 64 65 72 69 76 65 64 20 {EMPTY_HASH}"
    ));
    assert_eq!(info.len(), 49);
    let mut by_info = [0u8; 32];
    expand::<Sha256>(early.as_bytes(), &info, &mut by_info).unwrap();
    let derived = derive_secret_from_messages::<Sha256>(early.as_bytes(), b"derived", b"").unwrap();
    let derived_by_hash =
        derive_secret::<Sha256>(early.as_bytes(), b"derived", &unhex(EMPTY_HASH)).unwrap();
    let want = "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba";
    assert_eq!(hex(&by_info), want);
    assert_eq!(hex(derived.as_bytes()), want);
    assert_eq!(derived, derived_by_hash);

    let ecdhe = unhex("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");
    let hs = extract::<Sha256>(derived.as_bytes(), &ecdhe);
    assert_eq!(
        hex(hs.as_bytes()),
        "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac"
    );

    let th = unhex(TRANSCRIPT);
    let c_hs = derive_secret::<Sha256>(hs.as_bytes(), b"c hs traffic", &th).unwrap();
    assert_eq!(
        hex(c_hs.as_bytes()),
        "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21"
    );
    let s_hs = derive_secret::<Sha256>(hs.as_bytes(), b"s hs traffic", &th).unwrap();
    assert_eq!(
        hex(s_hs.as_bytes()),
        "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38"
    );

    let derived2 = derive_secret_from_messages::<Sha256>(hs.as_bytes(), b"derived", b"").unwrap();
    assert_eq!(
        hex(derived2.as_bytes()),
        "43de77e0c77713859a944db9db2590b53190a65b3ee2e4f12dd7a0bb7ce254b4"
    );
    let master = extract::<Sha256>(derived2.as_bytes(), &zeros);
    assert_eq!(
        hex(master.as_bytes()),
        "18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919"
    );

    // Traffic keys: info "00 10 09 'tls13 key' 00" and "00 0c 08 'tls13 iv' 00".
    let mut key = [0u8; 16];
    expand_label::<Sha256>(s_hs.as_bytes(), b"key", b"", &mut key).unwrap();
    assert_eq!(hex(&key), "3fce516009c21727d0f2e4e86ee403bc");
    let mut iv = [0u8; 12];
    expand_label::<Sha256>(s_hs.as_bytes(), b"iv", b"", &mut iv).unwrap();
    assert_eq!(hex(&iv), "5d313eb2671276ee13000b30");
}

#[test]
fn expand_label_encoding_and_limits() {
    let secret = [9u8; 32];
    // The DTLS 1.3 prefix has no trailing space (RFC 9147 section 5.9): compare with a hand-built
    // HkdfLabel. No published vector exists, so this pins the encoding only.
    let mut got = [0u8; 20];
    expand_label_with_prefix::<Sha256>(&secret, DTLS13_PREFIX, b"key", b"ctx", &mut got).unwrap();
    let mut info = vec![0x00, 20, 9];
    info.extend_from_slice(b"dtls13key");
    info.push(3);
    info.extend_from_slice(b"ctx");
    let mut want = [0u8; 20];
    expand::<Sha256>(&secret, &info, &mut want).unwrap();
    assert_eq!(got, want);

    let mut out = [0u8; 16];
    // Prefix + label = 6 + 249 = 255 is the longest allowed; 256 is not.
    assert!(expand_label::<Sha256>(&secret, &[b'l'; 249], b"", &mut out).is_ok());
    assert!(matches!(
        expand_label::<Sha256>(&secret, &[b'l'; 250], b"", &mut out),
        Err(Error::TooLong(_))
    ));
    assert!(matches!(
        expand_label::<Sha256>(&secret, b"", b"", &mut out),
        Err(Error::Invalid(_))
    ));
    assert!(expand_label::<Sha256>(&secret, b"k", &[0; 255], &mut out).is_ok());
    assert!(matches!(
        expand_label::<Sha256>(&secret, b"k", &[0; 256], &mut out),
        Err(Error::TooLong(_))
    ));
    // Length is a uint16 in the label and 255 blocks at most in HKDF: the HKDF limit bites first.
    let mut big = vec![0u8; 255 * 32 + 1];
    assert!(expand_label::<Sha256>(&secret, b"k", b"", &mut big).is_err());
}

#[test]
fn derive_secret_sha384_has_hash_length() {
    let d = derive_secret_from_messages::<Sha384>(&[1u8; 48], b"derived", b"").unwrap();
    assert_eq!(d.len(), 48);
}

/// `derive_secret` takes HKDF-Expand's one block from the HMAC itself: it must give what `expand_label` gives for the
/// same length, and refuse the same short secret.
#[test]
fn derive_secret_is_expand_label_of_one_hash_length() {
    let secret = seq(1, 48);
    let th = seq(9, 32);
    let mut long = [0u8; 32];
    expand_label::<Sha256>(&secret, b"c hs traffic", &th, &mut long).unwrap();
    let got = derive_secret::<Sha256>(&secret, b"c hs traffic", &th).unwrap();
    assert_eq!(got.as_bytes(), long);
    assert_eq!(
        derive_secret::<Sha256>(&secret[..31], b"c hs traffic", &th),
        Err(tlskit::Error::Invalid(
            "HKDF PRK shorter than the hash output"
        ))
    );
    assert!(derive_secret::<Sha256>(&secret[..32], b"c hs traffic", &th).is_ok());
}
