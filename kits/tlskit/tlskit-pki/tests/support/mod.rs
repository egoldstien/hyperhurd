//! Fixtures and expected values shared by the test files.
//!
//! `data/*.pem` were produced once with Git's `openssl.exe` 3.5.6 (an oracle, listed in `docs/notes/oracles.md`):
//! throwaway keys and self-signed certificates. The expected fingerprints, serials, dates, names, modulus and
//! EC points below are what `openssl x509 -fingerprint -sha256 -serial -startdate -enddate -subject -nameopt
//! RFC2253`, `openssl pkey -pubin | dgst -sha256 -binary | base64`, `openssl rsa -modulus` and `openssl ec
//! -text` printed for those files, pasted in as data. No test runs OpenSSL.
#![allow(dead_code, clippy::pedantic)]

pub const RSA_PK8: &str = include_str!("../data/rsa.pk8.pem");
pub const RSA_PK1: &str = include_str!("../data/rsa.pk1.pem");
pub const RSA_CRT: &str = include_str!("../data/rsa.crt.pem");
pub const P256_PK8: &str = include_str!("../data/p256.pk8.pem");
pub const P256_SEC1: &str = include_str!("../data/p256.sec1.pem");
pub const P256_ENC: &str = include_str!("../data/p256.enc.pem");
pub const LEAF_CRT: &str = include_str!("../data/leaf.crt.pem");
pub const P256_CRT: &str = include_str!("../data/p256.crt.pem");
pub const P384_PK8: &str = include_str!("../data/p384.pk8.pem");
pub const P384_SEC1: &str = include_str!("../data/p384.sec1.pem");
pub const P384_CRT: &str = include_str!("../data/p384.crt.pem");

pub const RSA_N: &str = "CEE479ABC53A5E08DC60FA53D276D273ABAE9F09052B2BF344F287E16BC71CDE60698479A9B22661CF136509B3C5DC6B76AD2BEA0DA6321465E63CD3F46169F8033E21A5D3E248C1DF2352373F1B012C0E4D4FA0578262240F67605C742585F202F927445A547DCECF5E083E133A90EEB7CF9C7B064CE1EDADCF3DE62D74547937FE6510E4BD787A3784DE9B3815B9A957836FF277438EC9610151DE4EF285B84A1D8FADD4E5EDBC49DEC310A0F20B4B9676EA50DEE210399E52AC10D2F82158C642A2721707C15A9CBD115821A7ED3F1BA6E889E5166661569FD52A196303C89DA2315EE632D7216BF297E78CFEDBB571EDD14FB54CE536C7E15C059D17559D";
pub const P256_PRIV: &str = "c90c7f56dc5e9c8dfdbee5874a4dceec70f6f785c6831377f4ea18a4c8a2124b";
pub const P256_PUB: &str = "048c00ff4300365118fb9b06d6db180f125a672b5bcb2a64da2eb94ef2a9cafa0b01413874838b32998c434e81486bd76f5696e03cbd912d72c0469f48ead8556c";
pub const P384_PRIV: &str = "295d81b13e57ea82ed239820f0c96fb620f68c731124bd316d771f9bd6e6214c2d8f5d1137e9466f3c6c83ff7e93510a";
pub const P384_PUB: &str = "047f273e824462d6af61b6149ada8448792af8b0c54a49738176d7ff0270735f6366a1021a94a756d98443d84364468142c32b839b8bbbc00aa8499e613f585700c64bae09ae84aa9253d22529e2c543a5801a8095b86165d80ee15edbd9503321";

/// `openssl x509 -fingerprint -sha256`.
pub const RSA_FP: &str = "7A:66:18:45:4C:28:8A:82:54:FD:E0:75:F9:0D:73:74:D6:BE:57:A3:80:D8:B0:03:47:6E:C6:0F:D8:C4:BF:70";
pub const P256_FP: &str = "C3:73:55:7F:1D:AA:42:C8:78:E4:97:C9:37:4C:31:54:D9:35:09:65:0F:6A:C9:07:75:14:4B:CF:B8:0B:AC:7C";
pub const P384_FP: &str = "09:66:88:B3:78:40:E5:4F:1B:B3:28:EC:D8:59:0D:DF:2D:17:C3:F0:C7:A5:F4:D9:F4:BD:86:4F:CC:66:D4:0D";
/// base64 of SHA-256 over the SPKI DER (`openssl pkey -pubin -outform DER | dgst -sha256 -binary | base64`).
pub const RSA_PIN: &str = "KkXhq+K/WhY+qTDe2wxUhvsXW+MHjTUnVIfXfnl4Po0=";
pub const P256_PIN: &str = "kL+DeBe/V2XCo7BEfjAcdr4GXpcSNKbm6O/XiAe2Ctw=";
pub const P384_PIN: &str = "Dl7ZzOPHfh91cFmFi6z7PstmrzwNTeofqy/YUm6spkM=";

pub fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

pub fn der_of(pem: &str) -> Vec<u8> {
    tlskit_pki::pem::parse_one(pem).unwrap().data.clone()
}

/// RFC 7468 Figure 12 (§10¶2), PKCS #8 `PrivateKeyInfo` for a secp256k1 key.
pub const RFC7468_FIG12: &str = "-----BEGIN PRIVATE KEY-----
MIGEAgEAMBAGByqGSM49AgEGBSuBBAAKBG0wawIBAQQgVcB/UNPxalR9zDYAjQIf
jojUDiQuGnSJrFEEzZPT/92hRANCAASc7UJtgnF/abqWM60T3XNJEzBv5ez9TdwK
H0M6xpM2q+53wmsN/eYLdgtjgBd3DBmHtPilCkiFICXyaA8z9LkJ
-----END PRIVATE KEY-----
";

/// RFC 7468 Figure 13 (§11¶2), an `EncryptedPrivateKeyInfo`.
pub const RFC7468_FIG13: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIHNMEAGCSqGSIb3DQEFDTAzMBsGCSqGSIb3DQEFDDAOBAghhICA6T/51QICCAAw
FAYIKoZIhvcNAwcECBCxDgvI59i9BIGIY3CAqlMNBgaSI5QiiWVNJ3IpfLnEiEsW
Z0JIoHyRmKK/+cr9QPLnzxImm0TR9s4JrG3CilzTWvb0jIvbG3hu0zyFPraoMkap
8eRzWsIvC5SVel+CSjoS2mVS87cyjlD+txrmrXOVYDE+eTgMLbrLmsWh3QkCTRtF
QC7k0NNzUHTV9yGDwfqMbw==
-----END ENCRYPTED PRIVATE KEY-----
";

/// RFC 7468 Figure 15 (§13¶2), a `SubjectPublicKeyInfo` for a P-384 key.
pub const RFC7468_FIG15: &str = "-----BEGIN PUBLIC KEY-----
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEn1LlwLN/KBYQRVH6HfIMTzfEqJOVztLe
kLchp2hi78cCaMY81FBlYs8J9l7krc+M4aBeCGYFjba+hiXttJWPL7ydlE+5UG4U
Nkn3Eos8EiZByi9DVsyfy9eejh+8AXgp
-----END PUBLIC KEY-----
";

/// RFC 7468 Appendix A Figure 16 (¶2), a non-standard `X509 CERTIFICATE` label.
pub const RFC7468_FIG16: &str = "-----BEGIN X509 CERTIFICATE-----
MIIBHDCBxaADAgECAgIcxzAJBgcqhkjOPQQBMBAxDjAMBgNVBAMUBVBLSVghMB4X
DTE0MDkxNDA2MTU1MFoXDTI0MDkxNDA2MTU1MFowEDEOMAwGA1UEAxQFUEtJWCEw
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATwoQSr863QrR0PoRIYQ96H7WykDePH
Wa0eVAE24bth43wCNc+U5aZ761dhGhSSJkVWRgVH5+prLIr+nzfIq+X4oxAwDjAM
BgNVHRMBAf8EAjAAMAkGByqGSM49BAEDRwAwRAIfMdKS5F63lMnWVhi7uaKJzKCs
NnY/OKgBex6MIEAv2AIhAI2GdvfL+mGvhyPZE+JxRxWChmggb5/9eHdUcmW/jkOH
-----END X509 CERTIFICATE-----
";

/// `openssl x509 -fingerprint -sha256 -serial` for the leaf certificate, signed by the RSA certificate.
pub const LEAF_FP: &str = "D1:B3:A2:B5:FE:02:D3:8B:13:5B:25:4E:94:D7:97:74:F9:F5:1B:CC:5D:13:7B:4C:7B:B1:EA:61:D2:EA:F8:58";
pub const LEAF_SERIAL: &str = "5214A1DAC9858D455261F4862479FB891B14BEC4";

/// One DER element: `tag`, a definite length, `content`.
pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        n if n < 0x80 => out.push(n as u8),
        n if n < 0x100 => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend(content);
    out
}

/// A minimal strict-DER v1 certificate around `spki` (a whole `SubjectPublicKeyInfo` encoding): serial 1, issuer and
/// subject `CN=x`, a one-year validity, `sha256WithRSAEncryption` twice and a one-octet signature. It is a
/// carrier for the key and checks nothing; x509kit reads it, the adapter takes the key out.
pub fn cert_around(spki: &[u8]) -> Vec<u8> {
    let alg = tlv(
        0x30,
        &[
            tlv(
                0x06,
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b],
            ),
            vec![0x05, 0x00],
        ]
        .concat(),
    );
    let name = tlv(
        0x30,
        &tlv(
            0x31,
            &tlv(
                0x30,
                &[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0c, b"x")].concat(),
            ),
        ),
    );
    let validity = tlv(
        0x30,
        &[tlv(0x17, b"250101000000Z"), tlv(0x17, b"260101000000Z")].concat(),
    );
    let tbs = tlv(
        0x30,
        &[
            tlv(0x02, &[1]),
            alg.clone(),
            name.clone(),
            validity,
            name,
            spki.to_vec(),
        ]
        .concat(),
    );
    tlv(0x30, &[tbs, alg, tlv(0x03, &[0x00, 0x00])].concat())
}

// ---- secp521r1 and id-RSASSA-PSS keys (branch clikeys, 2026-12-05; docs/notes/oracles.md) ----------------------------
// Produced once with Git's openssl.exe 3.5.6: `genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-521`, `genpkey -algorithm
// RSA-PSS` (plain, and with `rsa_pss_keygen_md`, `_mgf1_md`, `_saltlen`), self-signed with `req -x509`. The values below
// are what `openssl ec -text` and `openssl pkey -text` printed for those files.

pub const P521_PK8: &str = include_str!("../data/p521.pk8.pem");
pub const P521_SEC1: &str = include_str!("../data/p521.sec1.pem");
pub const P521_CRT: &str = include_str!("../data/p521.crt.pem");
pub const PSS_PK8: &str = include_str!("../data/pss.pk8.pem");
pub const PSS_CRT: &str = include_str!("../data/pss.crt.pem");
pub const PSS_PUB: &str = include_str!("../data/pss.pub.pem");
pub const PSS256_PK8: &str = include_str!("../data/pss256.pk8.pem");
pub const PSS256_CRT: &str = include_str!("../data/pss256.crt.pem");
pub const PSS256_PUB: &str = include_str!("../data/pss256.pub.pem");
pub const PSS256_SALT0_PUB: &str = include_str!("../data/pss256-salt0.pub.pem");
pub const PSS256_SALT0_PK8: &str = include_str!("../data/pss256-salt0.pk8.pem");
pub const PSS384_PK8: &str = include_str!("../data/pss384.pk8.pem");
pub const PSS384_CRT: &str = include_str!("../data/pss384.crt.pem");
/// RSA-PSS keys the TLS schemes cannot honour: SHA-1, SHA-224, an MGF1 hash that differs, a salt longer than the digest.
pub const BAD_PSS: [(&str, &str, &str); 4] = [
    (
        "sha1",
        include_str!("../data/bad-sha1.pk8.pem"),
        include_str!("../data/bad-sha1.pub.pem"),
    ),
    (
        "sha224",
        include_str!("../data/bad-sha224.pk8.pem"),
        include_str!("../data/bad-sha224.pub.pem"),
    ),
    (
        "mgf",
        include_str!("../data/bad-mgf.pk8.pem"),
        include_str!("../data/bad-mgf.pub.pem"),
    ),
    (
        "salt",
        include_str!("../data/bad-salt.pk8.pem"),
        include_str!("../data/bad-salt.pub.pem"),
    ),
];

pub const P521_PRIV: &str = "006a820c0966294d63cf2f8b76043c67871a3ec70fbd36a7290799e1a4eda3b63081c4ad701c7e80e23487fec5a4458a533257ef35a6d97396037a2a6d12a8f881bc";
pub const P521_PUB: &str = "0400df31acd6452166c4179ea67dd8d858d27b56b09bf514aadf21ad5a1b706d48ea22bda3a3813d9f784a0228fcb817d1c678e7c5b3c256d698d114b06e298f91ee8201a23ea7dcb9ac06fe2b6ea5363f435d73dd596188e0663a6361e75c81d36ffa913b1bfd5c541a220ab5ac7c06455618cc8d6ec9a18ad55a638f00ece9684d72f7be";
pub const P521_FP: &str = "38:3B:18:99:77:35:53:BC:5C:89:82:6F:83:B8:19:E2:90:0B:66:E5:67:9E:18:03:C7:7E:BB:61:97:0C:6D:31";
pub const P521_PIN: &str = "z778Mw2bHcxEyZ0DUGEZW1D1YU1naGSf2eBHPCQ/kLg=";
/// Moduli with the leading zero octet `openssl pkey -text` prints removed.
pub const PSS_N: &str = "c8428c1a4b68158ac9c4b10e33cead5ce1628a4735058156730214a7f8f24bf327549c85a26f83cf5425cbeb59891a266c758d50a6e198f9085bbde77e61c7faaa2f1f2e9ba6432090ee4505a062bc0a2edf69f2c366c944b3982e9faf32771e37c507764b863a07d4d4416703792e137a4ffdfd04907b8322320aa3b3d65f7ff212be2ea63035c84be1c8619c54a78ff7893566305a2a09ca39fbe4206849faa3a92f5b193722452927a28bcac1a71873bd963ecf2976e8f76783ecaac86c4dab5846d2fc55a7ed8ac1bc03ca7d7ef7d270304fb456d61f81e573da8892a85efff693589d530be5c31a1d7bc5cae9763840f37a3bf2797d93e20e6ffb47b383";
pub const PSS256_N: &str = "d1e6e5ca8d9dcca7dc29d72519f2385d94248357cd07f13321bf0e3cc5edc8306b03b892f29e3f3bdd840206e7e9f86f72f3064faf9a6979d37aba691193e9ef631a35a7e28dc04f54c6bf93d16456ba943d4849486ec5f347098ca644cddefd35c82b21a7d1bbe6312a300ea4e6b9bd39884923ecd0892d9776b92318c39ba4e48843169b51952e78228381d5626bd8dbad1e7d3e2a74a2e7a9eb0ed37d1dec564eb9a32927dcff93d7b909f471c15584788cb2aacaab0c603decfb7a5981edd69fa61139d979e8b3e853051877d8de8fe4e58a26d501ca79b38e44e433b71e6748b69a5e9e06a1bc38bcbb600a72b19f219f00833855ef49e50a99f921b017";
pub const PSS384_N: &str = "af217d70bc4134abb4443f024eef7db297d0daafca1746827e5a60228a85d0cc4858c7755918ecf9d0e44124ec18455249ce62278be54c46192e09e51309c7e33f9cdde0f0565a65b2975bfd8961c026020df6ab8e8dc746634d7699e1a2a424b777a07963a780c13c2c96c0903f01509a938224d1247480d1650d7d6a477b4f24c9414b6703f94d2192f4b0b3dcb527deb70143e937e9dd86e96d516335a642162285fc6542a60b877ae905f1e1cbb41c0b9eef341d91ec9907afd91db511fc2e22c91142c364c8ba552d26e23fb0a7b029331455d5bcf79302954896f8a31fbb727625ddffe11f68dbc50b7b58103ea71f9a9e76706aeb259eecdbf5d70d19";
