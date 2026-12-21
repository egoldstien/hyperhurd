//! Fixtures and expected values shared by the test files.
//!
//! The `RFC7468_FIG*` constants are copied from the RFC text as `rfc_read` returned it (`docs/sources.md`).
//! `data/*.pem` were produced once with Git's `openssl.exe` 3.5.6, an oracle listed in `docs/notes/oracles.md`:
//! throwaway tiny keys. The expected numbers below are what `openssl rsa -text` and `openssl ec -text` printed
//! for them, pasted in as data. No test runs OpenSSL.
#![allow(dead_code, clippy::pedantic)]

pub const RSA_PK8: &str = include_str!("../data/rsa512.pk8.pem");
pub const RSA_PK1: &str = include_str!("../data/rsa512.pk1.pem");
pub const P256_PK8: &str = include_str!("../data/p256.pk8.pem");
pub const P256_SEC1: &str = include_str!("../data/p256.sec1.pem");
pub const P256_ENC: &str = include_str!("../data/p256.enc.pem");
pub const P256_LEGACY_ENC: &str = include_str!("../data/p256.legacyenc.pem");
pub const P384_PK8: &str = include_str!("../data/p384.pk8.pem");
pub const P384_SEC1: &str = include_str!("../data/p384.sec1.pem");
pub const P521_PK8: &str = include_str!("../data/p521.pk8.pem");
pub const P521_SEC1: &str = include_str!("../data/p521.sec1.pem");

// Oracle files for the RFC 8410 keys and the public keys (docs/notes/oracles.md): `openssl genpkey`, `openssl pkey -pubout`.
pub const ED25519_PK8: &str = include_str!("../data/ed25519.pk8.pem");
pub const X25519_PK8: &str = include_str!("../data/x25519.pk8.pem");
pub const ED448_PK8: &str = include_str!("../data/ed448.pk8.pem");
pub const X448_PK8: &str = include_str!("../data/x448.pk8.pem");
pub const ED25519_SPKI: &str = include_str!("../data/ed25519.pub.pem");
pub const X25519_SPKI: &str = include_str!("../data/x25519.pub.pem");
pub const ED448_SPKI: &str = include_str!("../data/ed448.pub.pem");
pub const X448_SPKI: &str = include_str!("../data/x448.pub.pem");
pub const RSA_SPKI: &str = include_str!("../data/rsa512.pub.pem");
pub const RSA_PK1_PUB: &str = include_str!("../data/rsa512.pk1pub.pem");
pub const P256_SPKI: &str = include_str!("../data/p256.pub.pem");
pub const P384_SPKI: &str = include_str!("../data/p384.pub.pem");
pub const P521_SPKI: &str = include_str!("../data/p521.pub.pem");

// What `openssl pkey -text -noout` printed for those four private keys (colons removed).
pub const ED25519_PRIV: &str = "b36842772c0dc9c585e3f413ef748a5d0f56ea32aa75fe2ce3e8125a97edb9ed";
pub const ED25519_PUB: &str = "16888463a56e3696d6d091189835083b77fa7f133d6f2713772468e374426092";
pub const X25519_PRIV: &str = "e8022e25c78cc99b4716c4c6751e62dc80f910dbf9b64285396e3fb639097077";
pub const X25519_PUB: &str = "61c60b741ed4b513efa096905b7df429b9c2f1c77efec822713597bd35460370";
pub const ED448_PRIV: &str = "5b46ae495455c469d1267724b1bbf615ae37e3f19ef68b0a85df17648707efaa7ee1781bba8b0ac85949729d9a99c4dab3057a84093444b897";
pub const ED448_PUB: &str = "20199d126db4b02e3e298a5fbbd3cd9ec8aae239b52966d07b520213e7cd3e8e78ee6f790b3fe4fb93d7921d9e97f51f918724a7407547c880";
pub const X448_PRIV: &str = "240163546124127271c3197f0bd179b53b2162ca1c011c2baf6c710749430717f3917b53136e0bd2d6f1927e944af017d0a3cf7c0669c5ed";
pub const X448_PUB: &str = "685b9f6f4b466dafcb89318cafd255684205935a116d9e43e3bfd2eb6da98f7a8be111e7ef1c5b70751eb0fc5442c5f58abc2d8e90d8e4a5";

// RFC 8410 vectors (rfc_read, 2026-12-04).
/// RFC 8410 §10.3¶2: an Ed25519 private key without the public key.
pub const RFC8410_ED25519: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC
-----END PRIVATE KEY-----
";
/// RFC 8410 §10.3¶8: the same key with an attribute and the public key (version 1).
pub const RFC8410_ED25519_WITH_PUBLIC: &str = "-----BEGIN PRIVATE KEY-----
MHICAQEwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC
oB8wHQYKKoZIhvcNAQkJFDEPDA1DdXJkbGUgQ2hhaXJzgSEAGb9ECWmEzf6FQbrB
Z9w7lshQhqowtrbLDFw4rXAxZuE=
-----END PRIVATE KEY-----
";
/// RFC 8410 §10.3¶6: "the value of the private key".
pub const RFC8410_PRIVATE: &str =
    "d4ee72dbf913584ad5b6d8f1f769f8ad3afe7c28cbf1d4fbe097a88f44755842";
/// RFC 8410 §10.3¶9: the `[1]` publicKey of the dump (after the unused-bits octet).
pub const RFC8410_PUBLIC: &str = "19bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1";
/// RFC 8410 §4¶7 and §10.1¶5: an Ed25519 public key (the same key as `RFC8410_PUBLIC`).
pub const RFC8410_ED25519_PUBLIC: &str = "-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=
-----END PUBLIC KEY-----
";

pub fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

pub fn data_of(pem: &str) -> Vec<u8> {
    let mut b = pemkit::pem::parse_one(pem).unwrap();
    std::mem::take(&mut b.data)
}

pub const RSA_N: &str = "bcc5c56cf34ab9f8c43bc76e5959960db4a25bf41ef0850e099dd23c7c79c90c4197381d770dbacda1fae5961ee4dfc95459ee7b77e31a30041877c779a1aaa7";
pub const RSA_D: &str = "6de78746236fc24ebf913e4f54ddffab031bf405716dff4968f7e5cb297d8e3affa1fa154953e852e4e67e7784344c545fbbb262778d56337ed1de6647b6b601";
pub const RSA_P: &str = "ef2891afb039e493b2b327ea36cffdbb4fafc7a52a6112b53eb6ec931c6ab4c1";
pub const RSA_Q: &str = "ca10de93c1583d8ebb6506478b5c3d52d40fe096f438ce3af2008bc4629a3167";
pub const RSA_DP: &str = "7fa4656d215f24b1f7b44adf6475c9f448e986628ea5d4b84b4a92254a0b6181";
pub const RSA_DQ: &str = "9c4939edec3014c48dba50860b8ad73f7617a5acfbcde7ec7d7ae09f8f681567";
pub const RSA_QINV: &str = "0293ec13d0a81dc48d6f2f9d03dd5c3bed03d87df118f4a6ac3bd90dc55b0990";
pub const P256_PRIV: &str = "fb0d42fd068f6c183c3fdfba0f7509e370769c11952360718861be28a3fc2319";
pub const P256_PUB: &str = "042d9c7f3d4a9e3ae1d7ea9c93d7374d59470910df3dd28f1da8d513d7ecc8e1837c45e86bc27bb464c0f2b3c95303ccf313ef1675c08560b105cef6e27775bea3";
pub const P384_PRIV: &str = "1ce998b95d99bbc6901269980bf00e457bd7fb28a862c15832dc44b7718d9ad54581d3251ecaea28cda1b8cf5e05fea5";
pub const P384_PUB: &str = "0477da2ad1264f526eebbc3329131d682d5bedb377b845555d561405f5afd3ece651fb0af3a5fc19361bd4193f1b8913baec518ad304ecbffdef2716792450ed3c66c617d59d2d605e26bc109ca41ec23033f64c56334156375f44fc12b572886f";
pub const P521_PRIV: &str = "00d3cff936800c0cf4d1411b854c66e3a5a90f8723f6fadafe2cbcb930ca292ba6e733e5a61817ae009cdffec9e751f240ca3b667a2c1bcff8f9674e96addadab41a";
pub const P521_PUB: &str = "04012d17d0bd6a15c956cd15e5e72b94baf939a271e93e202c1f39963bf9152af5d09b6806a3bcaf064b89fd11b455663f0073b8d6e2663a15c2898aa071457e18b25100e3e83260342f4e2ab2d278b30312dbba0299b0f149078b6d126330639a74540039c9af796ab775cba6ae789bb6ffd58d3a3ad3e888a6ee7adf11a3b2909e6953b8";

/// The secp256r1, secp384r1 and secp521r1 OIDs as DER contents, from the arcs RFC 5480 §2.1.1.1 prints.
pub const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
pub const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
pub const OID_P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];

/// RFC 7468 Figure 6 (§5.1¶2), a certificate.
pub const RFC7468_FIG6: &str = "-----BEGIN CERTIFICATE-----
MIICLDCCAdKgAwIBAgIBADAKBggqhkjOPQQDAjB9MQswCQYDVQQGEwJCRTEPMA0G
A1UEChMGR251VExTMSUwIwYDVQQLExxHbnVUTFMgY2VydGlmaWNhdGUgYXV0aG9y
aXR5MQ8wDQYDVQQIEwZMZXV2ZW4xJTAjBgNVBAMTHEdudVRMUyBjZXJ0aWZpY2F0
ZSBhdXRob3JpdHkwHhcNMTEwNTIzMjAzODIxWhcNMTIxMjIyMDc0MTUxWjB9MQsw
CQYDVQQGEwJCRTEPMA0GA1UEChMGR251VExTMSUwIwYDVQQLExxHbnVUTFMgY2Vy
dGlmaWNhdGUgYXV0aG9yaXR5MQ8wDQYDVQQIEwZMZXV2ZW4xJTAjBgNVBAMTHEdu
dVRMUyBjZXJ0aWZpY2F0ZSBhdXRob3JpdHkwWTATBgcqhkjOPQIBBggqhkjOPQMB
BwNCAARS2I0jiuNn14Y2sSALCX3IybqiIJUvxUpj+oNfzngvj/Niyv2394BWnW4X
uQ4RTEiywK87WRcWMGgJB5kX/t2no0MwQTAPBgNVHRMBAf8EBTADAQH/MA8GA1Ud
DwEB/wQFAwMHBgAwHQYDVR0OBBYEFPC0gf6YEr+1KLlkQAPLzB9mTigDMAoGCCqG
SM49BAMCA0gAMEUCIDGuwD1KPyG+hRf88MeyMQcqOFZD0TbVleF+UsAGQ4enAiEA
l4wOuDwKQa+upc8GftXE2C//4mKANBC6It01gUaTIpo=
-----END CERTIFICATE-----
";

/// RFC 7468 Figure 7 (§5.2¶2), a certificate with explanatory text before the BEGIN line.
pub const RFC7468_FIG7: &str = "Subject: CN=Atlantis
Issuer: CN=Atlantis
Validity: from 7/9/2012 3:10:38 AM UTC to 7/9/2013 3:10:37 AM UTC
-----BEGIN CERTIFICATE-----
MIIBmTCCAUegAwIBAgIBKjAJBgUrDgMCHQUAMBMxETAPBgNVBAMTCEF0bGFudGlz
MB4XDTEyMDcwOTAzMTAzOFoXDTEzMDcwOTAzMTAzN1owEzERMA8GA1UEAxMIQXRs
YW50aXMwXDANBgkqhkiG9w0BAQEFAANLADBIAkEAu+BXo+miabDIHHx+yquqzqNh
Ryn/XtkJIIHVcYtHvIX+S1x5ErgMoHehycpoxbErZmVR4GCq1S2diNmRFZCRtQID
AQABo4GJMIGGMAwGA1UdEwEB/wQCMAAwIAYDVR0EAQH/BBYwFDAOMAwGCisGAQQB
gjcCARUDAgeAMB0GA1UdJQQWMBQGCCsGAQUFBwMCBggrBgEFBQcDAzA1BgNVHQEE
LjAsgBA0jOnSSuIHYmnVryHAdywMoRUwEzERMA8GA1UEAxMIQXRsYW50aXOCASow
CQYFKw4DAh0FAANBAKi6HRBaNEL5R0n56nvfclQNaXiDT174uf+lojzA4lhVInc0
ILwpnZ1izL4MlI9eCSHhVQBHEp2uQdXJB+d5Byg=
-----END CERTIFICATE-----
";

/// RFC 7468 Figure 8 (§6¶2), a CRL.
pub const RFC7468_FIG8: &str = "-----BEGIN X509 CRL-----
MIIB9DCCAV8CAQEwCwYJKoZIhvcNAQEFMIIBCDEXMBUGA1UEChMOVmVyaVNpZ24s
IEluYy4xHzAdBgNVBAsTFlZlcmlTaWduIFRydXN0IE5ldHdvcmsxRjBEBgNVBAsT
PXd3dy52ZXJpc2lnbi5jb20vcmVwb3NpdG9yeS9SUEEgSW5jb3JwLiBieSBSZWYu
LExJQUIuTFREKGMpOTgxHjAcBgNVBAsTFVBlcnNvbmEgTm90IFZhbGlkYXRlZDEm
MCQGA1UECxMdRGlnaXRhbCBJRCBDbGFzcyAxIC0gTmV0c2NhcGUxGDAWBgNVBAMU
D1NpbW9uIEpvc2Vmc3NvbjEiMCAGCSqGSIb3DQEJARYTc2ltb25Aam9zZWZzc29u
Lm9yZxcNMDYxMjI3MDgwMjM0WhcNMDcwMjA3MDgwMjM1WjAjMCECEC4QNwPfRoWd
elUNpllhhTgXDTA2MTIyNzA4MDIzNFowCwYJKoZIhvcNAQEFA4GBAD0zX+J2hkcc
Nbrq1Dn5IKL8nXLgPGcHv1I/le1MNo9t1ohGQxB5HnFUkRPAY82fR6Epor4aHgVy
b+5y+neKN9Kn2mPF4iiun+a4o26CjJ0pArojCL1p8T0yyi9Xxvyc/ezaZ98HiIyP
c3DGMNR+oUmSjKZ0jIhAYmeLxaPHfQwR
-----END X509 CRL-----
";

/// RFC 7468 Figure 9 (§7¶2), a PKCS #10 request.
pub const RFC7468_FIG9: &str = "-----BEGIN CERTIFICATE REQUEST-----
MIIBWDCCAQcCAQAwTjELMAkGA1UEBhMCU0UxJzAlBgNVBAoTHlNpbW9uIEpvc2Vm
c3NvbiBEYXRha29uc3VsdCBBQjEWMBQGA1UEAxMNam9zZWZzc29uLm9yZzBOMBAG
ByqGSM49AgEGBSuBBAAhAzoABLLPSkuXY0l66MbxVJ3Mot5FCFuqQfn6dTs+9/CM
EOlSwVej77tj56kj9R/j9Q+LfysX8FO9I5p3oGIwYAYJKoZIhvcNAQkOMVMwUTAY
BgNVHREEETAPgg1qb3NlZnNzb24ub3JnMAwGA1UdEwEB/wQCMAAwDwYDVR0PAQH/
BAUDAwegADAWBgNVHSUBAf8EDDAKBggrBgEFBQcDATAKBggqhkjOPQQDAgM/ADA8
AhxBvfhxPFfbBbsE1NoFmCUczOFApEuQVUw3ZP69AhwWXk3dgSUsKnuwL5g/ftAY
dEQc8B8jAcnuOrfU
-----END CERTIFICATE REQUEST-----
";

/// RFC 7468 Figure 10 (§8¶2), PKCS #7.
pub const RFC7468_FIG10: &str = "-----BEGIN PKCS7-----
MIHjBgsqhkiG9w0BCRABF6CB0zCB0AIBADFho18CAQCgGwYJKoZIhvcNAQUMMA4E
CLfrI6dr0gUWAgITiDAjBgsqhkiG9w0BCRADCTAUBggqhkiG9w0DBwQIZpECRWtz
u5kEGDCjerXY8odQ7EEEromZJvAurk/j81IrozBSBgkqhkiG9w0BBwEwMwYLKoZI
hvcNAQkQAw8wJDAUBggqhkiG9w0DBwQI0tCBcU09nxEwDAYIKwYBBQUIAQIFAIAQ
OsYGYUFdAH0RNc1p4VbKEAQUM2Xo8PMHBoYdqEcsbTodlCFAZH4=
-----END PKCS7-----
";

/// RFC 7468 Figure 11 (§9¶2), CMS.
pub const RFC7468_FIG11: &str = "-----BEGIN CMS-----
MIGDBgsqhkiG9w0BCRABCaB0MHICAQAwDQYLKoZIhvcNAQkQAwgwXgYJKoZIhvcN
AQcBoFEET3icc87PK0nNK9ENqSxItVIoSa0o0S/ISczMs1ZIzkgsKk4tsQ0N1nUM
dvb05OXi5XLPLEtViMwvLVLwSE0sKlFIVHAqSk3MBkkBAJv0Fx0=
-----END CMS-----
";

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

/// RFC 7468 Figure 14 (§12¶2), an attribute certificate.
pub const RFC7468_FIG14: &str = "-----BEGIN ATTRIBUTE CERTIFICATE-----
MIICKzCCAZQCAQEwgZeggZQwgYmkgYYwgYMxCzAJBgNVBAYTAlVTMREwDwYDVQQI
DAhOZXcgWW9yazEUMBIGA1UEBwwLU3RvbnkgQnJvb2sxDzANBgNVBAoMBkNTRTU5
MjE6MDgGA1UEAwwxU2NvdHQgU3RhbGxlci9lbWFpbEFkZHJlc3M9c3N0YWxsZXJA
aWMuc3VueXNiLmVkdQIGARWrgUUSoIGMMIGJpIGGMIGDMQswCQYDVQQGEwJVUzER
MA8GA1UECAwITmV3IFlvcmsxFDASBgNVBAcMC1N0b255IEJyb29rMQ8wDQYDVQQK
DAZDU0U1OTIxOjA4BgNVBAMMMVNjb3R0IFN0YWxsZXIvZW1haWxBZGRyZXNzPXNz
dGFsbGVyQGljLnN1bnlzYi5lZHUwDQYJKoZIhvcNAQEFBQACBgEVq4FFSjAiGA8z
OTA3MDIwMTA1MDAwMFoYDzM5MTEwMTMxMDUwMDAwWjArMCkGA1UYSDEiMCCGHmh0
dHA6Ly9pZGVyYXNobi5vcmcvaW5kZXguaHRtbDANBgkqhkiG9w0BAQUFAAOBgQAV
M9axFPXXozEFcer06bj9MCBBCQLtAM7ZXcZjcxyva7xCBDmtZXPYUluHf5OcWPJz
5XPus/xS9wBgtlM3fldIKNyNO8RsMp6Ocx+PGlICc7zpZiGmCYLl64lAEGPO/bsw
Smluak1aZIttePeTAHeJJs8izNJ5aR3Wcd3A5gLztQ==
-----END ATTRIBUTE CERTIFICATE-----
";

/// RFC 7468 Figure 15 (§13¶2), a `SubjectPublicKeyInfo` for a P-384 key.
pub const RFC7468_FIG15: &str = "-----BEGIN PUBLIC KEY-----
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEn1LlwLN/KBYQRVH6HfIMTzfEqJOVztLe
kLchp2hi78cCaMY81FBlYs8J9l7krc+M4aBeCGYFjba+hiXttJWPL7ydlE+5UG4U
Nkn3Eos8EiZByi9DVsyfy9eejh+8AXgp
-----END PUBLIC KEY-----
";

/// RFC 7468 Appendix A Figure 16 (¶2), the non-standard `X509 CERTIFICATE` label.
pub const RFC7468_FIG16: &str = "-----BEGIN X509 CERTIFICATE-----
MIIBHDCBxaADAgECAgIcxzAJBgcqhkjOPQQBMBAxDjAMBgNVBAMUBVBLSVghMB4X
DTE0MDkxNDA2MTU1MFoXDTI0MDkxNDA2MTU1MFowEDEOMAwGA1UEAxQFUEtJWCEw
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATwoQSr863QrR0PoRIYQ96H7WykDePH
Wa0eVAE24bth43wCNc+U5aZ761dhGhSSJkVWRgVH5+prLIr+nzfIq+X4oxAwDjAM
BgNVHRMBAf8EAjAAMAkGByqGSM49BAEDRwAwRAIfMdKS5F63lMnWVhi7uaKJzKCs
NnY/OKgBex6MIEAv2AIhAI2GdvfL+mGvhyPZE+JxRxWChmggb5/9eHdUcmW/jkOH
-----END X509 CERTIFICATE-----
";

/// RFC 7468 Appendix A Figure 17 (¶4), the non-standard `X.509 CERTIFICATE` label.
pub const RFC7468_FIG17: &str = "-----BEGIN X.509 CERTIFICATE-----
MIIBHDCBxaADAgECAgIcxzAJBgcqhkjOPQQBMBAxDjAMBgNVBAMUBVBLSVghMB4X
DTE0MDkxNDA2MTU1MFoXDTI0MDkxNDA2MTU1MFowEDEOMAwGA1UEAxQFUEtJWCEw
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATwoQSr863QrR0PoRIYQ96H7WykDePH
Wa0eVAE24bth43wCNc+U5aZ761dhGhSSJkVWRgVH5+prLIr+nzfIq+X4oxAwDjAM
BgNVHRMBAf8EAjAAMAkGByqGSM49BAEDRwAwRAIfMdKS5F63lMnWVhi7uaKJzKCs
NnY/OKgBex6MIEAv2AIhAI2GdvfL+mGvhyPZE+JxRxWChmggb5/9eHdUcmW/jkOH
-----END X.509 CERTIFICATE-----
";

/// RFC 7468 Appendix A Figure 18 (¶6), the non-standard `NEW CERTIFICATE REQUEST` label.
pub const RFC7468_FIG18: &str = "-----BEGIN NEW CERTIFICATE REQUEST-----
MIIBWDCCAQcCAQAwTjELMAkGA1UEBhMCU0UxJzAlBgNVBAoTHlNpbW9uIEpvc2Vm
c3NvbiBEYXRha29uc3VsdCBBQjEWMBQGA1UEAxMNam9zZWZzc29uLm9yZzBOMBAG
ByqGSM49AgEGBSuBBAAhAzoABLLPSkuXY0l66MbxVJ3Mot5FCFuqQfn6dTs+9/CM
EOlSwVej77tj56kj9R/j9Q+LfysX8FO9I5p3oGIwYAYJKoZIhvcNAQkOMVMwUTAY
BgNVHREEETAPgg1qb3NlZnNzb24ub3JnMAwGA1UdEwEB/wQCMAAwDwYDVR0PAQH/
BAUDAwegADAWBgNVHSUBAf8EDDAKBggrBgEFBQcDATAKBggqhkjOPQQDAgM/ADA8
AhxBvfhxPFfbBbsE1NoFmCUczOFApEuQVUw3ZP69AhwWXk3dgSUsKnuwL5g/ftAY
dEQc8B8jAcnuOrfU
-----END NEW CERTIFICATE REQUEST-----
";

/// RFC 7468 Appendix A Figure 19 (¶8), the non-standard `CERTIFICATE CHAIN` label.
pub const RFC7468_FIG19: &str = "-----BEGIN CERTIFICATE CHAIN-----
MIHjBgsqhkiG9w0BCRABF6CB0zCB0AIBADFho18CAQCgGwYJKoZIhvcNAQUMMA4E
CLfrI6dr0gUWAgITiDAjBgsqhkiG9w0BCRADCTAUBggqhkiG9w0DBwQIZpECRWtz
u5kEGDCjerXY8odQ7EEEromZJvAurk/j81IrozBSBgkqhkiG9w0BBwEwMwYLKoZI
hvcNAQkQAw8wJDAUBggqhkiG9w0DBwQI0tCBcU09nxEwDAYIKwYBBQUIAQIFAIAQ
OsYGYUFdAH0RNc1p4VbKEAQUM2Xo8PMHBoYdqEcsbTodlCFAZH4=
-----END CERTIFICATE CHAIN-----
";

/// Every labelled figure of RFC 7468 that is 64-column text: (figure number, text, label).
pub const RFC7468_FIGURES: &[(u32, &str, &str)] = &[
    (6, RFC7468_FIG6, "CERTIFICATE"),
    (8, RFC7468_FIG8, "X509 CRL"),
    (9, RFC7468_FIG9, "CERTIFICATE REQUEST"),
    (10, RFC7468_FIG10, "PKCS7"),
    (11, RFC7468_FIG11, "CMS"),
    (12, RFC7468_FIG12, "PRIVATE KEY"),
    (13, RFC7468_FIG13, "ENCRYPTED PRIVATE KEY"),
    (14, RFC7468_FIG14, "ATTRIBUTE CERTIFICATE"),
    (15, RFC7468_FIG15, "PUBLIC KEY"),
    (16, RFC7468_FIG16, "X509 CERTIFICATE"),
    (17, RFC7468_FIG17, "X.509 CERTIFICATE"),
    (18, RFC7468_FIG18, "NEW CERTIFICATE REQUEST"),
    (19, RFC7468_FIG19, "CERTIFICATE CHAIN"),
];

// ---- a tiny DER builder for crafted inputs (test code, independent of the library's writer) ----

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else if n < 0x100 {
        out.extend_from_slice(&[0x81, n as u8]);
    } else if n < 0x10000 {
        out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
    } else {
        out.extend_from_slice(&[0x83, (n >> 16) as u8, (n >> 8) as u8, n as u8]);
    }
    out.extend_from_slice(content);
    out
}

pub fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// An INTEGER for a non-negative big-endian magnitude.
pub fn int(mag: &[u8]) -> Vec<u8> {
    let lead = mag.iter().take_while(|&&b| b == 0).count();
    let m = &mag[lead..];
    let mut c = Vec::new();
    if m.is_empty() || m[0] & 0x80 != 0 {
        c.push(0);
    }
    c.extend_from_slice(m);
    tlv(0x02, &c)
}

pub fn octets(b: &[u8]) -> Vec<u8> {
    tlv(0x04, b)
}

pub fn oid(contents: &[u8]) -> Vec<u8> {
    tlv(0x06, contents)
}

pub fn null() -> Vec<u8> {
    vec![0x05, 0x00]
}

/// A BIT STRING with zero unused bits.
pub fn bits(b: &[u8]) -> Vec<u8> {
    let mut c = vec![0];
    c.extend_from_slice(b);
    tlv(0x03, &c)
}

pub const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
pub const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// An arbitrary private-use style OID for "some other algorithm" (1.3.6.1.4.1.99999.1), not from any RFC.
pub const OID_OTHER: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x86, 0x8d, 0x1f, 0x01];

/// An `RSAPrivateKey` with the given version and the eight numbers (each a magnitude).
pub fn rsa_der(version: u8, nums: &[&[u8]]) -> Vec<u8> {
    let mut parts = vec![int(&[version])];
    parts.extend(nums.iter().map(|n| int(n)));
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    seq(&refs)
}

pub const RSA_NUMS: [&[u8]; 8] = [
    &[0xbe, 0xef, 0x01],
    &[0x01, 0x00, 0x01],
    &[0x5a, 0x5a, 0x5a, 0x5a, 0x11],
    &[0x7b, 0x7b, 0x03],
    &[0x6c, 0x6c, 0x05],
    &[0x4d, 0x4d, 0x07],
    &[0x3e, 0x3e, 0x09],
    &[0x2f, 0x2f, 0x0b],
];

/// An `ECPrivateKey` with optional pieces.
pub fn ec_der(version: u8, scalar: &[u8], params: Option<&[u8]>, public: Option<&[u8]>) -> Vec<u8> {
    let mut parts = vec![int(&[version]), octets(scalar)];
    if let Some(p) = params {
        parts.push(tlv(0xa0, &oid(p)));
    }
    if let Some(p) = public {
        parts.push(tlv(0xa1, &bits(p)));
    }
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    seq(&refs)
}

/// A PKCS #8 `PrivateKeyInfo` from its parts; `tail` is appended after the key (attributes, publicKey).
pub fn pkcs8_der(version: u8, alg: &[u8], key: &[u8], tail: &[u8]) -> Vec<u8> {
    seq(&[&int(&[version]), alg, &octets(key), tail])
}

pub fn alg_rsa() -> Vec<u8> {
    seq(&[&oid(OID_RSA), &null()])
}

pub fn alg_ec(curve: &[u8]) -> Vec<u8> {
    seq(&[&oid(OID_EC), &oid(curve)])
}

/// The same element with an indefinite length: `tag 80 <children> 00 00` (constructed tags only).
pub fn indefinite(tag: u8, children: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![tag, 0x80];
    for c in children {
        out.extend_from_slice(c);
    }
    out.extend_from_slice(&[0, 0]);
    out
}
