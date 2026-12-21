//! SM3 and SM4 (features `sm3`, `sm4`).
//!
//! * SM4-GCM and SM4-CCM: the **published** vectors of RFC 8998 appendix A, through the crate's own `Gcm` and `Ccm`
//!   modes over the `Sm4` block cipher.
//! * SM4 (ECB, CBC, CTR) and SM3: an **oracle**, OpenSSL 3.5 (`tests/data/sm4_oracle.tsv`, `sm3_oracle.tsv`, made by
//!   `tests/data/new_algos_oracle.py`). No GB/T or GM/T text is served.
#![allow(clippy::pedantic, dead_code)]

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

#[cfg(feature = "sm3")]
mod sm3 {
    use super::unhex;
    use cryptokit::hash::Hash;
    use cryptokit::policy::{HashId, HashIdentity};
    use cryptokit::sm3::{Sm3, sm3};

    #[test]
    fn matches_the_oracle_for_every_length_and_a_million() {
        let mut n = 0;
        for l in include_str!("data/sm3_oracle.tsv")
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            let (m, d) = l.split_once('\t').unwrap();
            let msg = if m == "million_a" {
                vec![b'a'; 1_000_000]
            } else {
                unhex(m)
            };
            assert_eq!(sm3(&msg).to_vec(), unhex(d), "{} octets", msg.len());
            let mut h = Sm3::new();
            let cut = msg.len() / 3;
            h.update(&msg[..cut]);
            h.update(&msg[cut..]);
            assert_eq!(h.finalize().as_bytes(), &unhex(d)[..]);
            n += 1;
        }
        assert_eq!(n, 139);
    }

    #[test]
    fn the_identity_is_not_sha256() {
        assert_eq!(Sm3::IDENTITY, HashIdentity::Is(HashId::Sm3));
        assert_eq!((Sm3::BLOCK_LEN, Sm3::OUTPUT_LEN), (64, 32));
    }

    /// RFC 9563 section 2: the SM3 DS digest is the SM3 of the owner name and the DNSKEY RDATA, as the SHA-256 one is
    /// (RFC 4509), so any `Hash` plugs in; here only that SM3 is usable through HMAC and the generic interface.
    #[cfg(feature = "hmac")]
    #[test]
    fn works_under_hmac() {
        let mac = cryptokit::hmac::Hmac::<Sm3>::mac(b"key", b"message");
        assert_eq!(mac.len(), 32);
        assert_ne!(
            mac.as_bytes(),
            cryptokit::hmac::Hmac::<Sm3>::mac(b"key2", b"message").as_bytes()
        );
    }
}

#[cfg(feature = "sm4")]
mod sm4 {
    use super::unhex;
    use cryptokit::blockcipher::BlockCipher;
    use cryptokit::policy::Policy;
    use cryptokit::sm4::Sm4;

    #[test]
    fn ecb_matches_the_oracle_over_2000_keys() {
        let mut n = 0;
        for l in include_str!("data/sm4_oracle.tsv")
            .lines()
            .filter(|l| l.starts_with("ecb"))
        {
            let f: Vec<&str> = l.split('\t').collect();
            let c = Sm4::new(&unhex(f[1])).unwrap();
            let mut b: [u8; 16] = unhex(f[3]).try_into().unwrap();
            c.encrypt_blocks(core::slice::from_mut(&mut b));
            assert_eq!(b.to_vec(), unhex(f[4]));
            c.decrypt_blocks(core::slice::from_mut(&mut b));
            assert_eq!(b.to_vec(), unhex(f[3]));
            n += 1;
        }
        assert_eq!(n, 2000);
    }

    #[cfg(feature = "ctr")]
    #[test]
    fn cbc_and_ctr_over_sm4_match_the_oracle() {
        use cryptokit::cbc;
        let mut cbc_rows = 0;
        let mut ctr_rows = 0;
        for l in include_str!("data/sm4_oracle.tsv")
            .lines()
            .filter(|l| l.starts_with("cbc") || l.starts_with("ctr"))
        {
            let f: Vec<&str> = l.split('\t').collect();
            let c = Sm4::new(&unhex(f[1])).unwrap();
            let iv: [u8; 16] = unhex(f[2]).try_into().unwrap();
            let mut buf = unhex(f[3]);
            if f[0] == "cbc" {
                cbc::encrypt_in_place(&c, &iv, &mut buf).unwrap();
                assert_eq!(buf, unhex(f[4]));
                cbc::decrypt_in_place(&c, &iv, &mut buf).unwrap();
                assert_eq!(buf, unhex(f[3]));
                cbc_rows += 1;
            } else {
                cryptokit::ctr::Ctr::new(&c, &iv, 128)
                    .unwrap()
                    .apply(&mut buf)
                    .unwrap();
                assert_eq!(buf, unhex(f[4]));
                ctr_rows += 1;
            }
        }
        assert_eq!((cbc_rows, ctr_rows), (40, 40));
    }

    const KEY: &str = "0123456789ABCDEFFEDCBA9876543210";
    const IV: &str = "00001234567800000000ABCD";
    const PT: &str = "AAAAAAAAAAAAAAAABBBBBBBBBBBBBBBB CCCCCCCCCCCCCCCCDDDDDDDDDDDDDDDD EEEEEEEEEEEEEEEEFFFFFFFFFFFFFFFF EEEEEEEEEEEEEEEEAAAAAAAAAAAAAAAA";
    const AAD: &str = "FEEDFACEDEADBEEFFEEDFACEDEADBEEFABADDAD2";

    /// RFC 8998 appendix A.1: SM4-GCM.
    #[cfg(feature = "gcm")]
    #[test]
    fn rfc8998_a1_sm4_gcm() {
        let g = cryptokit::gcm::GcmWith::new(Sm4::new(&unhex(KEY)).unwrap()).unwrap();
        let mut buf = unhex(PT);
        let mut tag = [0u8; 16];
        g.seal_detached(&unhex(IV), &unhex(AAD), &mut buf, &mut tag)
            .unwrap();
        assert_eq!(
            buf,
            unhex(
                "17F399F08C67D5EE19D0DC9969C4BB7D 5FD46FD3756489069157B282BB200735 D82710CA5C22F0CCFA7CBF93D496AC15 A56834CBCF98C397B4024A2691233B8D"
            )
        );
        assert_eq!(tag.to_vec(), unhex("83DE3541E4C2B58177E065A9BF7B62EC"));
        g.open_detached(&unhex(IV), &unhex(AAD), &mut buf, &tag)
            .unwrap();
        assert_eq!(buf, unhex(PT));
        let mut bad = tag;
        bad[0] ^= 1;
        assert!(
            g.open_detached(&unhex(IV), &unhex(AAD), &mut buf, &bad)
                .is_err()
        );
    }

    /// RFC 8998 appendix A.2: SM4-CCM (12-octet nonce, 16-octet tag).
    #[cfg(feature = "ccm")]
    #[test]
    fn rfc8998_a2_sm4_ccm() {
        let c = cryptokit::ccm::Ccm::new(Sm4::new(&unhex(KEY)).unwrap());
        let mut buf = unhex(PT);
        let mut tag = [0u8; 16];
        c.seal_detached(&unhex(IV), &unhex(AAD), &mut buf, &mut tag)
            .unwrap();
        assert_eq!(
            buf,
            unhex(
                "48AF93501FA62ADBCD414CCE6034D895 DDA1BF8F132F042098661572E7483094 FD12E518CE062C98ACEE28D95DF4416B ED31A2F04476C18BB40C84A74B97DC5B"
            )
        );
        assert_eq!(tag.to_vec(), unhex("16842D4FA186F56AB33256971FA110F4"));
        c.open_detached(&unhex(IV), &unhex(AAD), &mut buf, &tag)
            .unwrap();
        assert_eq!(buf, unhex(PT));
    }

    #[test]
    fn keys_policy_and_debug() {
        assert!(Sm4::new(&[0u8; 32]).is_err());
        assert!(Sm4::new_under_policy(&[0u8; 16], &Policy::PERMISSIVE).is_ok());
        assert!(Sm4::new_under_policy(&[0u8; 16], &Policy::FIPS).is_err());
        assert!(format!("{:?}", Sm4::new(&[1u8; 16]).unwrap()).contains("redacted"));
    }
}
