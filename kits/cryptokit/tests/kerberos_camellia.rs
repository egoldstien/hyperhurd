//! RFC 6803 section 10: string-to-key, key derivation, encryption and checksum vectors of the Camellia Kerberos types.
//! The encryption samples print no key usage (erratum 4326 on file, not verified, adds 0 and 1 for the first two); the
//! test finds which usage number reproduces each sample.
#![cfg(feature = "kerberos-camellia")]
#![allow(clippy::pedantic, clippy::too_many_lines, clippy::type_complexity)]

use cryptokit::kerberos::Key;
use cryptokit::kerberos_camellia::{
    CamelliaEnctype as E, checksum, decrypt, encrypt, next_cipher_state, prf, string_to_key,
    usage_keys,
};

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

#[test]
fn rfc_6803_string_to_key() {
    #[rustfmt::skip]
    let cases: Vec<(&[u8], &[u8], u32, &str, &str)> = vec![
        (b"password", b"ATHENA.MIT.EDUraeburn", 1, "57D0297298FFD9D35DE5A47FB4BDE24B", "B9D6828B2056B7BE656D88A123B1FAC68214AC2B727ECF5F69AFE0C4DF2A6D2C"),
        (b"password", b"ATHENA.MIT.EDUraeburn", 2, "73F1B53AA0F310F93B1DE8CCAA0CB152", "83FC5866E5F8F4C6F38663C65C87549F342BC47ED394DC9D3CD4D163ADE375E3"),
        (b"password", b"ATHENA.MIT.EDUraeburn", 1200, "8E571145452855575FD916E7B04487AA", "77F421A6F25E138395E837E5D85D385B4C1BFD772E112CD9208CE72A530B15E6"),
        (b"password", &[0x12, 0x34, 0x56, 0x78, 0x78, 0x56, 0x34, 0x12], 5, "00498FD916BFC1C2B1031C170801B381", "11083A00BDFE6A41B2F19716D6202F0AFA94289AFE8B27A049BD28B1D76C389A"),
        (&[b'X'; 64], b"pass phrase equals block size", 1200, "8BF6C3EF709B981DBB585D086843BE05", "119FE2A1CB0B1BE010B9067A73DB63ED4665B4E53A98D178035DCFE843A6B9B0"),
        (&[b'X'; 65], b"pass phrase exceeds block size", 1200, "5752AC8D6AD1CCFE8430B312871C2F74", "614D5DFC0BA6D390B412B89AE4D5B088B612B3165109946 79DDB4383C7126DDF"),
        (&[0xf0, 0x9d, 0x84, 0x9e], b"EXAMPLE.COMpianist", 50, "CC75C7FD260F1C1658011FCC0D560616", "163B768C6DB148B4EEC7163DF5AED70E206B68CEC078BC069ED68A7ED36B1ECC"),
    ];
    for (pw, salt, n, k128, k256) in cases {
        let p = n.to_be_bytes();
        let a = string_to_key(E::Camellia128CtsCmac, pw, salt, Some(p)).unwrap();
        assert_eq!(a.as_bytes(), &unhex(k128)[..], "128-bit, {n} iterations");
        let b = string_to_key(E::Camellia256CtsCmac, pw, salt, Some(p)).unwrap();
        assert_eq!(b.as_bytes(), &unhex(k256)[..], "256-bit, {n} iterations");
    }
    // 00 00 00 00 would be 2^32 iterations
    assert!(string_to_key(E::Camellia128CtsCmac, b"p", b"s", Some([0; 4])).is_err());
}

#[test]
fn rfc_6803_key_derivation_usage_2() {
    let k = Key::new(&unhex("57D0297298FFD9D35DE5A47FB4BDE24B"));
    let u = usage_keys(E::Camellia128CtsCmac, &k, 2).unwrap();
    assert_eq!(
        u.kc.as_bytes(),
        &unhex("D155775A209D05F02B38D42A389E5A56")[..]
    );
    assert_eq!(
        u.ke.as_bytes(),
        &unhex("64DF83F85A532F17577D8C3703579 6AB")[..]
    );
    assert_eq!(
        u.ki.as_bytes(),
        &unhex("3E4FBDF30FB8259C425CB6C96F1F4635")[..]
    );
    let k = Key::new(&unhex(
        "B9D6828B2056B7BE656D88A123B1FAC68214AC2B727ECF5F69AFE0C4DF2A6D2C",
    ));
    let u = usage_keys(E::Camellia256CtsCmac, &k, 2).unwrap();
    assert_eq!(
        u.kc.as_bytes(),
        &unhex("E467F9A9552BC7D3155A6220AF9C19220EEED4FF78B0D1E6A1544991461A9E50")[..]
    );
    assert_eq!(
        u.ke.as_bytes(),
        &unhex("412AEFC362A7285FC3966C6A5181E7605AE675235B6D549FBFC9AB6630A4C604")[..]
    );
    assert_eq!(
        u.ki.as_bytes(),
        &unhex("FA624FA0E523993FA388AEFDC67E67EBCD8C08E8A0246B1D73B0D1DD9FC582B0")[..]
    );
}

#[test]
fn rfc_6803_encryptions() {
    // (enctype, key, confounder, plaintext, ciphertext)
    #[rustfmt::skip]
    let cases: Vec<(E, &str, &str, &[u8], &str)> = vec![
        (E::Camellia128CtsCmac, "1DC46A8D763F4F93742BCBA3387576C3", "B69822A19A6B09C0EBC8557D1F1B6C0A", b"",
         "C466F1871069921EDB7C6FDE244A52DB0BA10EDC197BDB8006658CA3CCCE6EB8"),
        (E::Camellia128CtsCmac, "5027BC231D0F3A9D23333F1CA6FDBE7C", "6F2FC3C2A166FD8898967A83DE9596D9", b"1",
         "842D21FD950311C0DD464A3F4BE8D6DA88A56D559C9B47D3F9A85067AF661559B8"),
        (E::Camellia128CtsCmac, "A1BB61E805F9BA6DDE8FDBDDC05CDEA0", "A5B4A71E077AEEF93C8763C18FDB1F10", b"9 bytesss",
         "619FF072E36286FF0A28DEB3A352EC0D0EDF5C5160D663C901758CCF9D1ED33D71DB8F23AABF8348A0"),
        (E::Camellia128CtsCmac, "2CA27A5FAF5532244506434E1CEF6676", "19FEE40D810C524B5B22F01874C693DA", b"13 bytes byte",
         "B8ECA3167AE6315512E59F98A7C500205E5F63FF3BB389AF1C41A21D640D8615C9ED3FBEB05AB6ACB67689B5EA"),
        (E::Camellia128CtsCmac, "7824F8C16F83FF354C6BF7515B973F43", "CA7A7AB4BE192DABD603506DB19C39E2", b"30 bytes bytes bytes bytes byt",
         "A26A3905A4FFD5816B7B1E27380D08090C8EC1F304496E1ABDCD2BDCD1DFFC660989E117A713DDBB57A4146C1587CBA4356665591D2240282F5842B105A5"),
        (E::Camellia256CtsCmac, "B61C86CC4E5D2757545AD423399FB7031ECAB913CBB900BD7A3C6DD8BF92015B", "3CBBD2B45917941067F96599BB98926C", b"",
         "03886D03310B47A6D8F06D7B94D1DD837ECCE315EF652AFF620859D94A259266"),
        (E::Camellia256CtsCmac, "1B97FE0A190E2021EB30753E1B6E1E77B0754B1D684610355864104963463833", "DEF487FCEBE6DE6346D4DA4521BBA2D2", b"1",
         "2C9C1570133C99BF6A34BC1B0212002FD194338749DB4135497A347CFCD9D18A12"),
        (E::Camellia256CtsCmac, "32164C5B434D1D1538E4CFD9BE8040FE8C4AC7ACC4B93D3314D2133668147A05", "AD4FF904D34E555384B14100FC465F88", b"9 bytesss",
         "9C6DE75F812DE7ED0D28B2963557A115640998275B0AF5152709913FF52A2A9C8E63B872F92E64C839"),
        (E::Camellia256CtsCmac, "B038B132CD8E06612267FAB7170066D88AECCBA0B744BFC60DC89BCA182D0715", "CF9BCA6DF1144E0C0AF9B8F34C90D514", b"13 bytes byte",
         "EEEC85A9813CDC536772AB9B42DEFC5706F726E975DDE05A87EB5406EA324CA185C9986B42AABE794B84821BEE"),
        (E::Camellia256CtsCmac, "CCFCD349BF4C6677E86E4B02B8EAB924A546AC731CF9BF6989B996E7D6BFBBA7", "644DEF38DA35007275878D216855E228", b"30 bytes bytes bytes bytes byt",
         "0E4468098585 5F2D1F1812529CA83BFD8E349DE6FD9ADA0BAAA048D68E265FEBF34AD1255A344999AD37146887A6C6845731AC7F46376A0504CD06571474"),
    ];
    for (e, key, conf, pt, ct_hex) in cases {
        let key = Key::new(&unhex(key));
        let conf = unhex(conf);
        let want = unhex(ct_hex);
        let zero = [0u8; 16];
        let usages: Vec<u32> = (0..32)
            .filter(|&u| encrypt(e, &key, u, &conf, pt, &zero).unwrap() == want)
            .collect();
        assert_eq!(
            usages.len(),
            1,
            "exactly one usage reproduces {pt:?}: {usages:?}"
        );
        let u = usages[0];
        assert_eq!(decrypt(e, &key, u, &want, &zero).unwrap(), pt);
        // a flipped bit anywhere is refused, a wrong usage too
        for i in [0, want.len() / 2, want.len() - 1] {
            let mut bad = want.clone();
            bad[i] ^= 1;
            assert!(decrypt(e, &key, u, &bad, &zero).is_err());
        }
        assert!(decrypt(e, &key, u + 1, &want, &zero).is_err());
        let state = next_cipher_state(&want[..want.len() - 16]).unwrap();
        assert_eq!(state.len(), 16);
    }
}

#[test]
fn rfc_6803_checksums() {
    let cases: Vec<(E, &str, u32, &[u8], &str)> = vec![
        (
            E::Camellia128CtsCmac,
            "1DC46A8D763F4F93742BCBA3387576C3",
            7,
            b"abcdefghijk",
            "1178E6C5C47A8C1AE0C4B9C7D4EB7B6B",
        ),
        (
            E::Camellia128CtsCmac,
            "5027BC231D0F3A9D23333F1CA6FDBE7C",
            8,
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "D1B34F7004A731F23A0C00BF6C3F753A",
        ),
        (
            E::Camellia256CtsCmac,
            "B61C86CC4E5D2757545AD423399FB7031ECAB913CBB900BD7A3C6DD8BF92015B",
            9,
            b"123456789",
            "87A12CFD2B96214810F01C826E7744B1",
        ),
        (
            E::Camellia256CtsCmac,
            "32164C5B434D1D1538E4CFD9BE8040FE8C4AC7ACC4B93D3314D2133668147A05",
            10,
            b"!@#$%^&*()!@#$%^&*()!@#$%^&*()",
            "3FA0B42355E52B189187294AA252AB64",
        ),
    ];
    for (e, key, usage, msg, want) in cases {
        let k = Key::new(&unhex(key));
        assert_eq!(checksum(e, &k, usage, msg).unwrap(), unhex(want)[..]);
        assert_ne!(checksum(e, &k, usage + 1, msg).unwrap(), unhex(want)[..]);
    }
}

#[test]
fn argument_checks_and_prf() {
    let k = Key::new(&[0u8; 16]);
    assert!(usage_keys(E::Camellia256CtsCmac, &k, 1).is_err());
    assert!(encrypt(E::Camellia128CtsCmac, &k, 1, &[0; 15], b"x", &[0; 16]).is_err());
    assert!(decrypt(E::Camellia128CtsCmac, &k, 1, &[0; 31], &[0; 16]).is_err());
    assert!(prf(E::Camellia256CtsCmac, &k, b"x").is_err());
    // no RFC vector for the PRF: it is deterministic, key and input dependent
    let a = prf(E::Camellia128CtsCmac, &k, b"abc").unwrap();
    assert_eq!(a, prf(E::Camellia128CtsCmac, &k, b"abc").unwrap());
    assert_ne!(a, prf(E::Camellia128CtsCmac, &k, b"abd").unwrap());
    assert_eq!(E::Camellia128CtsCmac.etype(), 25);
    assert_eq!(E::Camellia256CtsCmac.etype(), 26);
}

/// RFC 6803 section 4: "the default number of iterations is raised to 32768" and section 6 prints the default parameter
/// as `00 00 80 00`; the string-to-key with no parameter is the one with that parameter.
#[test]
fn the_default_iteration_count_is_32768() {
    for e in [E::Camellia128CtsCmac, E::Camellia256CtsCmac] {
        let a = string_to_key(e, b"password", b"ATHENA.MIT.EDUraeburn", None).unwrap();
        let b = string_to_key(
            e,
            b"password",
            b"ATHENA.MIT.EDUraeburn",
            Some([0, 0, 0x80, 0]),
        )
        .unwrap();
        assert_eq!(a.as_bytes(), b.as_bytes());
        let c = string_to_key(
            e,
            b"password",
            b"ATHENA.MIT.EDUraeburn",
            Some([0, 0, 0x10, 0]),
        )
        .unwrap();
        assert_ne!(a.as_bytes(), c.as_bytes());
    }
}

/// RFC 6803 section 6: `Kp = KDF-FEEDBACK-CMAC (protocol-key, "prf")` and `PRF = CMAC (Kp, octet-string)`. The RFC prints no
/// PRF value, so this is the definition written out with the crate's CMAC and the derivation checked above, not a vector.
#[test]
fn the_prf_is_cmac_under_the_prf_key() {
    use cryptokit::camellia::Camellia;
    use cryptokit::cmac::Cmac;
    use cryptokit::kerberos_camellia::kdf_feedback_cmac;
    for (e, key) in [
        (
            E::Camellia128CtsCmac,
            unhex("57D0297298FFD9D35DE5A47FB4BDE24B"),
        ),
        (
            E::Camellia256CtsCmac,
            unhex("B9D6828B2056B7BE656D88A123B1FAC68214AC2B727ECF5F69AFE0C4DF2A6D2C"),
        ),
    ] {
        let k = Key::new(&key);
        let kp = kdf_feedback_cmac(&k, b"prf", 8 * key.len() as u32).unwrap();
        let want = Cmac::new(Camellia::new(kp.as_bytes()).unwrap())
            .unwrap()
            .mac_parts(&[b"input"]);
        assert_eq!(prf(e, &k, b"input").unwrap(), want[..]);
    }
}
