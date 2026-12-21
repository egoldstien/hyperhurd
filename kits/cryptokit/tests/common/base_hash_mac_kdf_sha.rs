//! SHA-1 and SHA-2 cases, ported from `tlskit` 3e0632a `tests/hash.rs`: RFC 6234 section 8.5 (the byte-aligned cases of
//! its test driver), and boundary-length, SHA-512/224 and SHA-512/256 digests from Python `hashlib`, run once outside
//! the repository.

use crate::util::{hex, pattern, unhex};
use cryptokit::hash::Hash;
use cryptokit::sha1::Sha1;
use cryptokit::sha2::{Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};

/// SHA-1.
pub fn sha1() {
    published(&["sha1"]);
    assert_eq!((Sha1::BLOCK_LEN, Sha1::OUTPUT_LEN), (64, 20));
    assert_eq!(cryptokit::sha1::sha1(b"abc").to_vec(), run("sha1", b"abc"));
}

/// SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224 and SHA-512/256.
pub fn sha2() {
    published(&[
        "sha224",
        "sha256",
        "sha384",
        "sha512",
        "sha512_224",
        "sha512_256",
    ]);
    sha256_empty_is_the_rfc8448_value();
    clone_forks_the_state();
    sizes_are_as_specified();
    digest_debug_is_redacted();
    one_shot_helpers_agree_with_the_trait();
}

fn published(wanted: &[&str]) {
    rfc6234_byte_aligned_vectors(wanted);
    rfc6234_million_a(wanted);
    boundary_lengths_match_the_oracle(wanted);
    streaming_is_split_invariant(wanted);
}

fn run(alg: &str, data: &[u8]) -> Vec<u8> {
    match alg {
        "sha1" => Sha1::digest(data).as_bytes().to_vec(),
        "sha224" => Sha224::digest(data).as_bytes().to_vec(),
        "sha256" => Sha256::digest(data).as_bytes().to_vec(),
        "sha384" => Sha384::digest(data).as_bytes().to_vec(),
        "sha512" => Sha512::digest(data).as_bytes().to_vec(),
        "sha512_224" => Sha512_224::digest(data).as_bytes().to_vec(),
        "sha512_256" => Sha512_256::digest(data).as_bytes().to_vec(),
        _ => panic!("unknown algorithm {alg}"),
    }
}

/// Feed `data` through `update` in the given pieces.
fn run_split(alg: &str, pieces: &[&[u8]]) -> Vec<u8> {
    fn go<H: Hash>(pieces: &[&[u8]]) -> Vec<u8> {
        let mut h = H::new();
        for p in pieces {
            h.update(p);
        }
        h.finalize().as_bytes().to_vec()
    }
    match alg {
        "sha1" => go::<Sha1>(pieces),
        "sha224" => go::<Sha224>(pieces),
        "sha256" => go::<Sha256>(pieces),
        "sha384" => go::<Sha384>(pieces),
        "sha512" => go::<Sha512>(pieces),
        "sha512_224" => go::<Sha512_224>(pieces),
        "sha512_256" => go::<Sha512_256>(pieces),
        _ => panic!("unknown algorithm {alg}"),
    }
}

const TEST2_1: &str = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";

const TEST2_2: &str = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";

const TEST4: &str = "0123456701234567012345670123456701234567012345670123456701234567";

/// RFC 6234 section 8.5 tests 1, 2, 4, 6 and 8 (test 3 is the million-'a' test below).
/// Rows: algorithm, message, expected digest.
#[allow(clippy::too_many_lines, reason = "a vector table")]
fn rfc6234_byte_aligned_vectors(wanted: &[&str]) {
    let mut seen = 0;
    let t4 = TEST4.repeat(10);
    let rows: Vec<(&str, Vec<u8>, &str)> = vec![
        (
            "sha1",
            b"abc".to_vec(),
            "A9993E364706816ABA3E25717850C26C9CD0D89D",
        ),
        (
            "sha1",
            TEST2_1.into(),
            "84983E441C3BD26EBAAE4AA1F95129E5E54670F1",
        ),
        (
            "sha1",
            t4.clone().into_bytes(),
            "DEA356A2CDDD90C7A7ECEDC5EBB563934F460452",
        ),
        (
            "sha1",
            vec![0x5e],
            "5E6F80A34A9798CAFC6A5DB96CC57BA4C4DB59C2",
        ),
        (
            "sha1",
            unhex("9a7dfdf1ecead06ed646aa55fe757146"),
            "82ABFF6605DBE1C17DEF12A394FA22A82B544A35",
        ),
        (
            "sha224",
            b"abc".to_vec(),
            "23097D223405D8228642A477BDA255B32AADBCE4BDA0B3F7E36C9DA7",
        ),
        (
            "sha224",
            TEST2_1.into(),
            "75388B16512776CC5DBA5DA1FD890150B0C6455CB4F58B1952522525",
        ),
        (
            "sha224",
            t4.clone().into_bytes(),
            "567F69F168CD7844E65259CE658FE7AADFA25216E68ECA0EB7AB8262",
        ),
        (
            "sha224",
            vec![0x07],
            "00ECD5F138422B8AD74C9799FD826C531BAD2FCABC7450BEE2AA8C2A",
        ),
        (
            "sha224",
            unhex("18804005dd4fbd1556299d6f9d93df62"),
            "DF90D78AA78821C99B40BA4C966921ACCD8FFB1E98AC388E56191DB1",
        ),
        (
            "sha256",
            b"abc".to_vec(),
            "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD",
        ),
        (
            "sha256",
            TEST2_1.into(),
            "248D6A61D20638B8E5C026930C3E6039A33CE45964FF2167F6ECEDD419DB06C1",
        ),
        (
            "sha256",
            t4.clone().into_bytes(),
            "594847328451BDFA85056225462CC1D867D877FB388DF0CE35F25AB5562BFBB5",
        ),
        (
            "sha256",
            vec![0x19],
            "68AA2E2EE5DFF96E3355E6C7EE373E3D6A4E17F75F9518D843709C0C9BC3E3D4",
        ),
        (
            "sha256",
            unhex("e3d72570dcdd787ce3887ab2cd684652"),
            "175EE69B02BA9B58E2B0A5FD13819CEA573F3940A94F825128CF4209BEABB4E8",
        ),
        (
            "sha384",
            b"abc".to_vec(),
            "CB00753F45A35E8BB5A03D699AC65007272C32AB0EDED1631A8B605A43FF5BED8086072BA1E7CC2358BAECA134C825A7",
        ),
        (
            "sha384",
            TEST2_2.into(),
            "09330C33F71147E83D192FC782CD1B4753111B173B3B05D22FA08086E3B0F712FCC7C71A557E2DB966C3E9FA91746039",
        ),
        (
            "sha384",
            t4.clone().into_bytes(),
            "2FC64A4F500DDB6828F6A3430B8DD72A368EB7F3A8322A70BC84275B9C0B3AB00D27A5CC3C2D224AA6B61A0D79FB4596",
        ),
        (
            "sha384",
            vec![0xb9],
            "BC8089A19007C0B14195F4ECC74094FEC64F01F90929282C2FB392881578208AD466828B1C6C283D2722CF0AD1AB6938",
        ),
        (
            "sha384",
            unhex("a41c497779c0375ff10a7f4e08591739"),
            "C9A68443A005812256B8EC76B00516F0DBB74FAB26D665913F194B6FFB0E91EA9967566B58109CBC675CC208E4C823F7",
        ),
        (
            "sha512",
            b"abc".to_vec(),
            "DDAF35A193617ABACC417349AE20413112E6FA4E89A97EA20A9EEEE64B55D39A2192992A274FC1A836BA3C23A3FEEBBD454D4423643CE80E2A9AC94FA54CA49F",
        ),
        (
            "sha512",
            TEST2_2.into(),
            "8E959B75DAE313DA8CF4F72814FC143F8F7779C6EB9F7FA17299AEADB6889018501D289E4900F7E4331B99DEC4B5433AC7D329EEB6DD26545E96E55B874BE909",
        ),
        (
            "sha512",
            t4.into_bytes(),
            "89D05BA632C699C31231DED4FFC127D5A894DAD412C0E024DB872D1ABD2BA8141A0F85072A9BE1E2AA04CF33C765CB510813A39CD5A84C4ACAA64D3F3FB7BAE9",
        ),
        (
            "sha512",
            vec![0xd0],
            "9992202938E882E73E20F6B69E68A0A7149090423D93C81BAB3F21678D4ACEEEE50E4E8CAFADA4C85A54EA8306826C4AD6E74CECE9631BFA8A549B4AB3FBBA15",
        ),
        (
            "sha512",
            unhex("8d4e3c0e3889191491816e9d98bff0a0"),
            "CB0B67A4B8712CD73C9AABC0B199E9269B20844AFB75ACBDD1C153C9828924C3DDEDAAFE669C5FDD0BC66F630F6773988213EB1B16F517AD0DE4B2F0C95C90F8",
        ),
    ];
    for (alg, msg, want) in rows.into_iter().filter(|r| wanted.contains(&r.0)) {
        seen += 1;
        assert_eq!(
            hex(&run(alg, &msg)),
            want.to_lowercase(),
            "{alg} {}",
            msg.len()
        );
    }
    // Five RFC 6234 cases for each of the algorithms it covers.
    assert_eq!(seen, 5 * wanted.iter().filter(|a| !a.contains('_')).count());
}

/// RFC 6234 section 8.5 test 3: one million 'a', fed in 1000-octet pieces.
fn rfc6234_million_a(wanted: &[&str]) {
    let want = [
        ("sha1", "34AA973CD4C4DAA4F61EEB2BDBAD27316534016F"),
        (
            "sha224",
            "20794655980C91D8BBB4C1EA97618A4BF03F42581948B2EE4EE7AD67",
        ),
        (
            "sha256",
            "CDC76E5C9914FB9281A1C7E284D73E67F1809A48A497200E046D39CCC7112CD0",
        ),
        (
            "sha384",
            "9D0E1809716474CB086E834E310A4A1CED149E9C00F248527972CEC5704C2A5B07B8B3DC38ECC4EBAE97DDD87F3D8985",
        ),
        (
            "sha512",
            "E718483D0CE769644E2E42C7BC15B4638E1F98B13B2044285632A803AFA973EBDE0FF244877EA60A4CB0432CE577C31BEB009C5C2C49AA2E4EADB217AD8CC09B",
        ),
    ];
    let chunk = [b'a'; 1000];
    let pieces: Vec<&[u8]> = (0..1000).map(|_| &chunk[..]).collect();
    for (alg, d) in want.into_iter().filter(|w| wanted.contains(&w.0)) {
        assert_eq!(hex(&run_split(alg, &pieces)), d.to_lowercase(), "{alg}");
    }
}

/// The empty string (FIPS 180-4 does not list it; RFC 8448 uses SHA-256("") as a known value).
fn sha256_empty_is_the_rfc8448_value() {
    assert_eq!(
        hex(&run("sha256", b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

mod oracle {
    pub const B_SHA1: [(usize, &str); 16] = [
        (0, "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
        (1, "9842926af7ca0a8cca12604f945414f07b01e13d"),
        (55, "ddf57317ef34bfee3b6df83d359098930eb278bc"),
        (56, "a0d492bb0fc889d0eca3bc137066ab6f4f74f369"),
        (57, "11a02dcf95859677a62e75024067c22b165d890f"),
        (63, "c55856749bef509bdfe6bfebfc7bf4e793e82132"),
        (64, "bede92be29c3874e1b54ddc77988d606fc857a8e"),
        (65, "b05a80522b053d6dc7e0a517d0e70212c7dad11f"),
        (111, "4a01b1272627e5be00f57bc3c3029c23a452e629"),
        (112, "54c08c2a0ed21de25e3d8606c3929454eb1d3f8b"),
        (119, "504e27376a6e0f0dba8295b85cb25dc4dfa17d23"),
        (120, "82134b02fb3f702491be9bed581eeab59334acb2"),
        (127, "34d5e582029e9b9b85b2febe31da3db7cdabaaea"),
        (128, "a09133e6730ffe899efb70204cb5646cd5dc24ee"),
        (129, "808aea332ce367541d37adae7f94e59c5c1a934e"),
        (300, "2b498a2177b181ad0e5eddbd5cb58b8d52cf6941"),
    ];
    pub const B_SHA224: [(usize, &str); 16] = [
        (
            0,
            "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f",
        ),
        (
            1,
            "15ebd4b8fdfc6905ea002a3efcc8faa71954739ee62bbbf16836eb5c",
        ),
        (
            55,
            "703a7d6e61c83903b5db54ddf6dda2268211b47c90bbdac2ed306d8a",
        ),
        (
            56,
            "850fef35478d7a94a417713dbded4a39c18be2b40e6f20f47066d306",
        ),
        (
            57,
            "ae49290062aebfd8f0ae3b0253adaba12e2017364f9a005662e6135b",
        ),
        (
            63,
            "246a939bfdd1eedb1ad51b53a250d197b5752aab09580b7f1df50df7",
        ),
        (
            64,
            "e480c1c21ffd3f109fc0cde0daf967c748932b64f8e259d98db17420",
        ),
        (
            65,
            "574507bf89b5d3a0b5dcf4a684a645f27f058f3b11fde279d5b0e462",
        ),
        (
            111,
            "5d5ba2469a7db3e3d5b622bdefbb8fef5582222b0f3dd41db4b62075",
        ),
        (
            112,
            "df564afcb13bf4a0b08d0d3132418ad63f523107e6003f3506167a5b",
        ),
        (
            119,
            "6c9c99e7d1090cb995200ccc9fc757a4383d3a1004cc36bc266c7947",
        ),
        (
            120,
            "d733ebb80612c4699bfca3061aab0cd9e138ef73aecf1d0f23e75340",
        ),
        (
            127,
            "f2d23206c9419be75e54c12e79b49903565a9240f09d0bf15c548ed4",
        ),
        (
            128,
            "6df983e89c8c13cecdfb5f16fc67792ae3c4d062df69124d889a396f",
        ),
        (
            129,
            "cdb66bc3b48b8c446ba9e6220d9f9c25e2ed612094901834cde92dc6",
        ),
        (
            300,
            "567899873f388f26117f20e426c443b5f4594ae6f967ae21ad04001a",
        ),
    ];
    pub const B_SHA256: [(usize, &str); 16] = [
        (
            0,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            1,
            "084fed08b978af4d7d196a7446a86b58009e636b611db16211b65a9aadff29c5",
        ),
        (
            55,
            "e7313d333c272e639f790978283f9eb392e843d0f29b7016828bb1daa4aac70b",
        ),
        (
            56,
            "4324d65f3c103567f5589c710bc08f8523f929a9272e3af36fc968e52abc6c27",
        ),
        (
            57,
            "35df609437dcfea3279283ab79fd554e2bf78f8f7ae2de532d8ee300b09e8f73",
        ),
        (
            63,
            "81c80242132f230c3bd41b3e63bbcff16107339549214a99614ff26664625055",
        ),
        (
            64,
            "39e3d7b6b5d075d37d053ad89b24b41bef4f3c29760c84447cab3f3be1882241",
        ),
        (
            65,
            "aacca6ff74fdbb296d165a45cecfa04e5127bc008770fbbdd48006f2d2fae95e",
        ),
        (
            111,
            "67d9492e628fd376e0b2efec8ca2b99b123e202cf620deb270728df979b2f73e",
        ),
        (
            112,
            "96b928cff8528dbb99602c709a65b846cb6467acb8b722f0d758e4dc27bfc508",
        ),
        (
            119,
            "9ce7368e4daf32341631b492e80359dc9f594b48453cd0dd5bf0b19279cc177e",
        ),
        (
            120,
            "7836b787757e95e58b3ca5aec90b1b004e8deba1e50e9675af9cabf1a13a04b5",
        ),
        (
            127,
            "a8d23e75d936f303d248888d9b165ee543f4cbafcad3c9dd2a79bd84faa11d07",
        ),
        (
            128,
            "d2742f1f4ac6bb7ca2b239ee18402ba8b3f9f8e652d2a72973c2b9ba11c08cf6",
        ),
        (
            129,
            "307f8fc2c1622b92762e818d39a185d4d667ad49a4b07ceae1f4afa008a93ec4",
        ),
        (
            300,
            "04773f8726c81cafcfa1a09a82664b98b00d2021031a1715bca1154f2dad3472",
        ),
    ];
    pub const B_SHA384: [(usize, &str); 16] = [
        (
            0,
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
        ),
        (
            1,
            "8a6c69af6fb6247635f837958446fb8f10e39bd5fbc244f7e635176339a3be614f6394247f01dbe1126c178c7bd48cb5",
        ),
        (
            55,
            "fc2728f452750d08b5dbad1aea53202e7fc19c06894d13e36c433b0444a899277c49f16e0577c03db0f0605578836ef6",
        ),
        (
            56,
            "6c969a865f38d2eaac60b7963a84c97ba27bcb76e589cbe1e2e89ead6aee4ad0337a4268f054be49c604ddd99692036d",
        ),
        (
            57,
            "a6c1a73ce16f33c777d99dd4a66304bc5de531caab5aa4f80b46eaf18b08b45875aa2b385bc511d5a5f1985cad2e5dee",
        ),
        (
            63,
            "be67a9a1162c1d97f183980dc811f4f4f835b8b850eb32ecbf87397b26369bc6646a8f2234940dcff142b627c8e21ebb",
        ),
        (
            64,
            "99d26430f561864c2f7d90b68650b960c86c85d6bf7f54ceeee404bdd59663a7f05588b5c750b862a2a24f6a9ad4c050",
        ),
        (
            65,
            "cada16d798ec25243470f7827eb89a2402d52680b092dffc0f59f5a919e5058aebf7ad79dba85c61b179d23534d7c855",
        ),
        (
            111,
            "341388a9dc2275074e90cf394323761919761c805fd9e370977c9966a0e8c81a52135f02577670b0071638a4a26dbc31",
        ),
        (
            112,
            "619cc5d06138526d70659eccf602d197e63e1050e22039a7feb40a30a5b2b08fb03729e291df12f8c576e6f1cd8af22a",
        ),
        (
            119,
            "9c284d266fc91c33a7f6ecbb0326646b3ed15cc33fd8bf968267c21991ca1a434dd65c64ee22c7dd6f5423950f605560",
        ),
        (
            120,
            "96faef865acb7c55ae34422444b4380e520de69f373ddb14c7ee2420c3f93cc220fca9952c0a4fe9dbfddf350ac40127",
        ),
        (
            127,
            "f8234ab81f5f9641c656680825a9bbb3c2616bcc80b65d5e479a4d96742e1b8742330c9e8256ef5f03caa932487044ca",
        ),
        (
            128,
            "e8480e9c4dd90f88104a79cbaccec48edbd798a142b4f241d726dc252f1502350e824c7d18dadd59d7d716919fb8f9bf",
        ),
        (
            129,
            "430173387764874661acba1e914e50f6d0fbac534809e859b1da4396fad3d5f24c25c6a2d02486d8fbda3994713d981a",
        ),
        (
            300,
            "060eb8e1c01cc6c6c8c03fcb7898155f2b836fb97c9d331a7a296a1a209aac9d261b2b268c4ba3c7299a3dd12b5bf81f",
        ),
    ];
    pub const B_SHA512: [(usize, &str); 16] = [
        (
            0,
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
        ),
        (
            1,
            "e45bf5817ddf94aa2f7a407071f0eedc6beb98f768b4cd33d1176d44d1563a45a5d7212290eb7670c6786b13591aedac86478993895e8b24e612014abaa6ba04",
        ),
        (
            55,
            "14fd424b1fcadee624da946ab03f7e1def7c0d6e00f689594319881a26ff30b875ba4c622ac13100c8cc784c9c2eb23159aecbb4a02e3999062f551193e2b256",
        ),
        (
            56,
            "480fa85be41ef55a41208ca28ffc8743c91cf7d24758defe6f95bfb16de614fc86b701034896b047dd571de4318853d80e0809df162f1752cb26da6ddb94a0dd",
        ),
        (
            57,
            "0582c85feba6881e7c3c371a82a645547a1a9bdb3fd0709d6a42e271697333b23d1692ff0076071fef520f46d04ca74c2b088b58a60ade3ba0c18380d230789c",
        ),
        (
            63,
            "ecd42a703a4e93e163d60d55e3785b1a763838b0351bc2e6f7c94b4bfb24f9aa15da5d744ebcebe11f0fc4315d45ba3a047b6e60e07448357f2795bf34b73502",
        ),
        (
            64,
            "8f3cc30b3fb5bf963688a46488249248ac2c67f0f85a145233c6c1e3c16dcd1df634c07d1d31da02576f65b9cf64e1c3fdb318b689b8a14e2e9552bcf30fb133",
        ),
        (
            65,
            "22050d1b2c5bd016c4b04c3e84f513ffbbbc057f83dc9ab196fee6684e5ee19d98b84c6538b3c5e1fc67dbc484e9d0a198254e41d0fa0cf5106991e106632419",
        ),
        (
            111,
            "68cffa6d0d76f309c9ce0d35280939f8e25990c43b7b086ccdf709be35b07d4ddba599541ff2b1c19d34ea49aeafb9659adb7ac3c0b078bb30a22d57fc6687ef",
        ),
        (
            112,
            "d0865c524d1dddf7c23b799c413f5adcd7caefd3f66a9b49750ec81066012c25a8bcf94ddea6dc525691673097ca40e0101e897fc97218cfdb0704084e2bef4b",
        ),
        (
            119,
            "236bdd7f38a611b5014b239245c381ae5d20a96f1e5b3178227c00056b7fa8c44ef54880085d82b7e20cd65f2bfda1326696c3f94a6a5bad0cb5ce289aa46167",
        ),
        (
            120,
            "4bd16fefaa35cc2df9fbb8ff379ec04a4070ffd5d4992574af239fa175534df87cbedceeb96be08e15090a78b83a328a2900c5411683ab47bab914591048548f",
        ),
        (
            127,
            "e0b6a20f1c0c88970a9340152cd5a1c1ecf3d3b8de55102741879438079473540133b812706e5dbec322c8c9523b6fc8c6d16ee626e87ad5fe3d2916afedc369",
        ),
        (
            128,
            "99b16f17aa0b969a5b8f08f367719d516e330ccd2660b6f0688ec031dbc783de50a1cd185a2568dba75070a2403d17d4741d163578515dfd2ff756ddfe4d47b1",
        ),
        (
            129,
            "a1556e29185778aa5991e34b8884c840d589f0fbb4b8ed590e51e9ac4eb03a008125000db2671f8fe7f485b59a77b518670078ecb41a54b4cd02a7f1d2ca4c6d",
        ),
        (
            300,
            "46e56ad30db9ef50f8b6762ba55839737f3fba34ab47863c9daff7b3f58f97fe3465a52dd364560db47f802909ced49093322621ea0aebf8e0696b85ca8f81f0",
        ),
    ];
    pub const B_SHA512_256: [(usize, &str); 16] = [
        (
            0,
            "c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a",
        ),
        (
            1,
            "05b577a248fe933b7c4cdaf4a50e9d61eb8cba9f86c4ad546ac25a0341128ed6",
        ),
        (
            55,
            "8c12c6a555202a2f24eae9d29d5901bf14d8355b08fdd880b962813c30e2e50e",
        ),
        (
            56,
            "d8d15e81e95d2c68bde6c76da58ff17930bcc53926ab3fae45d28c420e4f06cd",
        ),
        (
            57,
            "81fdca7b4ed1f401486482f78b7217040ccd2dbc202dba8e96165bbcd71184ec",
        ),
        (
            63,
            "12bbbb739014d2158f881b0d98fe55399980e2f520dcd46fddbb934d6c4b134c",
        ),
        (
            64,
            "f6fd50d9eff545c7d1810c1a6d31428de85a3584d974a3830775fd65fe2cb929",
        ),
        (
            65,
            "c2e05c6b3e0958dae20472c75f51ee9a85db8cb6793e40446dcda28f27090252",
        ),
        (
            111,
            "32889a63b00e93a91df09b4292875c8e9ea2d30e482b2f5ab713396275e9378b",
        ),
        (
            112,
            "468a00c6f938065156bfddf56b22592f569052587264673bc893e92cd1953953",
        ),
        (
            119,
            "486b962b750cd088ebf28aec2d5dbda078108d75af0db128e392bfdceaff68e5",
        ),
        (
            120,
            "ccc4b49d6184587ae2527159f340eff3f877080613baf22fd234ed28f529a93f",
        ),
        (
            127,
            "b7c1bcb3d1d523364187e023ee03210674ee05a8fd54d40aad07ecf6bdfe4c8c",
        ),
        (
            128,
            "5e14bd0208397b56f5f1b3afb8e48bfcce3c7312684a46bbe9b210503680e547",
        ),
        (
            129,
            "6c92b5cdba34ee8137d902ba15d4f6246bb2a07c0fef5a0fa536bc8d8db0390f",
        ),
        (
            300,
            "17f21c25281a4f8ac3ec46d48cb96f206d2316f8d5aa5e54a0e91be71a8d4b5a",
        ),
    ];
    pub const B_SHA512_224: [(usize, &str); 16] = [
        (
            0,
            "6ed0dd02806fa89e25de060c19d3ac86cabb87d6a0ddd05c333b84f4",
        ),
        (
            1,
            "a59c268a7cac967ddf5128ba94ff8327f1fc09ac22c6fe35085c4bf2",
        ),
        (
            55,
            "026515633b500846426580586fb1e595bd60ef2cc4cd5ff5a4b0f2b6",
        ),
        (
            56,
            "1e762d098927df353509c467c81fb1b324b08a603ee382a70dedbd90",
        ),
        (
            57,
            "6a76981a3f3714addbf85adc3f4cf8d33f9d868771eb97b72855753a",
        ),
        (
            63,
            "d4ff08e1eb441630f0758e551e4f1ff94e5b4a385a3bb9899268dae3",
        ),
        (
            64,
            "470158d605a2f0cbfc616c51720b5a10893bd158ec950f077ef6745b",
        ),
        (
            65,
            "b4241561435edc383e905c17f8ee33e9b437a83e2767f5cedacf5c43",
        ),
        (
            111,
            "3d129253d4ab49fc6068dd89a1d20ac62c1b9813e8c751599e55b2e9",
        ),
        (
            112,
            "04bb9fe23acddc19212885e31154a8b013ffd1772e27a7254cb843e0",
        ),
        (
            119,
            "72fcb649d3d6ccdd1574f2a2739cb6d951d9a0bbde35ec2f7ffa81fa",
        ),
        (
            120,
            "b7ebf6deee5879fc5635822561e893dc58451bac63818a6230a97a9c",
        ),
        (
            127,
            "f461be3cb34e035bc26c9c1063a44d96f793ec041c1c3f9b3ef16d32",
        ),
        (
            128,
            "f635f046846689502b92ab1c55f8511150b9bf221be32b3454d68dc4",
        ),
        (
            129,
            "67fc3616f1b3a87cd908d35603bb73c29406fff6f049b2465d7c9c6a",
        ),
        (
            300,
            "844001f01114c9b5941ff99d15130474cf970fa8c02da583d4314922",
        ),
    ];
}

/// Digests of the `pattern(n)` message at the block and padding boundaries, from an independent
/// implementation (see `docs/notes/hash.md`).
fn boundary_lengths_match_the_oracle(wanted: &[&str]) {
    let tables: [(&str, &[(usize, &str)]); 7] = [
        ("sha1", &oracle::B_SHA1),
        ("sha224", &oracle::B_SHA224),
        ("sha256", &oracle::B_SHA256),
        ("sha384", &oracle::B_SHA384),
        ("sha512", &oracle::B_SHA512),
        ("sha512_224", &oracle::B_SHA512_224),
        ("sha512_256", &oracle::B_SHA512_256),
    ];
    for (alg, rows) in tables.into_iter().filter(|t| wanted.contains(&t.0)) {
        for &(n, want) in rows {
            assert_eq!(hex(&run(alg, &pattern(n))), want, "{alg} length {n}");
        }
    }
}

/// Every split point of a 300-octet message, and octet-at-a-time, gives the one-shot digest.
fn streaming_is_split_invariant(wanted: &[&str]) {
    let msg = pattern(300);
    for &alg in wanted {
        let whole = run(alg, &msg);
        for i in 0..=msg.len() {
            let got = run_split(alg, &[&msg[..i], &msg[i..]]);
            assert_eq!(got, whole, "{alg} split at {i}");
        }
        let bytes: Vec<&[u8]> = msg.chunks(1).collect();
        assert_eq!(run_split(alg, &bytes), whole, "{alg} byte-at-a-time");
        // Three pieces with empty updates mixed in.
        let got = run_split(alg, &[&msg[..63], &[], &msg[63..129], &msg[129..], &[]]);
        assert_eq!(got, whole, "{alg} three pieces");
    }
}

/// A clone taken mid-stream continues independently of the original.
fn clone_forks_the_state() {
    let mut a = Sha256::new();
    a.update(b"abc");
    let mut b = a.clone();
    a.update(b"def");
    b.update(b"xyz");
    assert_eq!(
        a.finalize().as_bytes(),
        Sha256::digest(b"abcdef").as_bytes()
    );
    assert_eq!(
        b.finalize().as_bytes(),
        Sha256::digest(b"abcxyz").as_bytes()
    );
}

fn sizes_are_as_specified() {
    assert_eq!((Sha224::BLOCK_LEN, Sha224::OUTPUT_LEN), (64, 28));
    assert_eq!((Sha256::BLOCK_LEN, Sha256::OUTPUT_LEN), (64, 32));
    assert_eq!((Sha384::BLOCK_LEN, Sha384::OUTPUT_LEN), (128, 48));
    assert_eq!((Sha512::BLOCK_LEN, Sha512::OUTPUT_LEN), (128, 64));
    assert_eq!((Sha512_224::BLOCK_LEN, Sha512_224::OUTPUT_LEN), (128, 28));
    assert_eq!((Sha512_256::BLOCK_LEN, Sha512_256::OUTPUT_LEN), (128, 32));
}

fn digest_debug_is_redacted() {
    let d = Sha256::digest(b"abc");
    let shown = format!("{d:?}");
    assert!(!shown.contains("ba78"), "{shown}");
}

fn one_shot_helpers_agree_with_the_trait() {
    assert_eq!(
        cryptokit::sha2::sha224(b"abc").to_vec(),
        run("sha224", b"abc")
    );
    assert_eq!(
        cryptokit::sha2::sha256(b"abc").to_vec(),
        run("sha256", b"abc")
    );
    assert_eq!(
        cryptokit::sha2::sha384(b"abc").to_vec(),
        run("sha384", b"abc")
    );
    assert_eq!(
        cryptokit::sha2::sha512(b"abc").to_vec(),
        run("sha512", b"abc")
    );
}
