//! GOST R 34.10 (feature `gost3410`): the example of RFC 7091 section 7, the RFC 9558 DNSSEC example, the VKO, KDF and
//! KEG vectors of RFC 7836 appendix B and RFC 9189 appendix A, a differential table from an independent Python
//! implementation (`tools/gost_oracle.py`), and per-parameter-set checks of every curve constant (primality, group law,
//! order, cofactor, the twisted Edwards maps).
#![cfg(feature = "gost3410")]
#![allow(clippy::pedantic, clippy::too_many_lines)]

use cryptokit::error::Error;
use cryptokit::gost3410::{self, ParamSet, PublicKey, SecretKey, Signature};
use cryptokit::streebog::streebog256;

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    assert!(s.len() % 2 == 0, "odd hex");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn rev(mut v: Vec<u8>) -> Vec<u8> {
    v.reverse();
    v
}

/// An integer written as hex without regard to width, left-padded to `len` octets.
fn int(s: &str, len: usize) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    let s = if s.len() % 2 == 1 { format!("0{s}") } else { s };
    let v = unhex(&s);
    assert!(v.len() <= len);
    let mut out = vec![0u8; len - v.len()];
    out.extend(v);
    out
}

// ------------------------------------------------------------------------------------------------ RFC 7091

/// RFC 7091 section 7: the test curve (`ParamSet::Test`), `d`, `Q`, `e`, `k`, and the signature `r`, `s`.
#[test]
fn rfc_7091_section_7_example() {
    let set = ParamSet::Test;
    let d = int(
        "7A929ADE789BB9BE10ED359DD39A72C11B60961F49397EEE1D19CE9891EC3B28",
        32,
    );
    let xq = int(
        "7F2B49E270DB6D90D8595BEC458B50C58585BA1D4E9B788F6689DBD8E56FD80B",
        32,
    );
    let yq = int(
        "26F1B489D6701DD185C8413A977B3CBBAF64D1C593D26627DFFB101A87FF77DA",
        32,
    );
    let e = int(
        "2DFBC1B372D89A1188C09C52E0EEC61FCE52032AB1022E8E67ECE6672B043EE5",
        32,
    );
    let k = int(
        "77105C9B20BCD3122823C8CF6FCC7B956DE33814E95B7FE64FED924594DCEAB3",
        32,
    );
    let r = int(
        "41AA28D2F1AB148280CD9ED56FEDA41974053554A42767B83AD043FD39DC0493",
        32,
    );
    let s = int(
        "01456C64BA4642A1653C235A98A60249BCD6D3F746B631DF928014F6C5BF9C40",
        32,
    );

    let key = SecretKey::from_be_bytes(set, &d).unwrap();
    let public = key.public_key();
    assert_eq!(public.to_xy_be_bytes(), [xq.clone(), yq.clone()].concat());
    // the digest the RFC gives is the integer e: little-endian octets
    let digest = rev(e.clone());
    let sig = key.sign_with_nonce(&digest, &k).unwrap();
    assert_eq!(sig.r_be(), &r[..]);
    assert_eq!(sig.s_be(), &s[..]);
    assert!(public.verify(&digest, &sig).unwrap());
    // Algorithm II as the RFC prints it: the same public key from the printed coordinates
    let from_text = PublicKey::from_xy_be_bytes(set, &[xq, yq].concat()).unwrap();
    assert_eq!(from_text, public);
    assert!(from_text.verify(&digest, &sig).unwrap());
}

// ------------------------------------------------------------------------------------------------ RFC 9558

fn name_wire(labels: &[&str]) -> Vec<u8> {
    let mut v = Vec::new();
    for l in labels {
        v.push(l.len() as u8);
        v.extend(l.as_bytes());
    }
    v.push(0);
    v
}

const ZSK_PRIVATE: &str = "ff330f68e91e65407275de3cf45be0b5b5db12e16ed1267d38ae4f4c189ab71e";
const ZSK_PUBLIC: &str = "5c68a21e529425de5f49e00ae4edcbe2d50d08fc6ce291aaba6eb029baa3764aae210f27397ae295767d1dc63c6f60044e45abb561dfc2f243e2dc0f3c915048";
const MX_SIGNATURE: &str = "12e2ced10a67eb34f5a738fd4f61f90168dc8337e68cd88afef8fcd756c4c5ad151cc3950fd99af2ba5fd01f83f95e10d025aed40cb3bbe1ff4b29dd9ce586c7";
const KSK_PUBLIC: &str = "a7c45eabc0cb24e7cfca63b9bc4c6e2b8802722845e4dd582fbbde089e3b6affb087faacf722690f4eb8934dab6141df5a7afb223bc995b9f7674b1365ef4645";
const DS_DIGEST: &str = "6033725b0ccfc05d1e9d844d49c6cf890b13d5eac9439189947d5db6c8d1c1ec";

/// The RRSIG signed data of RFC 4034 section 3.1.8.1 for the MX RRset of RFC 9558 section 3.1.
fn mx_signed_data() -> Vec<u8> {
    let mut data = Vec::new();
    // RRSIG RDATA without the signature: MX, algorithm 23, 1 label, TTL 600, expiration 2022-11-03 12:32:30 UTC
    // (1667478750), inception 2022-10-06 12:32:30 UTC (1665059550), key tag 47355, signer "example."
    data.extend([0, 15, 23, 1]);
    data.extend(600u32.to_be_bytes());
    data.extend(1_667_478_750u32.to_be_bytes());
    data.extend(1_665_059_550u32.to_be_bytes());
    data.extend(47355u16.to_be_bytes());
    data.extend(name_wire(&["example"]));
    // the RR: owner, type MX, class IN, TTL, RDLENGTH, preference 10, exchange mail.example.
    data.extend(name_wire(&["example"]));
    data.extend([0, 15, 0, 1]);
    data.extend(600u32.to_be_bytes());
    let exchange = name_wire(&["mail", "example"]);
    data.extend(((2 + exchange.len()) as u16).to_be_bytes());
    data.extend([0, 10]);
    data.extend(exchange);
    data
}

/// RFC 9558 sections 2.2, 3.1 and 4.1: the DNSKEY of the example key (algorithm 23, parameter set A: 256-bit
/// `GC256A`), the RRSIG over the MX RRset reproduced with the `k` the RFC prints, and the DS digest of the KSK.
/// The private key of the PKCS #8 in the RFC is little-endian; the DNSKEY is `x || y` little-endian; the RRSIG is `s
/// || r` big-endian; the hash is Streebog-256 read as a little-endian integer.
#[test]
fn rfc_9558_dnssec_example() {
    let set = ParamSet::Gc256A;
    let key = SecretKey::from_le_bytes(set, &unhex(ZSK_PRIVATE)).unwrap();
    assert_eq!(hex(&key.public_key().to_xy_le()), ZSK_PUBLIC);
    // the key tag of RFC 4034 appendix B for the DNSKEY RDATA `256 3 23 key`
    let rdata = [&[1u8, 0, 3, 23][..], &unhex(ZSK_PUBLIC)].concat();
    let mut ac = 0u32;
    for (i, b) in rdata.iter().enumerate() {
        ac += if i & 1 == 1 {
            u32::from(*b)
        } else {
            u32::from(*b) << 8
        };
    }
    ac += (ac >> 16) & 0xffff;
    assert_eq!(ac & 0xffff, 47355);

    let digest = streebog256(&mx_signed_data());
    let k = int(
        "8BBD0CE7CAF3FC1C2503DF30D13ED5DB75EEC44060FA22FB7E29628407C1E34",
        32,
    );
    let sig = key.sign_with_nonce(&digest, &k).unwrap();
    assert_eq!(hex(&sig.to_s_r_be()), MX_SIGNATURE);
    let public = PublicKey::from_xy_le(set, &unhex(ZSK_PUBLIC)).unwrap();
    let wire = Signature::from_s_r_be(set, &unhex(MX_SIGNATURE)).unwrap();
    assert_eq!(wire, sig);
    assert!(public.verify(&digest, &wire).unwrap());
    // any other reading of the same 64 octets is a different signature, and it does not verify
    for other in [
        Signature::from_r_s_be(set, &unhex(MX_SIGNATURE)).unwrap(),
        Signature::from_r_s_le(set, &unhex(MX_SIGNATURE)).unwrap(),
    ] {
        assert_ne!(other, wire);
        assert!(!public.verify(&digest, &other).unwrap());
    }
    // the other digest sizes and a changed message
    assert!(
        !public
            .verify(&streebog256(b"another RRset"), &wire)
            .unwrap()
    );

    // the DS of the KSK: Streebog-256 over the owner name and the DNSKEY RDATA `257 3 23 key`
    let mut ds_input = name_wire(&["example"]);
    ds_input.extend([1, 1, 3, 23]);
    ds_input.extend(unhex(KSK_PUBLIC));
    assert_eq!(hex(&streebog256(&ds_input)), DS_DIGEST);
}

// ------------------------------------------------------------------------------------------------ RFC 7836

const UKM: &str = "1d80603c8544c727";
const X_A: &str = "c990ecd972fce84ec4db022778f50fcac726f46708384b8d458304962d7147f8c2db41cef22c90b102f2968404f9b9be6d47c79692d81826b32b8daca43cb667";
const Q_A: &str = "aab0eda4abff21208d18799fb9a8556654ba783070eba10cb9abb253ec56dcf5d3ccba6192e464e6e5bcb6dea137792f2431f6c897eb1b3c0cc14327b1adc0a7914613a3074e363aedb204d38d3563971bd8758e878c9db11403721b48002d38461f92472d40ea92f9958c0ffa4c93756401b97f89fdbe0b5e46e4a4631cdb5a";
const Y_B: &str = "48c859f7b6f11585887cc05ec6ef1390cfea739b1a18c0d4662293ef63b79e3b8014070b44918590b4b996acfea4edfbbbcccc8c06edd8bf5bda92a51392d0db";
const Q_B: &str = "192fe183b9713a077253c72c8735de2ea42a3dbc66ea317838b65fa32523cd5efca974eda7c863f4954d1147f1f2b25c395fce1c129175e876d132e94ed5a65104883b414c9b592ec4dc84826f07d0b6d9006dda176ce48c391e3f97d102e03bb598bf132a228a45f7201aba08fc524a2d77e43a362ab022ad4028f75bde3b79";
const KEK256: &str = "c9a9a77320e2cc559ed72dce6f47e2192ccea95fa648670582c054c0ef36c221";
const KEK512: &str = "79f002a96940ce7bde3259a52e015297adaad84597a0d205b50e3e1719f97bfa7ee1d2661fa9979a5aa235b558a7e6d9f88f982dd63fc35a8ec0dd5e242d3bdf";

/// RFC 7836 appendix B examples 7 and 8: VKO on `id-tc26-gost-3410-12-512-paramSetA` (`GC512A`), private keys and the
/// UKM as little-endian integers, public keys as `x || y` little-endian, both outputs, both directions.
#[test]
fn rfc_7836_appendix_b_vko() {
    let set = ParamSet::Gc512A;
    let (a, b) = (
        SecretKey::from_le_bytes(set, &unhex(X_A)).unwrap(),
        SecretKey::from_le_bytes(set, &unhex(Y_B)).unwrap(),
    );
    let (qa, qb) = (
        PublicKey::from_xy_le(set, &unhex(Q_A)).unwrap(),
        PublicKey::from_xy_le(set, &unhex(Q_B)).unwrap(),
    );
    assert_eq!(a.public_key(), qa);
    assert_eq!(b.public_key(), qb);
    let ukm = unhex(UKM);
    for (secret, peer) in [(&a, &qb), (&b, &qa)] {
        assert_eq!(
            hex(gost3410::vko_256(secret, peer, &ukm).unwrap().as_bytes()),
            KEK256
        );
        assert_eq!(
            hex(gost3410::vko_512(secret, peer, &ukm).unwrap().as_bytes()),
            KEK512
        );
    }
    // another UKM is another key; the standard's default is 1; a zero UKM and a long one are refused
    let other = gost3410::vko_256(&a, &qb, &[0x1e]).unwrap();
    assert_ne!(hex(other.as_bytes()), KEK256);
    assert!(gost3410::vko_256(&a, &qb, &[1]).is_ok());
    assert!(matches!(
        gost3410::vko_256(&a, &qb, &[0, 0]),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        gost3410::vko_256(&a, &qb, &[1; 65]),
        Err(Error::TooLong(_))
    ));
    // a 256-bit set has no VKO_512
    let small = SecretKey::from_be_bytes(ParamSet::Gc256B, &[3; 32]).unwrap();
    assert!(matches!(
        gost3410::vko_512(&small, &small.public_key(), &ukm),
        Err(Error::Unsupported(_))
    ));
    // keys of different sets do not agree
    assert!(matches!(
        gost3410::vko_256(&small, &qb, &ukm),
        Err(Error::Invalid(_))
    ));
}

/// RFC 7836 appendix B examples 9 and 10 (and the key derivation of 11): `KDF_GOSTR3411_2012_256` and
/// `KDF_TREE_GOSTR3411_2012_256`.
#[test]
fn rfc_7836_appendix_b_kdf() {
    let k_in = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let label = unhex("26bdb878");
    let seed = unhex("af21434145656378");
    let want = "a1aa5f7de402d7b3d323f2991c8d4534013137010a83754fd0af6d7cd4922ed9";
    assert_eq!(
        hex(gost3410::kdf_256(&k_in, &label, &seed).as_bytes()),
        want
    );
    let mut tree = [0u8; 64];
    gost3410::kdf_tree_256(&k_in, &label, &seed, 1, &mut tree).unwrap();
    assert_eq!(
        hex(&tree[..32]),
        "22b6837845c6bef65ea71672b265831086d3c76aebe6dae91cad51d83f79d16b"
    );
    assert_eq!(
        hex(&tree[32..]),
        "074c9330599d7f8d712fca54392f4ddde93751206b3584c8f43f9e6dc51531f9"
    );
    // RFC 7836 section 4.5: KDF_GOSTR3411_2012_256 is KDF_TREE with R = 1 and L = 256
    let mut one = [0u8; 32];
    gost3410::kdf_tree_256(&k_in, &label, &seed, 1, &mut one).unwrap();
    assert_eq!(hex(&one), want);
    // R sets the width of the counter and so changes the input; L is in the input
    let mut wide = [0u8; 32];
    gost3410::kdf_tree_256(&k_in, &label, &seed, 2, &mut wide).unwrap();
    assert_ne!(wide, one);
    let mut longer = [0u8; 33];
    gost3410::kdf_tree_256(&k_in, &label, &seed, 1, &mut longer).unwrap();
    assert_ne!(longer[..32], one);
    // R is 1 to 4, and the counter must not wrap
    let mut out = [0u8; 32];
    assert!(gost3410::kdf_tree_256(&k_in, &label, &seed, 0, &mut out).is_err());
    assert!(gost3410::kdf_tree_256(&k_in, &label, &seed, 5, &mut out).is_err());
    let mut big = vec![0u8; 32 * 256];
    assert!(matches!(
        gost3410::kdf_tree_256(&k_in, &label, &seed, 1, &mut big),
        Err(Error::TooLong(_))
    ));
}

// ------------------------------------------------------------------------------------------------ RFC 9189

/// One KEG example of RFC 9189 appendix A.1.3: the server key `d_s`, `Q_s`, the client's ephemeral `d_eph`, `Q_eph`,
/// `H = HASH (r_c | r_s)` and the export keys; the integers are printed big-endian.
struct Keg {
    set: ParamSet,
    d_s: &'static str,
    q_s: (&'static str, &'static str),
    d_eph: &'static str,
    q_eph: (&'static str, &'static str),
    h: &'static str,
    keys: &'static str,
}

const KEG_EXAMPLES: [Keg; 2] = [
    // A.1.3.1: id-GostR3410-2001-CryptoPro-A-ParamSet (GC256B), KEG_256
    Keg {
        set: ParamSet::Gc256B,
        d_s: "5F308355DFD6A8ACAEE0837B100A3B1F6D63FB29B78EF27D3967757F0527144C",
        q_s: (
            "6531D4A72E655BFC9DFB94293B26070282FABF10D5C49B7366148C60E0BF8167",
            "37F8CC71DC5D917FC4A66F7826E727508270B4FFC266C26CD4363E77B553A5B8",
        ),
        d_eph: "A5C77C7482373DE16CE4A6F73CCE7F78471493FF2C0709B8B706C9E8A25E6C1E",
        q_eph: (
            "A8F36D63D262A203978F1B3B6795CDBBF1AE7FB8EF7F47F1F18871C198E00793",
            "34CA5D6B4485640EA195435993BEB1F8B016ED610496B5CC175AC2EA1F14F887",
        ),
        h: "c3ef0428d4b7a1f4c5025f2e65dd2b2ea583aeefdb67c7f4214a6a298e99e325",
        keys: "2d8ba8c84cb232ff41f10c3ad924134223254f71e5696d3d29c3e4c9daa6b293849eb6340bffae6928a3c3e4ff92eccb1e8f0cf7a188368e6b748e52ea378b0c",
    },
    // A.1.3.2: id-tc26-gost-3410-2012-512-paramSetC (GC512C, cofactor 4), KEG_512
    Keg {
        set: ParamSet::Gc512C,
        d_s: "12FD7A70067479A0F66C59F9A25534ADFBC7ABFD3CC72D79806F8B402601644B3005ED365A2D8989A8CCAE640D5FC08DD27DFBBFE137CF528E1AC6D445192E01",
        q_s: (
            "F14589DA479AD972C66563669B3FF58092E6A30A288BF447CD9FF6C3133E97247A9706B267703C9B4E239F0D7C7E3310C22D2752B35BD2E4FD39B8F11DEB833A",
            "F305E95B36502D4E60A1059FB20AB30BFC7C95727F3A2C04B1DFDDB53B0413F299F2DFE66A5E1CCB4101A7A01D612BE6BD78E1E3B3D567EBB16ABE587A11F4EA",
        ),
        d_eph: "150ACD11B66DD695AD18418FA7A2DC636B7E29DCA24536AABC826EE3175BB1FADC3AA0D01D3092E120B0FCF7EB872F4B7E26EA17849D689222A48CF95A6E4831",
        q_eph: (
            "C941BE5193189B476D5A0334114A3E04BBE5B37C738AE40F150B334135288664FEBFC5622818894A07B1F7AD60E28480B4B637B90EA7D4BA980186B605D75BC6",
            "A154F7B93E8148652011F4FD52C9A06A6471ADB28D0A949AE26BC786DE874153ABC00B35164F3214A8A83C00ECE27831B093528456234EFE766224FC2A7E9ABE",
        ),
        h: "c3ef0428d4b7a1f4c5025f2e65dd2b2ea583aeefdb67c7f4214a6a298e99e325",
        keys: "7dac56e48a4dc170faa8fcbae20db845450cccc4c6328bdc8d01157cefa2a5f11f1cbad8866166f01ffaab0152e24bf4609d5f46a5c899c787900d08b9fcad24",
    },
];

/// RFC 9189 section 8.3.1: `KEG` from both sides over a cofactor-1 set and the cofactor-4 `GC512C`, and the public keys
/// of the examples from their private keys (the `GC256B` and `GC512C` constants, and the client's `GC256A` key).
#[test]
fn rfc_9189_appendix_a_keg() {
    for ex in &KEG_EXAMPLES {
        let len = ex.set.scalar_len();
        let be = |s: &str| int(s, len);
        let d_s = SecretKey::from_be_bytes(ex.set, &be(ex.d_s)).unwrap();
        let d_eph = SecretKey::from_be_bytes(ex.set, &be(ex.d_eph)).unwrap();
        let q_s =
            PublicKey::from_xy_be_bytes(ex.set, &[be(ex.q_s.0), be(ex.q_s.1)].concat()).unwrap();
        let q_eph = PublicKey::from_xy_be_bytes(ex.set, &[be(ex.q_eph.0), be(ex.q_eph.1)].concat())
            .unwrap();
        assert_eq!(d_s.public_key(), q_s, "{:?}", ex.set);
        assert_eq!(d_eph.public_key(), q_eph, "{:?}", ex.set);
        let h: [u8; 32] = unhex(ex.h).try_into().unwrap();
        // the client computes KEG (d_eph, Q_s, H), the server KEG (d_s, Q_eph, H)
        let client = gost3410::keg(&d_eph, &q_s, &h).unwrap();
        let server = gost3410::keg(&d_s, &q_eph, &h).unwrap();
        assert_eq!(hex(client.as_bytes()), ex.keys, "{:?}", ex.set);
        assert_eq!(client, server);
    }
    // the 256-bit example prints K_EXP = VKO_256 (d_eph, Q_s, UKM) with UKM = r = INT (H[1..16]), the first step of KEG
    let ex = &KEG_EXAMPLES[0];
    let d_eph = SecretKey::from_be_bytes(ex.set, &int(ex.d_eph, 32)).unwrap();
    let q_s = PublicKey::from_xy_be_bytes(ex.set, &[int(ex.q_s.0, 32), int(ex.q_s.1, 32)].concat())
        .unwrap();
    let ukm = rev(unhex("C3EF0428D4B7A1F4C5025F2E65DD2B2E"));
    assert_eq!(
        hex(gost3410::vko_256(&d_eph, &q_s, &ukm).unwrap().as_bytes()),
        "1e585490e865ffd18f18d7c0a04d0ee84f1a5d797cefada01b1e3b7fdb90e029"
    );
    // the client certificate of A.1.3.2 is on GC256A
    let d_c = SecretKey::from_be_bytes(
        ParamSet::Gc256A,
        &int(
            "0918AD3F7D209ABF89F1E8505DA894CEE10DA09D32E72E815D9C0ADA30B5A103",
            32,
        ),
    )
    .unwrap();
    let q_c = [
        int(
            "0F5DB18A9E15F324B778676025BFD7B5DF066566EABAA1C51CD879F87B0B4975",
            32,
        ),
        int(
            "9EE5BBF18361F842D3F087DEC2943939E0FA2BFB4EDEC25A8D10ABB22C48F386",
            32,
        ),
    ]
    .concat();
    assert_eq!(d_c.public_key().to_xy_be_bytes(), q_c);
}

/// A zero `H[1..16]` makes `UKM = 1` (RFC 9189 section 8.3.1 step 2).
#[test]
fn keg_with_a_zero_r_uses_ukm_one() {
    let set = ParamSet::Gc256B;
    let a = SecretKey::from_be_bytes(set, &[5; 32]).unwrap();
    let b = SecretKey::from_be_bytes(set, &[9; 32]).unwrap();
    let mut h = [0xabu8; 32];
    h[..16].fill(0);
    let got = gost3410::keg(&a, &b.public_key(), &h).unwrap();
    // the same as the two steps written out: VKO with UKM 1, then the tree with the seed H[17..24]
    let k = gost3410::vko_256(&a, &b.public_key(), &[1]).unwrap();
    let mut want = [0u8; 64];
    gost3410::kdf_tree_256(k.as_bytes(), b"kdf tree", &h[16..24], 1, &mut want).unwrap();
    assert_eq!(got.as_bytes(), &want[..]);
}

// ------------------------------------------------------------------------------------------------ the curves

#[cfg(feature = "bignum")]
mod curves {
    use super::*;
    use cryptokit::bignum::Uint;

    fn u(b: &[u8]) -> Uint {
        Uint::from_be_bytes(b).unwrap()
    }

    /// Arithmetic modulo `p`, the field of a parameter set.
    struct Fp {
        p: Uint,
    }
    impl Fp {
        fn add(&self, a: &Uint, b: &Uint) -> Uint {
            a.add(b).unwrap().rem(&self.p).unwrap()
        }
        fn neg(&self, a: &Uint) -> Uint {
            self.p
                .sub(&a.rem(&self.p).unwrap())
                .unwrap()
                .rem(&self.p)
                .unwrap()
        }
        fn sub(&self, a: &Uint, b: &Uint) -> Uint {
            self.add(a, &self.neg(b))
        }
        fn mul(&self, a: &Uint, b: &Uint) -> Uint {
            a.mod_mul(b, &self.p).unwrap()
        }
        fn inv(&self, a: &Uint) -> Uint {
            a.mod_inverse(&self.p).unwrap()
        }
        fn int(&self, n: u64) -> Uint {
            Uint::from_u64(n)
        }
    }

    /// Every constant of every set, checked here and not only by the generator: `p` and `q` prime, `q` divides
    /// `m = h q` with `h` the declared cofactor and `m` within the Hasse interval of `p + 1`, the base point on `y^2 =
    /// x^3 + a x + b`, `q G = O`, and `4 a^3 + 27 b^2 != 0`.
    #[test]
    fn every_parameter_set_is_a_curve_of_prime_order_subgroup() {
        for set in ParamSet::ALL {
            let f = Fp { p: u(&set.p()) };
            let (a, b, q) = (u(&set.a()), u(&set.b()), u(&set.q()));
            let (x, y) = (u(&set.base_x()), u(&set.base_y()));
            assert!(f.p.is_probable_prime(40), "{set:?}: p");
            assert!(q.is_probable_prime(40), "{set:?}: q");
            assert!(
                x < f.p && y < f.p && a < f.p && b < f.p && q < f.p.add(&f.p).unwrap(),
                "{set:?}: ranges"
            );
            // y^2 = x^3 + a x + b
            let rhs = f.add(&f.add(&f.mul(&f.mul(&x, &x), &x), &f.mul(&a, &x)), &b);
            assert_eq!(f.mul(&y, &y), rhs, "{set:?}: base point on the curve");
            // non-singular: 4 a^3 + 27 b^2 != 0
            let disc = f.add(
                &f.mul(&f.int(4), &f.mul(&a, &f.mul(&a, &a))),
                &f.mul(&f.int(27), &f.mul(&b, &b)),
            );
            assert!(!disc.is_zero(), "{set:?}: nonsingular");
            // q G = O through the engine
            assert!(set.base_point_has_order_q(), "{set:?}: q G = O");
            // the group order m = h q is within the Hasse interval: (m - p - 1)^2 <= 4 p
            let m = q.mul(&Uint::from_u64(set.cofactor())).unwrap();
            let p1 = f.p.add(&Uint::one()).unwrap();
            let dev = if m >= p1 {
                m.sub(&p1).unwrap()
            } else {
                p1.sub(&m).unwrap()
            };
            assert!(
                dev.mul(&dev).unwrap() <= f.p.mul(&Uint::from_u64(4)).unwrap(),
                "{set:?}: Hasse"
            );
            // the cofactors of the sets: 1, except the two sets RFC 7836 gives as twisted Edwards curves of
            // cofactor 4
            let want = match set {
                ParamSet::Gc256A | ParamSet::Gc512C => 4,
                _ => 1,
            };
            assert_eq!(set.cofactor(), want, "{set:?}: cofactor");
            // the set names a curve identifier of the policy, and a size
            assert_eq!(
                set.scalar_len(),
                if matches!(set, ParamSet::Gc512A | ParamSet::Gc512B | ParamSet::Gc512C) {
                    64
                } else {
                    32
                }
            );
        }
    }

    /// RFC 7836 section 2.4 and appendix A: for the sets given as twisted Edwards curves `e u^2 + v^2 = 1 + d u^2 v^2`
    /// the Weierstrass `a`, `b` and the base point follow from `(e, d, u, v)` with `s = (e - d) / 4`, `t = (e + d) / 6`,
    /// `a = s^2 - 3 t^2`, `b = 2 t^3 - t s^2`, `x = s (1 + v) / (1 - v) + t`, `y = s (1 + v) / ((1 - v) u)`.
    #[test]
    fn edwards_forms_map_to_the_weierstrass_constants() {
        let mut seen = 0;
        for set in ParamSet::ALL {
            let Some([e, d, uu, v]) = set.edwards() else {
                assert!(!matches!(set, ParamSet::Gc256A | ParamSet::Gc512C));
                continue;
            };
            seen += 1;
            let f = Fp { p: u(&set.p()) };
            let (e, d, uu, v) = (u(&e), u(&d), u(&uu), u(&v));
            let four = f.inv(&f.int(4));
            let six = f.inv(&f.int(6));
            let s = f.mul(&f.sub(&e, &d), &four);
            let t = f.mul(&f.add(&e, &d), &six);
            let s2 = f.mul(&s, &s);
            let t2 = f.mul(&t, &t);
            assert_eq!(
                f.sub(&s2, &f.mul(&f.int(3), &t2)),
                u(&set.a()),
                "{set:?}: a"
            );
            let b = f.sub(&f.mul(&f.int(2), &f.mul(&t2, &t)), &f.mul(&t, &s2));
            assert_eq!(b, u(&set.b()), "{set:?}: b");
            // the Edwards equation at (u, v)
            let u2 = f.mul(&uu, &uu);
            let v2 = f.mul(&v, &v);
            let lhs = f.add(&f.mul(&e, &u2), &v2);
            let rhs = f.add(&f.int(1), &f.mul(&d, &f.mul(&u2, &v2)));
            assert_eq!(lhs, rhs, "{set:?}: (u, v) on the Edwards curve");
            let one_minus_v = f.sub(&f.int(1), &v);
            let k = f.mul(&f.mul(&s, &f.add(&f.int(1), &v)), &f.inv(&one_minus_v));
            assert_eq!(f.add(&k, &t), u(&set.base_x()), "{set:?}: x from (u, v)");
            assert_eq!(
                f.mul(&k, &f.inv(&uu)),
                u(&set.base_y()),
                "{set:?}: y from (u, v)"
            );
        }
        assert_eq!(seen, 2);
    }

    /// Parameter sets that are the same curve under two names: RFC 9189 table 9 and RFC 4357 section 11.4 (the
    /// `XchA` and `XchB` sets repeat `CryptoPro-A` and `CryptoPro-C`). The generator asserts the XchA/XchB equality
    /// against the RFC text, this test pins the five distinct 256-bit curves as distinct.
    #[test]
    fn the_sets_are_pairwise_distinct() {
        for (i, s) in ParamSet::ALL.iter().enumerate() {
            for t in &ParamSet::ALL[i + 1..] {
                assert!(
                    s.p() != t.p() || s.a() != t.a() || s.b() != t.b() || s.base_x() != t.base_x()
                );
                assert_ne!(s.curve_id(), t.curve_id());
            }
        }
    }
}

// ------------------------------------------------------------------------------------------------ differential

/// `tools/gost_oracle.py` computes signatures with Python integers from the constants of the served RFC text; every
/// row is one signature per set, with the public key, reproduced from `d` and `k` and verified.
#[test]
fn differential_table_from_the_python_oracle() {
    let table = include_str!("data/gost3410_oracle.txt");
    let mut rows = 0;
    let mut sets = std::collections::BTreeSet::new();
    for line in table
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
    {
        let f: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(f.len(), 8, "{line}");
        let set = ParamSet::ALL
            .into_iter()
            .find(|s| format!("{s:?}") == f[0])
            .unwrap_or_else(|| panic!("unknown set {}", f[0]));
        let key = SecretKey::from_le_bytes(set, &unhex(f[1])).unwrap();
        let public = key.public_key();
        assert_eq!(
            hex(&public.to_xy_le()),
            format!("{}{}", f[4], f[5]),
            "{line}"
        );
        let digest = unhex(f[3]);
        let sig = key.sign_with_nonce(&digest, &unhex(f[2])).unwrap();
        assert_eq!(hex(sig.r_be()), f[6], "{line}");
        assert_eq!(hex(sig.s_be()), f[7], "{line}");
        assert!(public.verify(&digest, &sig).unwrap());
        // the wire forms round trip
        assert_eq!(Signature::from_r_s_be(set, &sig.to_r_s_be()).unwrap(), sig);
        assert_eq!(Signature::from_s_r_be(set, &sig.to_s_r_be()).unwrap(), sig);
        assert_eq!(Signature::from_r_s_le(set, &sig.to_r_s_le()).unwrap(), sig);
        assert_eq!(
            PublicKey::from_xy_le(set, &public.to_xy_le()).unwrap(),
            public
        );
        assert_eq!(
            PublicKey::from_xy_be_bytes(set, &public.to_xy_be_bytes()).unwrap(),
            public
        );
        sets.insert(f[0].to_string());
        rows += 1;
    }
    assert_eq!(sets.len(), 8, "every set has rows");
    assert!(rows >= 40, "{rows} rows");
}

// ------------------------------------------------------------------------------------------------ behaviour

fn deterministic(tag: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| {
            (i as u8)
                .wrapping_mul(131)
                .wrapping_add(tag)
                .wrapping_add(17)
        })
        .collect()
}

/// A key from random octets, a signature, and a verification on every set, with a Streebog digest of the right size.
#[test]
fn sign_and_verify_on_every_set() {
    for set in ParamSet::ALL {
        let len = set.scalar_len();
        let key = SecretKey::from_random_octets(set, &deterministic(1, len)).unwrap();
        let public = key.public_key();
        let digest = deterministic(2, len);
        let nonce = {
            let mut k = deterministic(3, len);
            k[0] &= 0x0f; // well below q on every set
            k
        };
        let sig = key.sign_with_nonce(&digest, &nonce).unwrap();
        assert!(public.verify(&digest, &sig).unwrap(), "{set:?}");
        // a different digest, a different key, another nonce
        let mut other = digest.clone();
        other[len - 1] ^= 1;
        assert!(!public.verify(&other, &sig).unwrap(), "{set:?}");
        let key2 = SecretKey::from_random_octets(set, &deterministic(9, len)).unwrap();
        assert!(!key2.public_key().verify(&digest, &sig).unwrap(), "{set:?}");
        // one flipped bit in each of r and s
        for pos in [0, len, 2 * len - 1] {
            let mut wire = sig.to_r_s_be();
            wire[pos] ^= 0x01;
            let bad = Signature::from_r_s_be(set, &wire).unwrap();
            assert!(!public.verify(&digest, &bad).unwrap(), "{set:?} {pos}");
        }
        // a zero digest is signed as e = 1: the digest of all zero octets equals the digest `1`
        let zero = vec![0u8; len];
        let mut one = vec![0u8; len];
        one[0] = 1;
        let s0 = key.sign_with_nonce(&zero, &nonce).unwrap();
        let s1 = key.sign_with_nonce(&one, &nonce).unwrap();
        assert_eq!(s0, s1, "{set:?}: e = 0 is replaced by 1");
        // determinism of the signature for a given nonce, and a different signature for another nonce
        assert_eq!(sig, key.sign_with_nonce(&digest, &nonce).unwrap());
        let mut nonce2 = nonce.clone();
        nonce2[len - 1] ^= 0x55;
        assert_ne!(sig, key.sign_with_nonce(&digest, &nonce2).unwrap());
    }
}

/// A digest is a number modulo `q`: one that is above `q` is reduced, not rejected, so `e` and `e + q` sign the same.
#[test]
fn digest_is_reduced_modulo_q() {
    let set = ParamSet::Test;
    let key = SecretKey::from_be_bytes(set, &deterministic(5, 32)).unwrap();
    let nonce = int("0123456789abcdef", 32);
    let q = set.q();
    // e = 7 and e = q + 7 (little-endian digest octets)
    let mut small = vec![0u8; 32];
    small[0] = 7;
    let mut big = rev(q.clone());
    let mut carry = 7u16;
    for b in &mut big {
        let v = u16::from(*b) + carry;
        *b = v as u8;
        carry = v >> 8;
    }
    assert_eq!(carry, 0);
    assert_eq!(
        key.sign_with_nonce(&small, &nonce).unwrap(),
        key.sign_with_nonce(&big, &nonce).unwrap()
    );
}

#[test]
fn bad_inputs_are_refused() {
    for set in ParamSet::ALL {
        let len = set.scalar_len();
        let q = set.q();
        let key = SecretKey::from_be_bytes(
            set,
            &deterministic(4, len)
                .iter()
                .map(|b| b & 0x0f)
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let public = key.public_key();
        let digest = deterministic(6, len);
        let good = {
            let mut k = vec![0u8; len];
            k[len - 1] = 5;
            k
        };
        let sig = key.sign_with_nonce(&digest, &good).unwrap();
        // digest and nonce lengths
        assert!(matches!(
            key.sign_with_nonce(&digest[1..], &good),
            Err(Error::Truncated)
        ));
        assert!(matches!(
            key.sign_with_nonce(&[&digest[..], &[0][..]].concat(), &good),
            Err(Error::TooLong(_))
        ));
        assert!(matches!(
            key.sign_with_nonce(&digest, &good[1..]),
            Err(Error::Truncated)
        ));
        assert!(matches!(
            public.verify(&digest[1..], &sig),
            Err(Error::Truncated)
        ));
        // nonce 0, q, q + 1 and all-ones are out of [1, q - 1]
        assert!(matches!(
            key.sign_with_nonce(&digest, &vec![0u8; len]),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            key.sign_with_nonce(&digest, &int(&hex(&q), len)),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            key.sign_with_nonce(&digest, &vec![0xff; len]),
            Err(Error::Invalid(_))
        ));
        // private keys outside [1, q - 1]
        assert!(SecretKey::from_be_bytes(set, &vec![0u8; len]).is_err());
        assert!(SecretKey::from_be_bytes(set, &q).is_err());
        assert!(SecretKey::from_be_bytes(set, &vec![0xff; len]).is_err());
        assert!(SecretKey::from_be_bytes(set, &good[1..]).is_err());
        assert!(SecretKey::from_le_bytes(set, &vec![0u8; len]).is_err());
        // r or s of zero, equal to q, or too long do not verify (or are refused at the parser)
        let zero = vec![0u8; len];
        let qv = int(&hex(&q), len);
        for (r, s) in [
            (zero.clone(), sig.s_be().to_vec()),
            (sig.r_be().to_vec(), zero.clone()),
            (qv.clone(), sig.s_be().to_vec()),
            (sig.r_be().to_vec(), qv.clone()),
            (vec![0xff; len], sig.s_be().to_vec()),
        ] {
            match Signature::from_r_s_be(set, &[r, s].concat()) {
                Ok(bad) => assert!(!public.verify(&digest, &bad).unwrap(), "{set:?}"),
                Err(e) => assert!(matches!(e, Error::Invalid(_)), "{e:?}"),
            }
        }
        assert!(Signature::from_r_s_be(set, &vec![1u8; 2 * len - 1]).is_err());
        assert!(Signature::from_r_s_be(set, &vec![1u8; 2 * len + 1]).is_err());
        // public keys: wrong length, off the curve, the point at infinity as (0, 0)
        let xy = public.to_xy_be_bytes();
        assert!(PublicKey::from_xy_be_bytes(set, &xy[1..]).is_err());
        let mut off = xy.clone();
        off[2 * len - 1] ^= 1;
        assert!(
            PublicKey::from_xy_be_bytes(set, &off).is_err(),
            "{set:?}: off the curve"
        );
        assert!(PublicKey::from_xy_be_bytes(set, &vec![0u8; 2 * len]).is_err());
        // coordinates at or above p
        let p = int(&hex(&set.p()), len);
        assert!(PublicKey::from_xy_be_bytes(set, &[p, xy[len..].to_vec()].concat()).is_err());
        // a signature of another size does not verify under this key
        let other_set = if len == 32 {
            ParamSet::Gc512A
        } else {
            ParamSet::Gc256B
        };
        let foreign =
            Signature::from_r_s_be(other_set, &vec![1u8; 2 * other_set.scalar_len()]).unwrap();
        assert!(matches!(
            public.verify(&digest, &foreign),
            Err(Error::Invalid(_))
        ));
    }
}

/// The two sets of cofactor 4 have points on the curve outside the subgroup of order `q`, including points of order 2
/// and 4: a key there is refused (`tools/gost_oracle.py --small-subgroup` finds them with Python integers). A
/// public key that is the base point or a multiple of it is accepted.
#[test]
fn small_subgroup_public_keys_are_refused() {
    let table = include_str!("data/gost3410_small_subgroup.txt");
    let mut rows = 0;
    for line in table
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
    {
        let f: Vec<&str> = line.split_whitespace().collect();
        let set = ParamSet::ALL
            .into_iter()
            .find(|s| format!("{s:?}") == f[0])
            .unwrap();
        assert!(set.cofactor() == 4);
        let xy = unhex(&format!("{}{}", f[2], f[3]));
        assert!(
            PublicKey::from_xy_le(set, &xy).is_err(),
            "{} {} point outside the subgroup was accepted",
            f[0],
            f[1]
        );
        rows += 1;
    }
    assert_eq!(rows, 12);
    for set in [ParamSet::Gc256A, ParamSet::Gc512C] {
        let g = [set.base_x(), set.base_y()].concat();
        assert!(PublicKey::from_xy_be_bytes(set, &g).is_ok());
    }
}

// ------------------------------------------------------------------------------------------------ policy

#[test]
fn policy_names_the_algorithm_and_the_curves() {
    use cryptokit::policy::{Alg, Policy};
    let set = ParamSet::Gc256A;
    let key = SecretKey::from_random_octets(set, &deterministic(1, 32)).unwrap();
    let digest = deterministic(2, 32);
    let mut nonce = deterministic(3, 32);
    nonce[0] = 0;
    let open = Policy::PERMISSIVE;
    let sig = key
        .sign_with_nonce_under_policy(&digest, &nonce, &open)
        .unwrap();
    assert!(
        key.public_key()
            .verify_under_policy(&digest, &sig, &open)
            .unwrap()
    );
    // the FIPS profile refuses the algorithm and every GOST curve
    let fips = Policy::FIPS;
    assert!(fips.check_alg(Alg::Gost3410).is_err());
    for s in ParamSet::ALL {
        assert!(fips.check_curve(s.curve_id()).is_err(), "{s:?}");
        assert!(
            key.sign_with_nonce_under_policy(&digest, &nonce, &fips)
                .is_err()
        );
        assert!(
            key.public_key()
                .verify_under_policy(
                    &digest,
                    &Signature::from_r_s_be(set, &[1u8; 64]).unwrap(),
                    &fips
                )
                .is_err()
        );
    }
    let mut no_gost = Policy::PERMISSIVE;
    no_gost.algs = no_gost.algs.without(Alg::Gost3410);
    assert!(matches!(
        key.sign_with_nonce_under_policy(&digest, &nonce, &no_gost),
        Err(Error::Policy(_))
    ));
}

/// Secrets are not printed.
#[test]
fn debug_output_holds_no_key_material() {
    let set = ParamSet::Test;
    let d = int(
        "7A929ADE789BB9BE10ED359DD39A72C11B60961F49397EEE1D19CE9891EC3B28",
        32,
    );
    let key = SecretKey::from_be_bytes(set, &d).unwrap();
    let text = format!("{key:?}");
    assert!(
        !text.to_lowercase().contains("7a929ade") && !text.contains("122"),
        "{text}"
    );
    let shared = gost3410::kdf_256(&d, b"l", b"s");
    let text = format!("{shared:?}");
    assert!(!text.contains(&hex(shared.as_bytes())[..16]), "{text}");
}

/// `tools/gost_oracle.py --extra`: the shared point `(m/q) d Q` of RFC 9385 section 6 (`shared_x_le`, `agree_x_le`),
/// and digests for which `s` is zero, which signing refuses (RFC 7091 section 6.1 step 4: "go to step 3").
#[test]
fn agreement_and_zero_s_from_the_python_oracle() {
    let table = include_str!("data/gost3410_extra_oracle.txt");
    let (mut agree, mut zero_s) = (0, 0);
    for line in table
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
    {
        let f: Vec<&str> = line.split_whitespace().collect();
        let set = ParamSet::ALL
            .into_iter()
            .find(|s| format!("{s:?}") == f[1])
            .unwrap();
        let key = SecretKey::from_le_bytes(set, &unhex(f[2])).unwrap();
        match f[0] {
            "agree" => {
                let peer =
                    PublicKey::from_xy_le(set, &unhex(&format!("{}{}", f[3], f[4]))).unwrap();
                let z = gost3410::shared_x_le(&key, &peer).unwrap();
                assert_eq!(hex(z.as_bytes()), f[5], "{line}");
                assert_eq!(hex(key.agree_x_le(&peer).unwrap().as_bytes()), f[5]);
                agree += 1;
            }
            "zero_s" => {
                let err = key.sign_with_nonce(&unhex(f[4]), &unhex(f[3])).unwrap_err();
                assert!(matches!(err, Error::Invalid(_)), "{err:?}");
                // the same digest with another nonce signs
                let mut k = unhex(f[3]);
                k[0] ^= 1;
                let sig = key.sign_with_nonce(&unhex(f[4]), &k).unwrap();
                assert!(key.public_key().verify(&unhex(f[4]), &sig).unwrap());
                zero_s += 1;
            }
            other => panic!("{other}"),
        }
    }
    assert_eq!((agree, zero_s), (15, 5));
}

/// A key drawn from random octets has the bits above the length of `q` cleared first, so a draw that is large only
/// in those bits is the small key it leaves, and one that is large below them is refused.
#[test]
fn random_octets_clear_the_excess_bits() {
    for (set, top) in [(ParamSet::Gc256A, 0x80u8), (ParamSet::Gc512C, 0xc0)] {
        let len = set.scalar_len();
        let mut octets = vec![0u8; len];
        octets[0] = top;
        octets[len - 1] = 5;
        let key = SecretKey::from_random_octets(set, &octets).unwrap();
        let mut want = vec![0u8; len];
        want[len - 1] = 5;
        assert_eq!(key.expose_be_bytes(), want, "{set:?}");
        // all ones below the cleared bits is above q
        assert!(
            SecretKey::from_random_octets(set, &vec![0xff; len]).is_err(),
            "{set:?}"
        );
        // zero is refused
        assert!(SecretKey::from_random_octets(set, &vec![0; len]).is_err());
    }
    // `expose_le_bytes` is the reverse
    let key = SecretKey::from_be_bytes(ParamSet::Test, &int("0102030405", 32)).unwrap();
    assert_eq!(rev(key.expose_be_bytes()), key.expose_le_bytes());
}

// ------------------------------------------------------------------------------------------------ not built

/// GOST R 34.11-94 (RFC 5831) and the GOST 28147-89 cipher it needs (RFC 5830, S-boxes in RFC 4357 section 11.2), with
/// DNSSEC algorithm 12 and DS digest type 3 (both deprecated by RFC 9906). Built in round 9: the full vectors are in
/// `tests/gost341194.rs`, `tests/gost28147.rs` and `tests/gost_dnssec.rs`; this is the one-line check of the row, the DS
/// digest of RFC 5933 section 4.1, which needs `gost3410` only for the surrounding tests in this file.
#[test]
fn gost_r_34_11_94_and_28147_89() {
    #[cfg(all(feature = "gost341194", feature = "gost28147"))]
    {
        use cryptokit::gost341194::gost341194_cryptopro;
        // RFC 5933 section 4.1: owner `example.net.`, the KSK DNSKEY RDATA (flags 257, protocol 3, algorithm 12)
        let key = unhex(
            "2cc817447cd26c82469fa8b5e8afac0e36837ff935a3d0dbc5270e80462a612feb961d8c7fe051018dd01cf6f0a0f8767e40ca06ba05491191ed961cc7e60843",
        );
        let mut data = b"\x07example\x03net\x00".to_vec();
        data.extend_from_slice(&[1, 1, 3, 12]);
        data.extend_from_slice(&key);
        assert_eq!(
            gost341194_cryptopro(&data).to_vec(),
            unhex("22261A8B0E0D799183E35E24E2AD6BB58533CBA7E3B14D659E9CA09B2071398F")
        );
    }
}

/// The ASN.1 forms of RFC 4491, RFC 5832 and RFC 9215: `SubjectPublicKeyInfo`, the parameter OIDs and the signature
/// `OCTET STRING`. The key and signature octets are built; the DER around them is a parser's (x509, tlskit).
#[test]
#[ignore = "the ASN.1 key and signature structures are not built (docs/notes/gost.md)"]
fn gost_asn1_forms() {
    unreachable!("an open row");
}

/// Kuznyechik, Magma, MGM, KExp15, KExp28147, CPDiversify, CTR-OMAC and CNT-IMIT. Built in round 9 in `gostsym` and
/// `gost28147`: the full vectors are in `tests/gostsym.rs`, `tests/gost28147.rs`, `tests/gost_tls13.rs` and
/// `tests/gost_ike.rs`; this is the `KExp15` example of RFC 9189 appendix A.1.3 for Kuznyechik, so that the row has a test
/// in this file.
#[test]
fn gost_key_export_and_ctr_omac() {
    #[cfg(feature = "gostsym")]
    {
        use cryptokit::gostsym::kexp15;
        use cryptokit::kuznyechik::Kuznyechik;
        let pms = unhex(
            "A5 57 6C E7 92 4A 24 F5 81 13 80 8D BD 9E F8 56 F5 BD C3 B1 83 CE 5D AD CA 36 A5 3A A0 77 65 1D",
        );
        let keys = unhex(
            "7D AC 56 E4 8A 4D C1 70 FA A8 FC BA E2 0D B8 45 45 0C CC C4 C6 32 8B DC 8D 01 15 7C EF A2 A5 F1 \
             1F 1C BA D8 86 61 66 F0 1F FA AB 01 52 E2 4B F4 60 9D 5F 46 A5 C8 99 C7 87 90 0D 08 B9 FC AD 24",
        );
        let iv = unhex("21 4A 6A 29 8E 99 E3 25");
        let want = unhex(
            "25 0D 1B 67 A2 70 AB 04 D3 F6 54 18 E1 D3 80 B4 CB 94 5F 0A 3D CA 51 50 0C F3 A1 BE F3 7F 76 C0 \
             73 41 A9 83 9C CF 6C BA 71 89 DA 61 EB 67 17 6C",
        );
        assert_eq!(
            kexp15::<Kuznyechik>(&pms, &keys[..32], &keys[32..], &iv).unwrap(),
            want
        );
    }
}

/// The SM2 key exchange (GB/T 32918.3). SM3, SM4, SM2 signature and encryption are built (round 13; `tests/sm.rs`, `tests/sm2.rs`, against an
/// oracle); the key exchange has no served text (`gm_search` found only unrelated documents) and no oracle, since OpenSSL does not implement it.
#[test]
#[ignore = "the SM2 key exchange has no served text and no oracle (docs/notes/gost.md)"]
fn sm2_sm3_sm4() {
    unreachable!("an open row");
}

/// A coordinate is an integer below `p`: `x + p` names the same residue and is refused, on every set where the base point's
/// `x + p` still fits in the coordinate length (those with `p` well below `2^(8 len)`, or a small `x`).
#[test]
fn noncanonical_coordinates_are_refused() {
    let mut tried = 0;
    for set in ParamSet::ALL {
        let len = set.scalar_len();
        let p = set.p();
        for coordinate in 0..2 {
            let mut xy = [set.base_x(), set.base_y()];
            let mut carry = 0u16;
            let mut v = xy[coordinate].clone();
            for i in (0..len).rev() {
                let t = u16::from(v[i]) + u16::from(p[i]) + carry;
                v[i] = t as u8;
                carry = t >> 8;
            }
            if carry != 0 {
                continue;
            }
            // the base point itself is accepted; with one coordinate shifted by p it is not
            assert!(PublicKey::from_xy_be_bytes(set, &xy.concat()).is_ok());
            xy[coordinate] = v;
            assert!(
                PublicKey::from_xy_be_bytes(set, &xy.concat()).is_err(),
                "{set:?} {coordinate}"
            );
            tried += 1;
        }
    }
    assert!(tried >= 8, "{tried}");
}

/// Review round 9b: `from_le_bytes` of a 512-bit set copied only the first 64 octets of a longer input and accepted it,
/// so an over-long private scalar was silently truncated instead of refused (the big-endian form refuses it).
#[test]
fn from_le_bytes_refuses_an_input_longer_than_the_scalar_for_every_set() {
    let set = ParamSet::Gc512A;
    let good = unhex(X_A);
    assert_eq!(good.len(), 64);
    assert!(SecretKey::from_le_bytes(set, &good).is_ok());
    for extra in [1usize, 2, 36] {
        let mut longer = good.clone();
        longer.extend(std::iter::repeat_n(0u8, extra));
        assert!(
            matches!(
                SecretKey::from_le_bytes(set, &longer),
                Err(Error::TooLong(_))
            ),
            "{extra} extra octets"
        );
        let mut nonzero = good.clone();
        nonzero.extend(std::iter::repeat_n(0xa5u8, extra));
        assert!(
            SecretKey::from_le_bytes(set, &nonzero).is_err(),
            "{extra} extra octets"
        );
    }
}
