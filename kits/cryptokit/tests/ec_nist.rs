//! P-256 and P-384 key, validation and ECDH tests. Vector sources are listed in tlskit 3e0632a docs/notes/ec-curves.md.
#![cfg(all(feature = "ecc", feature = "hmac", feature = "sha2"))]
// Test code: pedantic style lints (literal separators on copied vectors, short names from the specifications,
// narrowing casts on small test values) add noise without catching defects here, so they are allowed for this
// test crate only; the library itself is held to the full lint table.
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::nonminimal_bool,
    clippy::format_collect
)]

#[path = "common/ec.rs"]
mod ec_support;

use cryptokit::error::Error;
use cryptokit::{p256 as lib256, p384 as lib384};
use ec_support::{B, Ec, Pt, Rng, b_from_be, b_hex, hex, p256, p384};

/// One curve's API behind a common shape so each test body is written once.
struct Api {
    name: &'static str,
    ec: Ec,
    sk_valid: fn(&[u8]) -> bool,
    public: fn(&[u8]) -> Vec<u8>,
    ecdh: fn(&[u8], &[u8]) -> Result<Vec<u8>, Error>,
    parse: fn(&[u8]) -> Result<Vec<u8>, Error>,
}

fn api256() -> Api {
    Api {
        name: "P-256",
        ec: p256(),
        sk_valid: |d| lib256::SecretKey::from_bytes(d).is_ok(),
        public: |d| {
            lib256::SecretKey::from_bytes(d)
                .unwrap()
                .public_key()
                .to_sec1_uncompressed()
                .to_vec()
        },
        ecdh: |d, q| {
            let sk = lib256::SecretKey::from_bytes(d)?;
            let pk = lib256::PublicKey::from_sec1_uncompressed(q)?;
            Ok(lib256::ecdh(&sk, &pk)?.as_bytes().to_vec())
        },
        parse: |q| {
            lib256::PublicKey::from_sec1_uncompressed(q).map(|k| k.to_sec1_uncompressed().to_vec())
        },
    }
}

fn api384() -> Api {
    Api {
        name: "P-384",
        ec: p384(),
        sk_valid: |d| lib384::SecretKey::from_bytes(d).is_ok(),
        public: |d| {
            lib384::SecretKey::from_bytes(d)
                .unwrap()
                .public_key()
                .to_sec1_uncompressed()
                .to_vec()
        },
        ecdh: |d, q| {
            let sk = lib384::SecretKey::from_bytes(d)?;
            let pk = lib384::PublicKey::from_sec1_uncompressed(q)?;
            Ok(lib384::ecdh(&sk, &pk)?.as_bytes().to_vec())
        },
        parse: |q| {
            lib384::PublicKey::from_sec1_uncompressed(q).map(|k| k.to_sec1_uncompressed().to_vec())
        },
    }
}

fn sec1(x: &str, y: &str) -> Vec<u8> {
    let mut v = vec![4];
    v.extend(hex(x));
    v.extend(hex(y));
    v
}

/// RFC 5903 section 8.1 and 8.2: both parties' public keys and the shared secret.
#[test]
fn rfc5903_8_ecdh_vectors() {
    let p256_i = "C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433";
    let p256_gi = sec1(
        "DAD0B65394221CF9B051E1FECA5787D098DFE637FC90B9EF945D0C3772581180",
        "5271A0461CDB8252D61F1C456FA3E59AB1F45B33ACCF5F58389E0577B8990BB3",
    );
    let p256_r = "C6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53";
    let p256_gr = sec1(
        "D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63",
        "56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB",
    );
    let p256_z = "D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE";

    let p384_i = "099F3C7034D4A2C699884D73A375A67F7624EF7C6B3C0F160647B67414DCE655E35B538041E649EE3FAEF896783AB194";
    let p384_gi = sec1(
        "667842D7D180AC2CDE6F74F37551F55755C7645C20EF73E31634FE72B4C55EE6DE3AC808ACB4BDB4C88732AEE95F41AA",
        "9482ED1FC0EEB9CAFC4984625CCFC23F65032149E0E144ADA024181535A0F38EEB9FCFF3C2C947DAE69B4C634573A81C",
    );
    let p384_r = "41CB0779B4BDB85D47846725FBEC3C9430FAB46CC8DC5060855CC9BDA0AA2942E0308312916B8ED2960E4BD55A7448FC";
    let p384_gr = sec1(
        "E558DBEF53EECDE3D3FCCFC1AEA08A89A987475D12FD950D83CFA41732BC509D0D1AC43A0336DEF96FDA41D0774A3571",
        "DCFBEC7AACF3196472169E838430367F66EEBE3C6E70C416DD5F0C68759DD1FFF83FA40142209DFF5EAAD96DB9E6386C",
    );
    let p384_z = "11187331C279962D93D604243FD592CB9D0A926F422E47187521287E7156C5C4D603135569B9E9D09CF5D4A270F59746";

    for (api, i, gi, r, gr, z) in [
        (api256(), p256_i, p256_gi, p256_r, p256_gr, p256_z),
        (api384(), p384_i, p384_gi, p384_r, p384_gr, p384_z),
    ] {
        assert_eq!((api.public)(&hex(i)), gi, "{} g^i", api.name);
        assert_eq!((api.public)(&hex(r)), gr, "{} g^r", api.name);
        assert_eq!(
            (api.ecdh)(&hex(i), &gr).unwrap(),
            hex(z),
            "{} initiator",
            api.name
        );
        assert_eq!(
            (api.ecdh)(&hex(r), &gi).unwrap(),
            hex(z),
            "{} responder",
            api.name
        );
    }
}

/// RFC 6979 A.2.5 and A.2.6 key pairs (private key to public point).
#[test]
fn rfc6979_a2_key_pairs() {
    let k256 = (
        "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721",
        "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6",
        "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299",
    );
    let k384 = (
        "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5",
        "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13",
        "8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720",
    );
    assert_eq!((api256().public)(&hex(k256.0)), sec1(k256.1, k256.2));
    assert_eq!((api384().public)(&hex(k384.0)), sec1(k384.1, k384.2));
}

/// RFC 8448 section 5: the P-256 key shares of the HelloRetryRequest trace, byte for byte, and the shared
/// secret (the IKM of the second "extract secret handshake").
#[test]
fn rfc8448_5_p256_key_shares() {
    let api = api256();
    let c_priv = hex("ab5473467e19346ceb0a0414e41da21d4d2445bc3025afe97c4e8dc8d513da39");
    let c_pub = hex(
        "04a6da7392ec591e17abfd535964b99894d13befb221b3def2ebe3830eac8f01518126\
         77c4d6d2237e85cf01d6910cfb83954e76ba7352830534159897e8065780",
    );
    let s_priv = hex("8c510601f9765bfb8ed693449a48989859b5cfa879cb9f5443c41c5ff10634ed");
    let s_pub = hex(
        "04583e054b7a66672ae020ad9d2686fcc85b5ad41a134a0f03ee72b893052bd85b4c8d\
         e6776f5b04ac07d83540eab3e3d9c547bc6528c4317d294686093a6cad7d",
    );
    let z = hex("c142ce13ca11b5c2233652e63ad3d97844f1621fbfb9de69d547dc8fedeabeb4");
    assert_eq!((api.public)(&c_priv), c_pub);
    assert_eq!((api.public)(&s_priv), s_pub);
    assert_eq!((api.ecdh)(&c_priv, &s_pub).unwrap(), z);
    assert_eq!((api.ecdh)(&s_priv, &c_pub).unwrap(), z);
}

/// RFC 8446 4.2.8.2: every malformed or invalid point is refused, on both curves.
#[test]
fn invalid_public_points_are_refused() {
    for api in [api256(), api384()] {
        let ec = &api.ec;
        let len = ec.len;
        let mut rng = Rng(5);
        let d = {
            let mut d = rng.bytes(len);
            d[0] &= 0x7f;
            d
        };
        let good = (api.public)(&d);
        assert_eq!((api.parse)(&good).unwrap(), good, "{} round trip", api.name);

        // Wrong lengths.
        assert_eq!((api.parse)(&good[..good.len() - 1]), Err(Error::Truncated));
        assert_eq!((api.parse)(&[]), Err(Error::Truncated));
        assert_eq!(
            (api.parse)(&[0]),
            Err(Error::Truncated),
            "the one-octet identity encoding"
        );
        let mut long = good.clone();
        long.push(0);
        assert!(matches!((api.parse)(&long), Err(Error::TooLong(_))));

        // Form octet: compressed, hybrid, identity-marker and garbage.
        for form in [0u8, 2, 3, 5, 6, 7, 0xff] {
            let mut p = good.clone();
            p[0] = form;
            assert!(
                matches!((api.parse)(&p), Err(Error::Invalid(_))),
                "{} form {form}",
                api.name
            );
        }

        // The point at infinity written as all-zero coordinates is not on the curve.
        let mut inf = vec![0u8; 1 + 2 * len];
        inf[0] = 4;
        assert!(
            matches!((api.parse)(&inf), Err(Error::Invalid(_))),
            "{} (0,0)",
            api.name
        );

        // Off the curve: y +- 1, and swapped coordinates.
        let (x, y) = good[1..].split_at(len);
        let yb = b_from_be(y);
        let mut one = [0u32; 14];
        one[0] = 1;
        for y2 in [ec_support::add(&yb, &one), ec_support::sub(&yb, &one)] {
            let mut p = vec![4];
            p.extend(x);
            p.extend(ec_support::b_to_be(&y2, len));
            assert!(
                matches!((api.parse)(&p), Err(Error::Invalid(_))),
                "{} y+-1",
                api.name
            );
        }
        let mut swapped = vec![4];
        swapped.extend(y);
        swapped.extend(x);
        assert!(
            matches!((api.parse)(&swapped), Err(Error::Invalid(_))),
            "{} swapped",
            api.name
        );

        // Coordinates >= p: x + p reduces to a valid x, so only the range check can refuse it. For P-256 the
        // sum can exceed 256 bits, so use p itself and 2^len*8-1 (all ones) as the out-of-range values.
        for bad in [b_to_be_hex(&ec.p, len), vec![0xff; len]] {
            let mut p = vec![4];
            p.extend(&bad);
            p.extend(y);
            assert!(
                matches!((api.parse)(&p), Err(Error::Invalid(_))),
                "{} x >= p",
                api.name
            );
            let mut p = vec![4];
            p.extend(x);
            p.extend(&bad);
            assert!(
                matches!((api.parse)(&p), Err(Error::Invalid(_))),
                "{} y >= p",
                api.name
            );
        }
        // x = x0 + p where that fits in the field width: same residue, must still be refused.
        let xb = b_from_be(x);
        let sum = ec_support::add(&xb, &ec.p);
        if ec_support::b_to_be(&sum, len + 1)[0] == 0 {
            let mut p = vec![4];
            p.extend(ec_support::b_to_be(&sum, len));
            p.extend(y);
            assert!(
                matches!((api.parse)(&p), Err(Error::Invalid(_))),
                "{} x + p",
                api.name
            );
        }
    }
}

fn b_to_be_hex(x: &B, len: usize) -> Vec<u8> {
    ec_support::b_to_be(x, len)
}

/// FIPS 186-5 A.2.2: private scalars outside [1, n-1] and wrong lengths are refused; n-1 and 1 are accepted.
#[test]
fn private_scalar_range_is_enforced() {
    for api in [api256(), api384()] {
        let len = api.ec.len;
        let n = &api.ec.n;
        let mut one = [0u32; 14];
        one[0] = 1;
        let enc = |v: &B| ec_support::b_to_be(v, len);
        assert!(!(api.sk_valid)(&vec![0u8; len]), "{} zero", api.name);
        assert!(!(api.sk_valid)(&enc(n)), "{} n", api.name);
        assert!(
            !(api.sk_valid)(&enc(&ec_support::add(n, &one))),
            "{} n+1",
            api.name
        );
        assert!(!(api.sk_valid)(&vec![0xff; len]), "{} 2^k-1", api.name);
        assert!(
            (api.sk_valid)(&enc(&ec_support::sub(n, &one))),
            "{} n-1",
            api.name
        );
        assert!((api.sk_valid)(&enc(&one)), "{} 1", api.name);
        assert!(!(api.sk_valid)(&vec![1u8; len - 1]));
        assert!(!(api.sk_valid)(&vec![1u8; len + 1]));
    }
}

/// d = n - 1 gives -G, and d = 1 gives G: the scalar edge cases, checked against the generator constants.
#[test]
fn scalar_edge_cases_give_g_and_minus_g() {
    for api in [api256(), api384()] {
        let len = api.ec.len;
        let mut one = [0u32; 14];
        one[0] = 1;
        let g = api.ec.encode(&api.ec.g());
        assert_eq!((api.public)(&ec_support::b_to_be(&one, len)), g);
        let (gx, gy) = api.ec.g;
        let neg_g = api.ec.encode(&Some((gx, ec_support::sub(&api.ec.p, &gy))));
        let nm1 = ec_support::sub(&api.ec.n, &one);
        assert_eq!((api.public)(&ec_support::b_to_be(&nm1, len)), neg_g);
    }
}

fn random_scalar(rng: &mut Rng, ec: &Ec) -> (Vec<u8>, B) {
    loop {
        let bytes = rng.bytes(ec.len);
        let v = b_from_be(&bytes);
        if !ec_support::is_zero(&v) && ec_support::cmp(&v, &ec.n) == std::cmp::Ordering::Less {
            return (bytes, v);
        }
    }
}

/// Public keys and ECDH agree with the from-the-definition affine double-and-add reference on random scalars.
#[test]
fn matches_affine_reference_on_random_scalars() {
    for api in [api256(), api384()] {
        let mut rng = Rng(0xEC0 + api.ec.len as u64);
        for round in 0..4 {
            let (da, ka) = random_scalar(&mut rng, &api.ec);
            let (db, kb) = random_scalar(&mut rng, &api.ec);
            let qa: Pt = api.ec.mul_pt(&ka, &api.ec.g());
            let qb: Pt = api.ec.mul_pt(&kb, &api.ec.g());
            assert_eq!(
                (api.public)(&da),
                api.ec.encode(&qa),
                "{} pub a, round {round}",
                api.name
            );
            assert_eq!((api.public)(&db), api.ec.encode(&qb), "{} pub b", api.name);
            let shared = api.ec.mul_pt(&ka, &qb);
            let z = ec_support::b_to_be(&shared.unwrap().0, api.ec.len);
            assert_eq!(
                (api.ecdh)(&da, &api.ec.encode(&qb)).unwrap(),
                z,
                "{} ecdh a",
                api.name
            );
            assert_eq!(
                (api.ecdh)(&db, &api.ec.encode(&qa)).unwrap(),
                z,
                "{} ecdh b",
                api.name
            );
            let (x, y) = qa.unwrap();
            assert!(api.ec.on_curve(&x, &y));
        }
    }
}

/// RFC 8446 7.4.2: the shared secret keeps leading zero octets (fixed length). Scan for a shared x with a zero
/// top octet; the chance per sample is 1/256, so a fixed seed finds one quickly.
#[test]
fn shared_secret_is_fixed_length_with_leading_zeros() {
    let api = api256();
    let mut rng = Rng(77);
    let mut found = false;
    for _ in 0..4000 {
        let (da, _) = random_scalar(&mut rng, &api.ec);
        let (db, _) = random_scalar(&mut rng, &api.ec);
        let z = (api.ecdh)(&da, &(api.public)(&db)).unwrap();
        assert_eq!(z.len(), 32);
        if z[0] == 0 {
            found = true;
            break;
        }
    }
    assert!(
        found,
        "no shared secret with a leading zero octet in 4000 samples"
    );
}

#[test]
fn secrets_are_redacted_from_debug() {
    let sk = lib256::SecretKey::from_bytes(&hex(
        "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721",
    ))
    .unwrap();
    let pk =
        lib256::PublicKey::from_sec1_uncompressed(&(api256().public)(&sk.expose_bytes())).unwrap();
    let z = lib256::ecdh(&sk, &pk).unwrap();
    for text in [format!("{sk:?}"), format!("{z:?}")] {
        assert!(text.ends_with("(..)"), "{text}");
        assert!(!text.to_lowercase().contains("c9af"), "{text}");
    }
    let _ = b_hex("00");
}

/// RFC 8446 4.2.8.2 step (2): a coordinate in `[p, 2^k)` is refused even when its residue modulo `p` is a valid
/// point. A point with a tiny x makes `x + p` fit in the field width, so the equation alone would accept it;
/// only the range check refuses it. (The same is not reachable for `y`: no point with `y + p` below `2^k` is
/// known without solving a cubic, so the `y` range check is covered by review and by the all-ones case above.)
#[test]
fn coordinate_plus_p_is_refused_even_though_the_residue_is_valid() {
    for api in [api256(), api384()] {
        let len = api.ec.len;
        let (x, y) = api.ec.small_x_point();
        let mut good = vec![4];
        good.extend(ec_support::b_to_be(&x, len));
        good.extend(ec_support::b_to_be(&y, len));
        assert!(
            (api.parse)(&good).is_ok(),
            "{} small-x point must be accepted",
            api.name
        );
        let xp = ec_support::add(&x, &api.ec.p);
        let mut bad = vec![4];
        bad.extend(ec_support::b_to_be(&xp, len));
        bad.extend(ec_support::b_to_be(&y, len));
        assert!(
            matches!((api.parse)(&bad), Err(Error::Invalid(_))),
            "{} x + p",
            api.name
        );
    }
}
