//! Writers: DER that equals what OpenSSL wrote, round trips, and refusal of keys that cannot be written.

// Test code: narrowing casts on small test values and format arguments kept readable.
#![allow(clippy::pedantic)]

mod support;

use pemkit::key::{self, Options};
use pemkit::{EcPrivate, Encoding, KeyError, OtherPrivate, PrivateKey, RsaPrivate, write};
use support::*;

fn load(text: &str) -> PrivateKey {
    key::parse_pem(text, Options::default()).unwrap()
}

fn rsa_of(text: &str) -> RsaPrivate {
    match load(text) {
        PrivateKey::Rsa(k) => k,
        other => panic!("{other:?}"),
    }
}

fn field_mut(k: &mut RsaPrivate, i: usize) -> &mut Vec<u8> {
    match i {
        0 => &mut k.n,
        1 => &mut k.e,
        2 => &mut k.d,
        3 => &mut k.p,
        4 => &mut k.q,
        5 => &mut k.dp,
        6 => &mut k.dq,
        _ => &mut k.qinv,
    }
}

fn ec_of(text: &str) -> EcPrivate {
    match load(text) {
        PrivateKey::Ec(k) => k,
        other => panic!("{other:?}"),
    }
}

#[test]
fn rsa_writers_reproduce_the_openssl_files_byte_for_byte() {
    let k = rsa_of(RSA_PK1);
    assert_eq!(write::rsa_pkcs1(&k).unwrap().expose(), data_of(RSA_PK1));
    assert_eq!(write::rsa_pkcs1_pem(&k).unwrap(), RSA_PK1);
    let k = load(RSA_PK8);
    assert_eq!(write::pkcs8(&k).unwrap().expose(), data_of(RSA_PK8));
    assert_eq!(write::pkcs8_pem(&k).unwrap(), RSA_PK8);
}

#[test]
fn ec_writers_reproduce_the_openssl_files_byte_for_byte() {
    for (pk8, sec1) in [
        (P256_PK8, P256_SEC1),
        (P384_PK8, P384_SEC1),
        (P521_PK8, P521_SEC1),
    ] {
        let k = ec_of(sec1);
        assert_eq!(write::ec_sec1(&k).unwrap().expose(), data_of(sec1));
        assert_eq!(write::ec_sec1_pem(&k).unwrap(), sec1);
        let k = load(pk8);
        assert_eq!(write::pkcs8(&k).unwrap().expose(), data_of(pk8));
        assert_eq!(write::pkcs8_pem(&k).unwrap(), pk8);
    }
}

#[test]
fn rfc7468_figure_12_round_trips_through_the_pkcs8_writer() {
    // The RFC's own PrivateKeyInfo: written back it is the same text.
    assert_eq!(
        write::pkcs8_pem(&load(RFC7468_FIG12)).unwrap(),
        RFC7468_FIG12
    );
}

#[test]
fn crafted_keys_round_trip_and_match_the_independent_builder() {
    let nums = RSA_NUMS;
    let k = RsaPrivate {
        n: nums[0].to_vec(),
        e: nums[1].to_vec(),
        d: nums[2].to_vec(),
        p: nums[3].to_vec(),
        q: nums[4].to_vec(),
        dp: nums[5].to_vec(),
        dq: nums[6].to_vec(),
        qinv: nums[7].to_vec(),
    };
    let want = rsa_der(0, &nums);
    assert_eq!(write::rsa_pkcs1(&k).unwrap().expose(), want);
    let pk8 = write::pkcs8(&PrivateKey::Rsa(k)).unwrap();
    assert_eq!(pk8.expose(), pkcs8_der(0, &alg_rsa(), &want, &[]));

    let scalar = [0x11u8; 32];
    let point = [&[4u8][..], &[7u8; 64]].concat();
    let e = EcPrivate {
        curve_oid: OID_P256.to_vec(),
        scalar: scalar.to_vec(),
        public: Some(point.clone()),
    };
    assert_eq!(
        write::ec_sec1(&e).unwrap().expose(),
        ec_der(1, &scalar, Some(OID_P256), Some(&point))
    );
    // Inside PKCS #8 the curve is in the AlgorithmIdentifier only.
    assert_eq!(
        write::pkcs8(&PrivateKey::Ec(e)).unwrap().expose(),
        pkcs8_der(
            0,
            &alg_ec(OID_P256),
            &ec_der(1, &scalar, None, Some(&point)),
            &[]
        )
    );
    // Without a public key.
    let e = EcPrivate {
        curve_oid: OID_P384.to_vec(),
        scalar: vec![5; 48],
        public: None,
    };
    assert_eq!(
        write::ec_sec1(&e).unwrap().expose(),
        ec_der(1, &[5; 48], Some(OID_P384), None)
    );
}

#[test]
fn leading_zeros_in_numbers_are_normalised_and_high_bits_get_a_pad_octet() {
    let mut k = rsa_of(RSA_PK1);
    let want = write::rsa_pkcs1(&k).unwrap();
    k.n.insert(0, 0);
    k.d.splice(0..0, [0, 0]);
    assert_eq!(write::rsa_pkcs1(&k).unwrap().expose(), want.expose());
    // The modulus has its high bit set, so its INTEGER carries a 00 pad: 02 41 00 bc ...
    assert!(
        want.expose()
            .windows(4)
            .any(|w| w == [0x02, 0x41, 0x00, 0xbc])
    );
}

#[test]
fn other_algorithms_are_written_with_their_pieces() {
    let o = OtherPrivate {
        algorithm_oid: OID_OTHER.to_vec(),
        parameters: Some(tlv(0x0c, b"hi")),
        private_key: vec![1, 2, 3],
        public_key: None,
    };
    let want = pkcs8_der(
        0,
        &seq(&[&oid(OID_OTHER), &tlv(0x0c, b"hi")]),
        &[1, 2, 3],
        &[],
    );
    let got = write::pkcs8(&PrivateKey::Other(o.clone())).unwrap();
    assert_eq!(got.expose(), want);
    // A public key makes it version 1 with [1].
    let mut with_public = o.clone();
    with_public.public_key = Some(vec![9, 9]);
    let want = pkcs8_der(
        1,
        &seq(&[&oid(OID_OTHER), &tlv(0x0c, b"hi")]),
        &[1, 2, 3],
        &tlv(0x81, &[0, 9, 9]),
    );
    let got = write::pkcs8(&PrivateKey::Other(with_public)).unwrap();
    assert_eq!(got.expose(), want);
    let back = key::parse_pkcs8(got.expose(), Encoding::Der).unwrap();
    assert!(matches!(back, PrivateKey::Other(o) if o.public_key == Some(vec![9, 9])));
}

#[test]
fn writers_refuse_what_cannot_be_encoded() {
    let good = rsa_of(RSA_PK1);
    for pick in 0..8 {
        let mut k = good.clone();
        let field = field_mut(&mut k, pick);
        *field = vec![0, 0];
        assert!(
            matches!(write::rsa_pkcs1(&k), Err(KeyError::Invalid(_))),
            "field {pick}"
        );
        let mut k = good.clone();
        let field = field_mut(&mut k, pick);
        field.clear();
        assert!(
            matches!(write::pkcs8(&PrivateKey::Rsa(k)), Err(KeyError::Invalid(_))),
            "empty {pick}"
        );
    }
    let e = ec_of(P256_SEC1);
    let bad = |f: &dyn Fn(&mut EcPrivate)| {
        let mut k = e.clone();
        f(&mut k);
        (write::ec_sec1(&k), write::pkcs8(&PrivateKey::Ec(k)))
    };
    for (a, b) in [
        bad(&|k| k.curve_oid = vec![0x2a, 0x86]),
        bad(&|k| k.curve_oid = vec![]),
        bad(&|k| k.scalar = vec![]),
        bad(&|k| k.public = Some(vec![9; 65])),
        bad(&|k| k.public = Some(vec![])),
        bad(&|k| k.public = Some(vec![5; 65])),
        bad(&|k| k.public = Some(vec![1; 65])),
        bad(&|k| k.public = Some(vec![0; 65])),
    ] {
        assert!(matches!(a, Err(KeyError::Invalid(_))));
        assert!(matches!(b, Err(KeyError::Invalid(_))));
    }
    let other = |oid: Vec<u8>, params: Option<Vec<u8>>| {
        write::pkcs8(&PrivateKey::Other(OtherPrivate {
            algorithm_oid: oid,
            parameters: params,
            private_key: vec![1],
            public_key: None,
        }))
    };
    assert!(matches!(
        other(vec![0x2a, 0x86], None),
        Err(KeyError::Invalid(_))
    ));
    assert!(matches!(
        other(OID_OTHER.to_vec(), Some(vec![0x30, 0x05])),
        Err(KeyError::Der(_))
    ));
    assert!(other(OID_OTHER.to_vec(), None).is_ok());
}

#[test]
fn written_keys_parse_back_equal() {
    for text in [RSA_PK8, P256_PK8, P384_PK8, P521_PK8, RFC7468_FIG12] {
        let k = load(text);
        let again = key::parse_pkcs8(write::pkcs8(&k).unwrap().expose(), Encoding::Der).unwrap();
        match (&k, &again) {
            (PrivateKey::Rsa(a), PrivateKey::Rsa(b)) => {
                assert_eq!((&a.n, &a.d, &a.qinv), (&b.n, &b.d, &b.qinv))
            }
            (PrivateKey::Ec(a), PrivateKey::Ec(b)) => {
                assert_eq!(
                    (&a.curve_oid, &a.scalar, &a.public),
                    (&b.curve_oid, &b.scalar, &b.public)
                );
            }
            _ => panic!("kind changed"),
        }
    }
}
