//! Secrets never appear in `Debug`, `Display` or error values.

// Test code: narrowing casts on small test values and format arguments kept readable.
#![allow(clippy::pedantic)]

mod support;

use pemkit::key::{self, Options};
use pemkit::oids::{self, CurveKind};
use pemkit::zeroize::{Secret, zeroize, zeroize_vec};
use pemkit::{
    CurvePrivate, EcPrivate, Encoding, KeyError, OtherPrivate, PrivateKey, RsaPrivate, pem, write,
};
use support::*;

/// Renderings of a distinctive byte run that must not show up: hex in both cases, `0x` hex, and decimal lists.
fn leaks(shown: &str, secret: &[u8]) -> bool {
    let lower: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    let upper = lower.to_uppercase();
    let dec: Vec<String> = secret.iter().map(u8::to_string).collect();
    let dec = dec.join(", ");
    let dec_tight = dec.replace(", ", ",");
    let shown_l = shown.to_lowercase();
    shown_l.contains(&lower)
        || shown.contains(&upper)
        || shown.contains(&dec)
        || shown.contains(&dec_tight)
        || shown.contains(&format!("0x{:02x}", secret[0]))
}

#[test]
fn the_detector_sees_every_rendering() {
    let s = [0x5a, 0x5b, 0x5c];
    for shown in ["5a5b5c", "5A5B5C", "[90, 91, 92]", "[90,91,92]", "0x5a"] {
        assert!(leaks(shown, &s), "{shown}");
    }
    assert!(!leaks("RsaPrivate { modulus_bits: 24, .. }", &s));
}

#[test]
fn key_structs_show_no_key_material() {
    let secrets: [&[u8]; 6] = [
        &[0x5a, 0x5a, 0x5a, 0x5a, 0x11],
        &[0x7b, 0x7b, 0x03],
        &[0x6c, 0x6c, 0x05],
        &[0x4d, 0x4d, 0x07],
        &[0x3e, 0x3e, 0x09],
        &[0x2f, 0x2f, 0x0b],
    ];
    let rsa = RsaPrivate {
        n: vec![0xbe, 0xef, 0x01],
        e: vec![1, 0, 1],
        d: secrets[0].to_vec(),
        p: secrets[1].to_vec(),
        q: secrets[2].to_vec(),
        dp: secrets[3].to_vec(),
        dq: secrets[4].to_vec(),
        qinv: secrets[5].to_vec(),
    };
    let scalar = [0x66u8; 8];
    let ec = EcPrivate {
        curve_oid: OID_P256.to_vec(),
        scalar: scalar.to_vec(),
        public: Some(vec![4, 0x77, 0x78, 0x79]),
    };
    let other = OtherPrivate {
        algorithm_oid: OID_OTHER.to_vec(),
        parameters: None,
        private_key: vec![0x91, 0x92, 0x93],
        public_key: None,
    };
    let keys = [
        PrivateKey::Rsa(rsa.clone()),
        PrivateKey::Ec(ec.clone()),
        PrivateKey::Other(other.clone()),
    ];
    let mut shown = vec![
        format!("{rsa:?}"),
        format!("{rsa:#?}"),
        format!("{ec:?}"),
        format!("{ec:#?}"),
    ];
    shown.extend([format!("{other:?}"), format!("{other:#?}")]);
    for k in &keys {
        shown.push(format!("{k:?}"));
        shown.push(format!("{k:#?}"));
    }
    shown.push(format!("{:?}", Some(&keys)));
    let all_secrets: Vec<&[u8]> = secrets
        .iter()
        .copied()
        .chain([&scalar[..], &[0x91, 0x92, 0x93][..]])
        .collect();
    for s in &shown {
        for secret in &all_secrets {
            assert!(!leaks(s, secret), "{s} shows {secret:02x?}");
        }
    }
    // What is shown: kinds and public facts.
    assert!(shown[0].contains("RsaPrivate") && shown[0].contains("modulus_bits: 24"));
    assert!(shown[2].contains("1.2.840.10045.3.1.7"));
    assert!(shown[4].contains("1.3.6.1.4.1.99999.1"));
}

#[test]
fn loaded_keys_from_files_show_no_key_material() {
    for text in [
        RSA_PK8,
        RSA_PK1,
        P256_PK8,
        P384_SEC1,
        P521_PK8,
        RFC7468_FIG12,
    ] {
        let k = key::parse_pem(text, Options::default()).unwrap();
        let shown = format!("{k:?} {k:#?}");
        let secrets: Vec<Vec<u8>> = match &k {
            PrivateKey::Rsa(r) => vec![
                r.d.clone(),
                r.p.clone(),
                r.q.clone(),
                r.dp.clone(),
                r.dq.clone(),
                r.qinv.clone(),
            ],
            PrivateKey::Ec(e) => vec![e.scalar.clone()],
            PrivateKey::Other(o) => vec![o.private_key.clone()],
            _ => unreachable!(),
        };
        for s in secrets {
            assert!(!leaks(&shown, &s[..6]), "{shown}");
        }
        let b = pem::parse_one(text).unwrap();
        assert!(!leaks(&format!("{b:?} {b:#?}"), &b.data[10..16]));
    }
}

#[test]
fn curve_keys_show_no_key_material() {
    // A distinctive secret and public run for each of the four algorithms.
    for kind in [
        CurveKind::Ed25519,
        CurveKind::X25519,
        CurveKind::Ed448,
        CurveKind::X448,
    ] {
        let secret: Vec<u8> = (0..kind.private_len())
            .map(|i| 0x5a + (i % 7) as u8)
            .collect();
        let public: Vec<u8> = (0..kind.public_len())
            .map(|i| 0x71 + (i % 5) as u8)
            .collect();
        let k = CurvePrivate {
            kind,
            private_key: secret.clone(),
            public_key: Some(public.clone()),
        };
        let wrapped = PrivateKey::Curve(k.clone());
        let mut shown = vec![
            format!("{k:?}"),
            format!("{k:#?}"),
            format!("{wrapped:?}"),
            format!("{wrapped:#?}"),
            format!("{:?}", Some(&wrapped)),
            format!("{:?}", [&k]),
        ];
        let out = write::pkcs8(&wrapped).unwrap();
        shown.push(format!("{out:?}"));
        shown.push(format!("{out:#?}"));
        for s in &shown {
            assert!(!leaks(s, &secret[..8]), "{s}");
            assert!(!leaks(s, &secret[secret.len() - 8..]), "{s}");
            assert!(!leaks(s, &public[..8]), "{s}");
        }
        // What is shown: the kind and whether a public key is there.
        assert!(shown[0].contains(kind.name()) && shown[0].contains("has_public_key: true"));
    }
    // Loaded from files, the published vector and the oracle files.
    for text in [
        RFC8410_ED25519,
        RFC8410_ED25519_WITH_PUBLIC,
        ED25519_PK8,
        X25519_PK8,
        ED448_PK8,
        X448_PK8,
    ] {
        let PrivateKey::Curve(k) = key::parse_pem(text, Options::default()).unwrap() else {
            panic!()
        };
        let shown = format!("{k:?} {k:#?} {:?}", PrivateKey::Curve(k.clone()));
        assert!(!leaks(&shown, &k.private_key[..6]), "{shown}");
        if let Some(p) = &k.public_key {
            assert!(!leaks(&shown, &p[..6]), "{shown}");
        }
    }
    // Errors about a curve key carry no input octets: the secret run is the key, the wrapping, the public key.
    let secret = [0x5a_u8; 12];
    let alg = seq(&[&oid(oids::ID_ED25519)]);
    let bad_inputs: Vec<Vec<u8>> = vec![
        seq(&[&int(&[0]), &alg, &octets(&octets(&secret))]),
        seq(&[&int(&[0]), &alg, &octets(&secret)]),
        seq(&[
            &int(&[0]),
            &alg,
            &octets(&[octets(&[0x5a; 32]), secret.to_vec()].concat()),
        ]),
        seq(&[
            &int(&[1]),
            &alg,
            &octets(&octets(&[0x5a; 32])),
            &tlv(0x81, &[0, 0x5a, 0x5a]),
        ]),
        seq(&[
            &int(&[1]),
            &alg,
            &octets(&octets(&[0x5a; 32])),
            &tlv(0x81, &[3, 0x5a, 0x5a]),
        ]),
        seq(&[
            &int(&[0]),
            &seq(&[&oid(oids::ID_ED25519), &tlv(0x0c, &secret)]),
            &octets(&octets(&[0x5a; 32])),
        ]),
    ];
    for d in &bad_inputs {
        for enc in [Encoding::Der, Encoding::Ber] {
            let e = key::parse_pkcs8(d, enc).unwrap_err();
            let shown = format!("{e} | {e:?}");
            assert!(!leaks(&shown, &secret), "{shown}");
            assert!(!leaks(&shown, &[0x5a; 32][..8]), "{shown}");
        }
    }
    // The writer's refusals do not echo the key either.
    let short = CurvePrivate {
        kind: CurveKind::Ed25519,
        private_key: vec![0x5a; 12],
        public_key: None,
    };
    let e = write::pkcs8(&PrivateKey::Curve(short)).unwrap_err();
    assert!(!leaks(&format!("{e} | {e:?}"), &secret));
}

#[test]
fn secret_buffers_and_writer_output_show_no_octets() {
    let s = Secret::new(vec![0x5a, 0x5b, 0x5c, 0x5d]);
    let shown = format!("{s:?} {s:#?}");
    assert!(!leaks(&shown, &[0x5a, 0x5b, 0x5c, 0x5d]), "{shown}");
    assert!(shown.contains("4 octets"));
    let k = key::parse_pem(P256_PK8, Options::default()).unwrap();
    let out = write::pkcs8(&k).unwrap();
    let shown = format!("{out:?}");
    assert!(!leaks(&shown, &out.expose()[10..16]), "{shown}");
}

#[test]
fn errors_carry_no_input_octets() {
    // Malformed keys built around recognisable secret runs.
    let secret = [0x5a_u8; 12];
    let bad_inputs: Vec<Vec<u8>> = vec![
        rsa_der(
            0,
            &[
                &secret,
                &secret,
                &secret,
                &secret,
                &secret,
                &secret,
                &secret,
                &[0],
            ],
        ),
        rsa_der(1, &[&secret[..]; 8]),
        ec_der(2, &secret, Some(OID_P256), None),
        ec_der(1, &secret, None, None),
        ec_der(1, &secret, Some(OID_P256), Some(&secret)),
        pkcs8_der(7, &alg_rsa(), &secret, &[]),
        pkcs8_der(0, &seq(&[&oid(OID_RSA)]), &secret, &[]),
        secret.to_vec(),
    ];
    for d in &bad_inputs {
        for enc in [Encoding::Der, Encoding::Ber] {
            for e in [
                key::parse_pkcs8(d, enc).err(),
                key::parse_rsa_pkcs1(d, enc).err(),
                key::parse_ec_sec1(d, enc, None).err(),
            ]
            .into_iter()
            .flatten()
            {
                let shown = format!("{e} | {e:?}");
                assert!(!leaks(&shown, &secret), "{shown}");
            }
        }
    }
    // PEM errors carry no octets either.
    let text = pem::encode("PRIVATE KEY", &secret)
        .unwrap()
        .replace("\n", " \n:\n");
    let e = key::parse_pem(&text, Options::default()).unwrap_err();
    assert!(!leaks(&format!("{e} | {e:?}"), &secret));
    assert!(matches!(e, KeyError::Pem(_)));
}

#[test]
fn the_wipe_helpers_zero_what_they_are_given() {
    // The one observable property of the best-effort wipe: the buffer handed in is zero afterwards.
    let mut b = [1u8, 2, 3, 4];
    zeroize(&mut b);
    assert_eq!(b, [0; 4]);
    let mut v = vec![9u8; 40];
    v.truncate(10);
    zeroize_vec(&mut v);
    assert!(v.is_empty());
    let mut v = Vec::with_capacity(16);
    v.extend_from_slice(&[7; 5]);
    zeroize_vec(&mut v);
    assert!(v.is_empty());
}
