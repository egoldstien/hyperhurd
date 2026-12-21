//! The `pq.*` rows of `ROADMAP.md`: one test for each obligation, on vectors this crate did not make. The full suites are
//! `tests/{mlkem,mldsa,lms,lms_sign,xmss,xmss_sign}.rs`.

#[path = "common/json.rs"]
mod json;

/// The lines `name<TAB>hex` of a checked-in vector file.
#[cfg(feature = "lms")]
fn named_vectors(text: &str) -> std::collections::HashMap<&str, Vec<u8>> {
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let (name, hex) = l.split_once('\t').expect("name<TAB>hex");
            (name, json::unhex(hex.trim()))
        })
        .collect()
}

/// FIPS 203 at each parameter set, on NIST ACVP: key generation from `(d, z)`, encapsulation with `m`, decapsulation of
/// a modified ciphertext (implicit rejection) and the refusal of an encapsulation key that is not reduced.
#[cfg(feature = "mlkem")]
#[test]
fn mlkem() {
    use cryptokit::mlkem::{
        DecapsulationKey, EncapsulationKey, MlKemError, ParameterSet, decapsulate,
        encapsulate_with_message, generate_from_seed,
    };
    use json::{Json, parse_file};

    fn first<'a>(
        file: &'a Json,
        set: ParameterSet,
        function: Option<&str>,
        wanted: impl Fn(&Json) -> bool,
    ) -> &'a Json {
        file.field("testGroups")
            .arr()
            .iter()
            .filter(|g| g.field("parameterSet").str() == set.name())
            .filter(|g| function.is_none() || g.get("function").map(Json::str) == function)
            .flat_map(|g| g.field("tests").arr())
            .find(|&t| wanted(t))
            .unwrap_or_else(|| panic!("{}: no {function:?} case", set.name()))
    }

    let keygen = parse_file("tests/data/acvp/ML-KEM-keyGen-FIPS203.json");
    let other = parse_file("tests/data/acvp/ML-KEM-encapDecap-FIPS203.json");
    for set in [
        ParameterSet::MlKem512,
        ParameterSet::MlKem768,
        ParameterSet::MlKem1024,
    ] {
        let name = set.name();
        let t = first(&keygen, set, None, |_| true);
        let (ek, dk) = generate_from_seed(
            set,
            &t.hex("d").try_into().unwrap(),
            &t.hex("z").try_into().unwrap(),
        );
        assert_eq!(ek.as_bytes(), t.hex("ek"), "{name}: ek");
        assert_eq!(dk.as_bytes(), t.hex("dk"), "{name}: dk");

        let t = first(&other, set, Some("encapsulation"), |_| true);
        let ek = EncapsulationKey::from_bytes(set, &t.hex("ek")).unwrap();
        let (c, k) = encapsulate_with_message(&ek, &t.hex("m").try_into().unwrap());
        assert_eq!(c, t.hex("c"), "{name}: c");
        assert_eq!(k.as_bytes()[..], t.hex("k"), "{name}: K");
        let dk = DecapsulationKey::from_bytes(set, &t.hex("dk")).unwrap();
        assert_eq!(
            decapsulate(&dk, &c).unwrap().as_bytes(),
            k.as_bytes(),
            "{name}"
        );

        let t = first(&other, set, Some("decapsulation"), |t| {
            t.field("reason").str() == "modified ciphertext"
        });
        let dk = DecapsulationKey::from_bytes(set, &t.hex("dk")).unwrap();
        let k = decapsulate(&dk, &t.hex("c")).unwrap();
        assert_eq!(k.as_bytes()[..], t.hex("k"), "{name}: implicit rejection");

        let t = first(&other, set, Some("encapsulationKeyCheck"), |t| {
            !t.field("testPassed").bool()
        });
        assert_eq!(
            EncapsulationKey::from_bytes(set, &t.hex("ek")).err(),
            Some(MlKemError::EncapsulationKeyModulus),
            "{name}"
        );
    }
}

/// FIPS 204 at each parameter set, on Project Wycheproof: the key of a seed, its signature of a message with its
/// randomness, and verification that accepts every valid case and refuses every invalid one.
#[cfg(feature = "mldsa")]
#[test]
fn mldsa() {
    use cryptokit::mldsa::{MlDsaKey, ParameterSet, verify};
    use json::parse_file;

    for (set, ks) in [
        (ParameterSet::MlDsa44, "44"),
        (ParameterSet::MlDsa65, "65"),
        (ParameterSet::MlDsa87, "87"),
    ] {
        let signing = parse_file(&format!(
            "tests/data/wycheproof/mldsa_{ks}_sign_seed_test.json"
        ));
        let (group, t) = signing
            .field("testGroups")
            .arr()
            .iter()
            .flat_map(|g| g.field("tests").arr().iter().map(move |t| (g, t)))
            .find(|(_, t)| t.field("result").str() == "valid" && t.get("msg").is_some())
            .expect("a valid case with a message");
        let key = MlDsaKey::from_seed(set, &group.hex("privateSeed").try_into().unwrap());
        assert_eq!(
            key.public_key().as_bytes(),
            group.hex("publicKey"),
            "{set:?}"
        );
        let rnd = t
            .hex_opt("rnd")
            .map_or([0; 32], |r| r.try_into().expect("32 octets"));
        let signature = key
            .sign_with_rnd(&t.hex("msg"), &t.hex_opt("ctx").unwrap_or_default(), &rnd)
            .unwrap();
        assert_eq!(signature, t.hex("sig"), "{set:?}");

        let verifying = parse_file(&format!(
            "tests/data/wycheproof/mldsa_{ks}_verify_test.json"
        ));
        let (mut valid, mut invalid) = (0, 0);
        for g in verifying.field("testGroups").arr() {
            for t in g.field("tests").arr() {
                let want = t.field("result").str() == "valid";
                let got = verify(
                    &g.hex("publicKey"),
                    &t.hex("msg"),
                    &t.hex_opt("ctx").unwrap_or_default(),
                    &t.hex("sig"),
                );
                assert_eq!(got.is_ok(), want, "{set:?} tcId {}", t.field("tcId").int());
                if want {
                    valid += 1;
                } else {
                    invalid += 1;
                }
            }
        }
        assert!(valid > 0 && invalid > 0, "{set:?}: {valid} {invalid}");
    }
}

/// RFC 8554 and RFC 9858 verification of HSS, LMS and LM-OTS, and signing only through a state store: the index is
/// reserved before the signer draws its randomizer, a store that fails yields no signature, and a restarted signer does
/// not use an index again.
#[cfg(feature = "lms")]
#[test]
fn lms() {
    use cryptokit::lms::{self, HssPrivateKey, LevelParams, SignError, StateStore, StoreError};
    use cryptokit::random::{Random, RandomError};
    use std::cell::Cell;

    struct Store<'a> {
        next: &'a Cell<u64>,
        broken: bool,
    }
    impl StateStore for Store<'_> {
        fn reserve(&mut self, count: u64) -> Result<u64, StoreError> {
            if self.broken {
                return Err(StoreError::Failed("disk"));
            }
            let first = self.next.get();
            self.next.set(first + count);
            Ok(first)
        }
    }
    /// Records what the durable counter said at each draw.
    struct Witness<'a> {
        counter: &'a Cell<u64>,
        seen: Vec<u64>,
    }
    impl Random for Witness<'_> {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
            self.seen.push(self.counter.get());
            out.fill(0x33);
            Ok(())
        }
    }

    // verification: RFC 8554 Appendix F (HSS, two levels) and RFC 9858 Appendix A (LMS behind a level count of one)
    let v = named_vectors(include_str!("data/lms/rfc_vectors.txt"));
    let (key, message, signature) = (
        &v["rfc8554_tc1_pub"],
        &v["rfc8554_tc1_msg"],
        &v["rfc8554_tc1_sig"],
    );
    lms::verify(key, message, signature).unwrap();
    assert!(lms::verify(key, &message[1..], signature).is_err());
    let (key, message, signature) = (
        &v["rfc9858_a1_pub"],
        &v["rfc9858_a1_msg"],
        &v["rfc9858_a1_sig"],
    );
    lms::verify(key, message, signature).unwrap();
    lms::verify_lms(&key[4..], message, &signature[4..]).unwrap();
    // LM-OTS: the one-time signature inside the A.1 signature (leaf 5, LMOTS_SHA256_N24_W8, typecode 8)
    let ots_len = lms::lmots_params(8).unwrap().signature_len();
    let ots = &signature[8..8 + ots_len];
    let id = key[12..28].try_into().unwrap();
    let candidate = lms::lmots_public_key_candidate(8, &id, 5, message, ots).unwrap();
    let mut one_time_key = 8u32.to_be_bytes().to_vec();
    one_time_key.extend_from_slice(&id);
    one_time_key.extend_from_slice(&5u32.to_be_bytes());
    one_time_key.extend_from_slice(&candidate);
    lms::verify_lmots(&one_time_key, message, ots).unwrap();
    assert!(lms::verify_lmots(&one_time_key, &message[1..], ots).is_err());

    // signing
    let levels = [LevelParams {
        lms_type: 0x0A,
        lmots_type: 0x06,
    }];
    let counter = Cell::new(3);
    let make = |broken| {
        let store = Store {
            next: &counter,
            broken,
        };
        HssPrivateKey::generate(&levels, &[0x17; 24], store, 1).unwrap()
    };
    let mut rng = Witness {
        counter: &counter,
        seen: Vec::new(),
    };
    let mut signer = make(false);
    let public = signer.public_key().to_bytes();
    let first = signer.sign(b"one", &mut rng).unwrap();
    lms::verify(&public, b"one", &first).unwrap();
    assert_eq!(first[4..8], 3u32.to_be_bytes(), "the reserved leaf");
    assert_eq!(rng.seen, [4], "advanced before the signing work");
    drop(signer);
    let second = make(false).sign(b"two", &mut rng).unwrap();
    assert_eq!(second[4..8], 4u32.to_be_bytes(), "no index twice");
    let refused = make(true).sign(b"three", &mut rng);
    assert!(matches!(refused, Err(SignError::Store("disk"))));
    assert_eq!(rng.seen.len(), 2, "no signing work without a reservation");
    assert_eq!(counter.get(), 5);
}

/// RFC 8391 XMSS and XMSS^MT verification on the RFC 9802 signatures, and signing only through a state store: the
/// signature uses the reserved index, a restarted signer does not use it again and a store that fails yields none.
#[cfg(feature = "xmss")]
#[test]
fn xmss() {
    use cryptokit::lms::{SignError, StateStore, StoreError};
    use cryptokit::xmss::{self, PrivateKey};
    use std::cell::Cell;

    struct Store<'a> {
        next: &'a Cell<u64>,
        broken: &'a Cell<bool>,
    }
    impl StateStore for Store<'_> {
        fn reserve(&mut self, count: u64) -> Result<u64, StoreError> {
            if self.broken.get() {
                return Err(StoreError::Failed("disk"));
            }
            let first = self.next.get();
            self.next.set(first + count);
            Ok(first)
        }
    }

    let v = named_vectors(include_str!("data/xmss/rfc9802_certs.txt"));
    let mut tbs = v["xmss_tbs"].clone();
    xmss::verify(&v["xmss_pub"], &tbs, &v["xmss_sig"]).unwrap();
    tbs[0] ^= 1;
    assert!(xmss::verify(&v["xmss_pub"], &tbs, &v["xmss_sig"]).is_err());
    let mut tbs = v["xmssmt_tbs"].clone();
    xmss::verify_mt(&v["xmssmt_pub"], &tbs, &v["xmssmt_sig"]).unwrap();
    tbs[0] ^= 1;
    assert!(xmss::verify_mt(&v["xmssmt_pub"], &tbs, &v["xmssmt_sig"]).is_err());

    // XMSS-SHA2_10_256 and XMSSMT-SHA2_20/2_256 (identifier 1 of each registry). Key generation is slow in a debug
    // build, so the restart and the failing store are shown once, on XMSS.
    let index = |sig: &[u8]| sig.iter().fold(0u64, |a, &b| a << 8 | u64::from(b));
    let (counter, broken) = (Cell::new(5), Cell::new(false));
    let make = |multi_tree| {
        let store = Store {
            next: &counter,
            broken: &broken,
        };
        PrivateKey::generate(multi_tree, 1, &[1; 32], &[2; 32], &[3; 32], store, 1).unwrap()
    };
    let mut signer = make(false);
    let public = signer.public_key();
    let first = signer.sign(b"one").unwrap();
    xmss::verify(&public, b"one", &first).unwrap();
    assert_eq!(
        (index(&first[..4]), counter.get()),
        (5, 6),
        "the reserved leaf"
    );
    drop(signer);
    let mut signer = make(false);
    let second = signer.sign(b"two").unwrap();
    assert_eq!(index(&second[..4]), 6, "no index twice");
    broken.set(true);
    assert_eq!(signer.sign(b"three"), Err(SignError::Store("disk")));
    assert_eq!(counter.get(), 7);
    broken.set(false);
    let mut signer = make(true);
    let public = signer.public_key();
    let first = signer.sign(b"one").unwrap();
    xmss::verify_mt(&public, b"one", &first).unwrap();
    assert_eq!(
        (index(&first[..3]), counter.get()),
        (7, 8),
        "the reserved leaf"
    );
    broken.set(true);
    assert_eq!(signer.sign(b"two"), Err(SignError::Store("disk")));
}
