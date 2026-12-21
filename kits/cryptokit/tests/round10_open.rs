//! Round 10: the open items of the round-9 reviews (`docs/notes/review-round9.md`, `review-round9b.md`), each written
//! to fail on the code as it stood. `docs/notes/review-round10.md` has the table.
#![allow(
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::cast_possible_truncation
)]

/// Item 1: an attacker-chosen `keyLength` and iteration count in an untrusted PKCS #12 file meet a policy ceiling.
#[cfg(all(feature = "pbes", feature = "sha2"))]
mod untrusted_kdf_parameters {
    use cryptokit::Error;
    use cryptokit::pbes::{
        Pbkdf2Params, Prf, pbmac1_pkcs12, pbmac1_pkcs12_under_policy,
        pbmac1_pkcs12_verify_under_policy,
    };
    use cryptokit::policy::Policy;

    fn params(key_length: usize, iterations: u64) -> Pbkdf2Params<'static> {
        Pbkdf2Params {
            salt: b"saltsaltsaltsalt",
            iterations,
            key_length: Some(key_length),
            prf: Prf::HmacSha256,
        }
    }

    #[test]
    fn a_hostile_key_length_is_refused_before_it_is_allocated() {
        // usize::MAX would abort the process in `vec![0; len]` if the check came after the allocation
        let r = pbmac1_pkcs12_under_policy(
            &params(usize::MAX, 2),
            Prf::HmacSha256,
            20,
            b"pw",
            b"m",
            &Policy::FIPS,
        );
        assert!(matches!(r, Err(Error::Policy(_))), "{r:?}");
        let mut p = Policy::PERMISSIVE;
        p.kdf_max_output_len = 64;
        let r = pbmac1_pkcs12_under_policy(&params(65, 2), Prf::HmacSha256, 20, b"pw", b"m", &p);
        assert!(matches!(r, Err(Error::Policy(_))), "{r:?}");
        let ok = pbmac1_pkcs12_under_policy(&params(64, 2), Prf::HmacSha256, 20, b"pw", b"m", &p)
            .unwrap();
        assert_eq!(
            ok.as_bytes(),
            pbmac1_pkcs12(&params(64, 2), Prf::HmacSha256, 20, b"pw", b"m")
                .unwrap()
                .as_bytes()
        );
    }

    #[test]
    fn a_hostile_iteration_count_is_refused() {
        let mut p = Policy::PERMISSIVE;
        p.kdf_max_iterations = 10_000;
        let r =
            pbmac1_pkcs12_under_policy(&params(32, u64::MAX), Prf::HmacSha256, 20, b"pw", b"m", &p);
        assert!(matches!(r, Err(Error::Policy(_))), "{r:?}");
        assert!(
            pbmac1_pkcs12_under_policy(&params(32, 10_000), Prf::HmacSha256, 20, b"pw", b"m", &p)
                .is_ok()
        );
    }

    #[test]
    fn the_verify_form_applies_the_policy_then_compares() {
        let want = pbmac1_pkcs12(&params(32, 3), Prf::HmacSha256, 20, b"pw", b"m").unwrap();
        pbmac1_pkcs12_verify_under_policy(
            &params(32, 3),
            Prf::HmacSha256,
            20,
            b"pw",
            b"m",
            want.as_bytes(),
            &Policy::PERMISSIVE,
        )
        .unwrap();
        let mut bad = want.as_bytes().to_vec();
        bad[0] ^= 1;
        assert!(
            pbmac1_pkcs12_verify_under_policy(
                &params(32, 3),
                Prf::HmacSha256,
                20,
                b"pw",
                b"m",
                &bad,
                &Policy::PERMISSIVE
            )
            .is_err()
        );
        let mut p = Policy::PERMISSIVE;
        p.kdf_max_iterations = 2;
        assert!(matches!(
            pbmac1_pkcs12_verify_under_policy(
                &params(32, 3),
                Prf::HmacSha256,
                20,
                b"pw",
                b"m",
                want.as_bytes(),
                &p
            ),
            Err(Error::Policy(_))
        ));
    }

    #[test]
    fn the_hash_of_the_mac_scheme_is_checked_too() {
        let mut p = Policy::PERMISSIVE;
        p.mac_hashes = cryptokit::policy::HashSet::of(&[cryptokit::policy::HashId::Sha256]);
        let r = pbmac1_pkcs12_under_policy(&params(32, 2), Prf::HmacSha512, 20, b"pw", b"m", &p);
        assert!(matches!(r, Err(Error::Policy(_))), "{r:?}");
    }

    #[cfg(feature = "pkcs12")]
    #[test]
    fn pkcs12_mac_under_policy() {
        use cryptokit::pkcs12::{mac, mac_under_policy};
        use cryptokit::sha2::Sha256;
        let want = mac::<Sha256>(b"pw", b"saltsalt", 3, b"data").unwrap();
        let got = mac_under_policy::<Sha256>(b"pw", b"saltsalt", 3, b"data", &Policy::PERMISSIVE)
            .unwrap();
        assert_eq!(want.as_bytes(), got.as_bytes());
        let mut p = Policy::PERMISSIVE;
        p.kdf_max_iterations = 2;
        assert!(matches!(
            mac_under_policy::<Sha256>(b"pw", b"saltsalt", 3, b"data", &p),
            Err(Error::Policy(_))
        ));
        // FIPS: the salt floor applies
        assert!(matches!(
            mac_under_policy::<Sha256>(b"pw", b"salt", 100_000, b"data", &Policy::FIPS),
            Err(Error::Policy(_))
        ));
    }

    #[test]
    fn the_ceilings_reach_every_kdf_through_check_kdf() {
        use cryptokit::policy::Alg;
        let mut p = Policy::PERMISSIVE;
        p.kdf_max_iterations = 5;
        p.kdf_max_output_len = 8;
        assert!(p.check_kdf(Alg::Pbkdf2, 16, 5, 8).is_ok());
        assert!(p.check_kdf(Alg::Pbkdf2, 16, 6, 8).is_err());
        assert!(p.check_kdf(Alg::Pbkdf2, 16, 5, 9).is_err());
        assert!(p.check_kdf(Alg::Pkcs12Kdf, 16, 6, 8).is_err());
    }
}

/// Item 2: `Uint::is_probable_prime` and the caller-random variant. The strong pseudoprimes are the table of the
/// smallest strong pseudoprimes to the first k prime bases (k = 2 to 12, with 1373653, 25326001, 3215031751,
/// 2152302898747, 3474749660383, 341550071728321, 3825123056546413051 and 318665857834031151167461); their factors and
/// the number of leading prime bases each passes were **computed** (oracle: Python integer arithmetic), not taken
/// from a served text.
#[cfg(feature = "bignum")]
mod primality {
    use cryptokit::bignum::Uint;
    use cryptokit::random::{Random, RandomError};

    /// splitmix64 as a test source. Not secure; the tests need only a stream the number cannot predict.
    struct Mix(u64);
    impl Random for Mix {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
            for b in out {
                self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                *b = ((z ^ (z >> 31)) >> 56) as u8;
            }
            Ok(())
        }
    }

    struct Dead;
    impl Random for Dead {
        fn fill(&mut self, _: &mut [u8]) -> Result<(), RandomError> {
            Err(RandomError)
        }
    }

    fn big(s: &str) -> Uint {
        Uint::from_be_bytes(&hex_to_be(s)).unwrap()
    }

    fn hex_to_be(dec: &str) -> Vec<u8> {
        // decimal to big-endian octets, schoolbook
        let mut digits: Vec<u32> = dec.bytes().map(|b| u32::from(b - b'0')).collect();
        let mut out = Vec::new();
        while digits.iter().any(|&d| d != 0) {
            let mut rem = 0u32;
            for d in &mut digits {
                let cur = rem * 10 + *d;
                *d = cur / 256;
                rem = cur % 256;
            }
            out.push(rem as u8);
        }
        out.reverse();
        out
    }

    /// (n, how many of the prime bases 2, 3, 5, 7, ... it passes as strong pseudoprime)
    const SPSP: &[(&str, usize)] = &[
        ("1373653", 2),
        ("25326001", 3),
        ("3215031751", 4),
        ("2152302898747", 5),
        ("3474749660383", 6),
        ("341550071728321", 8),
        ("3825123056546413051", 11),
        ("318665857834031151167461", 12),
    ];

    /// The deterministic path takes the prime bases 2, 3, 5, ... first, in order, so `rounds` is the number of bases
    /// and each table entry is accepted by exactly the rounds up to the bases it fools and refused by the next one.
    #[test]
    fn the_deterministic_path_uses_the_prime_bases_in_order() {
        for (n, passes) in SPSP {
            let n = big(n);
            assert!(n.is_probable_prime(*passes), "{n:?} fools {passes} bases");
            assert!(n.is_probable_prime(1), "{n:?}");
            if *passes < 12 {
                assert!(
                    !n.is_probable_prime(passes + 1),
                    "{n:?} caught by base {}",
                    passes + 1
                );
            }
        }
    }

    /// The limit, pinned: a number built against the 12 prime bases passes the deterministic test at 12 rounds, which
    /// is why `validate_strong` on an adversary's number must use the random-base form. Past 12 the bases come from
    /// the number-seeded stream and this one is refused.
    #[test]
    fn the_known_limit_of_the_deterministic_path() {
        let n = big("318665857834031151167461");
        assert!(n.is_probable_prime(12));
        assert!(!n.is_probable_prime(40));
    }

    /// Random bases (FIPS 186-5 B.3.1) refuse every entry of the table, at the rounds a verifier would use.
    #[test]
    fn random_bases_refuse_the_strong_pseudoprimes() {
        for (n, _) in SPSP {
            let n = big(n);
            for seed in 0..4u64 {
                assert_eq!(
                    n.is_probable_prime_random(8, &mut Mix(seed)),
                    Ok(false),
                    "{n:?} seed {seed}"
                );
            }
        }
    }

    #[test]
    fn random_bases_accept_primes_and_refuse_small_composites() {
        let p127 = Uint::one().shl(127).unwrap().sub(&Uint::one()).unwrap();
        for p in [
            Uint::from_u64(2),
            Uint::from_u64(3),
            Uint::from_u64(101),
            Uint::from_u64(65537),
            Uint::from_u64(0xffff_ffff_ffff_ffc5),
            p127,
        ] {
            assert_eq!(
                p.is_probable_prime_random(8, &mut Mix(1)),
                Ok(true),
                "{p:?}"
            );
        }
        for c in [
            0u64,
            1,
            4,
            9,
            91,
            561,
            1105,
            41041,
            825_265,
            0xffff_ffff_ffff_ffc7,
        ] {
            assert_eq!(
                Uint::from_u64(c).is_probable_prime_random(8, &mut Mix(1)),
                Ok(false),
                "{c}"
            );
        }
    }

    /// The random bases are really drawn from the source: a dead source is an error (not a silent fall back to the
    /// deterministic path) when a base is needed, and the draws are consumed per round.
    #[test]
    fn a_failed_random_source_is_reported() {
        let n = Uint::from_u64(0xffff_ffff_ffff_ffc5);
        assert_eq!(n.is_probable_prime_random(4, &mut Dead), Err(RandomError));
        // a composite with a small factor is settled before any base is drawn
        assert_eq!(
            Uint::from_u64(91).is_probable_prime_random(4, &mut Dead),
            Ok(false)
        );
    }

    /// Bases are in `[2, n - 2]`: a source that always returns zero octets (b = 0, refused by B.3.1 step 4.2) must not
    /// be accepted as a base, so the call gives up with an error instead of passing a composite or looping.
    #[test]
    fn a_source_that_never_gives_a_usable_base_is_an_error() {
        struct Zeros;
        impl Random for Zeros {
            fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
                out.fill(0);
                Ok(())
            }
        }
        let n = Uint::from_u64(0xffff_ffff_ffff_ffc5);
        assert_eq!(n.is_probable_prime_random(4, &mut Zeros), Err(RandomError));
    }

    /// FIPS 186-5 B.3.1 step 4.2: a draw of 0, 1, `n - 1` or more is redrawn, not used. The bases 1 and `n - 1` pass for
    /// every odd `n`, so a source that offers them first must not make a composite pass a one-round test.
    #[test]
    fn bases_one_and_n_minus_one_are_redrawn() {
        struct Scripted {
            queue: Vec<Vec<u8>>,
            then: Mix,
        }
        impl Random for Scripted {
            fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
                if self.queue.is_empty() {
                    return self.then.fill(out);
                }
                let next = self.queue.remove(0);
                out.copy_from_slice(&next);
                Ok(())
            }
        }
        let n = 3_215_031_751u64; // strong pseudoprime to the bases 2, 3, 5 and 7
        let w = n.to_be_bytes()[4..].to_vec(); // 32 bits: four octets per draw
        let nm1 = (n - 1).to_be_bytes()[4..].to_vec();
        let queue = vec![nm1.clone(), vec![0, 0, 0, 1], vec![0, 0, 0, 0], w, nm1];
        let mut rng = Scripted {
            queue,
            then: Mix(3),
        };
        assert_eq!(
            Uint::from_u64(n).is_probable_prime_random(1, &mut rng),
            Ok(false)
        );
        assert!(rng.queue.is_empty(), "every scripted draw was consumed");
    }

    /// 1373653 = 829 * 1657 is a strong pseudoprime to bases 2 and 3: the deterministic `validate_strong` at two
    /// rounds accepts it as a DH modulus, the random-base form refuses it.
    #[cfg(feature = "ffdh")]
    #[test]
    fn dh_validate_strong_random() {
        use cryptokit::Error;
        use cryptokit::dh::Group;
        let p = 1_373_653u32.to_be_bytes();
        let g = Group::new(&p, &[2], None).unwrap();
        assert!(g.validate_strong(2).is_ok());
        assert!(matches!(
            g.validate_strong_random(8, &mut Mix(5)),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            g.validate_strong_random(8, &mut Dead),
            Err(Error::Invalid("random source failed"))
        ));
        // a real group passes
        let ok = Group::new(&[23], &[4], Some(&[11])).unwrap();
        ok.validate_strong_random(8, &mut Mix(5)).unwrap();
    }

    #[cfg(feature = "dsa")]
    #[test]
    fn dsa_validate_strong_random() {
        use cryptokit::Error;
        use cryptokit::dsa::Parameters;
        let p = 1_373_653u32.to_be_bytes();
        let d = Parameters::new(&p, &[3], &91_064u32.to_be_bytes()).unwrap();
        assert!(d.validate_strong(2).is_ok());
        assert!(matches!(
            d.validate_strong_random(8, &mut Mix(5)),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            d.validate_strong_random(8, &mut Dead),
            Err(Error::Invalid("random source failed"))
        ));
    }
}

/// Item 5: the upper-casing of `NTOWFv2` is a named, replaceable step.
///
/// What the served text says: MS-NLMP section 6 defines `UpperCase(string)` as "the uppercase representation of
/// string" and gives no table; MS-UCODEREF is not served; MS-FSCC section 5.3 only names the `$UpCase` table of a volume;
/// MS-CFB section 2.6.4 describes a per-UTF-16-code-unit simple case conversion with surrogates never uppercased, but for
/// compound-file names, not for NTLM. So no Windows table is available here, and the crate does not invent one.
#[cfg(feature = "ntlm")]
mod ntlm_uppercase {
    use cryptokit::ntlm::{ntowf_v2, ntowf_v2_with_uppercased_user, uppercase_user_unicode};

    fn utf16(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn the_default_mapping_is_the_named_unicode_one() {
        assert_eq!(uppercase_user_unicode("User"), "USER");
        // the full Unicode mapping expands the sharp s: this is the documented, unverified-against-Windows behaviour
        assert_eq!(uppercase_user_unicode("stra\u{df}e"), "STRASSE");
        for user in ["User", "stra\u{df}e", "\u{3b1}\u{3b2}", "\u{10428}x"] {
            assert_eq!(
                ntowf_v2("pw", user, "Dom").as_bytes(),
                ntowf_v2_with_uppercased_user("pw", &utf16(&uppercase_user_unicode(user)), "Dom")
                    .as_bytes(),
                "{user}"
            );
        }
    }

    /// A caller that has the mapping of its own server (a per-code-unit table) supplies the code units, and the key is
    /// computed over exactly those: the sharp s left alone gives a different key from the expanded one.
    #[test]
    fn the_caller_can_supply_the_uppercased_user() {
        let expanded = ntowf_v2("pw", "stra\u{df}e", "Dom");
        let unchanged = ntowf_v2_with_uppercased_user("pw", &utf16("STRA\u{df}E"), "Dom");
        assert_ne!(expanded.as_bytes(), unchanged.as_bytes());
        // ASCII names agree: the MS-NLMP 4.2 vector user "User" is "USER" either way
        assert_eq!(
            ntowf_v2("Password", "User", "Domain").as_bytes(),
            ntowf_v2_with_uppercased_user("Password", &utf16("USER"), "Domain").as_bytes()
        );
    }
}

/// Item 6: GCM uses only the forward cipher (SP 800-38D: the keystream and the hash subkey are `E(K, ...)`), so the
/// mode gate of `GcmWith::open_detached` is the gate of the **encrypt** direction. With `Aes` in the FIPS mode the gate
/// of the decrypt direction is the self-test of AES decryption, which an opening never uses.
#[cfg(feature = "gcm")]
mod gcm_gate {
    use cryptokit::Error;
    use cryptokit::blockcipher::BlockCipher;
    use cryptokit::gcm::GcmWith;
    use std::sync::Mutex;

    /// A toy permutation that records every direction it is asked to be gated for and refuses to decrypt a block.
    struct Spy<'a>(&'a Mutex<Vec<bool>>);

    impl BlockCipher for Spy<'_> {
        const BLOCK_LEN: usize = 16;
        type Block = [u8; 16];
        fn encrypt_blocks(&self, blocks: &mut [[u8; 16]]) {
            for b in blocks {
                for (i, x) in b.iter_mut().enumerate() {
                    *x = x.rotate_left(3) ^ (i as u8).wrapping_mul(29) ^ 0x5a;
                }
            }
        }
        fn decrypt_blocks(&self, _: &mut [[u8; 16]]) {
            panic!("GCM never decrypts a block");
        }
        fn mode_gate(&self, decrypt: bool) -> Result<(), Error> {
            self.0.lock().unwrap().push(decrypt);
            Ok(())
        }
    }

    #[test]
    fn opening_asks_for_the_forward_direction_only() {
        let seen = Mutex::new(Vec::new());
        let gcm = GcmWith::new(Spy(&seen)).unwrap();
        let mut data = *b"sixteen octets!!plus a few more";
        let plain = data;
        let mut tag = [0u8; 16];
        gcm.seal_detached(&[1; 12], b"aad", &mut data, &mut tag)
            .unwrap();
        gcm.open_detached(&[1; 12], b"aad", &mut data, &tag)
            .unwrap();
        assert_eq!(data, plain);
        assert!(
            seen.lock().unwrap().iter().all(|&decrypt| !decrypt),
            "the gate was asked about decryption: {:?}",
            seen.lock().unwrap()
        );
        // a tag that does not verify is refused after the gate as well
        let mut bad = tag;
        bad[0] ^= 1;
        assert!(
            gcm.open_detached(&[1; 12], b"aad", &mut data, &bad)
                .is_err()
        );
    }
}

/// Item 1, the memory-hard functions: the iteration ceiling reaches them (`N * p` for scrypt, `t` for Argon2), before any
/// working memory is allocated. The memory ceilings already existed (`tests/scrypt.rs`, `tests/argon2.rs`).
#[cfg(all(feature = "scrypt", feature = "argon2", feature = "sha2"))]
mod memory_hard_iteration_ceiling {
    use cryptokit::Error;
    use cryptokit::policy::Policy;

    #[test]
    fn scrypt_n_times_p() {
        use cryptokit::scrypt::{Params, scrypt_under_policy};
        let p = Params::new(1 << 4, 8, 2).unwrap(); // N * p = 32
        let mut out = [0u8; 16];
        let mut pol = Policy::PERMISSIVE;
        pol.kdf_max_iterations = 31;
        assert!(matches!(
            scrypt_under_policy(b"pw", b"saltsaltsaltsalt", &p, &mut out, &pol),
            Err(Error::Policy(_))
        ));
        pol.kdf_max_iterations = 32;
        scrypt_under_policy(b"pw", b"saltsaltsaltsalt", &p, &mut out, &pol).unwrap();
    }

    #[test]
    fn argon2_t() {
        use cryptokit::argon2::{Inputs, Params, Variant, argon2_under_policy};
        let params = Params::new(64, 3, 1).unwrap();
        let inputs = Inputs::new(b"pw", b"saltsaltsaltsalt");
        let mut out = [0u8; 32];
        let mut pol = Policy::PERMISSIVE;
        pol.kdf_max_iterations = 2;
        assert!(matches!(
            argon2_under_policy(Variant::Argon2id, &inputs, &params, &mut out, &pol),
            Err(Error::Policy(_))
        ));
        pol.kdf_max_iterations = 3;
        argon2_under_policy(Variant::Argon2id, &inputs, &params, &mut out, &pol).unwrap();
    }
}
