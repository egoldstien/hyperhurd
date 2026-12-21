//! SP 800-56C Rev. 2 one-step and two-step KDFs and the Concat KDF. SP 800-56C prints no test vectors, so the evidence is:
//! RFC 7518 appendix C (the Concat KDF of SP 800-56A with SHA-256, a published example), an oracle table from the
//! `cryptography` package 46.0.7 (`ConcatKDFHash` and `ConcatKDFHMAC`, OpenSSL-independent Python code; **oracle data
//! only**, no constant here comes from it), and structural identities: the one-step KMAC form against a direct KMAC call,
//! the two-step form against HMAC followed by SP 800-108.
#![allow(clippy::too_many_lines)]
#![cfg(feature = "sp80056c")]

use cryptokit::Error;
use cryptokit::cshake::{Kmac128, Kmac256};
use cryptokit::kbkdf::{self, Layout};
use cryptokit::policy::Policy;
use cryptokit::sp80056c::{
    AesCmacPrf, Expansion, KmacVariant, concat_kdf, extract_hmac, jwa_concat_fixed_info,
    one_step_hash, one_step_hash_under_policy, one_step_hmac, one_step_hmac_under_policy,
    one_step_kmac, two_step_aes_cmac, two_step_hmac,
};

fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

const Z: [u8; 32] = [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
    27, 28, 29, 30, 31, 32,
];
const INFO: &[u8] = b"fixed info \x00\x01\x02 context";

/// RFC 7518 appendix C: ECDH-ES with A128GCM, `apu = "Alice"`, `apv = "Bob"`: the `OtherInfo` of paragraph 16 and the
/// derived key of paragraph 18 from `Z` of paragraph 9.
#[cfg(feature = "sha2")]
#[test]
fn rfc7518_appendix_c() {
    use cryptokit::sha2::Sha256;
    let z: Vec<u8> = vec![
        158, 86, 217, 29, 129, 113, 53, 211, 114, 131, 66, 131, 191, 132, 38, 156, 251, 49, 110,
        163, 218, 128, 106, 72, 246, 218, 167, 121, 140, 254, 144, 196,
    ];
    let info = jwa_concat_fixed_info(b"A128GCM", b"Alice", b"Bob", 16).unwrap();
    assert_eq!(
        info,
        vec![
            0, 0, 0, 7, 65, 49, 50, 56, 71, 67, 77, 0, 0, 0, 5, 65, 108, 105, 99, 101, 0, 0, 0, 3,
            66, 111, 98, 0, 0, 0, 128
        ]
    );
    let mut out = [0u8; 16];
    concat_kdf::<Sha256>(&z, &info, &mut out).unwrap();
    assert_eq!(
        out.to_vec(),
        vec![
            86, 170, 141, 234, 248, 35, 109, 32, 92, 34, 40, 205, 113, 167, 16, 26
        ]
    );
}

/// Oracle table (`ConcatKDFHash`): the one-step KDF with `H = hash`, over several lengths: below, at and above one block,
/// several blocks, and one octet.
#[cfg(feature = "sha2")]
#[test]
fn one_step_hash_oracle() {
    use cryptokit::sha2::{Sha256, Sha384, Sha512};
    let run = |f: &dyn Fn(&mut [u8]), len: usize| {
        let mut out = vec![0u8; len];
        f(&mut out);
        out
    };
    let sha256 = |n| run(&|o| one_step_hash::<Sha256>(&Z, INFO, o).unwrap(), n);
    assert_eq!(sha256(16), h("9a993f2072dd77237517ca49782f8ddf"));
    assert_eq!(
        sha256(33),
        h("9a993f2072dd77237517ca49782f8ddfb36f4cffd9539e7b931ae91319cb97d3f3")
    );
    assert_eq!(
        sha256(100),
        h(
            "9a993f2072dd77237517ca49782f8ddfb36f4cffd9539e7b931ae91319cb97d3f3ebf683fc6879fd5557b7a297eb004c3ab9ba3c47281792a8ea0c4cb5f2d2205137f2ad9ea7a28a8817ffcd5dfe69500b3bd8f0c03603fc8b5de9749cd094cb11340662"
        )
    );
    assert_eq!(
        run(&|o| one_step_hash::<Sha512>(&Z, INFO, o).unwrap(), 200),
        h(
            "7f3a5c0caa21e3de63ec7d8fd12fe4971bc707a454dbac9282c61aa9cf6b02d2fe579ba65f0db960fc0f278a2439d93e3db368695ff27bd40e46e2444a336bb2e1c14583fbf5ccd585cbf083a9f2b40a3a4beaa58fec945987c8162467045f37735c9d7c444e9060fda8e4651bdcc0be0422329d6c673d480cf91b95c336e13aec46ea62b1e03e933f0d38a7bb65116f28116d2b3586431824225f9304617bd664a38261a16c37be5d482b42a9febb01ca780a3651f9385e98f8b96dc2d39279794600ccd171d73c"
        )
    );
    assert_eq!(
        run(&|o| one_step_hash::<Sha384>(&Z, INFO, o).unwrap(), 1),
        h("fc")
    );
}

/// Oracle table (`ConcatKDFHMAC`): option 2 with a salt shorter than, equal to a multiple of, and longer than the block,
/// and with no salt (the default salt, one block of zeros).
#[cfg(feature = "sha2")]
#[test]
fn one_step_hmac_oracle() {
    use cryptokit::sha2::{Sha256, Sha384, Sha512};
    let mut out = [0u8; 48];
    one_step_hmac::<Sha256>(&Z, b"salt", INFO, &mut out).unwrap();
    assert_eq!(
        out.to_vec(),
        h(
            "7fdc6a1664d9defd090820ecd17ef08bc1de7ff3be438aefe535aed4898eb39156b582d52ea23a2fb2c88e4fb133eba7"
        )
    );
    one_step_hmac::<Sha256>(&Z, b"", INFO, &mut out).unwrap();
    assert_eq!(
        out.to_vec(),
        h(
            "83502b997607ddb047f1c29c9610108a36323bdf95a0f866ebff8de31c8efa18eb1c0d823ca5c2e3f210a5368d05c663"
        )
    );
    // an explicit all-zero block is the default salt
    let mut explicit = [0u8; 48];
    one_step_hmac::<Sha256>(&Z, &[0u8; 64], INFO, &mut explicit).unwrap();
    assert_eq!(explicit, out);
    let mut out = [0u8; 100];
    one_step_hmac::<Sha384>(&Z, &[b's'; 200], INFO, &mut out).unwrap();
    assert_eq!(
        out.to_vec(),
        h(
            "f74befad1dfe4a19fdbd7fc23547ffab9433d64bb6b4da3ff6877a5b9f15b9b8ce6c93478e5d6cd5a0e7ff70710bb35381103383dede1af231a1682763bd97febf1f48d0a2b55bd7cd8331b910dcb1c9f0f85964b9973644a722ae2555bca1f514cf4b9c"
        )
    );
    let mut out = [0u8; 130];
    one_step_hmac::<Sha512>(&Z, &[b'k'; 64], INFO, &mut out).unwrap();
    assert_eq!(
        out.to_vec(),
        h(
            "e14e07014120a5dc5809f9c326f3e15436bf254d2cfc67253556566effbf01525f8fde6bec494e281b9aca6b15c7913ca907ad31b794ffe6366de7c500d1b77ece7761d7bef5ced4122f5c5fefc84df5d84b53bd9847d87f88e4cee72d2d9161f9c9ffe49e8d95daffa00d419018b08817cb9f83f13a700d44edb223dd644718c02f"
        )
    );
}

#[cfg(feature = "sha1")]
#[test]
fn one_step_sha1_oracle() {
    use cryptokit::sha1::Sha1;
    let mut out = [0u8; 30];
    one_step_hash::<Sha1>(&Z, INFO, &mut out).unwrap();
    assert_eq!(
        out.to_vec(),
        h("d6b92abdc29aacbe971a0d0d74ddd2ff5734211523ab54be78e2b38a34a4")
    );
    let mut out = [0u8; 25];
    one_step_hmac::<Sha1>(&Z, b"", INFO, &mut out).unwrap();
    assert_eq!(
        out.to_vec(),
        h("e1d5f0dd29fadfebbe263bfffd7a36d39960c015aeb71dd4fc")
    );
}

/// Option 3 against a direct KMAC call: `KMAC# (salt, counter || Z || FixedInfo, 8 block_len, "KDF")`, the default salt of
/// 164 and 132 zero octets, `H_outputBits = L` and a block shorter than `L`.
#[test]
fn one_step_kmac_is_kmac_of_the_blocks() {
    let mut direct = [0u8; 40];
    for (variant, default_salt) in [
        (KmacVariant::Kmac128, 164usize),
        (KmacVariant::Kmac256, 132),
    ] {
        for salt in [&b"a salt"[..], &b""[..]] {
            let key: Vec<u8> = if salt.is_empty() {
                vec![0u8; default_salt]
            } else {
                salt.to_vec()
            };
            let kmac = |counter: u32, out: &mut [u8]| {
                let input: Vec<u8> = [&counter.to_be_bytes()[..], &Z, INFO].concat();
                match variant {
                    KmacVariant::Kmac128 => {
                        let mut k = Kmac128::new(&key, b"KDF");
                        k.update(&input);
                        k.finalize_into(out);
                    }
                    KmacVariant::Kmac256 => {
                        let mut k = Kmac256::new(&key, b"KDF");
                        k.update(&input);
                        k.finalize_into(out);
                    }
                }
            };
            // one block of L bits
            kmac(1, &mut direct);
            let mut out = [0u8; 40];
            one_step_kmac(variant, &Z, salt, INFO, 40, &mut out).unwrap();
            assert_eq!(out, direct, "{variant:?} one block");
            // blocks of 16 octets: three of them, the last cut at 8
            let mut want = [0u8; 40];
            for (i, chunk) in (1u32..).zip(want.chunks_mut(16)) {
                let mut block = [0u8; 16];
                kmac(i, &mut block);
                chunk.copy_from_slice(&block[..chunk.len()]);
            }
            one_step_kmac(variant, &Z, salt, INFO, 16, &mut out).unwrap();
            assert_eq!(out, want, "{variant:?} blocks of 16");
        }
    }
    assert!(matches!(
        one_step_kmac(KmacVariant::Kmac128, &Z, b"", INFO, 0, &mut [0u8; 4]),
        Err(Error::Invalid(_))
    ));
}

/// Section 4.1 steps 1 and 2: `L` is positive; the counter is 4 octets and starts at 1 (an output of a block and a bit
/// more uses 1 then 2).
#[cfg(feature = "sha2")]
#[test]
fn counter_starts_at_one_and_l_is_positive() {
    use cryptokit::hash::Hash;
    use cryptokit::sha2::Sha256;
    assert!(matches!(
        one_step_hash::<Sha256>(&Z, INFO, &mut []),
        Err(Error::Invalid(_))
    ));
    let mut out = [0u8; 40];
    one_step_hash::<Sha256>(&Z, INFO, &mut out).unwrap();
    let block = |c: u32| Sha256::digest(&[&c.to_be_bytes()[..], &Z, INFO].concat());
    assert_eq!(out[..32], *block(1).as_bytes());
    assert_eq!(out[32..], block(2).as_bytes()[..8]);
}

/// Section 5.1 with HMAC: `KDK = HMAC (salt, Z)`, then SP 800-108 over `HMAC` keyed by the KDK, in all three modes.
#[cfg(feature = "sha2")]
#[test]
fn two_step_hmac_is_extract_then_expand() {
    use cryptokit::prf::HmacPrf;
    use cryptokit::sha2::Sha256;
    let layout = Layout::SP800_108;
    let kdk = extract_hmac::<Sha256>(b"the salt", &Z).unwrap();
    assert_eq!(
        kdk.as_bytes(),
        cryptokit::hmac::Hmac::<Sha256>::mac(b"the salt", &Z).as_bytes()
    );
    let prf = HmacPrf::<Sha256>::new(kdk.as_bytes());
    for (expansion, name) in [
        (Expansion::Counter, "counter"),
        (Expansion::Feedback { iv: b"iv value" }, "feedback"),
        (Expansion::DoublePipeline, "double-pipeline"),
    ] {
        let mut got = [0u8; 70];
        two_step_hmac::<Sha256>(
            &Z,
            b"the salt",
            &expansion,
            &layout,
            b"label",
            b"ctx",
            &mut got,
        )
        .unwrap();
        let mut want = [0u8; 70];
        match expansion {
            Expansion::Counter => kbkdf::counter_mode(&prf, &layout, b"label", b"ctx", &mut want),
            Expansion::Feedback { iv } => {
                kbkdf::feedback_mode(&prf, &layout, iv, b"label", b"ctx", &mut want)
            }
            Expansion::DoublePipeline => {
                kbkdf::double_pipeline_mode(&prf, &layout, b"label", b"ctx", &mut want)
            }
        }
        .unwrap();
        assert_eq!(got, want, "{name}");
    }
    // the default salt is one block of zeros
    let a = extract_hmac::<Sha256>(b"", &Z).unwrap();
    let b = extract_hmac::<Sha256>(&[0u8; 64], &Z).unwrap();
    assert_eq!(a, b);
}

/// Section 5.1 b with AES-CMAC: the KDK is a 128-bit `AES-CMAC (salt, Z)` for any AES key size of the salt, and the
/// expansion PRF is AES-128-CMAC keyed by it.
#[test]
fn two_step_aes_cmac_is_extract_then_expand() {
    use cryptokit::aes::Aes;
    use cryptokit::cmac::Cmac;
    let layout = Layout::SP800_108;
    for salt in [vec![7u8; 16], vec![8u8; 24], vec![9u8; 32], vec![]] {
        let key = if salt.is_empty() {
            vec![0u8; 16]
        } else {
            salt.clone()
        };
        let kdk = Cmac::new(Aes::new(&key).unwrap()).unwrap().mac(&Z);
        let prf = AesCmacPrf::new(&kdk).unwrap();
        let mut want = [0u8; 50];
        kbkdf::counter_mode(&prf, &layout, b"lbl", b"ctx", &mut want).unwrap();
        let mut got = [0u8; 50];
        two_step_aes_cmac(
            &Z,
            &salt,
            &Expansion::Counter,
            &layout,
            b"lbl",
            b"ctx",
            &mut got,
        )
        .unwrap();
        assert_eq!(got, want, "salt of {} octets", salt.len());
    }
    // a salt that is not an AES key is refused
    assert!(matches!(
        two_step_aes_cmac(
            &Z,
            &[1u8; 15],
            &Expansion::Counter,
            &layout,
            b"",
            b"",
            &mut [0u8; 8]
        ),
        Err(Error::Invalid(_))
    ));
}

/// The policy: the algorithm switch, the hash set, the salt and the output floors. The FIPS profile lists the family
/// (the standard approves it) but this crate's `fips-mode` refuses it without a self-test.
#[cfg(feature = "sha2")]
#[test]
fn policy_checks() {
    use cryptokit::policy::{Alg, AlgSet, HashId, HashSet};
    use cryptokit::sha2::{Sha256, Sha512};
    let mut out = [0u8; 32];
    one_step_hash_under_policy::<Sha256>(&Z, INFO, &mut out, &Policy::PERMISSIVE).unwrap();
    let mut plain = [0u8; 32];
    one_step_hash::<Sha256>(&Z, INFO, &mut plain).unwrap();
    assert_eq!(out, plain);

    let mut off = Policy::PERMISSIVE;
    off.algs = AlgSet::ALL.without(Alg::Sp80056c);
    assert!(matches!(
        one_step_hash_under_policy::<Sha256>(&Z, INFO, &mut out, &off),
        Err(Error::Policy(_))
    ));
    let mut only512 = Policy::PERMISSIVE;
    only512.mac_hashes = HashSet::of(&[HashId::Sha512]);
    assert!(matches!(
        one_step_hash_under_policy::<Sha256>(&Z, INFO, &mut out, &only512),
        Err(Error::Policy(_))
    ));
    one_step_hash_under_policy::<Sha512>(&Z, INFO, &mut out, &only512).unwrap();
    let mut short = Policy::PERMISSIVE;
    short.kdf_min_output_len = 33;
    assert!(matches!(
        one_step_hash_under_policy::<Sha256>(&Z, INFO, &mut out, &short),
        Err(Error::Policy(_))
    ));
    // the salt floor applies to the salt given; an empty salt counts as the default of one block
    let mut salted = Policy::PERMISSIVE;
    salted.kdf_min_salt_len = 16;
    assert!(matches!(
        one_step_hmac_under_policy::<Sha256>(&Z, b"short", INFO, &mut out, &salted),
        Err(Error::Policy(_))
    ));
    one_step_hmac_under_policy::<Sha256>(&Z, &[1u8; 16], INFO, &mut out, &salted).unwrap();
    one_step_hmac_under_policy::<Sha256>(&Z, b"", INFO, &mut out, &salted).unwrap();
}
