//! The runner for the public-key Project Wycheproof files (`tests/data/wycheproof/`, verbatim copies of
//! `testvectors_v1` at C2SP/wycheproof `c0cfeee0654850a5f407628a00381e6e685227cd`).
//!
//! Every case of a run file is executed; the number of `valid`, `invalid` and `acceptable` cases executed is asserted
//! against [`RUN`], which is the file's own totals. A missing file panics. A panic inside the code under test is a
//! failure of that case. The files run and left out are listed in `tests/data/wycheproof/manifest/public-key.tsv`.
#![allow(dead_code, reason = "each test crate uses a different subset")]

use std::collections::BTreeSet;
use std::panic::{AssertUnwindSafe, catch_unwind};

#[path = "json.rs"]
mod json;
#[allow(unused_imports)] // not every test crate decodes a group member
pub use json::{Json, unhex};

/// `(file stem, valid, invalid, acceptable)` of every run file.
pub const RUN: &[(&str, usize, usize, usize)] = &[
    ("ecdh_brainpoolP224r1_test", 499, 58, 230),
    ("ecdh_brainpoolP256r1_test", 517, 57, 230),
    ("ecdh_brainpoolP320r1_test", 489, 52, 230),
    ("ecdh_brainpoolP384r1_test", 641, 65, 230),
    ("ecdh_brainpoolP512r1_test", 511, 55, 228),
    ("ecdh_secp224r1_ecpoint_test", 439, 18, 1),
    ("ecdh_secp224r1_test", 439, 45, 230),
    ("dsa_2048_224_sha224_p1363_test", 51, 58, 0),
    ("dsa_2048_224_sha224_test", 52, 283, 1),
    ("dsa_2048_224_sha256_p1363_test", 79, 58, 0),
    ("dsa_2048_224_sha256_test", 80, 283, 1),
    ("dsa_2048_256_sha256_p1363_test", 81, 58, 0),
    ("dsa_2048_256_sha256_test", 82, 283, 1),
    ("dsa_3072_256_sha256_p1363_test", 81, 58, 0),
    ("dsa_3072_256_sha256_test", 82, 283, 1),
    ("ecdh_secp256r1_ecpoint_test", 330, 24, 1),
    ("ecdh_secp384r1_ecpoint_test", 771, 18, 1),
    ("ecdh_secp521r1_ecpoint_test", 632, 28, 1),
    ("ecdsa_brainpoolP224r1_sha224_p1363_test", 144, 85, 0),
    ("ecdsa_brainpoolP224r1_sha224_test", 145, 308, 0),
    ("ecdsa_brainpoolP224r1_sha3_224_test", 169, 302, 0),
    ("ecdsa_brainpoolP256r1_sha256_p1363_test", 175, 86, 0),
    ("ecdsa_brainpoolP256r1_sha256_test", 176, 309, 0),
    ("ecdsa_brainpoolP256r1_sha3_256_test", 181, 302, 0),
    ("ecdsa_brainpoolP320r1_sha384_p1363_test", 178, 87, 0),
    ("ecdsa_brainpoolP320r1_sha384_test", 179, 310, 0),
    ("ecdsa_brainpoolP320r1_sha3_384_test", 185, 304, 0),
    ("ecdsa_brainpoolP384r1_sha384_p1363_test", 206, 86, 0),
    ("ecdsa_brainpoolP384r1_sha384_test", 207, 309, 0),
    ("ecdsa_brainpoolP384r1_sha3_384_test", 213, 303, 0),
    ("ecdsa_brainpoolP512r1_sha3_512_test", 252, 301, 0),
    ("ecdsa_brainpoolP512r1_sha512_p1363_test", 251, 86, 0),
    ("ecdsa_brainpoolP512r1_sha512_test", 252, 307, 0),
    ("ecdsa_secp192r1_sha256_p1363_test", 142, 88, 0),
    ("ecdsa_secp192r1_sha256_test", 143, 311, 0),
    ("ecdsa_secp224r1_sha224_p1363_test", 143, 86, 0),
    ("ecdsa_secp224r1_sha224_test", 144, 308, 0),
    ("ecdsa_secp224r1_sha256_p1363_test", 171, 87, 0),
    ("ecdsa_secp224r1_sha256_test", 172, 309, 0),
    ("ecdsa_secp224r1_sha3_224_test", 168, 302, 0),
    ("ecdsa_secp224r1_sha3_256_test", 176, 303, 0),
    ("ecdsa_secp224r1_sha3_512_test", 241, 303, 0),
    ("ecdsa_secp224r1_sha512_p1363_test", 240, 87, 0),
    ("ecdsa_secp224r1_sha512_test", 241, 309, 0),
    ("ecdsa_secp224r1_shake128_p1363_test", 173, 81, 0),
    ("ecdsa_secp224r1_shake128_test", 174, 303, 0),
    ("ecdsa_secp256r1_sha256_p1363_test", 173, 89, 0),
    ("ecdsa_secp256r1_sha256_test", 174, 310, 0),
    ("ecdsa_secp256r1_sha3_256_test", 178, 304, 0),
    ("ecdsa_secp256r1_sha3_512_test", 243, 305, 0),
    ("ecdsa_secp256r1_sha512_p1363_test", 242, 90, 0),
    ("ecdsa_secp256r1_sha512_test", 243, 311, 0),
    ("ecdsa_secp256r1_shake128_p1363_test", 175, 83, 0),
    ("ecdsa_secp256r1_shake128_test", 176, 304, 0),
    ("ecdsa_secp384r1_sha256_test", 162, 310, 0),
    ("ecdsa_secp384r1_sha384_p1363_test", 193, 87, 0),
    ("ecdsa_secp384r1_sha384_test", 194, 310, 0),
    ("ecdsa_secp384r1_sha3_384_test", 200, 304, 0),
    ("ecdsa_secp384r1_sha3_512_test", 231, 305, 0),
    ("ecdsa_secp384r1_sha512_p1363_test", 230, 88, 0),
    ("ecdsa_secp384r1_sha512_test", 231, 311, 0),
    ("ecdsa_secp384r1_shake256_p1363_test", 232, 82, 0),
    ("ecdsa_secp384r1_shake256_test", 233, 305, 0),
    ("ecdsa_secp521r1_sha3_512_test", 232, 302, 0),
    ("ecdsa_secp521r1_sha512_p1363_test", 231, 87, 0),
    ("ecdsa_secp521r1_sha512_test", 232, 310, 0),
    ("ecdsa_secp521r1_shake256_p1363_test", 233, 81, 0),
    ("ecdsa_secp521r1_shake256_test", 234, 302, 0),
    ("ed25519_test", 117, 64, 29),
    ("ed448_test", 17, 70, 0),
    ("rsa_pkcs1_1024_sig_gen_test", 0, 0, 33),
    ("rsa_pkcs1_1536_sig_gen_test", 0, 0, 32),
    ("rsa_pkcs1_2048_sig_gen_test", 32, 0, 11),
    ("rsa_pkcs1_2048_test", 42, 25, 0),
    ("rsa_pkcs1_3072_sig_gen_test", 24, 0, 2),
    ("rsa_pkcs1_3072_test", 41, 26, 0),
    ("rsa_pkcs1_4096_sig_gen_test", 24, 0, 0),
    ("rsa_pkcs1_4096_test", 41, 26, 0),
    ("rsa_pss_2048_sha1_mgf1_20_params_test", 42, 46, 0),
    ("rsa_pss_2048_sha1_mgf1_20_test", 42, 46, 0),
    ("rsa_pss_2048_sha256_mgf1_0_params_test", 61, 42, 0),
    ("rsa_pss_2048_sha256_mgf1_0_test", 61, 42, 0),
    ("rsa_pss_2048_sha256_mgf1_32_params_test", 63, 45, 0),
    ("rsa_pss_2048_sha256_mgf1_32_test", 63, 45, 0),
    ("rsa_pss_2048_sha256_mgf1sha1_20_test", 63, 45, 0),
    ("rsa_pss_2048_sha384_mgf1_48_test", 95, 46, 0),
    ("rsa_pss_2048_sha512_mgf1sha256_32_params_test", 132, 46, 0),
    ("rsa_pss_3072_sha256_mgf1_32_params_test", 63, 45, 0),
    ("rsa_pss_3072_sha256_mgf1_32_test", 63, 45, 0),
    ("rsa_pss_4096_sha256_mgf1_32_test", 63, 45, 0),
    ("rsa_pss_4096_sha384_mgf1_48_test", 95, 46, 0),
    ("rsa_pss_4096_sha512_mgf1_32_params_test", 132, 45, 0),
    ("rsa_pss_4096_sha512_mgf1_32_test", 132, 45, 0),
    ("rsa_pss_4096_sha512_mgf1_64_params_test", 132, 47, 0),
    ("rsa_pss_4096_sha512_mgf1_64_test", 132, 47, 0),
    ("rsa_pss_misc_params_test", 150, 0, 0),
    ("rsa_pss_misc_test", 150, 0, 0),
    ("rsa_signature_2048_sha256_test", 9, 249, 1),
    ("rsa_signature_2048_sha384_test", 7, 250, 1),
    ("rsa_signature_2048_sha512_test", 8, 250, 1),
    ("rsa_signature_3072_sha256_test", 8, 250, 1),
    ("rsa_signature_3072_sha384_test", 7, 251, 1),
    ("rsa_signature_3072_sha512_test", 8, 251, 1),
    ("rsa_signature_4096_sha256_test", 7, 250, 1),
    ("rsa_signature_4096_sha384_test", 7, 251, 1),
    ("rsa_signature_4096_sha512_test", 7, 251, 1),
    ("rsa_signature_8192_sha256_test", 7, 250, 1),
    ("rsa_signature_8192_sha384_test", 7, 251, 1),
    ("rsa_signature_8192_sha512_test", 7, 251, 1),
    ("rsa_oaep_2048_sha1_mgf1sha1_test", 17, 19, 0),
    ("rsa_oaep_2048_sha224_mgf1sha1_test", 13, 18, 0),
    ("rsa_oaep_2048_sha224_mgf1sha224_test", 17, 18, 0),
    ("rsa_oaep_2048_sha256_mgf1sha1_test", 13, 18, 0),
    ("rsa_oaep_2048_sha256_mgf1sha256_test", 18, 19, 0),
    ("rsa_oaep_2048_sha384_mgf1sha1_test", 13, 18, 0),
    ("rsa_oaep_2048_sha384_mgf1sha384_test", 16, 18, 0),
    ("rsa_oaep_2048_sha512_224_mgf1sha1_test", 13, 19, 0),
    ("rsa_oaep_2048_sha512_224_mgf1sha512_224_test", 16, 19, 0),
    ("rsa_oaep_2048_sha512_mgf1sha1_test", 13, 18, 0),
    ("rsa_oaep_2048_sha512_mgf1sha512_test", 14, 19, 0),
    ("rsa_oaep_3072_sha256_mgf1sha1_test", 13, 19, 0),
    ("rsa_oaep_3072_sha256_mgf1sha256_test", 18, 19, 0),
    ("rsa_oaep_3072_sha512_256_mgf1sha1_test", 13, 18, 0),
    ("rsa_oaep_3072_sha512_256_mgf1sha512_256_test", 18, 19, 0),
    ("rsa_oaep_3072_sha512_mgf1sha1_test", 13, 18, 0),
    ("rsa_oaep_3072_sha512_mgf1sha512_test", 15, 18, 0),
    ("rsa_oaep_4096_sha256_mgf1sha1_test", 13, 19, 0),
    ("rsa_oaep_4096_sha256_mgf1sha256_test", 18, 19, 0),
    ("rsa_oaep_4096_sha512_mgf1sha1_test", 13, 18, 0),
    ("rsa_oaep_4096_sha512_mgf1sha512_test", 17, 19, 0),
    ("rsa_oaep_misc_test", 392, 0, 3),
    ("rsa_pss_2048_sha512_224_mgf1_28_test", 53, 47, 0),
    ("rsa_pss_2048_sha512_256_mgf1_32_test", 69, 46, 0),
    ("rsa_pss_2048_shake128_test", 69, 45, 0),
    ("rsa_pss_2048_shake256_test", 138, 46, 0),
    ("rsa_pss_3072_shake128_test", 69, 45, 0),
    ("rsa_pss_3072_shake256_test", 138, 46, 0),
    ("rsa_pss_4096_shake256_test", 138, 46, 0),
    ("rsa_signature_2048_sha224_test", 7, 250, 1),
    ("rsa_signature_2048_sha3_224_test", 7, 250, 1),
    ("rsa_signature_2048_sha3_256_test", 7, 249, 1),
    ("rsa_signature_2048_sha3_384_test", 7, 250, 1),
    ("rsa_signature_2048_sha3_512_test", 7, 250, 1),
    ("rsa_signature_2048_sha512_224_test", 7, 250, 1),
    ("rsa_signature_2048_sha512_256_test", 7, 249, 1),
    ("rsa_signature_3072_sha3_256_test", 7, 250, 1),
    ("rsa_signature_3072_sha3_384_test", 7, 251, 1),
    ("rsa_signature_3072_sha3_512_test", 7, 251, 1),
    ("rsa_signature_3072_sha512_256_test", 7, 250, 1),
    ("rsa_signature_4096_sha512_256_test", 7, 250, 1),
    ("rsa_three_primes_oaep_2048_sha1_mgf1sha1_test", 17, 19, 0),
    (
        "rsa_three_primes_oaep_3072_sha224_mgf1sha224_test",
        19,
        19,
        0,
    ),
    (
        "rsa_three_primes_oaep_4096_sha256_mgf1sha256_test",
        18,
        18,
        0,
    ),
    ("x25519_test", 264, 0, 254),
    ("x448_test", 253, 12, 245),
];

/// The expected verdict of a case.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    Valid,
    Invalid,
    Acceptable,
}

/// One case with its group.
pub struct Case<'a> {
    pub group: &'a Json,
    pub test: &'a Json,
    pub verdict: Verdict,
}

impl Case<'_> {
    pub fn hex(&self, key: &str) -> Vec<u8> {
        self.test.hex(key)
    }

    /// A string member of the group.
    pub fn group_str(&self, key: &str) -> &str {
        self.group.field(key).str()
    }

    pub fn flags(&self) -> Vec<&str> {
        self.test
            .field("flags")
            .arr()
            .iter()
            .map(Json::str)
            .collect()
    }

    pub fn has_flag(&self, flag: &str) -> bool {
        self.flags().contains(&flag)
    }
}

/// `valid` must be accepted and `invalid` refused; `acceptable` follows `policy`, the documented decision.
pub fn judge(c: &Case<'_>, accepted: bool, policy: Option<bool>) -> Result<(), String> {
    let want = match c.verdict {
        Verdict::Valid => true,
        Verdict::Invalid => false,
        Verdict::Acceptable => policy.ok_or("an acceptable case with no decision")?,
    };
    if accepted == want {
        Ok(())
    } else {
        Err(format!(
            "{:?} case {}",
            c.verdict,
            if accepted { "accepted" } else { "refused" }
        ))
    }
}

/// `Ok` when `cond`, else the message.
pub fn check(cond: bool, what: &str) -> Result<(), String> {
    if cond { Ok(()) } else { Err(what.to_owned()) }
}

fn counts(file: &str) -> (usize, usize, usize) {
    let e = RUN
        .iter()
        .find(|e| e.0 == file)
        .unwrap_or_else(|| panic!("{file} is not in the run table"));
    (e.1, e.2, e.3)
}

/// Runs `f` on every case of `file` and checks the totals.
pub fn run(file: &str, mut f: impl FnMut(&Case<'_>) -> Result<(), String>) {
    let data = json::parse_file(&format!("tests/data/wycheproof/{file}.json"));
    let (mut valid, mut invalid, mut acceptable) = (0, 0, 0);
    let mut bad = Vec::new();
    for group in data.field("testGroups").arr() {
        for test in group.field("tests").arr() {
            let verdict = match test.field("result").str() {
                "valid" => {
                    valid += 1;
                    Verdict::Valid
                }
                "invalid" => {
                    invalid += 1;
                    Verdict::Invalid
                }
                "acceptable" => {
                    acceptable += 1;
                    Verdict::Acceptable
                }
                other => panic!("{file}: unknown result {other}"),
            };
            let case = Case {
                group,
                test,
                verdict,
            };
            let result = catch_unwind(AssertUnwindSafe(|| f(&case)))
                .unwrap_or_else(|_| Err("PANIC in the code under test".to_owned()));
            if let Err(why) = result {
                bad.push(format!(
                    "{file} tcId {} {:?} ({}): {why}",
                    test.field("tcId").int(),
                    case.flags(),
                    test.field("comment").str()
                ));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "{} failing cases in {file}:\n{}",
        bad.len(),
        bad.join("\n")
    );
    assert_eq!(
        (valid, invalid, acceptable),
        counts(file),
        "{file}: cases executed (valid, invalid, acceptable)"
    );
    assert_eq!(
        usize::try_from(data.field("numberOfTests").int()).unwrap(),
        valid + invalid + acceptable,
        "{file}: numberOfTests"
    );
}

/// The files a test crate runs are exactly the entries of [`RUN`] starting with `prefix`, and each of those is a `run`
/// line of the manifest with its data present.
pub fn assert_covers(prefix: &[&str], run_here: &[&str]) {
    let manifest = std::fs::read_to_string(format!(
        "{}/tests/data/wycheproof/manifest/public-key.tsv",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("the public-key manifest");
    let mine = |f: &str| prefix.iter().any(|p| f.starts_with(p));
    let in_manifest: BTreeSet<&str> = manifest
        .lines()
        .skip(1)
        .filter_map(|l| {
            let mut col = l.split('\t');
            let file = col.next()?.strip_suffix(".json")?;
            (col.next() == Some("run") && mine(file)).then_some(file)
        })
        .collect();
    let in_table: BTreeSet<&str> = RUN.iter().map(|e| e.0).filter(|f| mine(f)).collect();
    let here: BTreeSet<&str> = run_here.iter().copied().collect();
    assert_eq!(here.len(), run_here.len(), "a file is run twice");
    assert_eq!(here, in_table, "files run here against the run table");
    assert_eq!(here, in_manifest, "files run here against the manifest");
}

/// Generates one `#[test]` per file, calling `$runner(file)`, and a test that the list is complete.
macro_rules! files {
    ($runner:expr, prefixes $prefix:expr, $($name:ident => $file:literal),+ $(,)?) => {
        $(
            #[test]
            fn $name() {
                $runner($file);
            }
        )+
        #[test]
        fn every_run_file_of_the_manifest_has_a_test() {
            crate::wp::assert_covers(&$prefix, &[$($file),+]);
        }
    };
}
pub(crate) use files;
