#![allow(clippy::type_complexity)]
//! Emitters for the second direction of the OpenSSL cross-check: cryptokit signs, encapsulates or derives, and OpenSSL checks.
//!
//! Every test here is `#[ignore]`: they write files for `tests/data/ossl_*_oracle.py back DIR` and are run by hand,
//!
//! ```text
//! CRYPTOKIT_XCHECK_DIR=<dir outside the repository> cargo test --all-features --test crosscheck_emit -- --ignored
//! OPENSSL=openssl python tests/data/ossl_slhdsa_oracle.py back <dir>
//! ```
//!
//! The result of the last run is recorded in `docs/notes/crosscheck-pk.md`. Without the variable each test returns at once.

#![allow(clippy::pedantic)]
#![allow(
    dead_code,
    unused_variables,
    unused_mut,
    unused_imports,
    reason = "built under feature subsets: the parts for an absent feature are unused"
)]
use std::fmt::Write as _;
use std::path::PathBuf;

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        write!(s, "{x:02x}").unwrap();
        s
    })
}

fn out_path(name: &str) -> Option<PathBuf> {
    std::env::var_os("CRYPTOKIT_XCHECK_DIR").map(|d| PathBuf::from(d).join(name))
}

fn write_rows(name: &str, rows: &str) {
    let p = out_path(name).unwrap();
    std::fs::write(&p, rows).unwrap();
    eprintln!("wrote {}", p.display());
}

#[cfg(feature = "slhdsa")]
#[test]
#[ignore = "writes a file for the OpenSSL check; needs CRYPTOKIT_XCHECK_DIR"]
fn emit_slhdsa() {
    use cryptokit::slhdsa::{ParameterSet, SlhDsaKey};
    if out_path("x").is_none() {
        return;
    }
    let mut rows = String::new();
    for (i, set) in ParameterSet::ALL.into_iter().enumerate() {
        let n = set.n();
        // seeds unlike those of the generator, so OpenSSL has not signed with them before
        let seed: Vec<u8> = (0..3 * n)
            .map(|j| ((13 * i + 3 * j + 101) & 0xFF) as u8)
            .collect();
        let key = SlhDsaKey::from_seeds(set, &seed[..n], &seed[n..2 * n], &seed[2 * n..]).unwrap();
        let pk = key.public_key().as_bytes().to_vec();
        let ctx = vec![0xA5, i as u8, 0x00];
        let rnd: Vec<u8> = (0..n).map(|j| (j * 7 + i) as u8).collect();
        let cases: [(&str, Vec<u8>, Vec<u8>, Option<Vec<u8>>, Vec<u8>); 4] = [
            (
                "det",
                b"cryptokit signs".to_vec(),
                vec![],
                None,
                key.sign_deterministic(b"cryptokit signs", &[]).unwrap(),
            ),
            (
                "det",
                b"with a context".to_vec(),
                ctx.clone(),
                None,
                key.sign_deterministic(b"with a context", &ctx).unwrap(),
            ),
            (
                "hedged",
                b"hedged".to_vec(),
                ctx.clone(),
                Some(rnd.clone()),
                key.sign_with_rand(b"hedged", &ctx, &rnd).unwrap(),
            ),
            (
                "internal",
                b"\x00\x00M prime".to_vec(),
                vec![],
                None,
                key.sign_internal(b"\x00\x00M prime", None).unwrap(),
            ),
        ];
        for (kind, msg, c, r, sig) in cases {
            let _ = writeln!(
                rows,
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                set.name(),
                hex(&seed),
                hex(&pk),
                kind,
                hex(&msg),
                hex(&c),
                r.map_or("-".to_string(), |r| hex(&r)),
                hex(&sig)
            );
        }
    }
    write_rows("slhdsa.tsv", &rows);
}

#[cfg(feature = "mlkem")]
#[test]
#[ignore = "writes a file for the OpenSSL check; needs CRYPTOKIT_XCHECK_DIR"]
fn emit_mlkem() {
    use cryptokit::mlkem::{ParameterSet, encapsulate_with_message, generate_from_seed};
    if out_path("x").is_none() {
        return;
    }
    let mut rows = String::new();
    for (si, set) in [
        ParameterSet::MlKem512,
        ParameterSet::MlKem768,
        ParameterSet::MlKem1024,
    ]
    .into_iter()
    .enumerate()
    {
        for i in 0..4usize {
            let mut d = [0u8; 32];
            let mut z = [0u8; 32];
            let mut m = [0u8; 32];
            for j in 0..32 {
                d[j] = (91 * si + 17 * i + 5 * j + 200) as u8;
                z[j] = (13 * si + 29 * i + 11 * j + 7) as u8;
                m[j] = (3 * si + 41 * i + 19 * j) as u8;
            }
            let (ek, _dk) = generate_from_seed(set, &d, &z);
            let (ct, ss) = encapsulate_with_message(&ek, &m);
            let seed = [d, z].concat();
            let _ = writeln!(
                rows,
                "ML-KEM-{}\t{}\t{}\t{}\t{}",
                set.number(),
                hex(&seed),
                hex(ek.as_bytes()),
                hex(&ct),
                hex(ss.as_bytes())
            );
        }
    }
    write_rows("mlkem.tsv", &rows);
}

#[cfg(feature = "mldsa")]
#[test]
#[ignore = "writes a file for the OpenSSL check; needs CRYPTOKIT_XCHECK_DIR"]
fn emit_mldsa() {
    use cryptokit::mldsa::{MlDsaKey, ParameterSet};
    if out_path("x").is_none() {
        return;
    }
    let mut rows = String::new();
    for (si, set) in [
        ParameterSet::MlDsa44,
        ParameterSet::MlDsa65,
        ParameterSet::MlDsa87,
    ]
    .into_iter()
    .enumerate()
    {
        for i in 0..3usize {
            let xi: [u8; 32] = core::array::from_fn(|j| (67 * si + 23 * i + 9 * j + 3) as u8);
            let rnd: [u8; 32] = core::array::from_fn(|j| (5 * si + 31 * i + 7 * j + 1) as u8);
            let key = MlDsaKey::from_seed(set, &xi);
            let pk = key.public_key().as_bytes().to_vec();
            let msg: Vec<u8> = (0..(10 + 50 * i)).map(|j| (j * 3 + i) as u8).collect();
            let ctx: Vec<u8> = (0..i * 4).map(|j| (j + 0x80) as u8).collect();
            let mp: Vec<u8> = [&[0u8, 3, 1, 2, 3][..], &msg].concat();
            let mu = key.public_key().tr();
            let mu = cryptokit::mldsa::compute_mu(&mu, &ctx, &msg).unwrap();
            let rows_in: [(&str, Vec<u8>, Vec<u8>, Option<[u8; 32]>, Vec<u8>); 4] = [
                (
                    "det",
                    msg.clone(),
                    ctx.clone(),
                    None,
                    key.sign_deterministic(&msg, &ctx).unwrap(),
                ),
                (
                    "hedged",
                    msg.clone(),
                    ctx.clone(),
                    Some(rnd),
                    key.sign_with_rnd(&msg, &ctx, &rnd).unwrap(),
                ),
                (
                    "internal",
                    mp.clone(),
                    vec![],
                    Some(rnd),
                    key.sign_internal(&mp, &rnd).unwrap(),
                ),
                (
                    "mu",
                    mu.to_vec(),
                    vec![],
                    None,
                    key.sign_mu(&mu, &[0u8; 32]).unwrap(),
                ),
            ];
            for (kind, m, c, r, sig) in rows_in {
                let _ = writeln!(
                    rows,
                    "ML-DSA-{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    match set {
                        ParameterSet::MlDsa44 => "44",
                        ParameterSet::MlDsa65 => "65",
                        ParameterSet::MlDsa87 => "87",
                    },
                    hex(&xi),
                    hex(&pk),
                    kind,
                    hex(&m),
                    hex(&c),
                    r.map_or("-".to_string(), |r| hex(&r)),
                    hex(&sig)
                );
            }
        }
    }
    write_rows("mldsa.tsv", &rows);
}

/// The elliptic curves: cryptokit's keys, ECDSA signatures (explicit nonce) and ECDH secrets, for `ossl_ec_oracle.py back`.
#[cfg(all(feature = "ecc", feature = "sha2"))]
#[test]
#[ignore = "writes a file for the OpenSSL check; needs CRYPTOKIT_XCHECK_DIR"]
fn emit_ec() {
    use cryptokit::sha2::{sha256, sha384, sha512};
    if out_path("x").is_none() {
        return;
    }
    let mut rows = String::new();
    macro_rules! curve {
        ($m:ident) => {{
            use cryptokit::ecdsa::$m as ecdsa;
            use cryptokit::$m::{PublicKey, SecretKey, ecdh};
            let name = stringify!($m);
            // a key from a pattern, retried until the octets are in range
            let mk = |tag: usize| -> SecretKey {
                for c in 0..1000usize {
                    let oct: Vec<u8> = (0..ecdsa::SCALAR_LEN)
                        .map(|j| (tag * 37 + c * 53 + j * 11 + 19) as u8)
                        .collect();
                    if let Ok(k) = SecretKey::from_random_octets(&oct) {
                        return k;
                    }
                }
                panic!("no scalar")
            };
            let keys: Vec<SecretKey> = (0..4).map(|i| mk(i + 100)).collect();
            for (i, k) in keys.iter().take(3).enumerate() {
                let pk = k.public_key();
                let nonce = mk(i + 200).expose_bytes();
                for (hi, h) in ["sha256", "sha384", "sha512"].into_iter().enumerate() {
                    let msg = format!("cryptokit signs {name} {i} {h}").into_bytes();
                    let digest: Vec<u8> = match h {
                        "sha256" => sha256(&msg).to_vec(),
                        "sha384" => sha384(&msg).to_vec(),
                        _ => sha512(&msg).to_vec(),
                    };
                    let _ = hi;
                    let raw = ecdsa::sign_with_nonce(k, &digest, &nonce).unwrap();
                    let der = ecdsa::encode_der(&raw).unwrap();
                    let _ = writeln!(
                        rows,
                        "ecdsa\t{name}\t{}\t{}\t{}\t{h}\t{}\t{}",
                        hex(&k.expose_bytes()),
                        hex(&pk.to_sec1_uncompressed()),
                        hex(&pk.to_sec1_compressed()),
                        hex(&msg),
                        hex(&der)
                    );
                }
            }
            for (a, b) in [(0usize, 1usize), (2, 3)] {
                let pb: PublicKey = keys[b].public_key();
                let z = ecdh(&keys[a], &pb).unwrap();
                let z2 = ecdh(&keys[b], &keys[a].public_key()).unwrap();
                assert_eq!(z.as_bytes()[..], z2.as_bytes()[..]);
                let _ = writeln!(
                    rows,
                    "ecdh\t{name}\t{}\t{}\t{}",
                    hex(&keys[a].expose_bytes()),
                    hex(&keys[b].expose_bytes()),
                    hex(z.as_bytes())
                );
            }
        }};
    }
    curve!(p224);
    curve!(p256);
    curve!(p384);
    curve!(p521);
    #[cfg(feature = "ecc-p192")]
    curve!(p192);
    #[cfg(feature = "secp256k1")]
    curve!(secp256k1);
    #[cfg(feature = "brainpool")]
    {
        curve!(bp224r1);
        curve!(bp256r1);
        curve!(bp320r1);
        curve!(bp384r1);
        curve!(bp512r1);
    }
    #[cfg(feature = "ecc-binary")]
    {
        curve!(sectk233);
        curve!(sectb233);
        curve!(sectk283);
        curve!(sectb283);
        curve!(sectk409);
        curve!(sectb409);
        curve!(sectk571);
        curve!(sectb571);
    }
    write_rows("ec.tsv", &rows);
}

/// DSA signatures and DH public values and secrets of cryptokit, over the domain parameters of `tests/data/ossl_dsa.tsv` and
/// the groups of `tests/data/ossl_dh.tsv` (which OpenSSL made), for `ossl_ff_oracle.py back`.
#[cfg(all(feature = "dsa", feature = "ffdh"))]
#[test]
#[ignore = "writes a file for the OpenSSL check; needs CRYPTOKIT_XCHECK_DIR"]
fn emit_dsa_dh() {
    use cryptokit::sha2::{sha224, sha256, sha384, sha512};
    use cryptokit::{dh, dsa};
    if out_path("x").is_none() {
        return;
    }
    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }
    // DSA
    let mut rows = String::new();
    let text = std::fs::read_to_string("tests/data/ossl_dsa.tsv").unwrap();
    for l in text.lines().filter(|l| l.starts_with("dsaparams")) {
        let f: Vec<&str> = l.split('\t').collect();
        let params = dsa::Parameters::new(&unhex(f[3]), &unhex(f[4]), &unhex(f[5])).unwrap();
        let sl = params.scalar_len();
        let mk =
            |tag: usize| -> Vec<u8> { (0..sl).map(|j| (tag * 37 + j * 11 + 19) as u8).collect() };
        for ki in 0..2usize {
            let mut x = mk(ki + 1);
            x[0] &= 0x7f; // below q for every N here (q has its top bit set, so a clear top bit is below it)
            let sk = dsa::SecretKey::from_bytes(&params, &x).unwrap();
            let y = sk.public_key().y_be();
            for (h, name) in ["sha224", "sha256", "sha384", "sha512"]
                .into_iter()
                .enumerate()
            {
                let msg = format!("cryptokit signs dsa {} {} {name}", f[1], f[2]).into_bytes();
                let digest: Vec<u8> = match name {
                    "sha224" => sha224(&msg).to_vec(),
                    "sha256" => sha256(&msg).to_vec(),
                    "sha384" => sha384(&msg).to_vec(),
                    _ => sha512(&msg).to_vec(),
                };
                let mut k = mk(50 + h);
                k[0] &= 0x7f;
                let sig = dsa::sign_with_nonce(&sk, &digest, &k).unwrap();
                let _ = writeln!(
                    rows,
                    "{}\t{}\t{}\t{}\t{name}\t{}\t{}",
                    f[3],
                    f[4],
                    f[5],
                    hex(&y),
                    hex(&digest),
                    hex(&sig.to_der())
                );
            }
        }
    }
    write_rows("dsa.tsv", &rows);
    // DH
    let mut rows = String::new();
    let text = std::fs::read_to_string("tests/data/ossl_dh.tsv").unwrap();
    for l in text.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = l.split('\t').collect();
        let (p, g) = (unhex(f[1]), unhex(f[2]));
        let q = (f[3] != "-").then(|| unhex(f[3]));
        let group = dh::Group::new(&p, &g, q.as_deref()).unwrap();
        let bits: usize = if q.is_some() && group.subgroup_bits().unwrap() < 256 {
            150
        } else {
            255
        };
        let mut xs = Vec::new();
        for t in 0..2usize {
            // x with exactly `bits` bits, as the octets x - 1 would give
            let mut x: Vec<u8> = (0..bits.div_ceil(8))
                .map(|j| (t * 61 + j * 7 + 3) as u8)
                .collect();
            x[0] &= 0xff >> (8 * x.len() - bits);
            x[0] |= 1 << ((bits - 1) % 8);
            xs.push(x);
        }
        let make = |x: &[u8]| {
            let mut c = x.to_vec();
            for b in c.iter_mut().rev() {
                let (v, borrow) = b.overflowing_sub(1);
                *b = v;
                if !borrow {
                    break;
                }
            }
            let grp = group.clone().with_exponent_bits(bits).unwrap();
            dh::SecretKey::from_random_octets(&grp, &c).unwrap()
        };
        let (a, b) = (make(&xs[0]), make(&xs[1]));
        let (ya, yb) = (a.public_key(), b.public_key());
        let z = dh::agree(&a, &yb).unwrap();
        let _ = writeln!(
            rows,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            f[1],
            f[2],
            f[3],
            hex(&xs[0]),
            hex(ya.as_bytes()),
            hex(&xs[1]),
            hex(yb.as_bytes()),
            hex(z.as_bytes())
        );
    }
    write_rows("dh.tsv", &rows);
}

/// EdDSA signatures and the X25519 and X448 public keys and secrets of cryptokit, for `ossl_ed_oracle.py back`.
#[test]
#[ignore = "writes a file for the OpenSSL check; needs CRYPTOKIT_XCHECK_DIR"]
fn emit_ed_x() {
    if out_path("x").is_none() {
        return;
    }
    fn pat(tag: usize, n: usize) -> Vec<u8> {
        (0..n).map(|j| (tag * 73 + j * 29 + 5) as u8).collect()
    }
    let mut rows = String::new();
    #[cfg(feature = "ed25519")]
    for ki in 0..3 {
        use cryptokit::ed25519::SecretKey;
        let seed: [u8; 32] = pat(ki + 1, 32).try_into().unwrap();
        let key = SecretKey::from_seed(seed);
        let pubk = key.public_key();
        for (ctxlen, msglen) in [(0usize, 1usize), (3, 2), (255, 64), (7, 1000)] {
            let ctx = pat(40 + ctxlen, ctxlen);
            let msg = pat(60 + msglen, msglen);
            let mut row = |kind: &str, sig: &[u8]| {
                let _ = writeln!(
                    rows,
                    "ed25519\t{kind}\t{}\t{}\t{}\t{}\t{}",
                    hex(&seed),
                    hex(&pubk),
                    hex(&ctx),
                    hex(&msg),
                    hex(sig)
                );
            };
            if ctxlen == 0 {
                row("pure", &key.sign(&msg));
            } else {
                row("ctx", &key.sign_ctx(&ctx, &msg).unwrap());
            }
            row("ph", &key.sign_ph(&ctx, &msg).unwrap());
        }
    }
    #[cfg(feature = "ed448")]
    for ki in 0..3 {
        use cryptokit::ed448::SecretKey;
        let seed: [u8; 57] = pat(ki + 11, 57).try_into().unwrap();
        let key = SecretKey::from_seed(seed);
        let pubk = key.public_key();
        for (ctxlen, msglen) in [(0usize, 1usize), (3, 2), (255, 64), (7, 1000)] {
            let ctx = pat(40 + ctxlen, ctxlen);
            let msg = pat(60 + msglen, msglen);
            let mut row = |kind: &str, sig: &[u8]| {
                let _ = writeln!(
                    rows,
                    "ed448\t{kind}\t{}\t{}\t{}\t{}\t{}",
                    hex(&seed),
                    hex(&pubk),
                    hex(&ctx),
                    hex(&msg),
                    hex(sig)
                );
            };
            row("pure", &key.sign_with_context(&ctx, &msg).unwrap());
            row("ph", &key.sign_ph(&ctx, &msg).unwrap());
        }
    }
    write_rows("ed.tsv", &rows);
    let mut rows = String::new();
    #[cfg(feature = "x25519")]
    for i in 0..4 {
        use cryptokit::x25519::{SecretKey, diffie_hellman};
        let (da, db): ([u8; 32], [u8; 32]) = (
            pat(100 + i, 32).try_into().unwrap(),
            pat(200 + i, 32).try_into().unwrap(),
        );
        let (a, b) = (
            SecretKey::from_random_octets(da),
            SecretKey::from_random_octets(db),
        );
        let (pa, pb) = (a.public_key(), b.public_key());
        let z = diffie_hellman(&a, &pb).unwrap();
        assert_eq!(z.as_bytes(), diffie_hellman(&b, &pa).unwrap().as_bytes());
        let _ = writeln!(
            rows,
            "x25519\t{}\t{}\t{}\t{}\t{}",
            hex(&da),
            hex(&pa),
            hex(&db),
            hex(&pb),
            hex(z.as_bytes())
        );
    }
    #[cfg(feature = "x448")]
    for i in 0..4 {
        use cryptokit::x448::{SecretKey, diffie_hellman};
        let (da, db): ([u8; 56], [u8; 56]) = (
            pat(100 + i, 56).try_into().unwrap(),
            pat(200 + i, 56).try_into().unwrap(),
        );
        let (a, b) = (
            SecretKey::from_random_octets(da),
            SecretKey::from_random_octets(db),
        );
        let (pa, pb) = (a.public_key(), b.public_key());
        let z = diffie_hellman(&a, &pb).unwrap();
        assert_eq!(z.as_bytes(), diffie_hellman(&b, &pa).unwrap().as_bytes());
        let _ = writeln!(
            rows,
            "x448\t{}\t{}\t{}\t{}\t{}",
            hex(&da),
            hex(&pa),
            hex(&db),
            hex(&pb),
            hex(z.as_bytes())
        );
    }
    write_rows("x.tsv", &rows);
}

// ---- the TLS 1.3 hybrid groups -----------------------------------------------------------------------------------------
//
// `tests/data/ossl_hybrid_oracle.py` drives these three: cryptokit as the client against `openssl s_server`, and cryptokit as
// the server against `openssl s_client`, over a loopback socket, checking the shared secret through the TLS 1.3 key schedule
// and the key log. The random source is deterministic so that a second run of the test process regenerates the same key.

#[cfg(feature = "hybrid")]
struct Det(u64);

#[cfg(feature = "hybrid")]
impl cryptokit::random::Random for Det {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), cryptokit::random::RandomError> {
        for b in out.iter_mut() {
            // xorshift64*: a scripted source for a test, not a generator
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            *b = (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8;
        }
        Ok(())
    }
}

#[cfg(feature = "hybrid")]
fn group_by_name(name: &str) -> cryptokit::hybrid::TlsGroup {
    cryptokit::hybrid::TlsGroup::ALL
        .into_iter()
        .find(|g| g.name() == name)
        .unwrap()
}

#[cfg(feature = "hybrid")]
fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// Step 1 of the client direction: the client's `key_exchange` value of the group named in `CRYPTOKIT_XCHECK_GROUP`.
#[cfg(feature = "hybrid")]
#[test]
#[ignore = "driven by tests/data/ossl_hybrid_oracle.py"]
fn emit_hybrid_client_share() {
    let (Some(p), Ok(g)) = (
        out_path("client_share.hex"),
        std::env::var("CRYPTOKIT_XCHECK_GROUP"),
    ) else {
        return;
    };
    let group = group_by_name(&g);
    let (_key, share) =
        cryptokit::hybrid::TlsClientKey::generate(group, &mut Det(0x1234_5678_9abc_def1)).unwrap();
    assert_eq!(share.len(), group.client_share_len());
    std::fs::write(p, hex(&share)).unwrap();
}

/// Step 2 of the client direction: the same key, decapsulating the server's `key_exchange` value from `server_share.hex`.
#[cfg(feature = "hybrid")]
#[test]
#[ignore = "driven by tests/data/ossl_hybrid_oracle.py"]
fn emit_hybrid_client_finish() {
    let (Some(p), Ok(g)) = (
        out_path("server_share.hex"),
        std::env::var("CRYPTOKIT_XCHECK_GROUP"),
    ) else {
        return;
    };
    let group = group_by_name(&g);
    let (key, _share) =
        cryptokit::hybrid::TlsClientKey::generate(group, &mut Det(0x1234_5678_9abc_def1)).unwrap();
    let server_share = unhex(std::fs::read_to_string(p).unwrap().trim());
    let secret = key.decapsulate(&server_share).unwrap();
    std::fs::write(
        out_path("client_secret.hex").unwrap(),
        hex(secret.as_bytes()),
    )
    .unwrap();
}

/// The server direction: answers the client share of `ossl_client_share.hex` and writes `server_share_ck.hex` and
/// `server_secret.hex`.
#[cfg(feature = "hybrid")]
#[test]
#[ignore = "driven by tests/data/ossl_hybrid_oracle.py"]
fn emit_hybrid_server() {
    let (Some(p), Ok(g)) = (
        out_path("ossl_client_share.hex"),
        std::env::var("CRYPTOKIT_XCHECK_GROUP"),
    ) else {
        return;
    };
    let group = group_by_name(&g);
    let client_share = unhex(std::fs::read_to_string(p).unwrap().trim());
    let (share, secret) =
        cryptokit::hybrid::tls_encapsulate(group, &client_share, &mut Det(0x0fed_cba9_8765_4321))
            .unwrap();
    std::fs::write(out_path("server_share_ck.hex").unwrap(), hex(&share)).unwrap();
    std::fs::write(
        out_path("server_secret.hex").unwrap(),
        hex(secret.as_bytes()),
    )
    .unwrap();
}

/// RSA signatures and ciphertexts of cryptokit under the keys of `tests/data/ossl_rsa.tsv`, for `ossl_rsa_oracle.py back`.
#[cfg(all(
    feature = "rsa",
    feature = "sha1",
    feature = "sha2",
    feature = "sha3",
    feature = "md2",
    feature = "md5"
))]
#[test]
#[ignore = "writes a file for the OpenSSL check; needs CRYPTOKIT_XCHECK_DIR"]
fn emit_rsa() {
    #[path = "common/rsa_hashes.rs"]
    mod hashes;
    use cryptokit::rsa::{HashAlg, RsaPrivateKey, RsaPublicKey};
    use hashes::{AllHasher, digest};
    if out_path("x").is_none() {
        return;
    }
    fn unhex(s: &str) -> Vec<u8> {
        let s = if s.len() % 2 == 1 {
            format!("0{s}")
        } else {
            s.to_string()
        };
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }
    fn pat(tag: usize, n: usize) -> Vec<u8> {
        (0..n).map(|j| (tag * 31 + j * 17 + 7) as u8).collect()
    }
    let names = [
        ("sha1", HashAlg::Sha1),
        ("sha224", HashAlg::Sha224),
        ("sha256", HashAlg::Sha256),
        ("sha384", HashAlg::Sha384),
        ("sha512", HashAlg::Sha512),
        ("sha512_224", HashAlg::Sha512_224),
        ("sha512_256", HashAlg::Sha512_256),
        ("sha3_224", HashAlg::Sha3_224),
        ("sha3_256", HashAlg::Sha3_256),
        ("sha3_384", HashAlg::Sha3_384),
        ("sha3_512", HashAlg::Sha3_512),
    ];
    let text = std::fs::read_to_string("tests/data/ossl_rsa.tsv").unwrap();
    let mut rows = String::new();
    for l in text.lines().filter(|l| l.starts_with("key\t")) {
        let f: Vec<&str> = l.split('\t').collect();
        let v: Vec<Vec<u8>> = f[2..].iter().map(|x| unhex(x)).collect();
        let key = RsaPrivateKey::from_components_be_bytes(
            &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7],
        )
        .unwrap();
        let public = RsaPublicKey::from_be_bytes(&v[0], &v[1]).unwrap();
        let k = v[0].len();
        let name = f[1];
        let mut tag = 0usize;
        // PSS: the hash with its own MGF1, three salt lengths, and a few mixed pairs
        for (hn, h) in names {
            for (mn, m) in [
                ("sha1", HashAlg::Sha1),
                ("sha256", HashAlg::Sha256),
                ("sha512", HashAlg::Sha512),
                (hn, h),
            ] {
                for salt in [0usize, h.digest_len(), k - h.digest_len() - 2 - 1] {
                    tag += 1;
                    let msg = pat(tag, 30);
                    let dg = digest(h, &msg);
                    let sig = key
                        .sign_pss(&AllHasher, h, m, &dg, &pat(tag + 500, salt))
                        .unwrap();
                    public
                        .verify_pss(&AllHasher, h, m, salt, &dg, &sig)
                        .unwrap();
                    let _ = writeln!(
                        rows,
                        "pss\t{name}\t{hn}\t{mn}\t{salt}\t{}\t{}",
                        hex(&msg),
                        hex(&sig)
                    );
                }
            }
        }
        // OAEP
        for (hn, h) in &names[..5] {
            for (mn, m) in &names[..5] {
                for label in [vec![], pat(9, 13)] {
                    tag += 1;
                    let msg = pat(tag, 1 + label.len() * 2);
                    let ct = public
                        .encrypt_oaep(
                            &AllHasher,
                            *h,
                            *m,
                            &label,
                            &msg,
                            &pat(tag + 900, h.digest_len()),
                        )
                        .unwrap();
                    let _ = writeln!(
                        rows,
                        "oaep\t{name}\t{hn}\t{mn}\t{}\t{}\t{}",
                        hex(&label),
                        hex(&msg),
                        hex(&ct)
                    );
                }
            }
        }
        // PKCS #1 v1.5
        for (hn, h) in names {
            tag += 1;
            let msg = pat(tag, 40);
            let sig = key.sign_pkcs1_v15(h, &digest(h, &msg)).unwrap();
            let _ = writeln!(rows, "pkcs1\t{name}\t{hn}\t{}\t{}", hex(&msg), hex(&sig));
        }
        for i in 0..3usize {
            let msg = pat(70 + i, 5 + 20 * i);
            let ps: Vec<u8> = (0..k - 3 - msg.len())
                .map(|j| (j % 250 + 1) as u8)
                .collect();
            let ct = public.encrypt_pkcs1_v15(&msg, &ps).unwrap();
            let _ = writeln!(rows, "pkcs1enc\t{name}\t{}\t{}", hex(&msg), hex(&ct));
        }
    }
    write_rows("rsa.tsv", &rows);
}
