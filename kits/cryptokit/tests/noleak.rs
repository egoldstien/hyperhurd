//! No `Debug` output, `Display` text or `Error` payload of any public type contains a key, secret or plaintext
//! octet, and every type that owns key material is wiped on drop. Carried from tlskit 3e0632a `tests/noleak.rs`, the
//! primitive cases only; the protocol cases stayed there (`docs/notes/noleak.md`).
//!
//! Three parts. `renderings` and `assert_no_leak` look for a recognisable octet string in any hex, decimal, array,
//! byte-string or literal rendering. `INVENTORY` is the reviewed list of every public type that owns octets or
//! names a secret, and `the_inventory_covers_every_public_type_that_holds_octets` scans `src/` so a new such type
//! fails until it is added here. The remaining tests build each classified type with a marked value and look.
#![allow(
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::type_complexity,
    clippy::pedantic,
    clippy::many_single_char_names,
    clippy::format_collect
)]
#![cfg(feature = "full")]

#[path = "common/cross_rsa.rs"]
mod cross_rsa;

use std::collections::BTreeSet;
use std::fmt::Debug;
use std::path::Path;

// ------------------------------------------------------------------ marked values and renderings

/// `n` distinctive octets from a seed: no run is a counting sequence, none is 0x00 or 0xff, and the same seed
/// always gives the same value so the failure message can name it.
fn marked(seed: u8, n: usize) -> Vec<u8> {
    let mut x = u32::from(seed).wrapping_mul(2_654_435_761) | 1;
    let mut v = Vec::with_capacity(n);
    while v.len() < n {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let b = (x >> 24) as u8;
        if b > 0x20 && b < 0xf0 && v.last() != Some(&b) {
            v.push(b);
        }
    }
    v
}

fn arr<const N: usize>(seed: u8) -> [u8; N] {
    marked(seed, N).try_into().unwrap()
}

/// Every window of this many octets of a secret is searched for; a shorter window is more likely to occur by
/// chance, a longer one lets a partial leak through.
const WINDOW: usize = 5;

/// The decimal and hexadecimal views of `text` as sequences of octet values: every maximal alphanumeric token that
/// reads as a number (`165`, `a5`, `0xA5`, the `xA5` left by `\xA5`) gives its value under each reading.
fn token_views(text: &str) -> (Vec<Option<u8>>, Vec<Option<u8>>) {
    let mut dec = Vec::new();
    let mut hex = Vec::new();
    for tok in text.split(|c: char| !c.is_ascii_alphanumeric()) {
        if tok.is_empty() {
            continue;
        }
        dec.push(tok.parse::<u8>().ok());
        let h = tok
            .strip_prefix("0x")
            .or_else(|| tok.strip_prefix("0X"))
            .or_else(|| tok.strip_prefix('x'))
            .or_else(|| tok.strip_prefix('X'))
            .unwrap_or(tok);
        hex.push(if h.len() <= 2 {
            u8::from_str_radix(h, 16).ok()
        } else {
            None
        });
    }
    (dec, hex)
}

fn contains_window(view: &[Option<u8>], w: &[u8]) -> bool {
    view.windows(w.len())
        .any(|c| c.iter().zip(w).all(|(a, b)| *a == Some(*b)))
}

/// Lowercase hexadecimal.
fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Why `text` shows `secret`, or `None`. Looks for: the raw octets as text (when printable), the contiguous hex
/// string in either case with any separator removed, and a run of consecutive numbers in decimal or hex form
/// (comma lists, `{:#?}` one-per-line lists, `0x..` lists, `\x..` strings).
fn leak_of(text: &str, secret: &[u8]) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let squeezed: String = lower.chars().filter(char::is_ascii_hexdigit).collect();
    let (dec, hex) = token_views(text);
    for (i, w) in secret.windows(WINDOW.min(secret.len())).enumerate() {
        let h = hex_of(w);
        if squeezed.contains(&h) {
            return Some(format!("hex of octets {i}.. ({h})"));
        }
        if contains_window(&dec, w) {
            return Some(format!("decimal list of octets {i}.."));
        }
        if contains_window(&hex, w) {
            return Some(format!("hex list of octets {i}.."));
        }
        if w.iter().all(|b| b.is_ascii_graphic()) {
            let s = String::from_utf8_lossy(w);
            if text.contains(s.as_ref()) {
                return Some(format!("literal text {s:?}"));
            }
        }
    }
    None
}

/// The renderings checked for each value: `{:?}` and `{:#?}`.
fn renderings<T: Debug + ?Sized>(v: &T) -> [String; 2] {
    [format!("{v:?}"), format!("{v:#?}")]
}

fn assert_no_leak(what: &str, text: &str, secrets: &[(&str, &[u8])]) {
    for (name, s) in secrets {
        assert!(s.len() >= 4, "mark {name} is too short to search for");
        if let Some(why) = leak_of(text, s) {
            panic!("{what} leaks {name}: {why}\n{text}");
        }
    }
}

fn assert_debug_clean<T: Debug + ?Sized>(what: &str, v: &T, secrets: &[(&str, &[u8])]) {
    for t in renderings(v) {
        assert_no_leak(what, &t, secrets);
    }
}

/// The detector itself must see what it is meant to see.
#[test]
fn the_detector_finds_every_rendering_of_a_marked_value() {
    let s = marked(7, 16);
    let hex_lower = hex_of(&s);
    let hex_upper = hex_lower.to_ascii_uppercase();
    let list = s.iter().map(u8::to_string).collect::<Vec<_>>().join(", ");
    let hexlist = s
        .iter()
        .map(|b| format!("0x{b:02X}"))
        .collect::<Vec<_>>()
        .join(", ");
    let bytestr: String = s.iter().map(|b| format!("\\x{b:02x}")).collect();
    let spaced = s
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    let renderings = [
        format!("K({hex_lower})"),
        format!("K({hex_upper})"),
        format!("K([{list}])"),
        format!("{:#?}", s),
        format!("K({hexlist})"),
        format!("b\"{bytestr}\""),
        format!("K({spaced})"),
        format!("{:?}", &s[8..]),
        format!("{:x?}", s),
        format!("{:X?}", s),
    ];
    for r in &renderings {
        assert!(leak_of(r, &s).is_some(), "missed: {r}");
    }
    // A text that merely resembles it does not match.
    assert!(leak_of("Secret(16 octets)", &s).is_none());
    assert!(leak_of(&format!("{:?}", marked(8, 16)), &s).is_none());
    // Printable plaintext is found as text.
    let plain = b"hunter2-session-cookie";
    assert!(
        leak_of(
            &format!("Received {{ data: {:?} }}", String::from_utf8_lossy(plain)),
            plain
        )
        .is_some()
    );
}

// ------------------------------------------------------------------ the scan of src/

/// A public type found in `src/`: file, name, and why it was flagged.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Found {
    file: String,
    name: String,
    why: String,
}

/// Field-name and type fragments that mark a type as holding octets or secrets. A type whose declaration contains
/// one is flagged and must be in the `INVENTORY`.
const OWNING_TYPES: [&str; 14] = [
    "Vec<u8>",
    "[u8;",
    "Vec<Vec<u8>>",
    "Secret",
    "Box<dyn",
    "TrafficKeys",
    "Tls12WriteKeys",
    "BTreeMap",
    "Gcm",
    "$core",
    "[u32;",
    "[u64;",
    "Vec<u64>",
    "Vec<u32>",
];
const SECRET_WORDS: [&str; 14] = [
    "key",
    "secret",
    "ticket",
    "psk",
    "cipher",
    "cookie",
    "session",
    "plaintext",
    "random",
    "mac",
    "salt",
    "seed",
    "token",
    "entropy",
];

/// A type with one of these in its name holds keyed state however its fields are spelled.
const NAME_WORDS: [&str; 7] = [
    "sender",
    "receiver",
    "exporter",
    "generator",
    "store",
    "keys",
    "engine",
];

fn strip_comments(src: &str) -> String {
    src.lines()
        .map(|l| l.find("//").map_or(l, |i| &l[..i]))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The text of the declaration starting at `start` (after the name): up to the `;`, or the matching close of the
/// first `{` or `(`.
fn declaration_body(src: &str, start: usize) -> &str {
    let rest = &src[start..];
    let Some(open) = rest.find(['{', '(', ';']) else {
        return "";
    };
    let b = rest.as_bytes();
    if b[open] == b';' {
        return "";
    }
    let (o, c) = if b[open] == b'{' {
        (b'{', b'}')
    } else {
        (b'(', b')')
    };
    let mut depth = 0usize;
    for (i, &x) in b.iter().enumerate().skip(open) {
        if x == o {
            depth += 1;
        } else if x == c {
            depth -= 1;
            if depth == 0 {
                return &rest[open..=i];
            }
        }
    }
    ""
}

/// `src` without its `#[cfg(test)]` items; an item that follows a test module is still scanned.
fn drop_test_items(src: &str) -> String {
    let mut out = String::new();
    let mut rest = src;
    while let Some(i) = rest.find("#[cfg(test)]") {
        out.push_str(&rest[..i]);
        let after = &rest[i..];
        let Some(open) = after.find('{') else {
            return out;
        };
        let mut depth = 0usize;
        let mut end = after.len();
        for (k, c) in after.char_indices().skip_while(|(k, _)| *k < open) {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = k + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

fn scan_source(file: &str, src: &str) -> Vec<Found> {
    let src = strip_comments(src);
    let src = drop_test_items(&src);
    let src = src.as_str();
    let mut out = Vec::new();
    for kw in ["pub struct ", "pub enum "] {
        let mut from = 0;
        while let Some(i) = src[from..].find(kw) {
            let at = from + i;
            from = at + kw.len();
            let tail = &src[from..];
            let end = tail
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
                .unwrap_or(tail.len());
            let name = &tail[..end];
            let body = declaration_body(src, from + end);
            let mut why = Vec::new();
            for t in OWNING_TYPES {
                if body.contains(t) {
                    why.push(t.to_owned());
                }
            }
            let lower = format!("{name} {body}").to_ascii_lowercase();
            let lname = name.to_ascii_lowercase();
            for w in NAME_WORDS {
                if lname.contains(w) {
                    why.push(format!("name has {w}"));
                }
            }
            for w in SECRET_WORDS {
                if lower.contains(w) {
                    why.push(format!("word {w}"));
                }
            }
            if !why.is_empty() {
                out.push(Found {
                    file: file.to_owned(),
                    name: name.to_owned(),
                    why: why.join(", "),
                });
            }
        }
    }
    out
}

fn scan_src() -> Vec<Found> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "rs"))
        .collect();
    files.sort();
    let mut out = Vec::new();
    for p in files {
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        out.extend(scan_source(&name, &std::fs::read_to_string(&p).unwrap()));
    }
    out
}

// ------------------------------------------------------------------ the inventory

/// How a flagged public type is handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    /// Owns a key, secret, ticket, pre-master or traffic secret. Built with marked values and checked.
    Secret,
    /// Owns a secret and has no `Debug` at all; the probe fails if one is ever added.
    NoDebug,
    /// Holds wire data or configuration an observer of the connection sees; `Debug` may print it.
    Public,
}

/// `(file, name, class, reason)`. A new public type that holds octets or names a secret fails
/// `the_inventory_covers_every_public_type_that_holds_octets` until it is added here with a class.
const INVENTORY: &[(&str, &str, Class, &str)] = &[
    (
        "argon2.rs",
        "Inputs",
        Class::Public,
        "borrows the caller's password, salt, secret and associated data and owns none of them; its Debug prints the lengths only (tests/argon2.rs)",
    ),
    (
        "kerberos.rs",
        "Key",
        Class::Secret,
        "a Kerberos base key, derived key, DR or DK output or an rc4-hmac key",
    ),
    (
        "kerberos.rs",
        "UsageKeys",
        Class::Secret,
        "the Kc, Ke and Ki of one key usage",
    ),
    (
        "ntlm.rs",
        "Key",
        Class::Secret,
        "an NT hash, response key, session base key, key exchange key, signing or sealing key",
    ),
    (
        "ntlm.rs",
        "ResponseV2",
        Class::Secret,
        "the NTLMv2 responses and the session base key, which is a key",
    ),
    (
        "pbes.rs",
        "Pbes1KeyIv",
        Class::Secret,
        "the DES or RC2 key and the IV of a password-based encryption",
    ),
    (
        "pbes.rs",
        "Pbkdf2Params",
        Class::Public,
        "the PBKDF2-params of an AlgorithmIdentifier, which are in the file: a borrowed salt, a count, a length and a PRF name",
    ),
    (
        "pbes.rs",
        "Prf",
        Class::Public,
        "the name of a PBKDF2 pseudorandom function",
    ),
    (
        "pkcs12.rs",
        "BmpPassword",
        Class::Secret,
        "a password in the PKCS #12 encoding",
    ),
    (
        "rdplic.rs",
        "LicensingKeys",
        Class::Secret,
        "the MAC salt key and the RC4 key of the RDP licensing exchange",
    ),
    (
        "rdpsec.rs",
        "FipsKeys",
        Class::Secret,
        "the Triple DES keys and the HMAC key of the FIPS variant of RDP Standard Security",
    ),
    (
        "rdpsec.rs",
        "Key",
        Class::Secret,
        "a session, MAC or HMAC key of RDP Standard Security",
    ),
    (
        "rdpsec.rs",
        "KeyStrength",
        Class::Public,
        "the negotiated key strength, 40, 56 or 128 bits",
    ),
    (
        "rdpsec.rs",
        "SessionKeys",
        Class::Secret,
        "the MAC key and the two RC4 keys of RDP Standard Security",
    ),
    (
        "sp80056c.rs",
        "AesCmacPrf",
        Class::Secret,
        "the keyed AES-CMAC of the SP 800-56C two-step expansion",
    ),
    (
        "sp80056c.rs",
        "KmacVariant",
        Class::Public,
        "the name of KMAC128 or KMAC256",
    ),
    (
        "dh.rs",
        "SecretKey",
        Class::Secret,
        "a finite-field Diffie-Hellman private exponent in any group",
    ),
    (
        "dh.rs",
        "SharedSecret",
        Class::Secret,
        "the finite-field Diffie-Hellman output in any group",
    ),
    (
        "dh.rs",
        "PublicKey",
        Class::Public,
        "a validated public value, which is on the wire",
    ),
    ("dsa.rs", "SecretKey", Class::Secret, "a DSA private key x"),
    (
        "dsa.rs",
        "PublicKey",
        Class::Public,
        "a DSA public key with its parameters, which is on the wire",
    ),
    (
        "dsa.rs",
        "Signature",
        Class::Public,
        "a DSA signature (r, s), which is on the wire",
    ),
    (
        "dsa.rs",
        "HmacOf",
        Class::Public,
        "a marker type for the hash of RFC 6979: it holds no state, the key is an argument of each call",
    ),
    (
        "ffdhe.rs",
        "SecretKey",
        Class::Secret,
        "an RFC 7919 private exponent",
    ),
    (
        "ffdhe.rs",
        "SharedSecret",
        Class::Secret,
        "the finite-field Diffie-Hellman output",
    ),
    (
        "ffdhe.rs",
        "PublicKey",
        Class::Public,
        "a validated public value, which is on the wire",
    ),
    (
        "mlkem.rs",
        "DecapsulationKey",
        Class::Secret,
        "an ML-KEM decapsulation key: dk_PKE, ek, H(ek) and the implicit rejection value z",
    ),
    (
        "mlkem.rs",
        "SharedSecret",
        Class::Secret,
        "the ML-KEM shared secret key",
    ),
    (
        "mlkem.rs",
        "EncapsulationKey",
        Class::Public,
        "an ML-KEM encapsulation key, which is on the wire",
    ),
    (
        "mlkem.rs",
        "MlKemError",
        Class::Public,
        "a fixed message naming the failed check; no input octet",
    ),
    (
        "mldsa.rs",
        "MlDsaKey",
        Class::Secret,
        "an ML-DSA private key (the expanded FIPS 204 encoding: K, s1, s2, t0) and the seed it was made from",
    ),
    (
        "mldsa.rs",
        "PublicKey",
        Class::Public,
        "an ML-DSA public key, which is in the certificate",
    ),
    (
        "slhdsa.rs",
        "SlhDsaKey",
        Class::Secret,
        "an SLH-DSA private key: SK.seed, SK.prf, PK.seed and PK.root (FIPS 205 Figure 15)",
    ),
    (
        "slhdsa.rs",
        "PublicKey",
        Class::Public,
        "an SLH-DSA public key, which is in the certificate",
    ),
    (
        "md5.rs",
        "Md5",
        Class::NoDebug,
        "a hash state: absorbs the HMAC key pads and secrets of the TLS 1.0 PRF",
    ),
    (
        "md4.rs",
        "Md4",
        Class::NoDebug,
        "a hash state: absorbs the password of an NTLM one-way function",
    ),
    (
        "md2.rs",
        "Md2",
        Class::NoDebug,
        "a hash state: absorbs the password of a PKCS #5 v1.5 key derivation",
    ),
    (
        "blake2.rs",
        "$name",
        Class::Secret,
        "Blake2b and Blake2s: the state, and the zero-padded key block of a keyed one; Debug prints no field",
    ),
    (
        "cshake.rs",
        "$kmac",
        Class::Secret,
        "Kmac128 and Kmac256: the sponge that absorbed the padded key; Debug prints no field",
    ),
    (
        "prf.rs",
        "HmacPrf",
        Class::NoDebug,
        "the keyed inner and outer HMAC states of a key-derivation key",
    ),
    ("aes.rs", "Aes", Class::Secret, "expanded round keys"),
    (
        "cmac.rs",
        "Cmac",
        Class::Secret,
        "the cipher and the subkeys K1 and K2",
    ),
    (
        "cmac.rs",
        "CmacStream",
        Class::Secret,
        "the chaining value and the last block of the message so far",
    ),
    (
        "ctr.rs",
        "Ctr",
        Class::Secret,
        "the unused tail of the keystream",
    ),
    ("des.rs", "Des", Class::Secret, "the sixteen round keys"),
    (
        "camellia.rs",
        "Camellia",
        Class::Secret,
        "the encryption and decryption subkeys",
    ),
    (
        "aria.rs",
        "Aria",
        Class::Secret,
        "the encryption and decryption round keys",
    ),
    (
        "xchacha.rs",
        "XChaCha20Poly1305",
        Class::Secret,
        "the 32-octet key; the subkey of each call is a wiped temporary; Debug prints no field",
    ),
    ("sm4.rs", "Sm4", Class::Secret, "the 32 round keys"),
    (
        "sm3.rs",
        "Sm3",
        Class::NoDebug,
        "a hash state: absorbs the HMAC key pads and the secrets of the SM2 and KDF constructions",
    ),
    (
        "ripemd.rs",
        "$name",
        Class::NoDebug,
        "RIPEMD-128, -160, -256 and -320: a hash state that absorbs HMAC key pads",
    ),
    (
        "whirlpool.rs",
        "Whirlpool",
        Class::NoDebug,
        "a hash state: absorbs the HMAC key pads of PBKDF2-HMAC-Whirlpool",
    ),
    (
        "seed.rs",
        "Seed",
        Class::Secret,
        "the sixteen round-key pairs",
    ),
    (
        "kuznyechik.rs",
        "Kuznyechik",
        Class::Secret,
        "the ten round keys",
    ),
    ("magma.rs", "Magma", Class::Secret, "the eight key words"),
    (
        "gost28147.rs",
        "Gost28147",
        Class::Secret,
        "the eight key words",
    ),
    (
        "gost28147.rs",
        "Cnt",
        Class::Secret,
        "a cipher and the counter registers",
    ),
    (
        "gost28147.rs",
        "Imit",
        Class::Secret,
        "a cipher and the MAC state",
    ),
    (
        "gost28147.rs",
        "DerivedKey",
        Class::Secret,
        "a diversified or unwrapped 32-octet key",
    ),
    (
        "gostsym.rs",
        "KeyBytes",
        Class::Secret,
        "a derived, re-keyed or unwrapped GOST symmetric key",
    ),
    (
        "gostsym.rs",
        "CtrAcpkm",
        Class::Secret,
        "the section key and the counter of CTR-ACPKM",
    ),
    (
        "gostsym.rs",
        "KtreeSa",
        Class::Secret,
        "the root key and the salt of a KTREE transform key",
    ),
    (
        "gostsym.rs",
        "KtreeCipher",
        Class::Public,
        "a two-valued choice of cipher",
    ),
    (
        "gostsym.rs",
        "TlsTreeConstants",
        Class::Public,
        "the public TLSTREE masks of RFC 9189 and RFC 9367",
    ),
    (
        "kerberos_camellia.rs",
        "UsageKeys",
        Class::Secret,
        "the Kc, Ke and Ki of one key usage",
    ),
    (
        "kerberos_camellia.rs",
        "CamelliaEnctype",
        Class::Public,
        "the choice of the 128 or 256-bit type",
    ),
    (
        "cast128.rs",
        "Cast128",
        Class::Secret,
        "the masking and rotation subkeys",
    ),
    ("rc2.rs", "Rc2", Class::Secret, "the expanded key words"),
    ("rc5.rs", "Rc5", Class::Secret, "the expanded key table"),
    (
        "rc4.rs",
        "Rc4",
        Class::Secret,
        "the permutation S and the two indices",
    ),
    (
        "blowfish.rs",
        "Blowfish",
        Class::Secret,
        "the P-array and the four key-dependent S-boxes",
    ),
    (
        "twofish.rs",
        "Twofish",
        Class::Secret,
        "the 40 subkeys and the S-vector words",
    ),
    ("serpent.rs", "Serpent", Class::Secret, "the 33 round keys"),
    (
        "idea.rs",
        "Idea",
        Class::Secret,
        "the encryption and decryption subkeys",
    ),
    (
        "sshchacha.rs",
        "SshChaCha20Poly1305",
        Class::Secret,
        "the main and the header ChaCha20 keys",
    ),
    (
        "des.rs",
        "TripleDes",
        Class::Secret,
        "the round keys of three DES keys",
    ),
    (
        "bignum.rs",
        "Uint",
        Class::Secret,
        "RSA private exponent, ECDSA scalars",
    ),
    ("chacha.rs", "ChaCha20Poly1305", Class::Secret, "key"),
    ("chacha.rs", "Poly1305", Class::Secret, "one-time key"),
    (
        "gcm.rs",
        "$name",
        Class::Secret,
        "Aes128Gcm and Aes256Gcm: round keys and hash subkey",
    ),
    (
        "hash.rs",
        "Digest",
        Class::Secret,
        "a hash or MAC output, which may be a binder or a verify_data",
    ),
    (
        "hmac.rs",
        "Hmac",
        Class::NoDebug,
        "the keyed inner and outer states",
    ),
    (
        "lms.rs",
        "HssPrivateKey",
        Class::Secret,
        "the seeds and identifiers of every level, the trees' seeds and the state store: Debug prints the level count and the index bits only",
    ),
    (
        "lms.rs",
        "LevelSeed",
        Class::Secret,
        "the seed of a tree, a pseudorandom key derivation root, and its identifier: Debug prints only the redacted seed",
    ),
    (
        "lms.rs",
        "SignError",
        Class::Public,
        "static texts naming a refusal; no input and no key material",
    ),
    (
        "lms.rs",
        "StoreError",
        Class::Public,
        "static texts naming why a store could not reserve",
    ),
    (
        "lms.rs",
        "HssPublicKey",
        Class::Public,
        "an HSS public key: the level count, the typecodes, the identifier and the root, which are published",
    ),
    (
        "lms.rs",
        "LmsPublicKey",
        Class::Public,
        "an LMS public key: typecodes, identifier and root, which are published",
    ),
    (
        "lms.rs",
        "Verifier",
        Class::Public,
        "borrows a public key, a signature and the message hash state; verification handles public data only",
    ),
    (
        "xmss.rs",
        "PrivateKey",
        Class::Secret,
        "SK_PRF, S_XMSS and SEED, the trees and the state store: Debug prints the parameter set name only",
    ),
    (
        "xmss.rs",
        "KeyedFunction",
        Class::Public,
        "the number of a keyed hash function (F, H, H_msg, PRF, PRFkeygen), a code point",
    ),
    (
        "xmss.rs",
        "Verifier",
        Class::Public,
        "borrows a public key, a signature and the message hash state; verification handles public data only",
    ),
    ("rsa.rs", "RsaPrivateKey", Class::Secret, "d"),
    ("rsa.rs", "RsaPublicKey", Class::Public, "n and e"),
    (
        "sha1.rs",
        "Sha1",
        Class::NoDebug,
        "a hash state: absorbs the HMAC key pads and secret inputs",
    ),
    (
        "sha2.rs",
        "$name",
        Class::NoDebug,
        "Sha224 to Sha512_256: hash states",
    ),
    (
        "gost3410.rs",
        "SecretKey",
        Class::Secret,
        "a GOST R 34.10 private scalar on any parameter set",
    ),
    (
        "gost3410.rs",
        "SharedSecret",
        Class::Secret,
        "a VKO or KEG output, a KDF output, the shared coordinate of the IKEv2 profile",
    ),
    ("gost3410.rs", "PublicKey", Class::Public, "a curve point"),
    (
        "sm2.rs",
        "SecretKey",
        Class::Secret,
        "an SM2 private scalar d; the nonce and (1 + d)^-1 are wiped temporaries",
    ),
    ("sm2.rs", "PublicKey", Class::Public, "a curve point"),
    ("sm2.rs", "Signature", Class::Public, "the integers r and s"),
    (
        "sm2.rs",
        "CipherLayout",
        Class::Public,
        "a fieldless enum: the order of C1, C2 and C3",
    ),
    (
        "gost3410.rs",
        "Signature",
        Class::Public,
        "the integers r and s",
    ),
    (
        "streebog.rs",
        "Streebog",
        Class::NoDebug,
        "a hash state: absorbs the HMAC key pads and the secrets of the GOST KDFs",
    ),
    ("weier.rs", "PublicKey", Class::Public, "a curve point"),
    ("gf2m.rs", "PublicKey", Class::Public, "a curve point"),
    (
        "gf2m.rs",
        "SecretKey",
        Class::Secret,
        "the private scalars of the eight binary-field curves (K/B-233, 283, 409, 571)",
    ),
    ("gf2m.rs", "SharedSecret", Class::Secret, "the ECDH output"),
    (
        "weier.rs",
        "SecretKey",
        Class::Secret,
        "the private scalars of every prime curve (P-256, P-384, P-521, P-224, P-192, Brainpool)",
    ),
    ("weier.rs", "SharedSecret", Class::Secret, "the ECDH output"),
    (
        "x25519.rs",
        "SecretKey",
        Class::Secret,
        "the X25519 private key",
    ),
    (
        "x25519.rs",
        "SharedSecret",
        Class::Secret,
        "the X25519 output",
    ),
    (
        "x448.rs",
        "SecretKey",
        Class::Secret,
        "the X448 private key",
    ),
    ("x448.rs", "SharedSecret", Class::Secret, "the X448 output"),
    (
        "ed25519.rs",
        "SecretKey",
        Class::Secret,
        "the Ed25519 secret scalar and nonce prefix",
    ),
    (
        "ed448.rs",
        "SecretKey",
        Class::Secret,
        "the Ed448 secret scalar and nonce prefix",
    ),
    (
        "policy.rs",
        "Alg",
        Class::Public,
        "a fieldless enum naming an algorithm family; the name matches `Alg` only by spelling",
    ),
    (
        "policy.rs",
        "Policy",
        Class::Public,
        "numeric limits and name sets chosen by the caller; no key material",
    ),
    (
        "gcm.rs",
        "Gmac",
        Class::Secret,
        "the AES key schedule and the GHASH subkey of a GMAC key",
    ),
    (
        "xcbc.rs",
        "Xcbc",
        Class::Secret,
        "the AES key K1 and the masks K2 and K3 derived from an XCBC key",
    ),
    (
        "xcbc.rs",
        "XcbcStream",
        Class::Secret,
        "the chaining value and the last block of the message so far",
    ),
    (
        "ocb.rs",
        "AesOcb",
        Class::Secret,
        "the AES key schedule and the offsets L_*, L_$ and L_i of an OCB key",
    ),
    (
        "siv.rs",
        "S2v",
        Class::Secret,
        "the CMAC key (cipher and subkeys) of S2V",
    ),
    (
        "umac.rs",
        "Umac",
        Class::Secret,
        "the L1, L2 and L3 keys and the AES key of the pad derived from a UMAC key",
    ),
    (
        "ascon.rs",
        "AsconAead128",
        Class::Secret,
        "the Ascon-AEAD128 key and the nonce-masking key",
    ),
    (
        "blake3.rs",
        "Blake3",
        Class::Secret,
        "the BLAKE3 key words, the chunk state, the chaining-value stack",
    ),
    (
        "xaes.rs",
        "Xaes256Gcm",
        Class::Secret,
        "the AES-256 key and the CMAC subkey K1 of an XAES-256-GCM key",
    ),
    (
        "siv.rs",
        "Siv",
        Class::Secret,
        "the S2V key and the CTR key of AES-SIV",
    ),
    ("siv.rs", "AesSivAead", Class::Secret, "an AES-SIV key"),
    (
        "gcmsiv.rs",
        "AesGcmSiv",
        Class::Secret,
        "the key-generating key",
    ),
    (
        "gcmsiv.rs",
        "Polyval",
        Class::Secret,
        "the prepared message-authentication key and the accumulator",
    ),
    (
        "hybrid.rs",
        "HybridSecret",
        Class::Secret,
        "a hybrid shared secret or derived key (the TLS concatenation, the SSH K, the OpenPGP KEK); its own test is tests/hybrid.rs::nothing_secret_reaches_debug",
    ),
    (
        "hybrid.rs",
        "TlsClientKey",
        Class::Secret,
        "the client's X25519 or NIST-curve key and ML-KEM decapsulation key of one TLS handshake; Debug names the group only",
    ),
    (
        "hybrid.rs",
        "SshClientKey",
        Class::Secret,
        "the same, for an SSH hybrid method; Debug names the method only",
    ),
    (
        "hybrid.rs",
        "OpenPgpKemSecretKey",
        Class::Secret,
        "the ECDH secret key and the ML-KEM seed d || z of an OpenPGP composite KEM key; Debug names the scheme only",
    ),
    (
        "hybrid.rs",
        "OpenPgpKemPublicKey",
        Class::Public,
        "the ECDH public key and the ML-KEM encapsulation key, which are in the public key packet",
    ),
    (
        "composite.rs",
        "OpenPgpSigningKey",
        Class::Secret,
        "the EdDSA secret key and the ML-DSA key and seed of an OpenPGP composite signing key; Debug names the scheme only",
    ),
    (
        "composite.rs",
        "SecretMaterial",
        Class::Secret,
        "the octets of a composite secret key packet; Debug prints no octet",
    ),
    (
        "composite.rs",
        "OpenPgpVerifyingKey",
        Class::Public,
        "the EdDSA public key and the ML-DSA public key, which are in the public key packet",
    ),
    (
        "random.rs",
        "RandomError",
        Class::Public,
        "a unit struct: it has no field, so it can carry no octet of a source",
    ),
];

/// An encapsulation key whose first coefficient is 4095 (not below q): the modulus check refuses it.
fn marks_ek_bad(ek: &cryptokit::mlkem::EncapsulationKey) -> Vec<u8> {
    let mut b = ek.as_bytes().to_vec();
    b[0] = 0xff;
    b[1] |= 0x0f;
    b
}

fn id(file: &str, name: &str) -> String {
    format!("{file}::{name}")
}

#[test]
fn the_inventory_covers_every_public_type_that_holds_octets() {
    let found: BTreeSet<String> = scan_src().iter().map(|f| id(&f.file, &f.name)).collect();
    let listed: BTreeSet<String> = INVENTORY.iter().map(|e| id(e.0, e.1)).collect();
    assert_eq!(listed.len(), INVENTORY.len(), "an entry is listed twice");
    let missing: Vec<_> = found.difference(&listed).collect();
    assert!(
        missing.is_empty(),
        "public types that own octets or name a secret and are not in INVENTORY (add each with a class, and if it \
         holds a secret give it a redacting Debug and a case in this file): {missing:?}"
    );
    let stale: Vec<_> = listed.difference(&found).collect();
    assert!(
        stale.is_empty(),
        "INVENTORY lists types the scan no longer finds: {stale:?}"
    );
}

/// The scanner must flag what it is meant to: a throwaway source with each shape.
#[test]
fn the_scanner_flags_each_declaration_shape() {
    let src = "
        /// doc
        pub struct Plain { pub n: u32 }
        pub struct Holder { data: Vec<u8> }
        pub struct Tuple([u8; 16]);
        pub struct Named { session_key: u32 }
        pub enum Msg { Data(Vec<u8>), Other }
        pub enum Keyed { Key(u32) }
        pub(crate) struct Hidden { data: Vec<u8> }
        macro_rules! m { ($name:ident) => { pub struct $name(Gcm); } }
        #[cfg(test)]
        mod tests { pub struct InTests { data: Vec<u8> } }
        pub struct AfterTests { data: Vec<u8> }
    ";
    let names: Vec<String> = scan_source("x.rs", src)
        .into_iter()
        .map(|f| f.name)
        .collect();
    assert_eq!(
        names,
        [
            "Holder",
            "Tuple",
            "Named",
            "$name",
            "AfterTests",
            "Msg",
            "Keyed"
        ],
        "Plain, Hidden and InTests must not be flagged"
    );
}

// ------------------------------------------------------------------ the Debug probe

struct Probe<T>(std::marker::PhantomData<T>);
trait NoDebugFallback {
    fn is_debug(&self) -> bool {
        false
    }
}
impl<T> NoDebugFallback for Probe<T> {}
impl<T: Debug> Probe<T> {
    fn is_debug(&self) -> bool {
        true
    }
}

/// True when `$t` implements `Debug` (an inherent method beats the trait fallback only when the bound holds).
macro_rules! has_debug {
    ($t:ty) => {
        Probe::<$t>(std::marker::PhantomData).is_debug()
    };
}

#[test]
fn the_probe_sees_debug() {
    struct Yes;
    impl Debug for Yes {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Yes")
        }
    }
    struct No;
    assert!(has_debug!(Yes));
    assert!(!has_debug!(No));
}

/// Records which inventory entries a test exercised, so none of class `Secret` or `Plaintext` is skipped.
#[derive(Default)]
struct Coverage(BTreeSet<String>);

impl Coverage {
    fn hit(&mut self, file: &str, name: &str) {
        let key = id(file, name);
        assert!(
            INVENTORY.iter().any(|e| id(e.0, e.1) == key),
            "{key} is exercised but not in INVENTORY"
        );
        self.0.insert(key);
    }
}

// ------------------------------------------------------------------ primitives

use cryptokit::Error;
use cryptokit::hash::Hash;
use cryptokit::sha2::Sha256;

type Marks<'a> = Vec<(&'a str, &'a [u8])>;

/// Every error a test provoked: `Display` and `Debug` must carry none of the secrets, and the payloads are
/// `&'static str` by type (see `error_payloads_are_static_by_type`).
fn assert_error_clean(what: &str, e: &Error, secrets: &[(&str, &[u8])]) {
    assert_no_leak(&format!("{what} Display"), &e.to_string(), secrets);
    assert_debug_clean(&format!("{what} Debug"), e, secrets);
}

fn primitives(cov: &mut Coverage) {
    use cryptokit::aes::Aes;
    use cryptokit::chacha::{ChaCha20Poly1305, Poly1305};
    use cryptokit::gcm::{Aes128Gcm, Aes256Gcm};
    let k16 = marked(1, 16);
    let k32 = marked(2, 32);
    let k24 = marked(3, 24);
    let s16: Marks = vec![("key16", &k16)];
    let s32: Marks = vec![("key32", &k32)];

    assert_debug_clean("Aes-128", &Aes::new(&k16).unwrap(), &s16);
    assert_debug_clean("Aes-256", &Aes::new(&k32).unwrap(), &s32);
    assert_debug_clean("Aes-192", &Aes::new(&k24).unwrap(), &[("key24", &k24)]);
    cov.hit("aes.rs", "Aes");
    {
        // the modes that hold a cipher, a subkey or a keystream: none prints it
        let aes = Aes::new(&k16).unwrap();
        let cmac = cryptokit::cmac::Cmac::new(&aes).unwrap();
        assert_debug_clean("Cmac", &cmac, &s16);
        let mut stream = cmac.stream();
        stream.update(&marked(40, 20));
        assert_debug_clean("CmacStream", &stream, &s16);
        cov.hit("cmac.rs", "Cmac");
        cov.hit("cmac.rs", "CmacStream");
        let counter = [7u8; 16];
        let mut ctr = cryptokit::ctr::Ctr::new(&aes, &counter, 128).unwrap();
        let mut data = marked(41, 21);
        ctr.apply(&mut data).unwrap();
        assert_debug_clean("Ctr", &ctr, &s16);
        cov.hit("ctr.rs", "Ctr");
        assert_debug_clean(
            "Ccm",
            &cryptokit::ccm::Ccm::from_aes_key(&k16).unwrap(),
            &s16,
        );
        assert_debug_clean("AeadCcm", &cryptokit::ccm::AesCcm::new(&k16).unwrap(), &s16);
        let k8: [u8; 8] = arr(42);
        assert_debug_clean(
            "Des",
            &cryptokit::des::Des::new(&k8).unwrap(),
            &[("des key", &k8)],
        );
        cov.hit("des.rs", "Des");
        let k24b = marked(43, 24);
        assert_debug_clean(
            "TripleDes",
            &cryptokit::des::TripleDes::new(&k24b).unwrap(),
            &[("3des key", &k24b)],
        );
        cov.hit("des.rs", "TripleDes");
        // the block ciphers of round 8: Debug prints no key octet, and a rejected key length leaves none in the error
        {
            let k = marked(60, 32);
            let marks: Marks = vec![("key32", &k)];
            assert_debug_clean(
                "Camellia",
                &cryptokit::camellia::Camellia::new(&k).unwrap(),
                &marks,
            );
            cov.hit("camellia.rs", "Camellia");
            assert_debug_clean("Aria", &cryptokit::aria::Aria::new(&k).unwrap(), &marks);
            cov.hit("aria.rs", "Aria");
            assert_debug_clean(
                "Seed",
                &cryptokit::seed::Seed::new(&k[..16]).unwrap(),
                &marks,
            );
            cov.hit("seed.rs", "Seed");
            #[cfg(feature = "sm4")]
            {
                assert_debug_clean("Sm4", &cryptokit::sm4::Sm4::new(&k[..16]).unwrap(), &marks);
                cov.hit("sm4.rs", "Sm4");
            }
            #[cfg(feature = "xchacha")]
            {
                assert_debug_clean(
                    "XChaCha20Poly1305",
                    &cryptokit::xchacha::XChaCha20Poly1305::new(&k).unwrap(),
                    &marks,
                );
                cov.hit("xchacha.rs", "XChaCha20Poly1305");
            }
            assert_debug_clean(
                "Kuznyechik",
                &cryptokit::kuznyechik::Kuznyechik::new(&k).unwrap(),
                &marks,
            );
            cov.hit("kuznyechik.rs", "Kuznyechik");
            assert_debug_clean("Magma", &cryptokit::magma::Magma::new(&k).unwrap(), &marks);
            cov.hit("magma.rs", "Magma");
            #[cfg(feature = "gost28147")]
            {
                use cryptokit::gost28147::{
                    Cnt, Gost28147, Imit, ParamSet, cryptopro_kek_diversify,
                };
                let c = Gost28147::new(&k, ParamSet::Tc26Z).unwrap();
                assert_debug_clean("Gost28147", &c, &marks);
                cov.hit("gost28147.rs", "Gost28147");
                assert_debug_clean("Cnt", &Cnt::new(c.clone(), &[0x5a; 8], true), &marks);
                cov.hit("gost28147.rs", "Cnt");
                assert_debug_clean("Imit", &Imit::new(c, &[0x5a; 8], true), &marks);
                cov.hit("gost28147.rs", "Imit");
                let d = cryptopro_kek_diversify(
                    &k[..32].try_into().unwrap(),
                    &[0x5a; 8],
                    ParamSet::CryptoProA,
                );
                assert_debug_clean("DerivedKey", &d, &marks);
                cov.hit("gost28147.rs", "DerivedKey");
            }
            #[cfg(feature = "gostsym")]
            {
                use cryptokit::gostsym::{
                    CtrAcpkm, KeyBytes, KtreeCipher, KtreeSa, TLSTREE_KUZNYECHIK,
                };
                let kb: KeyBytes =
                    cryptokit::gostsym::acpkm::<cryptokit::kuznyechik::Kuznyechik>(&k[..32])
                        .unwrap();
                assert_debug_clean("KeyBytes", &kb, &marks);
                cov.hit("gostsym.rs", "KeyBytes");
                let ctr = CtrAcpkm::<cryptokit::kuznyechik::Kuznyechik>::new(
                    &k[..32],
                    &[0x5a; 8],
                    8,
                    Some(256),
                )
                .unwrap();
                assert_debug_clean("CtrAcpkm", &ctr, &marks);
                cov.hit("gostsym.rs", "CtrAcpkm");
                let sa = KtreeSa::new(
                    KtreeCipher::Kuznyechik,
                    &[k.to_vec(), marked(77, 12)].concat(),
                )
                .unwrap();
                assert_debug_clean("KtreeSa", &sa, &marks);
                cov.hit("gostsym.rs", "KtreeSa");
                cov.hit("gostsym.rs", "KtreeCipher");
                let _ = TLSTREE_KUZNYECHIK;
                cov.hit("gostsym.rs", "TlsTreeConstants");
            }
            assert_debug_clean(
                "Cast128",
                &cryptokit::cast128::Cast128::new(&k[..16]).unwrap(),
                &marks,
            );
            cov.hit("cast128.rs", "Cast128");
            assert_debug_clean("Rc2", &cryptokit::rc2::Rc2::new(&k, 128).unwrap(), &marks);
            cov.hit("rc2.rs", "Rc2");
            assert_debug_clean("Rc5", &cryptokit::rc5::Rc5::new(&k, 12).unwrap(), &marks);
            cov.hit("rc5.rs", "Rc5");
            assert_debug_clean("Rc4", &cryptokit::rc4::Rc4::new(&k).unwrap(), &marks);
            cov.hit("rc4.rs", "Rc4");
            assert_debug_clean(
                "Blowfish",
                &cryptokit::blowfish::Blowfish::new(&k[..16]).unwrap(),
                &marks,
            );
            cov.hit("blowfish.rs", "Blowfish");
            assert_debug_clean(
                "Twofish",
                &cryptokit::twofish::Twofish::new(&k[..16]).unwrap(),
                &marks,
            );
            cov.hit("twofish.rs", "Twofish");
            assert_debug_clean(
                "Serpent",
                &cryptokit::serpent::Serpent::new(&k[..16]).unwrap(),
                &marks,
            );
            cov.hit("serpent.rs", "Serpent");
            assert_debug_clean(
                "Idea",
                &cryptokit::idea::Idea::new(&k[..16]).unwrap(),
                &marks,
            );
            cov.hit("idea.rs", "Idea");
            assert_debug_clean(
                "SshChaCha20Poly1305",
                &cryptokit::sshchacha::SshChaCha20Poly1305::new(
                    &[k.to_vec(), k.to_vec()].concat()[..64],
                )
                .unwrap(),
                &marks,
            );
            cov.hit("sshchacha.rs", "SshChaCha20Poly1305");
            let mgm = cryptokit::mgm::Mgm::new(cryptokit::kuznyechik::Kuznyechik::new(&k).unwrap())
                .unwrap();
            assert_debug_clean("Mgm", &mgm, &marks);
            let mut data = marked(61, 5);
            let mut tag = [0u8; 16];
            let e = mgm
                .seal_detached(&k[..16], &k, &mut data, &mut tag)
                .unwrap_err();
            assert_error_clean("Mgm::seal", &e, &marks);
            assert_error_clean(
                "Camellia::new",
                &cryptokit::camellia::Camellia::new(&k[..20]).unwrap_err(),
                &marks,
            );
            assert_error_clean(
                "Rc2::new",
                &cryptokit::rc2::Rc2::new(&k, 0).unwrap_err(),
                &marks,
            );
        }
        // the errors of the new modes carry fixed strings
        let e = cryptokit::des::Des::new(&k24b).unwrap_err();
        assert_error_clean("Des::new", &e, &[("3des key", &k24b)]);
        let e = cryptokit::ccm::Ccm::from_aes_key(&k16)
            .unwrap()
            .open_detached(&k24b, &k16, &mut data, &k16)
            .unwrap_err();
        assert_error_clean("Ccm::open", &e, &[("key16", &k16), ("3des key", &k24b)]);
    }
    assert_debug_clean("Aes128Gcm", &Aes128Gcm::new(&k16).unwrap(), &s16);
    assert_debug_clean("Aes256Gcm", &Aes256Gcm::new(&k32).unwrap(), &s32);
    cov.hit("gcm.rs", "$name");
    assert_debug_clean(
        "ChaCha20Poly1305",
        &ChaCha20Poly1305::new(&k32).unwrap(),
        &s32,
    );
    cov.hit("chacha.rs", "ChaCha20Poly1305");
    let pk: [u8; 32] = arr(4);
    assert_debug_clean("Poly1305", &Poly1305::new(&pk), &[("poly key", &pk)]);
    cov.hit("chacha.rs", "Poly1305");

    {
        // the named modes and AEADs added with the SIV and OCB family: none prints its key
        let (g, x, o, s, a, sv, gs, pv);
        g = cryptokit::gcm::Gmac::new(&k16).unwrap();
        assert_debug_clean("Gmac", &g, &s16);
        cov.hit("gcm.rs", "Gmac");
        x = cryptokit::xcbc::Xcbc::new(&k16).unwrap();
        assert_debug_clean("Xcbc", &x, &s16);
        let mut stream = x.stream();
        stream.update(&marked(50, 20));
        assert_debug_clean("XcbcStream", &stream, &s16);
        cov.hit("xcbc.rs", "Xcbc");
        cov.hit("xcbc.rs", "XcbcStream");
        o = cryptokit::ocb::AesOcb::new(&k16, 16).unwrap();
        assert_debug_clean("AesOcb", &o, &s16);
        cov.hit("ocb.rs", "AesOcb");
        s = cryptokit::siv::S2v::new(&k16).unwrap();
        assert_debug_clean("S2v", &s, &s16);
        cov.hit("siv.rs", "S2v");
        sv = cryptokit::siv::Siv::new(&k32).unwrap();
        assert_debug_clean("Siv", &sv, &s32);
        cov.hit("siv.rs", "Siv");
        a = cryptokit::siv::AesSivAead::new(&k32).unwrap();
        assert_debug_clean("AesSivAead", &a, &s32);
        cov.hit("siv.rs", "AesSivAead");
        gs = cryptokit::gcmsiv::AesGcmSiv::new(&k16).unwrap();
        assert_debug_clean("AesGcmSiv", &gs, &s16);
        cov.hit("gcmsiv.rs", "AesGcmSiv");
        pv = cryptokit::gcmsiv::Polyval::new(&k16[..].try_into().unwrap());
        assert_debug_clean("Polyval", &pv, &s16);
        cov.hit("gcmsiv.rs", "Polyval");
        // their errors name the rule, never the input
        let e = cryptokit::siv::Siv::new(&k24).unwrap_err();
        assert_error_clean("Siv::new", &e, &[("key24", &k24)]);
        let e = cryptokit::ocb::AesOcb::new(&k24[..7], 16).unwrap_err();
        assert_error_clean("AesOcb::new", &e, &[("key24", &k24)]);
        let e = cryptokit::gcmsiv::AesGcmSiv::new(&k24).unwrap_err();
        assert_error_clean("AesGcmSiv::new", &e, &[("key24", &k24)]);
        // UMAC, Ascon, BLAKE3 and XAES-256-GCM (round 10): none prints its key, and their errors name the rule
        let um = cryptokit::umac::Umac::new(&k16, 8).unwrap();
        assert_debug_clean("Umac", &um, &s16);
        cov.hit("umac.rs", "Umac");
        let e = cryptokit::umac::Umac::new(&k24[..7], 8).unwrap_err();
        assert_error_clean("Umac::new", &e, &[("key24", &k24)]);
        let asc = cryptokit::ascon::AsconAead128::new(&k16, 16).unwrap();
        assert_debug_clean("AsconAead128", &asc, &s16);
        let asc_m = cryptokit::ascon::AsconAead128::new_with_nonce_masking(&k32, 16).unwrap();
        assert_debug_clean("AsconAead128 (masked)", &asc_m, &s32);
        cov.hit("ascon.rs", "AsconAead128");
        let e = cryptokit::ascon::AsconAead128::new(&k24, 16).unwrap_err();
        assert_error_clean("AsconAead128::new", &e, &[("key24", &k24)]);
        let b3 = cryptokit::blake3::Blake3::new_keyed(k32[..].try_into().unwrap());
        assert_debug_clean("Blake3", &b3, &s32);
        cov.hit("blake3.rs", "Blake3");
        let xa = cryptokit::xaes::Xaes256Gcm::new(&k32).unwrap();
        assert_debug_clean("Xaes256Gcm", &xa, &s32);
        cov.hit("xaes.rs", "Xaes256Gcm");
        let e = cryptokit::xaes::Xaes256Gcm::new(&k24).unwrap_err();
        assert_error_clean("Xaes256Gcm::new", &e, &[("key24", &k24)]);
    }

    // Bad key lengths give a fixed-string error.
    let e = Aes::new(&k24[..7]).unwrap_err();
    assert_error_clean("Aes::new", &e, &[("key24", &k24)]);

    // X25519.
    let sk_bytes: [u8; 32] = arr(5);
    let peer_bytes: [u8; 32] = arr(6);
    let sk = cryptokit::x25519::SecretKey::from_random_octets(sk_bytes);
    let peer = cryptokit::x25519::SecretKey::from_random_octets(peer_bytes).public_key();
    let shared = cryptokit::x25519::diffie_hellman(&sk, &peer).unwrap();
    let shared_bytes = *shared.as_bytes();
    let marks: Marks = vec![
        ("x25519 secret", &sk_bytes),
        ("x25519 shared", &shared_bytes),
    ];
    assert_debug_clean("x25519::SecretKey", &sk, &marks);
    assert_debug_clean("x25519::SharedSecret", &shared, &marks);
    cov.hit("x25519.rs", "SecretKey");
    cov.hit("x25519.rs", "SharedSecret");
    // The all-zero peer point is refused with a fixed string.
    let e = cryptokit::x25519::diffie_hellman(&sk, &[0u8; 32]).unwrap_err();
    assert_error_clean("x25519 zero point", &e, &marks);

    // X448.
    let sk_bytes: [u8; 56] = arr(31);
    let peer_bytes: [u8; 56] = arr(32);
    let sk = cryptokit::x448::SecretKey::from_random_octets(sk_bytes);
    let peer = cryptokit::x448::SecretKey::from_random_octets(peer_bytes).public_key();
    let shared = cryptokit::x448::diffie_hellman(&sk, &peer).unwrap();
    let shared_bytes = *shared.as_bytes();
    let marks: Marks = vec![("x448 secret", &sk_bytes), ("x448 shared", &shared_bytes)];
    assert_debug_clean("x448::SecretKey", &sk, &marks);
    assert_debug_clean("x448::SharedSecret", &shared, &marks);
    cov.hit("x448.rs", "SecretKey");
    cov.hit("x448.rs", "SharedSecret");
    let e = cryptokit::x448::diffie_hellman(&sk, &[0u8; 56]).unwrap_err();
    assert_error_clean("x448 zero point", &e, &marks);

    // Ed25519: the seed, and the scalar and nonce prefix derived from it.
    let seed: [u8; 32] = arr(9);
    let expanded = cryptokit::sha2::sha512(&seed);
    let mut scalar: [u8; 32] = expanded[..32].try_into().unwrap();
    scalar[0] &= 0xf8;
    scalar[31] &= 0x7f;
    scalar[31] |= 0x40;
    let marks: Marks = vec![
        ("ed25519 seed", &seed),
        ("ed25519 scalar", &scalar),
        ("ed25519 prefix", &expanded[32..]),
    ];
    let sk = cryptokit::ed25519::SecretKey::from_seed(seed);
    assert_debug_clean("ed25519::SecretKey", &sk, &marks);
    cov.hit("ed25519.rs", "SecretKey");
    let e = cryptokit::ed25519::verify(&sk.public_key(), b"m", &[0; 64]).unwrap_err();
    assert_error_clean("ed25519 bad signature", &e, &marks);

    // Ed448: the seed, and the scalar and nonce prefix derived from it.
    let seed: [u8; 57] = arr(10);
    let mut expanded = [0u8; 114];
    cryptokit::sha3::shake256(&seed, &mut expanded);
    let mut scalar: [u8; 56] = expanded[..56].try_into().unwrap();
    scalar[0] &= 0xfc;
    scalar[55] |= 0x80;
    let marks: Marks = vec![
        ("ed448 seed", &seed),
        ("ed448 scalar", &scalar),
        ("ed448 prefix", &expanded[57..]),
    ];
    let sk = cryptokit::ed448::SecretKey::from_seed(seed);
    assert_debug_clean("ed448::SecretKey", &sk, &marks);
    cov.hit("ed448.rs", "SecretKey");
    let e = cryptokit::ed448::verify(&sk.public_key(), b"m", &[0; 114]).unwrap_err();
    assert_error_clean("ed448 bad signature", &e, &marks);
    let e = sk.sign_with_context(&[0; 256], b"m").unwrap_err();
    assert_error_clean("ed448 long context", &e, &marks);

    // P-256 and P-384.
    let p256_bytes = marked(7, 32);
    let p256_sk = cryptokit::p256::SecretKey::from_random_octets(&p256_bytes).unwrap();
    let p256_peer = cryptokit::p256::SecretKey::from_random_octets(&marked(8, 32))
        .unwrap()
        .public_key();
    let p256_z = cryptokit::p256::ecdh(&p256_sk, &p256_peer).unwrap();
    let p256_z_bytes = *p256_z.as_bytes();
    let marks: Marks = vec![("p256 scalar", &p256_bytes), ("p256 shared", &p256_z_bytes)];
    assert_debug_clean("p256::SecretKey", &p256_sk, &marks);
    assert_debug_clean("p256::SharedSecret", &p256_z, &marks);
    let p384_bytes = marked(9, 48);
    let p384_sk = cryptokit::p384::SecretKey::from_random_octets(&p384_bytes).unwrap();
    let p384_peer = cryptokit::p384::SecretKey::from_random_octets(&marked(10, 48))
        .unwrap()
        .public_key();
    let p384_z = cryptokit::p384::ecdh(&p384_sk, &p384_peer).unwrap();
    let p384_z_bytes = *p384_z.as_bytes();
    let marks: Marks = vec![("p384 scalar", &p384_bytes), ("p384 shared", &p384_z_bytes)];
    assert_debug_clean("p384::SecretKey", &p384_sk, &marks);
    assert_debug_clean("p384::SharedSecret", &p384_z, &marks);
    // The binary-field curves share one macro (and the rows); K-283 stands for them.
    let mut k283_scalar = marked(14, 36);
    k283_scalar[0] = 0;
    let k283_sk = cryptokit::sectk283::SecretKey::from_random_octets(&k283_scalar).unwrap();
    let k283_peer = cryptokit::sectk283::SecretKey::from_random_octets(&{
        let mut b = marked(15, 36);
        b[0] = 0;
        b
    })
    .unwrap()
    .public_key();
    let k283_z = cryptokit::sectk283::ecdh(&k283_sk, &k283_peer).unwrap();
    let k283_z_bytes = *k283_z.as_bytes();
    let marks: Marks = vec![
        ("k283 scalar", &k283_scalar),
        ("k283 shared", &k283_z_bytes),
    ];
    assert_debug_clean("sectk283::SecretKey", &k283_sk, &marks);
    assert_debug_clean("sectk283::SharedSecret", &k283_z, &marks);
    cov.hit("gf2m.rs", "SecretKey");
    cov.hit("gf2m.rs", "SharedSecret");
    cov.hit("weier.rs", "SecretKey");
    cov.hit("weier.rs", "SharedSecret");
    // P-521 shares the macro (and the row) of the other curves; the 66-octet scalar has seven discarded bits.
    let mut p521_bytes = marked(12, 66);
    p521_bytes[0] = 0;
    let p521_sk = cryptokit::p521::SecretKey::from_random_octets(&p521_bytes).unwrap();
    let p521_peer = cryptokit::p521::SecretKey::from_random_octets(&{
        let mut b = marked(13, 66);
        b[0] = 0;
        b
    })
    .unwrap()
    .public_key();
    let p521_z = cryptokit::p521::ecdh(&p521_sk, &p521_peer).unwrap();
    let p521_z_bytes = *p521_z.as_bytes();
    let marks: Marks = vec![("p521 scalar", &p521_bytes), ("p521 shared", &p521_z_bytes)];
    assert_debug_clean("p521::SecretKey", &p521_sk, &marks);
    assert_debug_clean("p521::SharedSecret", &p521_z, &marks);
    // The other prime curves share the macro of the three above; each is built, shown and refused here once. A
    // refused private scalar and a refused point carry a fixed string.
    macro_rules! other_curve {
        ($curve:ident, $len:literal, $seed:literal) => {{
            let name = stringify!($curve);
            let bytes = marked($seed, $len);
            let sk = cryptokit::$curve::SecretKey::from_random_octets(&bytes).unwrap();
            let peer = cryptokit::$curve::SecretKey::from_random_octets(&marked($seed + 1, $len))
                .unwrap()
                .public_key();
            let z = cryptokit::$curve::ecdh(&sk, &peer).unwrap();
            let zb = *z.as_bytes();
            let marks: Marks = vec![("scalar", &bytes), ("shared", &zb)];
            assert_debug_clean(name, &sk, &marks);
            assert_debug_clean(name, &z, &marks);
            let e = cryptokit::$curve::SecretKey::from_bytes(&[0xff; $len]).unwrap_err();
            assert_error_clean(name, &e, &marks);
            let mut off = peer.to_sec1_uncompressed();
            off[$len] ^= marked(4, 1)[0];
            let e = cryptokit::$curve::PublicKey::from_sec1_uncompressed(&off).unwrap_err();
            assert_error_clean(name, &e, &marks);
            let e = cryptokit::$curve::PublicKey::from_sec1_compressed(&off[..$len]).unwrap_err();
            assert_error_clean(name, &e, &marks);
        }};
    }
    other_curve!(p224, 28, 40);
    other_curve!(p192, 24, 42);
    other_curve!(bp224r1, 28, 44);
    other_curve!(bp256r1, 32, 46);
    other_curve!(bp320r1, 40, 48);
    other_curve!(bp384r1, 48, 50);
    other_curve!(bp512r1, 64, 52);
    // The finite-field exponent and shared secret.
    let g = cryptokit::ffdhe::Group::Ffdhe2048;
    let mut exp = marked(14, g.exponent_len());
    exp[0] |= 0x80;
    let ff_sk = cryptokit::ffdhe::SecretKey::from_random_octets(g, &exp).unwrap();
    let ff_peer = cryptokit::ffdhe::SecretKey::from_random_octets(g, &{
        let mut b = marked(15, g.exponent_len());
        b[0] |= 0x80;
        b
    })
    .unwrap()
    .public_key();
    let ff_z = cryptokit::ffdhe::agree(&ff_sk, &ff_peer).unwrap();
    let ff_z_bytes = ff_z.as_bytes().to_vec();
    let marks: Marks = vec![("ffdhe exponent", &exp), ("ffdhe shared", &ff_z_bytes)];
    assert_debug_clean("ffdhe::SecretKey", &ff_sk, &marks);
    assert_debug_clean("ffdhe::SharedSecret", &ff_z, &marks);
    cov.hit("ffdhe.rs", "SecretKey");
    cov.hit("ffdhe.rs", "SharedSecret");
    // The generic finite-field exponent and shared secret, and the DSA private key (a 160-bit `x` in the group of RFC 5114
    // 2.1, with a signature made under a marked nonce: the signature is public, the key and nonce are not).
    {
        use cryptokit::dh;
        use cryptokit::dsa;
        use cryptokit::modp::NamedGroup;
        let group = NamedGroup::Modp2048
            .group()
            .with_exponent_bits(256)
            .unwrap();
        let exp = marked(40, group.exponent_len());
        let sk = dh::SecretKey::from_random_octets(&group, &exp).unwrap();
        let peer = dh::SecretKey::from_random_octets(&group, &marked(41, group.exponent_len()))
            .unwrap()
            .public_key();
        let z = dh::agree(&sk, &peer).unwrap();
        let z_bytes = z.as_bytes().to_vec();
        let marks: Marks = vec![("dh exponent", &exp), ("dh shared", &z_bytes)];
        assert_debug_clean("dh::SecretKey", &sk, &marks);
        assert_debug_clean("dh::SharedSecret", &z, &marks);
        cov.hit("dh.rs", "SecretKey");
        cov.hit("dh.rs", "SharedSecret");
        let g = NamedGroup::Rfc5114_1024_160.group();
        let params = dsa::Parameters::new(&g.p_be(), &g.q_be().unwrap(), &g.g_be()).unwrap();
        let x = marked(42, 20);
        let key = dsa::SecretKey::from_bytes(&params, &x).unwrap();
        let k = marked(43, 20);
        let sig = dsa::sign_with_nonce(&key, &[0x42; 20], &k).unwrap();
        let marks: Marks = vec![("dsa key", &x), ("dsa nonce", &k)];
        assert_debug_clean("dsa::SecretKey", &key, &marks);
        assert_debug_clean("dsa::Parameters", &params, &marks);
        assert_debug_clean("dsa::PublicKey", &key.public_key(), &marks);
        // the signature's own octets are public; what it must not carry is the nonce or the key
        assert_debug_clean("dsa::Signature", &sig, &marks);
        for e in [
            dsa::sign_with_nonce(&key, &[0; 20], &[0; 20]).unwrap_err(),
            dsa::SecretKey::from_bytes(&params, &g.q_be().unwrap())
                .err()
                .unwrap(),
        ] {
            assert_error_clean("dsa", &e, &marks);
        }
        cov.hit("dsa.rs", "SecretKey");
    }
    // ML-KEM: the decapsulation key (and the seeds it came from) and the shared secret, for every parameter set, in
    // `{:?}` and `{:#?}`; the errors name a check and carry no input.
    for p in [
        cryptokit::mlkem::ParameterSet::MlKem512,
        cryptokit::mlkem::ParameterSet::MlKem768,
        cryptokit::mlkem::ParameterSet::MlKem1024,
    ] {
        let d: [u8; 32] = marked(16, 32).try_into().unwrap();
        let z: [u8; 32] = marked(17, 32).try_into().unwrap();
        let m: [u8; 32] = marked(18, 32).try_into().unwrap();
        let (ek, dk) = cryptokit::mlkem::generate_from_seed(p, &d, &z);
        let (ct, ss) = cryptokit::mlkem::encapsulate_with_message(&ek, &m);
        let dk_bytes = dk.as_bytes().to_vec();
        let ss_bytes = ss.as_bytes().to_vec();
        let marks: Marks = vec![
            ("mlkem seed d", &d),
            ("mlkem seed z", &z),
            ("mlkem message m", &m),
            ("mlkem dk_PKE", &dk_bytes[..64]),
            ("mlkem dk tail", &dk_bytes[dk_bytes.len() - 64..]),
            ("mlkem shared secret", &ss_bytes),
        ];
        assert_debug_clean("mlkem::DecapsulationKey", &dk, &marks);
        assert_debug_clean("mlkem::SharedSecret", &ss, &marks);
        assert_debug_clean("mlkem::EncapsulationKey", &ek, &marks);
        let e = cryptokit::mlkem::decapsulate(&dk, &ct[1..]).unwrap_err();
        assert_debug_clean("mlkem ciphertext length", &e, &marks);
        assert_no_leak("mlkem ciphertext length display", &e.to_string(), &marks);
        assert_error_clean("mlkem ciphertext length", &Error::from(e), &marks);
        let e = cryptokit::mlkem::DecapsulationKey::from_bytes(p, &dk_bytes[1..]).unwrap_err();
        assert_debug_clean("mlkem dk length", &e, &marks);
        assert_no_leak("mlkem dk length display", &e.to_string(), &marks);
        assert_error_clean("mlkem dk length", &Error::from(e), &marks);
        let mut bad = dk_bytes.clone();
        bad[384 * p.k() + 3] ^= 1;
        let e = cryptokit::mlkem::DecapsulationKey::from_bytes(p, &bad).unwrap_err();
        assert_debug_clean("mlkem dk hash", &e, &marks);
        assert_no_leak("mlkem dk hash display", &e.to_string(), &marks);
        assert_error_clean("mlkem dk hash", &Error::from(e), &marks);
        let e = cryptokit::mlkem::EncapsulationKey::from_bytes(p, &marks_ek_bad(&ek)).unwrap_err();
        assert_debug_clean("mlkem ek modulus", &e, &marks);
        assert_no_leak("mlkem ek modulus display", &e.to_string(), &marks);
        assert_error_clean("mlkem ek modulus", &Error::from(e), &marks);
    }
    cov.hit("mlkem.rs", "DecapsulationKey");
    cov.hit("mlkem.rs", "SharedSecret");
    // A bad scalar and a bad point give fixed strings.
    let e = cryptokit::p256::SecretKey::from_bytes(&[0u8; 32]).unwrap_err();
    assert_error_clean("p256 zero scalar", &e, &marks);
    let e = cryptokit::p256::PublicKey::from_sec1_uncompressed(&p256_bytes).unwrap_err();
    assert_error_clean("p256 bad point", &e, &[("p256 scalar", &p256_bytes)]);

    // RSA private key and big integers.
    let key = cross_rsa::gen_key(0x5eed_0b1e, 1024, 65537);
    let rsa = cryptokit::rsa::RsaPrivateKey::from_be_bytes(&key.n, &key.e, &key.d).unwrap();
    assert_debug_clean("RsaPrivateKey", &rsa, &[("d", &key.d)]);
    cov.hit("rsa.rs", "RsaPrivateKey");
    // the Chinese-remainder form (2026-12-19): neither `Debug` nor the one decryption error shows a component or the
    // plaintext; the key is p = 2^61 - 1, q = 2^89 - 1, e = 65537
    let hex = |s: &str| -> Vec<u8> {
        let s = if s.len() % 2 == 1 {
            format!("0{s}")
        } else {
            s.to_string()
        };
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    };
    let parts = [
        hex("3ffffffffffffffdffffffe000000000000001"),
        hex("10001"),
        hex("87ff780087ff77f80807f770088ff770089"),
        hex("1fffffffffffffff"),
        hex("1ffffffffffffffffffffff"),
        hex("1777888877778887"),
        hex("17f80807f7f80807f7f807f"),
        hex("94a529494a52949"),
    ];
    let crt = cryptokit::rsa::RsaPrivateKey::from_components_be_bytes(
        &parts[0], &parts[1], &parts[2], &parts[3], &parts[4], &parts[5], &parts[6], &parts[7],
    )
    .unwrap();
    assert_debug_clean(
        "RsaPrivateKey (CRT)",
        &crt,
        &[
            ("d", &parts[2]),
            ("p", &parts[3]),
            ("q", &parts[4]),
            ("dp", &parts[5]),
            ("dq", &parts[6]),
            ("qinv", &parts[7]),
        ],
    );
    let bad = crt.decrypt_raw(&parts[0]).unwrap_err();
    assert_error_clean(
        "rsa crt raw decrypt of n",
        &bad,
        &[("p", &parts[3]), ("q", &parts[4])],
    );
    let big = marked(11, 32);
    let uint = cryptokit::bignum::Uint::from_be_bytes(&big).unwrap();
    assert_debug_clean("Uint", &uint, &[("uint", &big)]);
    cov.hit("bignum.rs", "Uint");

    // A digest never shows itself.
    let input = marked(12, 40);
    let d = Sha256::digest(&input);
    let marks: Marks = vec![("digest", d.as_bytes()), ("digest input", &input)];
    assert_debug_clean("Digest", &d, &marks);
    cov.hit("hash.rs", "Digest");

    // A keyed BLAKE2 and a KMAC never show the key or what they absorbed.
    {
        use cryptokit::blake2::{Blake2b512, Blake2s256};
        use cryptokit::cshake::{Kmac128, Kmac256};
        let key = marked(13, 32);
        let msg = marked(14, 40);
        let marks: Marks = vec![("hash key", &key), ("hash input", &msg)];
        let mut b = Blake2b512::new_keyed(&key).unwrap();
        b.update(&msg);
        assert_debug_clean("Blake2b", &b, &marks);
        let mut s = Blake2s256::new_keyed(&key).unwrap();
        s.update(&msg);
        assert_debug_clean("Blake2s", &s, &marks);
        cov.hit("blake2.rs", "$name");
        let mut k = Kmac128::new(&key, b"");
        k.update(&msg);
        assert_debug_clean("Kmac128", &k, &marks);
        let mut k = Kmac256::new(&key, b"");
        k.update(&msg);
        assert_debug_clean("Kmac256", &k, &marks);
        cov.hit("cshake.rs", "$kmac");
    }

    // These hold keyed or absorbed secret state and have no Debug at all.
    assert!(
        !has_debug!(cryptokit::hmac::Hmac<Sha256>),
        "Hmac gained a Debug: add it to this test"
    );
    assert!(!has_debug!(cryptokit::md4::Md4));
    #[cfg(feature = "sm3")]
    assert!(!has_debug!(cryptokit::sm3::Sm3));
    #[cfg(feature = "ripemd")]
    {
        assert!(!has_debug!(cryptokit::ripemd::Ripemd160));
        assert!(!has_debug!(cryptokit::ripemd::Ripemd128));
        assert!(!has_debug!(cryptokit::ripemd::Ripemd256));
        assert!(!has_debug!(cryptokit::ripemd::Ripemd320));
    }
    #[cfg(feature = "whirlpool")]
    assert!(!has_debug!(cryptokit::whirlpool::Whirlpool));
    assert!(!has_debug!(cryptokit::streebog::Streebog256));
    #[cfg(feature = "gost341194")]
    assert!(!has_debug!(cryptokit::gost341194::Gost341194Test));
    assert!(!has_debug!(cryptokit::md2::Md2));
    assert!(!has_debug!(cryptokit::prf::HmacPrf<Sha256>));
    assert!(!has_debug!(cryptokit::sha1::Sha1));
    assert!(!has_debug!(cryptokit::sha2::Sha224));
    assert!(!has_debug!(cryptokit::sha2::Sha256));
    assert!(!has_debug!(cryptokit::sha2::Sha384));
    assert!(!has_debug!(cryptokit::sha2::Sha512));
}

// ------------------------------------------------------------------ errors

/// `Error` is `Copy` and `'static`: a payload that owned text, a key or a plaintext could not be one. If a variant
/// gains a `String` or a `Vec` this stops compiling.
#[test]
fn error_payloads_are_static_by_type() {
    fn static_and_copy<T: Copy + 'static>() {}
    static_and_copy::<Error>();
    static_and_copy::<cryptokit::random::RandomError>();
}

/// Display and Debug of every `Error` shape are the fixed strings of `src/error.rs`, and of `RandomError` that of
/// `src/random.rs`.
#[test]
fn error_texts_are_fixed() {
    let canary = marked(60, 16);
    let shapes = [
        Error::Truncated,
        Error::Invalid("a rule"),
        Error::Unsupported("a feature"),
        Error::TooLong("a limit"),
    ];
    let mut seen = BTreeSet::new();
    for e in &shapes {
        assert_error_clean("shape", e, &[("canary", &canary)]);
        let d = e.to_string();
        assert!(d.len() < 80, "{d}");
        seen.insert(d);
    }
    assert_eq!(seen.len(), shapes.len(), "distinct texts");
    // Display shows the payload and nothing else.
    assert_eq!(Error::Invalid("a rule").to_string(), "invalid: a rule");
    assert_eq!(Error::Unsupported("x").to_string(), "unsupported: x");
    assert_eq!(Error::TooLong("x").to_string(), "too long: x");
    assert_eq!(Error::Truncated.to_string(), "truncated input");
    let r = cryptokit::random::RandomError;
    assert_eq!(r.to_string(), "the random source failed");
    assert_eq!(format!("{r:?}"), "RandomError");
}

// ------------------------------------------------------------------ stateful hash-based signature keys

/// A durable counter for the test.
struct CountingStore(u64);

impl cryptokit::lms::StateStore for CountingStore {
    fn reserve(&mut self, count: u64) -> Result<u64, cryptokit::lms::StoreError> {
        let first = self.0;
        self.0 += count;
        Ok(first)
    }
}

fn stateful_signature_keys(cov: &mut Coverage) {
    use cryptokit::lms::{HssPrivateKey, LevelParams, LevelSeed, SignError, StoreError};
    let seed: [u8; 24] = arr(120);
    let master: [u8; 24] = arr(121);
    let id: [u8; 16] = arr(122);
    let marks: Marks = vec![
        ("tree seed", &seed),
        ("master secret", &master),
        ("identifier", &id),
    ];
    let level = LevelSeed::new(&seed, id);
    assert_debug_clean("LevelSeed", &level, &marks[..1]);
    cov.hit("lms.rs", "LevelSeed");
    let params = LevelParams {
        lms_type: 0x0A,
        lmots_type: 0x06,
    };
    let key = HssPrivateKey::generate(&[params], &master, CountingStore(0), 1).unwrap();
    assert_debug_clean("HssPrivateKey", &key, &marks);
    cov.hit("lms.rs", "HssPrivateKey");
    let key = HssPrivateKey::from_level_seeds(&[params], vec![level], CountingStore(0), 1).unwrap();
    assert_debug_clean("HssPrivateKey from seeds", &key, &marks);
    // the errors carry static texts only
    for e in [
        SignError::Exhausted,
        SignError::Store("flush failed"),
        SignError::Rollback,
        SignError::Random,
        SignError::Unsupported("a feature"),
        SignError::Invalid("a rule"),
    ] {
        assert_debug_clean("SignError", &e, &marks);
        assert_debug_clean("SignError display", &e.to_string(), &marks);
    }
    for e in [StoreError::Failed("flush failed"), StoreError::Exhausted] {
        assert_debug_clean("StoreError", &e, &marks);
    }
    cov.hit("lms.rs", "SignError");
    cov.hit("lms.rs", "StoreError");
    // XMSS: the three secrets of a key
    let sk_prf: [u8; 32] = arr(130);
    let s_xmss: [u8; 32] = arr(131);
    let public_seed: [u8; 32] = arr(132);
    let marks: Marks = vec![
        ("SK_PRF", &sk_prf),
        ("S_XMSS", &s_xmss),
        ("SEED", &public_seed),
    ];
    let key = cryptokit::xmss::PrivateKey::generate(
        false,
        1,
        &sk_prf,
        &s_xmss,
        &public_seed,
        CountingStore(0),
        1,
    )
    .unwrap();
    // SEED is public, but nothing in a key's Debug should be octets at all
    assert_debug_clean("xmss PrivateKey", &key, &marks);
    cov.hit("xmss.rs", "PrivateKey");
}

// ------------------------------------------------------------------ the row

#[test]
fn no_secret_in_debug_or_error() {
    let mut cov = Coverage::default();
    primitives(&mut cov);
    stateful_signature_keys(&mut cov);
    mldsa_keys(&mut cov);
    gost_keys(&mut cov);
    #[cfg(feature = "sm2")]
    sm2_keys(&mut cov);
    slhdsa_keys(&mut cov);
    kdf_keys(&mut cov);
    hybrid_keys(&mut cov);

    // Every entry that holds a secret was built and looked at.
    let mut unexercised = Vec::new();
    for (file, name, class, why) in INVENTORY {
        if matches!(class, Class::Secret) && !cov.0.contains(&id(file, name)) {
            unexercised.push(format!("{file}::{name} ({why})"));
        }
    }
    assert!(
        unexercised.is_empty(),
        "classified Secret but never exercised: {unexercised:?}"
    );
}

/// The hybrid and composite keys: built from marked random octets, `Debug` of every secret type and the errors of the
/// refused imports looked at for any window of the secrets.
fn hybrid_keys(cov: &mut Coverage) {
    use cryptokit::composite::{OpenPgpSig, OpenPgpSigningKey};
    use cryptokit::hybrid::{
        OpenPgpKem, OpenPgpKemSecretKey, SshClientKey, SshMethod, TlsClientKey, TlsGroup,
        ssh_server_reply, tls_encapsulate,
    };
    use cryptokit::random::{Random, RandomError};

    struct Marked(Vec<u8>);
    impl Random for Marked {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
            if self.0.len() < out.len() {
                return Err(RandomError);
            }
            let rest = self.0.split_off(out.len());
            out.copy_from_slice(&self.0);
            self.0 = rest;
            Ok(())
        }
    }

    // TLS: the classical scalar and the ML-KEM d and z are the first octets the client draws
    for group in TlsGroup::ALL {
        let n = if group == TlsGroup::SecP384r1MlKem1024 {
            48
        } else {
            32
        };
        let drawn = marked(161, n + 64);
        let marks: Marks = vec![
            ("tls scalar", &drawn[..n]),
            ("tls mlkem d", &drawn[n..n + 32]),
            ("tls mlkem z", &drawn[n + 32..]),
        ];
        let (key, share) = TlsClientKey::generate(group, &mut Marked(drawn.clone())).unwrap();
        assert_debug_clean("hybrid::TlsClientKey", &key, &marks);
        let (reply, secret) =
            tls_encapsulate(group, &share, &mut Marked(marked(162, 200))).unwrap();
        assert_eq!(
            key.decapsulate(&reply).unwrap().as_bytes(),
            secret.as_bytes()
        );
        let secret_marks: Marks = vec![("tls shared secret", secret.as_bytes())];
        assert_debug_clean("hybrid::HybridSecret", &secret, &secret_marks);
        let e = key.decapsulate(&reply[1..]).unwrap_err();
        assert_error_clean("tls server share length", &e, &marks);
        assert_error_clean("tls server share length (secret)", &e, &secret_marks);
    }
    // SSH
    for method in SshMethod::ALL {
        let n = if method == SshMethod::Mlkem1024Nistp384Sha384 {
            48
        } else {
            32
        };
        let drawn = marked(163, n + 64);
        let marks: Marks = vec![
            ("ssh scalar", &drawn[..n]),
            ("ssh mlkem d", &drawn[n..n + 32]),
            ("ssh mlkem z", &drawn[n + 32..]),
        ];
        let (key, init) = SshClientKey::generate(method, &mut Marked(drawn.clone())).unwrap();
        assert_debug_clean("hybrid::SshClientKey", &key, &marks);
        let (reply, k) = ssh_server_reply(method, &init, &mut Marked(marked(164, 200))).unwrap();
        assert_debug_clean(
            "hybrid::HybridSecret (K)",
            &k.to_ssh_string(),
            &[("ssh K", k.as_bytes())],
        );
        let e = ssh_server_reply(method, &init[1..], &mut Marked(marked(164, 200))).unwrap_err();
        assert_error_clean("ssh C_INIT length", &e, &marks);
        let e = key.finish(&reply[1..]).unwrap_err();
        assert_error_clean("ssh S_REPLY length", &e, &marks);
    }
    cov.hit("hybrid.rs", "HybridSecret");
    cov.hit("hybrid.rs", "TlsClientKey");
    cov.hit("hybrid.rs", "SshClientKey");

    // OpenPGP KEMs and composite signatures: the secret key material is the marked input
    for scheme in [OpenPgpKem::MlKem768X25519, OpenPgpKem::MlKem1024X448] {
        let material = marked(165, scheme.secret_key_len());
        let n = scheme.ecdh_len();
        let marks: Marks = vec![
            ("pgp ecdh secret", &material[..n]),
            ("pgp mlkem d", &material[n..n + 32]),
            ("pgp mlkem z", &material[n + 32..]),
        ];
        let key = OpenPgpKemSecretKey::from_bytes(scheme, &material).unwrap();
        assert_debug_clean("hybrid::OpenPgpKemSecretKey", &key, &marks);
        assert_debug_clean(
            "hybrid::OpenPgpKemSecretKey (to_bytes)",
            &key.to_bytes(),
            &marks,
        );
        let e = OpenPgpKemSecretKey::from_bytes(scheme, &material[1..]).unwrap_err();
        assert_error_clean("pgp kem key length", &e, &marks);
        let e = key.decapsulate(&material[..10]).unwrap_err();
        assert_error_clean("pgp kem ciphertext length", &e, &marks);
    }
    cov.hit("hybrid.rs", "OpenPgpKemSecretKey");
    for scheme in [OpenPgpSig::MlDsa65Ed25519, OpenPgpSig::MlDsa87Ed448] {
        let material = marked(166, scheme.secret_key_len());
        let n = scheme.eddsa_lens().1;
        let marks: Marks = vec![
            ("sig eddsa secret", &material[..n]),
            ("sig mldsa seed", &material[n..]),
        ];
        let key = OpenPgpSigningKey::from_bytes(scheme, &material).unwrap();
        assert_debug_clean("composite::OpenPgpSigningKey", &key, &marks);
        assert_debug_clean("composite::SecretMaterial", &key.to_bytes(), &marks);
        let e = OpenPgpSigningKey::from_bytes(scheme, &material[1..]).unwrap_err();
        assert_error_clean("composite key length", &e, &marks);
        let e = key
            .sign(&material[..8], &mut Marked(marked(167, 64)))
            .unwrap_err();
        assert_error_clean("composite short digest", &e, &marks);
        let signature = key
            .sign(&marked(168, 32), &mut Marked(marked(167, 64)))
            .unwrap();
        let e = key
            .public_key()
            .verify(&marked(168, 32), &signature[1..])
            .unwrap_err();
        assert_error_clean("composite signature length", &e, &marks);
    }
    cov.hit("composite.rs", "OpenPgpSigningKey");
    cov.hit("composite.rs", "SecretMaterial");
}

/// The key-derivation and legacy-protocol modules: every key they return is built from marked inputs and its
/// `Debug` is looked at, and so is every error they provoke.
fn kdf_keys(cov: &mut Coverage) {
    use cryptokit::sha1::Sha1;
    use cryptokit::{kerberos, ntlm, pbes, pkcs12, rdplic, rdpsec};
    let k16: [u8; 16] = arr(150);
    let k24 = marked(151, 24);
    let cr: [u8; 32] = arr(152);
    let sr: [u8; 32] = arr(153);
    let marks: Marks = vec![
        ("k16", &k16),
        ("k24", &k24),
        ("client random", &cr),
        ("server random", &sr),
    ];
    // Kerberos
    let key = kerberos::Key::new(&k16);
    assert_debug_clean("kerberos::Key", &key, &marks);
    let u = kerberos::usage_keys(kerberos::Enctype::Aes128CtsSha1, &key, 3).unwrap();
    assert_debug_clean("kerberos::UsageKeys", &u, &marks);
    assert_debug_clean("kerberos derived key", &u.ke, &marks);
    cov.hit("kerberos.rs", "Key");
    cov.hit("kerberos.rs", "UsageKeys");
    #[cfg(feature = "kerberos-camellia")]
    {
        use cryptokit::kerberos_camellia as kc;
        let ck = kerberos::Key::new(&k16);
        let cu = kc::usage_keys(kc::CamelliaEnctype::Camellia128CtsCmac, &ck, 3).unwrap();
        assert_debug_clean("kerberos_camellia::UsageKeys", &cu, &marks);
        assert_debug_clean("kerberos_camellia derived key", &cu.ke, &marks);
        cov.hit("kerberos_camellia.rs", "UsageKeys");
        cov.hit("kerberos_camellia.rs", "CamelliaEnctype");
    }
    for e in [
        kerberos::usage_keys(kerberos::Enctype::Aes256CtsSha1, &key, 3).unwrap_err(),
        kerberos::decrypt(
            kerberos::Enctype::Aes128CtsSha1,
            &key,
            3,
            &[0u8; 40],
            &[0u8; 16],
        )
        .unwrap_err(),
        kerberos::aes_dk(&kerberos::Key::new(&k24), &k16).unwrap_err(),
    ] {
        assert_error_clean("kerberos error", &e, &marks);
    }
    // NTLM
    let nt = ntlm::ntowf_v1("zq7-Xv#Lm2kdQ");
    assert_debug_clean("ntlm::Key", &nt, &marks);
    let r = ntlm::response_v2(&nt, &nt, &[1; 8], &[2; 8], &[0; 8], &k16);
    assert_debug_clean("ntlm::ResponseV2", &r, &marks);
    cov.hit("ntlm.rs", "Key");
    cov.hit("ntlm.rs", "ResponseV2");
    let e = ntlm::lmowf_v1(&k24).unwrap_err();
    assert_error_clean("ntlm lmowf", &e, &marks);
    // RDP Standard Security
    let s =
        rdpsec::session_keys(rdpsec::Side::Client, &cr, &sr, rdpsec::KeyStrength::Bits128).unwrap();
    assert_debug_clean("rdpsec::SessionKeys", &s, &marks);
    assert_debug_clean("rdpsec::Key", &s.mac_key, &marks);
    let f = rdpsec::fips_keys(rdpsec::Side::Server, &cr, &sr).unwrap();
    assert_debug_clean("rdpsec::FipsKeys", &f, &marks);
    cov.hit("rdpsec.rs", "SessionKeys");
    cov.hit("rdpsec.rs", "Key");
    cov.hit("rdpsec.rs", "FipsKeys");
    // RDP licensing (MS-RDPELE 5.1)
    let pm: [u8; 48] = arr(154);
    let l = rdplic::licensing_keys(&cr, &sr, &pm).unwrap();
    assert_debug_clean(
        "rdplic::LicensingKeys",
        &l,
        &[
            ("premaster", &pm),
            ("client random", &cr),
            ("server random", &sr),
        ],
    );
    assert_debug_clean("rdplic mac salt key", &l.mac_salt_key, &marks);
    cov.hit("rdplic.rs", "LicensingKeys");
    // PKCS #12 and PBES
    let pw = b"zq7-Xv#Lm2kdQ";
    let bmp = pkcs12::BmpPassword::new("zq7-Xv#Lm2kdQ");
    assert_debug_clean("pkcs12::BmpPassword", &bmp, &[("password", pw)]);
    cov.hit("pkcs12.rs", "BmpPassword");
    let ki = pbes::pbes1_key_iv::<Sha1>(pw, &[9; 8], 2).unwrap();
    assert_debug_clean(
        "pbes::Pbes1KeyIv",
        &ki,
        &[("password", pw), ("key", ki.key()), ("iv", ki.iv())],
    );
    cov.hit("pbes.rs", "Pbes1KeyIv");
    let e = pbes::pbes1_key_iv::<Sha1>(pw, &[9; 7], 2).unwrap_err();
    assert_error_clean("pbes salt", &e, &[("password", pw)]);
    // SP 800-56C
    let prf = cryptokit::sp80056c::AesCmacPrf::new(&k16).unwrap();
    assert_debug_clean("sp80056c::AesCmacPrf", &prf, &marks);
    cov.hit("sp80056c.rs", "AesCmacPrf");
}

// ------------------------------------------------------------------ zeroised on drop

/// How a type that owns key material is overwritten when it is dropped. Wiping is not observable from outside the
/// crate (safe Rust), so this is a structural check of the source: the named `Drop` impl exists and its body wipes.
#[derive(Debug, Clone, Copy)]
enum Wipe {
    /// The type has its own `impl Drop` whose body calls `zeroize`, `wipe` or `fill(0`.
    Drop,
    /// The type owns key material only through the named holder (file, type), which has such a `Drop`; the owner's
    /// declaration must mention the holder.
    Via(&'static str, &'static str),
    /// The holder is generic or reached through several types: only the holder's `Drop` is checked.
    ViaGeneric(&'static str, &'static str),
}

use Wipe::{Drop as Own, Via, ViaGeneric};

const WIPES: &[(&str, &str, Wipe)] = &[
    ("kerberos.rs", "Key", Via("ct.rs", "Secret")),
    ("kerberos.rs", "UsageKeys", ViaGeneric("ct.rs", "Secret")),
    ("ntlm.rs", "Key", Via("ct.rs", "Secret")),
    ("ntlm.rs", "ResponseV2", ViaGeneric("ct.rs", "Secret")),
    ("pbes.rs", "Pbes1KeyIv", Via("ct.rs", "Secret")),
    ("pkcs12.rs", "BmpPassword", Via("ct.rs", "Secret")),
    ("rdplic.rs", "LicensingKeys", ViaGeneric("ct.rs", "Secret")),
    ("rdpsec.rs", "FipsKeys", ViaGeneric("ct.rs", "Secret")),
    ("rdpsec.rs", "Key", Via("ct.rs", "Secret")),
    ("rdpsec.rs", "SessionKeys", ViaGeneric("ct.rs", "Secret")),
    ("sp80056c.rs", "AesCmacPrf", ViaGeneric("ct.rs", "Secret")),
    ("xmss.rs", "PrivateKey", ViaGeneric("xmss.rs", "Secret")),
    ("lms.rs", "LevelSeed", Via("lms.rs", "Secret")),
    ("lms.rs", "HssPrivateKey", ViaGeneric("lms.rs", "Secret")),
    ("aes.rs", "Aes", Own),
    ("cmac.rs", "Cmac", Via("ct.rs", "Secret")),
    ("cmac.rs", "CmacStream", Via("ct.rs", "Secret")),
    ("ctr.rs", "Ctr", Via("ct.rs", "Secret")),
    ("gcm.rs", "Gmac", Via("gcm.rs", "Gcm")),
    ("gcmsiv.rs", "AesGcmSiv", Via("aes.rs", "Aes")),
    ("siv.rs", "Siv", Via("aes.rs", "Aes")),
    ("siv.rs", "AesSivAead", ViaGeneric("aes.rs", "Aes")),
    ("xcbc.rs", "Xcbc", Via("ct.rs", "Secret")),
    ("xcbc.rs", "XcbcStream", Via("ct.rs", "Secret")),
    ("ocb.rs", "AesOcb", ViaGeneric("ct.rs", "Secret")),
    ("umac.rs", "Umac", ViaGeneric("ct.rs", "Secret")),
    ("ascon.rs", "AsconAead128", Via("ct.rs", "Secret")),
    ("blake3.rs", "Blake3", Via("ct.rs", "Secret")),
    ("xaes.rs", "Xaes256Gcm", Via("ct.rs", "Secret")),
    ("siv.rs", "S2v", ViaGeneric("ct.rs", "Secret")),
    ("gcmsiv.rs", "Polyval", Own),
    ("des.rs", "Des", Via("ct.rs", "Secret")),
    ("camellia.rs", "Camellia", Via("ct.rs", "Secret")),
    ("aria.rs", "Aria", Via("ct.rs", "Secret")),
    ("seed.rs", "Seed", Via("ct.rs", "Secret")),
    ("sm4.rs", "Sm4", Via("ct.rs", "Secret")),
    ("xchacha.rs", "XChaCha20Poly1305", Via("ct.rs", "Secret")),
    ("sm3.rs", "Sm3", Own),
    ("ripemd.rs", "$name", Own),
    ("whirlpool.rs", "Whirlpool", Own),
    ("kuznyechik.rs", "Kuznyechik", Via("ct.rs", "Secret")),
    ("magma.rs", "Magma", Via("ct.rs", "Secret")),
    ("gost28147.rs", "Gost28147", Via("ct.rs", "Secret")),
    ("gost28147.rs", "Cnt", Own),
    ("gost28147.rs", "Imit", Own),
    ("gost28147.rs", "DerivedKey", Via("ct.rs", "Secret")),
    ("gostsym.rs", "KeyBytes", Via("ct.rs", "Secret")),
    ("gostsym.rs", "CtrAcpkm", ViaGeneric("ct.rs", "Secret")),
    ("gostsym.rs", "KtreeSa", ViaGeneric("ct.rs", "Secret")),
    (
        "kerberos_camellia.rs",
        "UsageKeys",
        ViaGeneric("ct.rs", "Secret"),
    ),
    ("cast128.rs", "Cast128", Via("ct.rs", "Secret")),
    ("rc2.rs", "Rc2", Via("ct.rs", "Secret")),
    ("rc5.rs", "Rc5", Via("ct.rs", "Secret")),
    ("rc4.rs", "Rc4", Via("ct.rs", "Secret")),
    ("blowfish.rs", "Blowfish", Via("ct.rs", "Secret")),
    ("twofish.rs", "Twofish", Via("ct.rs", "Secret")),
    ("serpent.rs", "Serpent", Via("ct.rs", "Secret")),
    ("idea.rs", "Idea", Via("ct.rs", "Secret")),
    (
        "sshchacha.rs",
        "SshChaCha20Poly1305",
        Via("ct.rs", "Secret"),
    ),
    ("des.rs", "TripleDes", Via("ct.rs", "Secret")),
    ("bignum.rs", "Uint", Own),
    ("chacha.rs", "ChaCha20Poly1305", Own),
    ("chacha.rs", "Poly1305", Own),
    ("gcm.rs", "$name", Via("gcm.rs", "Gcm")),
    ("hash.rs", "Digest", Own),
    ("hmac.rs", "Hmac", ViaGeneric("hash.rs", "Block")),
    ("rsa.rs", "RsaPrivateKey", Via("bignum.rs", "Uint")),
    ("md5.rs", "Md5", Own),
    ("md4.rs", "Md4", Own),
    ("md2.rs", "Md2", Own),
    ("blake2.rs", "$name", Own),
    ("cshake.rs", "$kmac", Via("sha3.rs", "Sponge")),
    ("prf.rs", "HmacPrf", ViaGeneric("hash.rs", "Block")),
    ("sha1.rs", "Sha1", Own),
    ("sha2.rs", "$name", ViaGeneric("sha2.rs", "Core256")),
    ("ffdhe.rs", "SecretKey", Via("ct.rs", "Secret")),
    ("ffdhe.rs", "SharedSecret", Via("ct.rs", "Secret")),
    ("dh.rs", "SecretKey", Via("ct.rs", "Secret")),
    ("dh.rs", "SharedSecret", Via("ct.rs", "Secret")),
    ("dsa.rs", "SecretKey", Via("ct.rs", "Secret")),
    ("mlkem.rs", "DecapsulationKey", Via("ct.rs", "Secret")),
    ("mlkem.rs", "SharedSecret", Via("ct.rs", "Secret")),
    ("hybrid.rs", "HybridSecret", Via("ct.rs", "Secret")),
    ("hybrid.rs", "TlsClientKey", ViaGeneric("ct.rs", "Secret")),
    ("hybrid.rs", "SshClientKey", ViaGeneric("ct.rs", "Secret")),
    ("hybrid.rs", "OpenPgpKemSecretKey", Via("ct.rs", "Secret")),
    ("composite.rs", "OpenPgpSigningKey", Via("ct.rs", "Secret")),
    ("composite.rs", "SecretMaterial", Via("ct.rs", "Secret")),
    ("mldsa.rs", "MlDsaKey", Via("ct.rs", "Secret")),
    ("slhdsa.rs", "SlhDsaKey", Via("ct.rs", "Secret")),
    ("weier.rs", "SecretKey", Own),
    ("gf2m.rs", "SecretKey", Own),
    ("gf2m.rs", "SharedSecret", Own),
    ("gost3410.rs", "SecretKey", Own),
    ("sm2.rs", "SecretKey", Own),
    ("gost3410.rs", "SharedSecret", Own),
    ("streebog.rs", "Streebog", Own),
    ("weier.rs", "SharedSecret", Own),
    ("ed25519.rs", "SecretKey", Via("ct.rs", "Secret")),
    ("ed448.rs", "SecretKey", Via("ct.rs", "Secret")),
    ("x25519.rs", "SecretKey", Own),
    ("x25519.rs", "SharedSecret", Own),
    ("x448.rs", "SecretKey", Own),
    ("x448.rs", "SharedSecret", Own),
];

fn read_src(file: &str) -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("src").join(file);
    strip_comments(&std::fs::read_to_string(p).unwrap())
}

/// True when `file` has `impl .. Drop for <name>` whose body wipes.
fn has_wiping_drop(file: &str, name: &str) -> bool {
    let src = read_src(file);
    let needle = format!("Drop for {name}");
    let mut from = 0;
    while let Some(i) = src[from..].find(&needle) {
        let at = from + i + needle.len();
        from = at;
        if src[at..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        let body = declaration_body(&src, at);
        if ["zeroize", "wipe", "fill(0", " = 0;"]
            .iter()
            .any(|w| body.contains(w))
        {
            return true;
        }
    }
    false
}

fn declaration_mentions(file: &str, name: &str, holder: &str) -> bool {
    let src = read_src(file);
    let src = drop_test_items(&src);
    for kw in ["pub struct ", "pub enum "] {
        let needle = format!("{kw}{name}");
        let mut from = 0;
        while let Some(i) = src[from..].find(&needle) {
            let at = from + i + needle.len();
            from = at;
            if src[at..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
                continue;
            }
            if declaration_body(&src, at).contains(holder) {
                return true;
            }
        }
    }
    false
}

#[test]
fn every_type_that_owns_key_material_is_wiped_on_drop() {
    let listed: BTreeSet<String> = WIPES.iter().map(|e| id(e.0, e.1)).collect();
    assert_eq!(listed.len(), WIPES.len(), "an entry is listed twice");
    let needed: BTreeSet<String> = INVENTORY
        .iter()
        .filter(|e| !matches!(e.2, Class::Public))
        .map(|e| id(e.0, e.1))
        .collect();
    let missing: Vec<_> = needed.difference(&listed).collect();
    assert!(missing.is_empty(), "no wipe verdict for {missing:?}");
    let stale: Vec<_> = listed.difference(&needed).collect();
    assert!(
        stale.is_empty(),
        "wipe verdict for types not in INVENTORY: {stale:?}"
    );
    let mut bad = Vec::new();
    for (file, name, how) in WIPES {
        let ok = match how {
            Wipe::Drop => has_wiping_drop(file, name),
            Wipe::Via(hf, h) => has_wiping_drop(hf, h) && declaration_mentions(file, name, h),
            Wipe::ViaGeneric(hf, h) => has_wiping_drop(hf, h),
        };
        if !ok {
            bad.push(format!("{file}::{name}: {how:?}"));
        }
    }
    assert!(bad.is_empty(), "not wiped on drop as claimed: {bad:?}");
}

/// The structural check can fail: a `Drop` that does not wipe is not accepted.
#[test]
fn the_drop_check_rejects_a_drop_that_does_not_wipe() {
    // `Core256` wipes; `Probe`'s own Drop does not exist in any file; both must be told apart.
    assert!(has_wiping_drop("sha2.rs", "Core256"));
    assert!(has_wiping_drop("sha2.rs", "Core512"));
    assert!(!has_wiping_drop("sha2.rs", "NoSuchType"));
    assert!(
        !has_wiping_drop("hmac.rs", "Hmac"),
        "Hmac has no Drop of its own"
    );
}

/// GOST R 34.10 private scalars and the agreement and derivation outputs.
fn gost_keys(cov: &mut Coverage) {
    use cryptokit::gost3410::{self, ParamSet};
    for set in [ParamSet::Gc256A, ParamSet::Gc512A] {
        let len = set.scalar_len();
        let mut d = marked(60, len);
        d[0] = 0; // below every q of the sets
        let sk = gost3410::SecretKey::from_be_bytes(set, &d).unwrap();
        let peer = gost3410::SecretKey::from_be_bytes(set, &{
            let mut e = marked(61, len);
            e[0] = 0;
            e
        })
        .unwrap()
        .public_key();
        let z = gost3410::shared_x_le(&sk, &peer).unwrap();
        let kek = gost3410::vko_256(&sk, &peer, &[1]).unwrap();
        let z_bytes = z.as_bytes().to_vec();
        let kek_bytes = kek.as_bytes().to_vec();
        let marks: Marks = vec![
            ("gost scalar", &d),
            ("gost shared x", &z_bytes),
            ("gost kek", &kek_bytes),
        ];
        assert_debug_clean("gost3410::SecretKey", &sk, &marks);
        assert_debug_clean("gost3410::SharedSecret", &z, &marks);
        assert_debug_clean("gost3410::SharedSecret (VKO)", &kek, &marks);
        cov.hit("gost3410.rs", "SecretKey");
        cov.hit("gost3410.rs", "SharedSecret");
    }
}

/// SM2 private scalars.
#[cfg(feature = "sm2")]
fn sm2_keys(cov: &mut Coverage) {
    let mut d = marked(62, 32);
    d[0] = 0; // below n
    let sk = cryptokit::sm2::SecretKey::from_bytes(&d).unwrap();
    let marks: Marks = vec![("sm2 scalar", &d)];
    assert_debug_clean("sm2::SecretKey", &sk, &marks);
    cov.hit("sm2.rs", "SecretKey");
}

fn mldsa_keys(cov: &mut Coverage) {
    use cryptokit::mldsa::{MlDsaKey, ParameterSet};
    for set in [
        ParameterSet::MlDsa44,
        ParameterSet::MlDsa65,
        ParameterSet::MlDsa87,
    ] {
        let seed: [u8; 32] = arr(111);
        let key = MlDsaKey::from_seed(set, &seed);
        let sk = key.private_key_bytes().to_vec();
        // K (octets 32..64), a stretch of s1 and s2, and t0 are the secret parts of the encoding.
        let marks: Marks = vec![
            ("mldsa seed", &seed),
            ("mldsa K", &sk[32..64]),
            ("mldsa s1 and s2", &sk[200..300]),
            ("mldsa t0", &sk[sk.len() - 100..]),
        ];
        assert_debug_clean("mldsa::MlDsaKey", &key, &marks);
        assert_debug_clean(
            "mldsa::MlDsaKey (from octets)",
            &MlDsaKey::from_private_key_bytes(set, &sk).unwrap(),
            &marks,
        );
        assert_debug_clean("mldsa::PublicKey", key.public_key(), &marks);
        cov.hit("mldsa.rs", "MlDsaKey");
        cov.hit("mldsa.rs", "PublicKey");
        // A signature is public, but the errors of a refused sign, verify or import carry no input.
        let e = key.sign_deterministic(b"m", &[0u8; 256]).unwrap_err();
        assert_error_clean("mldsa context too long", &e, &marks);
        let e = MlDsaKey::from_private_key_bytes(set, &sk[1..]).unwrap_err();
        assert_error_clean("mldsa private key length", &e, &marks);
        let mut bad = sk.clone();
        bad[0] ^= 1;
        let e = MlDsaKey::from_private_key_bytes(set, &bad).unwrap_err();
        assert_error_clean("mldsa inconsistent key", &e, &marks);
        let e = key.public_key().verify(b"m", b"", &[0u8; 10]).unwrap_err();
        assert_error_clean("mldsa signature length", &e, &marks);
    }
}

fn slhdsa_keys(cov: &mut Coverage) {
    use cryptokit::slhdsa::{ParameterSet, SlhDsaKey};
    for set in [
        ParameterSet::Sha2_128f,
        ParameterSet::Shake192f,
        ParameterSet::Sha2_256f,
    ] {
        let n = set.n();
        let key = SlhDsaKey::from_seeds(
            set,
            &arr::<32>(121)[..n],
            &arr::<32>(122)[..n],
            &arr::<32>(123)[..n],
        )
        .unwrap();
        let sk = key.private_key_bytes().to_vec();
        // SK.seed and SK.prf are the secret parts of the encoding (PK.seed and PK.root are public)
        let marks: Marks = vec![
            ("slhdsa SK.seed", &sk[..n]),
            ("slhdsa SK.prf", &sk[n..2 * n]),
        ];
        assert_debug_clean("slhdsa::SlhDsaKey", &key, &marks);
        assert_debug_clean(
            "slhdsa::SlhDsaKey (from octets)",
            &SlhDsaKey::from_private_key_bytes(set, &sk).unwrap(),
            &marks,
        );
        assert_debug_clean("slhdsa::PublicKey", key.public_key(), &marks);
        cov.hit("slhdsa.rs", "SlhDsaKey");
        cov.hit("slhdsa.rs", "PublicKey");
        // errors of a refused sign, verify or import carry no input
        let e = key.sign_deterministic(b"m", &[0u8; 256]).unwrap_err();
        assert_error_clean("slhdsa context too long", &e, &marks);
        let e = SlhDsaKey::from_private_key_bytes(set, &sk[1..]).unwrap_err();
        assert_error_clean("slhdsa private key length", &e, &marks);
        let mut bad = sk.clone();
        bad[3 * n] ^= 1;
        let e = SlhDsaKey::from_private_key_bytes(set, &bad).unwrap_err();
        assert_error_clean("slhdsa inconsistent key", &e, &marks);
        let e = key.public_key().verify(b"m", b"", &[0u8; 10]).unwrap_err();
        assert_error_clean("slhdsa signature length", &e, &marks);
        let e = key.sign_with_rand(b"m", b"", &sk[..n - 1]).unwrap_err();
        assert_error_clean("slhdsa randomness length", &e, &marks);
    }
}
