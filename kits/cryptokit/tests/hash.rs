//! The hash, MAC and KDF rows of `ROADMAP.md`. The cases of each built row are in `tests/common/base_hash_mac_kdf_*.rs`;
//! the rows of unbuilt code are stubs: fill them in, never delete them.

#[path = "common/base_hash_mac_kdf_util.rs"]
mod util;

#[cfg(all(feature = "sha1", feature = "sha2"))]
#[path = "common/base_hash_mac_kdf_sha.rs"]
mod sha_cases;

#[cfg(all(feature = "sha3", feature = "sha2"))]
#[path = "common/base_hash_mac_kdf_sha3.rs"]
mod sha3_cases;

#[cfg(feature = "md5")]
#[path = "common/base_hash_mac_kdf_md5.rs"]
mod md5_cases;

#[cfg(all(feature = "hmac", feature = "sha1", feature = "sha2"))]
#[path = "common/base_hash_mac_kdf_hmac.rs"]
mod hmac_cases;

#[cfg(all(feature = "hkdf", feature = "sha1", feature = "sha2"))]
#[path = "common/base_hash_mac_kdf_hkdf.rs"]
mod hkdf_cases;

#[cfg(any(feature = "md4", feature = "md2"))]
#[path = "common/base_hash_mac_kdf_md4.rs"]
mod md4_cases;

#[cfg(all(feature = "pbkdf2", feature = "sha1", feature = "sha2"))]
#[path = "common/base_hash_mac_kdf_pbkdf2.rs"]
mod pbkdf2_cases;

#[cfg(all(
    feature = "kbkdf",
    feature = "ikeprf",
    feature = "tlsprf",
    feature = "sshkdf",
    feature = "md5",
    feature = "sha1",
    feature = "sha2"
))]
#[path = "common/base_hash_mac_kdf_kdfs.rs"]
mod kdf_cases;

#[cfg(all(feature = "cshake", feature = "sha3"))]
#[path = "common/base_hash_mac_kdf_sp800_185.rs"]
mod sp800_185_cases;

#[cfg(feature = "blake2")]
#[path = "common/base_hash_mac_kdf_blake2.rs"]
mod blake2_cases;

#[cfg(feature = "sha2")]
#[path = "common/base_hash_mac_kdf_sha512t.rs"]
mod sha512t_cases;

#[cfg(all(feature = "sha1", feature = "sha2"))]
#[test]
fn sha1() {
    sha_cases::sha1();
}

#[cfg(all(feature = "sha1", feature = "sha2"))]
#[test]
fn sha2() {
    sha_cases::sha2();
}

#[cfg(all(feature = "sha3", feature = "sha2"))]
#[test]
fn sha3() {
    sha3_cases::all();
}

#[cfg(feature = "md5")]
#[test]
fn md5() {
    md5_cases::all();
}

#[cfg(feature = "md4")]
#[test]
fn md4() {
    md4_cases::all_md4();
}

#[cfg(feature = "md2")]
#[test]
fn md2() {
    md4_cases::all_md2();
}

#[cfg(feature = "sha2")]
#[test]
fn sha512_t() {
    sha512t_cases::all();
}

#[cfg(feature = "blake2")]
#[test]
fn blake2() {
    blake2_cases::all();
}

#[cfg(all(feature = "cshake", feature = "sha3"))]
#[test]
fn sp800_185() {
    sp800_185_cases::all();
}

#[cfg(all(feature = "hmac", feature = "sha1", feature = "sha2"))]
#[test]
fn hmac() {
    hmac_cases::all();
}

#[cfg(all(feature = "hkdf", feature = "sha1", feature = "sha2"))]
#[test]
fn hkdf() {
    hkdf_cases::all();
}

#[cfg(all(feature = "pbkdf2", feature = "sha1", feature = "sha2"))]
#[test]
fn pbkdf2() {
    pbkdf2_cases::all();
}

#[cfg(all(
    feature = "kbkdf",
    feature = "ikeprf",
    feature = "tlsprf",
    feature = "sshkdf",
    feature = "md5",
    feature = "sha1",
    feature = "sha2"
))]
#[test]
fn kbkdf() {
    kdf_cases::kbkdf();
}

#[cfg(all(
    feature = "kbkdf",
    feature = "ikeprf",
    feature = "tlsprf",
    feature = "sshkdf",
    feature = "md5",
    feature = "sha1",
    feature = "sha2"
))]
#[test]
fn prf_plus() {
    kdf_cases::prf_plus();
}

#[cfg(all(
    feature = "kbkdf",
    feature = "ikeprf",
    feature = "tlsprf",
    feature = "sshkdf",
    feature = "md5",
    feature = "sha1",
    feature = "sha2"
))]
#[test]
fn tls_prf() {
    kdf_cases::tls_prf();
}

#[cfg(all(
    feature = "kbkdf",
    feature = "ikeprf",
    feature = "tlsprf",
    feature = "sshkdf",
    feature = "md5",
    feature = "sha1",
    feature = "sha2"
))]
#[test]
fn ssh_kdf() {
    kdf_cases::ssh_kdf();
}

/// `bcrypt_pbkdf` of OpenBSD and OpenSSH. **Oracle data, not a published vector**: the value is the output of Python `bcrypt` 5.0.0
/// `bcrypt.kdf(b"password", b"salt", 32, 4)`; the full set (23 parameter sets, and real `ssh-keygen` key files) is in
/// `tests/ssh_ciphers.rs`.
#[test]
#[cfg(feature = "bcrypt-pbkdf")]
fn bcrypt_pbkdf() {
    let mut out = [0u8; 32];
    cryptokit::bcrypt_pbkdf::bcrypt_pbkdf(b"password", b"salt", 4, &mut out).unwrap();
    let hex = out.iter().fold(String::new(), |mut s, b| {
        use core::fmt::Write;
        write!(s, "{b:02x}").unwrap();
        s
    });
    assert_eq!(
        hex,
        "5bbf0cc293587f1c3635555c27796598d47e579071bf427e9d8fbe842aba34d9"
    );
}
