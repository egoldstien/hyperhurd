//! The cryptographic functions of NTLM (MS-NLMP): the one-way functions `NTOWFv1`, `LMOWFv1` and `NTOWFv2` (3.3.1, 3.3.2),
//! the v1 and v2 responses and session base keys, `KXKEY`, `SIGNKEY` and `SEALKEY` (3.4.5) and the message signatures `MAC`
//! of 3.4.4 and `SEAL` of 3.4.3. No message is parsed or built: the caller holds the `NEGOTIATE`, `CHALLENGE` and
//! `AUTHENTICATE` layouts and passes the values.
//!
//! **Legacy, and refused in the FIPS mode.** NTLM is built on MD4, DES and (outside this crate) RC4; the MD4 and DES of this
//! crate are themselves refused in the FIPS mode and so is everything here, and [`crate::policy::Alg::Ntlm`] lets a
//! [`crate::policy::Policy`] refuse it outside it ([`check_policy`]).
//!
//! **RC4 is not in this crate.** The signing and sealing of MS-NLMP are RC4 streams; this module takes them through the
//! [`StreamCipher`] trait, which the caller implements over an RC4 of its own (the RFC 6229 stream, keyed with the
//! octets of [`seal_key_ess`] or [`seal_key_legacy`]). Everything that is not RC4 is tested here against the worked
//! values of MS-NLMP section 4.2; the RC4 values are tested through a small RC4 inside the test file, which is checked by
//! those same values (an RC4 that was wrong would not reproduce them) and is **test code, not part of the crate**.
//!
//! **Where this module follows the example and not the pseudocode.** The pseudocode of 3.4.4.1 ends with "Set
//! `NTLMSSP_MESSAGE_SIGNATURE.RandomPad` to 0", but the assembled signature of the example of 4.2.2.4 carries the RC4 output
//! of the pad (`45 c8 44 e5`) in that field. [`mac_legacy`] produces the example. (The text of 2.2.2.9.1 was not read
//! for this note: unverified.)
//!
//! **Strings.** `UNICODE(s)` is UTF-16 little-endian without a byte order mark (MS-NLMP section 6). `Uppercase(User)` is
//! done by [`uppercase_user_unicode`] (Unicode case mapping, [`str::to_uppercase`]); MS-NLMP names no table, Windows uses
//! its own, and the two can differ for unusual characters, which is unverified: [`ntowf_v2_with_uppercased_user`] takes
//! the caller's mapping. `LMOWFv1` upper-cases ASCII only and takes the password as the OEM octets
//! the caller chose.
//!
//! **Secrets.** Every key is a [`Key`], wiped when it drops and printing nothing in `Debug`; the UTF-16 password, the MD4
//! output and the DES keys are wiped on every exit. Nothing here branches on a secret value.

#![allow(
    clippy::doc_markdown,
    reason = "algorithm and standard names (BLAKE2b, KMAC128, prf+, PBKDF2) are prose, not code"
)]

use crate::crc32::crc32;
use crate::ct;
use crate::des::Des;
use crate::error::Error;
use crate::hash::Hash;
use crate::hmac::Hmac;
use crate::md4::Md4;
use crate::md5::Md5;
use crate::policy::{Alg, Policy};
use alloc::vec::Vec;

/// A key of NTLM: octets that are wiped when it drops and never shown by `Debug`.
pub struct Key {
    bytes: ct::Secret<Vec<u8>>,
}

impl Key {
    /// A key of these octets.
    #[must_use]
    pub fn new(bytes: &[u8]) -> Self {
        Self {
            bytes: ct::Secret::new(bytes.to_vec()),
        }
    }

    /// The octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The number of octets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// `true` for no octets (`SIGNKEY` without extended session security is `NIL`).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl core::fmt::Debug for Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Key { .. }")
    }
}

pub use crate::streamcipher::StreamCipher;

/// Whether the caller's policy allows NTLM at all.
///
/// # Errors
///
/// [`Error::Policy`] when [`Alg::Ntlm`] is not allowed.
pub fn check_policy(policy: &Policy) -> Result<(), Error> {
    policy.check_alg(Alg::Ntlm)
}

fn unicode_le(s: &str) -> ct::Secret<Vec<u8>> {
    let mut v = Vec::with_capacity(2 * s.len());
    for u in s.encode_utf16() {
        v.extend_from_slice(&u.to_le_bytes());
    }
    ct::Secret::new(v)
}

fn md4_of(data: &[u8]) -> Key {
    Key::new(Md4::digest(data).as_bytes())
}

fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> crate::hash::Digest {
    let mut m = Hmac::<Md5>::new_unchecked(key);
    for p in parts {
        m.update(p);
    }
    m.finalize_wiping_unchecked()
}

/// `NTOWFv1 (Passwd) = MD4 (UNICODE (Passwd))` (3.3.1): the NT hash.
#[must_use]
pub fn ntowf_v1(password: &str) -> Key {
    let pw = unicode_le(password);
    md4_of(&pw)
}

/// `Uppercase (User)` of `NTOWFv2` as this crate takes it by default: the full Unicode case mapping of
/// [`str::to_uppercase`] (`\u{df}` becomes `SS`, an expansion). **This is not shown to be the mapping of Windows.**
/// MS-NLMP section 6 says only "the uppercase representation of string" and names no table; the Windows protocol
/// reference for the table (MS-UCODEREF) is not served here and MS-FSCC names the `$UpCase` volume table without
/// giving it. A user name with a character whose full mapping differs from a per-UTF-16-code-unit mapping (the sharp s,
/// some ligatures, Greek with ypogegrammeni, a letter outside the BMP) can derive a different key from a server. Names
/// of ASCII letters are exact. When the server's mapping is known, compute the upper-cased UTF-16 yourself and call
/// [`ntowf_v2_with_uppercased_user`].
#[must_use]
pub fn uppercase_user_unicode(user: &str) -> alloc::string::String {
    user.to_uppercase()
}

/// `NTOWFv2 (Passwd, User, UserDom) = HMAC_MD5 (MD4 (UNICODE (Passwd)), UNICODE (Uppercase (User) || UserDom))` (3.3.2),
/// with `Uppercase (User)` taken by [`uppercase_user_unicode`] (see there for what that does and does not establish).
/// `LMOWFv2` is the same function.
#[must_use]
pub fn ntowf_v2(password: &str, user: &str, user_domain: &str) -> Key {
    let upper: Vec<u16> = uppercase_user_unicode(user).encode_utf16().collect();
    ntowf_v2_with_uppercased_user(password, &upper, user_domain)
}

/// [`ntowf_v2`] with `Uppercase (User)` already applied by the caller, as the UTF-16 code units that go on the wire
/// (little-endian, no byte order mark). The mapping is the caller's: a server's own table, the operating system's
/// `CharUpperW` per code unit, or [`uppercase_user_unicode`].
#[must_use]
pub fn ntowf_v2_with_uppercased_user(
    password: &str,
    user_uppercased: &[u16],
    user_domain: &str,
) -> Key {
    let nt = ntowf_v1(password);
    let mut id = ct::Secret::new(Vec::new());
    for u in user_uppercased
        .iter()
        .copied()
        .chain(user_domain.encode_utf16())
    {
        id.extend_from_slice(&u.to_le_bytes());
    }
    Key::new(hmac_md5(nt.as_bytes(), &[&id]).as_bytes())
}

/// The 8 octets of a DES key from 7 octets of key material (7 bits of each key octet in the high bits, the parity bit
/// left clear, which DES ignores).
fn expand_7(key: &[u8]) -> ct::Secret<[u8; 8]> {
    let mut acc = 0u64;
    for &b in &key[..7] {
        acc = (acc << 8) | u64::from(b);
    }
    let mut out = ct::Secret::new([0u8; 8]);
    for (i, o) in out.iter_mut().enumerate() {
        *o = ((acc >> (49 - 7 * i)) & 0x7f).to_le_bytes()[0] << 1;
    }
    out
}

/// `DES (K, D)` of MS-NLMP section 6: one block of `data` under the 7-octet key `key`, in ECB mode.
///
/// # Errors
///
/// [`Error::Invalid`] for a key that is not 7 octets; [`Error::Fips`] in the FIPS mode.
pub fn des_7(key: &[u8], data: &[u8; 8]) -> Result<[u8; 8], Error> {
    use crate::blockcipher::BlockCipher;
    if key.len() != 7 {
        return Err(Error::Invalid("NTLM DES key is 7 octets"));
    }
    let k = expand_7(key);
    let des = Des::new(&*k)?;
    let mut block = *data;
    des.encrypt_block(&mut block);
    Ok(block)
}

/// `DESL (K, D)` (section 6): `D` under the three 7-octet keys cut from the 16 octets of `K` (the third padded with five
/// zero octets), 24 octets.
///
/// # Errors
///
/// As [`des_7`].
pub fn desl(key: &[u8; 16], data: &[u8; 8]) -> Result<[u8; 24], Error> {
    let mut out = [0u8; 24];
    out[..8].copy_from_slice(&des_7(&key[0..7], data)?);
    out[8..16].copy_from_slice(&des_7(&key[7..14], data)?);
    let mut third = ct::Secret::new([0u8; 7]);
    third[..2].copy_from_slice(&key[14..16]);
    out[16..].copy_from_slice(&des_7(&*third, data)?);
    Ok(out)
}

fn key16(k: &Key) -> Result<ct::Secret<[u8; 16]>, Error> {
    let mut a = ct::Secret::new([0u8; 16]);
    if k.len() != 16 {
        return Err(Error::Invalid("NTLM response key is 16 octets"));
    }
    a.copy_from_slice(k.as_bytes());
    Ok(a)
}

/// `LMOWFv1 (Passwd)` (3.3.1): the password's OEM octets upper-cased (ASCII), padded with zeros to 14, the two halves
/// DES-encrypting `"KGS!@#$%"`.
///
/// # Errors
///
/// [`Error::Invalid`] for a password over 14 octets (the spec: "cannot be computed"); [`Error::Fips`] in the FIPS mode.
pub fn lmowf_v1(password_oem: &[u8]) -> Result<Key, Error> {
    if password_oem.len() > 14 {
        return Err(Error::Invalid(
            "LMOWFv1 cannot be computed for a password over 14 octets",
        ));
    }
    let mut pw = ct::Secret::new([0u8; 14]);
    for (d, s) in pw.iter_mut().zip(password_oem) {
        *d = s.to_ascii_uppercase();
    }
    let magic = *b"KGS!@#$%";
    let mut out = ct::Secret::new([0u8; 16]);
    out[..8].copy_from_slice(&des_7(&pw[..7], &magic)?);
    out[8..].copy_from_slice(&des_7(&pw[7..], &magic)?);
    Ok(Key::new(&*out))
}

/// `SessionBaseKey = MD4 (NTOWFv1)` (3.3.1).
#[must_use]
pub fn session_base_key_v1(response_key_nt: &Key) -> Key {
    md4_of(response_key_nt.as_bytes())
}

/// The `NtChallengeResponse` of NTLM v1 without extended session security: `DESL (ResponseKeyNT, ServerChallenge)`. With
/// `NoLMResponseNTLMv1` the `LmChallengeResponse` is the same value; otherwise it is `DESL (ResponseKeyLM, ServerChallenge)`.
///
/// # Errors
///
/// [`Error::Invalid`] for a key that is not 16 octets; [`Error::Fips`] in the FIPS mode.
pub fn response_v1(response_key: &Key, server_challenge: &[u8; 8]) -> Result<[u8; 24], Error> {
    desl(&*key16(response_key)?, server_challenge)
}

/// NTLM v1 with extended session security (3.3.1): `(NtChallengeResponse, LmChallengeResponse)` where the first is
/// `DESL (ResponseKeyNT, MD5 (ServerChallenge || ClientChallenge)[0..7])` and the second is `ClientChallenge || Z (16)`.
///
/// # Errors
///
/// As [`response_v1`].
pub fn response_v1_ess(
    response_key_nt: &Key,
    server_challenge: &[u8; 8],
    client_challenge: &[u8; 8],
) -> Result<([u8; 24], [u8; 24]), Error> {
    let mut h = Md5::new();
    h.update(server_challenge);
    h.update(client_challenge);
    let d = h.finalize();
    let mut c8 = [0u8; 8];
    c8.copy_from_slice(&d.as_bytes()[..8]);
    let nt = desl(&*key16(response_key_nt)?, &c8)?;
    let mut lm = [0u8; 24];
    lm[..8].copy_from_slice(client_challenge);
    Ok((nt, lm))
}

/// The v2 responses of 3.3.2 and the session base key.
pub struct ResponseV2 {
    /// `NTProofStr`, 16 octets.
    pub nt_proof_str: [u8; 16],
    /// `temp = Responserversion || HiResponserversion || Z (6) || Time || ClientChallenge || Z (4) || ServerName || Z (4)`.
    pub temp: Vec<u8>,
    /// `LmChallengeResponse = HMAC_MD5 (ResponseKeyLM, ServerChallenge || ClientChallenge) || ClientChallenge`.
    pub lm_challenge_response: [u8; 24],
    /// `SessionBaseKey = HMAC_MD5 (ResponseKeyNT, NTProofStr)`.
    pub session_base_key: Key,
}

impl ResponseV2 {
    /// `NtChallengeResponse = NTProofStr || temp`.
    #[must_use]
    pub fn nt_challenge_response(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(16 + self.temp.len());
        v.extend_from_slice(&self.nt_proof_str);
        v.extend_from_slice(&self.temp);
        v
    }
}

impl core::fmt::Debug for ResponseV2 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ResponseV2 { .. }")
    }
}

/// `ComputeResponse` of NTLM v2 (3.3.2), for a non-anonymous user: `server_name` is the `AvPairs` of the
/// `NTLMv2_CLIENT_CHALLENGE` (with its terminating `MsvAvEOL` pair, the caller builds them); `time` is the 8-octet
/// little-endian time; `Responserversion` and `HiResponserversion` are 1. The anonymous special case (`User` and `Passwd`
/// both empty) is the caller's.
#[must_use]
pub fn response_v2(
    response_key_nt: &Key,
    response_key_lm: &Key,
    server_challenge: &[u8; 8],
    client_challenge: &[u8; 8],
    time: &[u8; 8],
    server_name: &[u8],
) -> ResponseV2 {
    let mut temp = Vec::with_capacity(28 + server_name.len() + 4 + 4);
    temp.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 0]);
    temp.extend_from_slice(time);
    temp.extend_from_slice(client_challenge);
    temp.extend_from_slice(&[0; 4]);
    temp.extend_from_slice(server_name);
    temp.extend_from_slice(&[0; 4]);
    let mut nt_proof_str = [0u8; 16];
    nt_proof_str.copy_from_slice(
        hmac_md5(response_key_nt.as_bytes(), &[server_challenge, &temp]).as_bytes(),
    );
    let mut lm = [0u8; 24];
    lm[..16].copy_from_slice(
        hmac_md5(
            response_key_lm.as_bytes(),
            &[server_challenge, client_challenge],
        )
        .as_bytes(),
    );
    lm[16..].copy_from_slice(client_challenge);
    let session_base_key =
        Key::new(hmac_md5(response_key_nt.as_bytes(), &[&nt_proof_str]).as_bytes());
    ResponseV2 {
        nt_proof_str,
        temp,
        lm_challenge_response: lm,
        session_base_key,
    }
}

/// `KXKEY` of NTLM v1 without extended session security (3.4.5.1). With `lm_key` (`NTLMSSP_NEGOTIATE_LM_KEY`) it is
/// `DES (LMOWF[0..6], LmResponse[0..7]) || DES (LMOWF[7] || 0xBD * 6, LmResponse[0..7])`; else with
/// `request_non_nt_session_key` it is `LMOWF[0..7] || Z (8)`; else the session base key.
///
/// # Errors
///
/// [`Error::Invalid`] for a key that is not 16 octets; [`Error::Fips`] in the FIPS mode.
pub fn kxkey_v1(
    session_base_key: &Key,
    lmowf: &Key,
    lm_challenge_response: &[u8; 24],
    lm_key: bool,
    request_non_nt_session_key: bool,
) -> Result<Key, Error> {
    if lm_key {
        let l = key16(lmowf)?;
        let mut c8 = [0u8; 8];
        c8.copy_from_slice(&lm_challenge_response[..8]);
        let mut second = ct::Secret::new([0xbdu8; 7]);
        second[0] = l[7];
        let mut out = ct::Secret::new([0u8; 16]);
        out[..8].copy_from_slice(&des_7(&l[..7], &c8)?);
        out[8..].copy_from_slice(&des_7(&*second, &c8)?);
        Ok(Key::new(&*out))
    } else if request_non_nt_session_key {
        let l = key16(lmowf)?;
        let mut out = ct::Secret::new([0u8; 16]);
        out[..8].copy_from_slice(&l[..8]);
        Ok(Key::new(&*out))
    } else {
        Ok(Key::new(session_base_key.as_bytes()))
    }
}

/// `KXKEY` of NTLM v1 with extended session security: `HMAC_MD5 (SessionBaseKey, ServerChallenge ||
/// LmChallengeResponse[0..7])`. For NTLM v2 the key exchange key is the session base key itself.
#[must_use]
pub fn kxkey_v1_ess(
    session_base_key: &Key,
    server_challenge: &[u8; 8],
    lm_challenge_response: &[u8; 24],
) -> Key {
    Key::new(
        hmac_md5(
            session_base_key.as_bytes(),
            &[server_challenge, &lm_challenge_response[..8]],
        )
        .as_bytes(),
    )
}

/// The side that computes a signing or sealing key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Keys for the messages the client sends.
    Client,
    /// Keys for the messages the server sends.
    Server,
}

const CLIENT_SIGN: &[u8] = b"session key to client-to-server signing key magic constant\0";
const SERVER_SIGN: &[u8] = b"session key to server-to-client signing key magic constant\0";
const CLIENT_SEAL: &[u8] = b"session key to client-to-server sealing key magic constant\0";
const SERVER_SEAL: &[u8] = b"session key to server-to-client sealing key magic constant\0";

fn md5_concat(key: &[u8], magic: &[u8]) -> Key {
    let mut h = Md5::new();
    h.update(key);
    h.update(magic);
    Key::new(h.finalize().as_bytes())
}

/// `SIGNKEY` with extended session security (3.4.5.2): `MD5 (ExportedSessionKey || magic constant)`, the constant being
/// null-terminated ASCII. Without extended session security the signing key is `NIL` and no signing is supported.
#[must_use]
pub fn sign_key(exported_session_key: &[u8; 16], mode: Mode) -> Key {
    md5_concat(
        exported_session_key,
        match mode {
            Mode::Client => CLIENT_SIGN,
            Mode::Server => SERVER_SIGN,
        },
    )
}

/// The entropy of the sealing key (3.4.5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Strength {
    /// `NTLMSSP_NEGOTIATE_128`: all 16 octets.
    Bits128,
    /// `NTLMSSP_NEGOTIATE_56`: the first 7 octets.
    Bits56,
    /// Neither: the first 5 octets.
    Bits40,
}

/// `SEALKEY` with extended session security (3.4.5.3): `MD5 (ExportedSessionKey[0..n] || magic constant)`, 16 octets.
#[must_use]
pub fn seal_key_ess(exported_session_key: &[u8; 16], strength: Strength, mode: Mode) -> Key {
    let n = match strength {
        Strength::Bits128 => 16,
        Strength::Bits56 => 7,
        Strength::Bits40 => 5,
    };
    md5_concat(
        &exported_session_key[..n],
        match mode {
            Mode::Client => CLIENT_SEAL,
            Mode::Server => SERVER_SEAL,
        },
    )
}

/// `SEALKEY` without extended session security (3.4.5.3): with `lm_key_or_datagram` (`NTLMSSP_NEGOTIATE_LM_KEY`, or
/// `NTLMSSP_NEGOTIATE_DATAGRAM` with a revision of Windows 2003 or later) it is 8 octets: `ExportedSessionKey[0..6] ||
/// 0xA0` for `bits56` and `ExportedSessionKey[0..4] || 0xE5 0x38 0xB0` otherwise; without it the exported session key.
#[must_use]
pub fn seal_key_legacy(
    exported_session_key: &[u8; 16],
    bits56: bool,
    lm_key_or_datagram: bool,
) -> Key {
    if !lm_key_or_datagram {
        return Key::new(exported_session_key);
    }
    let mut k = ct::Secret::new([0u8; 8]);
    if bits56 {
        k[..7].copy_from_slice(&exported_session_key[..7]);
        k[7] = 0xa0;
    } else {
        k[..5].copy_from_slice(&exported_session_key[..5]);
        k[5..].copy_from_slice(&[0xe5, 0x38, 0xb0]);
    }
    Key::new(&*k)
}

/// `MAC` with extended session security, no key exchange (3.4.4.2): `Version (1) || HMAC_MD5 (SigningKey, SeqNum ||
/// Message)[0..7] || SeqNum`, 16 octets.
#[must_use]
pub fn mac_ess(signing_key: &Key, seq_num: u32, message: &[u8]) -> [u8; 16] {
    let seq = seq_num.to_le_bytes();
    let h = hmac_md5(signing_key.as_bytes(), &[&seq, message]);
    let mut sig = [0u8; 16];
    sig[..4].copy_from_slice(&1u32.to_le_bytes());
    sig[4..12].copy_from_slice(&h.as_bytes()[..8]);
    sig[12..].copy_from_slice(&seq);
    sig
}

/// `MAC` with extended session security when a key exchange was negotiated: as [`mac_ess`] with the 8 octets of the
/// checksum passed through the next octets of `rc4` (3.4.4.2).
pub fn mac_ess_encrypted<C: StreamCipher>(
    rc4: &mut C,
    signing_key: &Key,
    seq_num: u32,
    message: &[u8],
) -> [u8; 16] {
    let mut sig = mac_ess(signing_key, seq_num, message);
    rc4.apply_keystream(&mut sig[4..12]);
    sig
}

/// `MAC` without extended session security (3.4.4.1): `Version (1) || RC4 (RandomPad) || RC4 (CRC32 (Message)) || RC4 (0) XOR
/// SeqNum`, 16 octets, the three RC4 outputs taken in this order from `rc4`. `random_pad` is "typically 0". See the module
/// documentation for the pad. Without extended session security there is no signing key.
pub fn mac_legacy<C: StreamCipher>(
    rc4: &mut C,
    seq_num: u32,
    random_pad: [u8; 4],
    message: &[u8],
) -> [u8; 16] {
    legacy_signature(rc4, seq_num, random_pad, crc32(message))
}

fn legacy_signature<C: StreamCipher>(
    rc4: &mut C,
    seq_num: u32,
    random_pad: [u8; 4],
    crc: u32,
) -> [u8; 16] {
    let mut sig = [0u8; 16];
    sig[..4].copy_from_slice(&1u32.to_le_bytes());
    sig[4..8].copy_from_slice(&random_pad);
    sig[8..12].copy_from_slice(&crc.to_le_bytes());
    rc4.apply_keystream(&mut sig[4..8]);
    rc4.apply_keystream(&mut sig[8..12]);
    // RC4 (Handle, 0x00000000) is the keystream itself
    let mut s = [0u8; 4];
    rc4.apply_keystream(&mut s);
    for (d, (a, b)) in sig[12..]
        .iter_mut()
        .zip(s.iter().zip(seq_num.to_le_bytes()))
    {
        *d = a ^ b;
    }
    sig
}
/// `SEAL` with extended session security (3.4.3): `message` is encrypted in place with `rc4`, then the signature is
/// computed over the **plaintext** and (when a key exchange was negotiated, the usual case) its checksum is encrypted with
/// the next octets of the same stream. `signing_key` is the key of [`sign_key`].
pub fn seal_ess<C: StreamCipher>(
    rc4: &mut C,
    signing_key: &Key,
    seq_num: u32,
    message: &mut [u8],
    key_exchange: bool,
) -> [u8; 16] {
    let mut sig = mac_ess(signing_key, seq_num, message);
    rc4.apply_keystream(message);
    if key_exchange {
        rc4.apply_keystream(&mut sig[4..12]);
    }
    sig
}

/// `SEAL` without extended session security (3.4.3): `message` is encrypted in place with `rc4`, then [`mac_legacy`] of the
/// plaintext takes the following octets of the stream.
pub fn seal_legacy<C: StreamCipher>(
    rc4: &mut C,
    seq_num: u32,
    random_pad: [u8; 4],
    message: &mut [u8],
) -> [u8; 16] {
    let crc = crc32(message);
    rc4.apply_keystream(message);
    legacy_signature(rc4, seq_num, random_pad, crc)
}
#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    /// A key holds its octets in a guard that is non-zero when it drops.
    #[test]
    fn a_key_is_wiped() {
        let before = ct::observe::nonzero_drops();
        drop(Key::new(&[1, 2, 3]));
        assert_eq!(ct::observe::nonzero_drops() - before, 1);
        assert_eq!(format!("{:?}", Key::new(&[1])), "Key { .. }");
    }

    /// An NT hash takes the UTF-16 password (one guard), the key (one) and the MD4 digest (a digest wipes itself).
    #[test]
    fn nt_hash_guards() {
        let before = ct::observe::nonzero_drops();
        let _k = ntowf_v1("pw");
        assert_eq!(ct::observe::nonzero_drops() - before, 1);
    }
}
