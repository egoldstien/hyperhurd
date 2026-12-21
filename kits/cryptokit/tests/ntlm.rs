//! NTLM (MS-NLMP): every value of section 4.2 that does not need a parsed message, which is the one-way functions, the
//! v1, v1-with-client-challenge and v2 responses and session base keys, the key exchange key, the signing and sealing keys
//! and the `GSS_WrapEx` signatures of 4.2.2.4, 4.2.3.4 and 4.2.4.4, all for `User`, `Domain`, `Password` of 4.2.1.
//!
//! RC4 is not in the crate (the caller's `StreamCipher`); this file carries a small RC4 as **test scaffolding**. It is
//! not independent evidence of itself: it is correct because it reproduces the sealed octets, the encrypted session keys
//! and the signatures of the spec, which an RC4 that was wrong would not.
#![allow(clippy::doc_markdown, clippy::too_many_lines)]
#![cfg(feature = "ntlm")]

use cryptokit::ntlm::{
    Mode, StreamCipher, Strength, desl, kxkey_v1, kxkey_v1_ess, lmowf_v1, mac_ess,
    mac_ess_encrypted, mac_legacy, ntowf_v1, ntowf_v2, response_v1, response_v1_ess, response_v2,
    seal_ess, seal_key_ess, seal_key_legacy, seal_legacy, session_base_key_v1, sign_key,
};

fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn a<const N: usize>(s: &str) -> [u8; N] {
    h(s).try_into().unwrap()
}

/// Test scaffolding: RC4.
struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    fn new(key: &[u8]) -> Self {
        let mut s = [0u8; 256];
        for (i, x) in s.iter_mut().enumerate() {
            *x = u8::try_from(i).unwrap();
        }
        let mut j = 0u8;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, usize::from(j));
        }
        Self { s, i: 0, j: 0 }
    }
}

impl StreamCipher for Rc4 {
    fn apply_keystream(&mut self, data: &mut [u8]) {
        for b in data {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(self.s[usize::from(self.i)]);
            self.s.swap(usize::from(self.i), usize::from(self.j));
            let k = self.s[usize::from(
                self.s[usize::from(self.i)].wrapping_add(self.s[usize::from(self.j)]),
            )];
            *b ^= k;
        }
    }
}

const SERVER_CHALLENGE: &str = "01 23 45 67 89 ab cd ef";
const CLIENT_CHALLENGE: &str = "aa aa aa aa aa aa aa aa";
const RANDOM_SESSION_KEY: [u8; 16] = [0x55; 16];

fn plaintext() -> Vec<u8> {
    "Plaintext"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// 4.2.2.1: NTOWFv1, LMOWFv1, SessionBaseKey; 4.2.2.2: the responses and the key exchange key with LM_KEY.
#[test]
fn v1_values() {
    let nt = ntowf_v1("Password");
    assert_eq!(nt.as_bytes(), h("a4f49c406510bdcab6824ee7c30fd852"));
    let lm = lmowf_v1(b"Password").unwrap();
    assert_eq!(lm.as_bytes(), h("e52cac67419a9a224a3b108f3fa6cb6d"));
    let sbk = session_base_key_v1(&nt);
    assert_eq!(sbk.as_bytes(), h("d87262b0 cde4b1cb 7499becc cdf10784"));
    let sc: [u8; 8] = a(SERVER_CHALLENGE);
    assert_eq!(
        response_v1(&nt, &sc).unwrap(),
        a::<24>("67c43011f30298a2ad35ece64f16331c44bdbed927841f94")
    );
    let lm_resp = response_v1(&lm, &sc).unwrap();
    assert_eq!(
        lm_resp,
        a::<24>("98def7b87f88aa5dafe2df779688a172def11c7d5ccdef13")
    );
    // NTLMSSP_NEGOTIATE_LM_KEY
    let kxk = kxkey_v1(&sbk, &lm, &lm_resp, true, false).unwrap();
    assert_eq!(kxk.as_bytes(), h("b09e379f7fbecb1eaf0afdcb0383c8a0"));
    // 4.2.2.2.3: RC4 of the random session key with each key exchange key
    let rc4k = |key: &[u8]| {
        let mut k = RANDOM_SESSION_KEY;
        Rc4::new(key).apply_keystream(&mut k);
        k
    };
    assert_eq!(
        rc4k(sbk.as_bytes()),
        a::<16>("518822b1b3f350c8958682ecbb3e3cb7")
    );
    let non_nt = kxkey_v1(&sbk, &lm, &lm_resp, false, true).unwrap();
    assert_eq!(
        non_nt.as_bytes(),
        [&h("e52cac67419a9a22")[..], &[0u8; 8]].concat()
    );
    assert_eq!(
        rc4k(non_nt.as_bytes()),
        a::<16>("7452ca55c225a1ca04b48fae32cf56fc")
    );
    assert_eq!(
        rc4k(kxk.as_bytes()),
        a::<16>("4cd7bb57d697ef9b549f02b8f9b37864")
    );
    // with neither flag the key exchange key is the session base key
    assert_eq!(
        kxkey_v1(&sbk, &lm, &lm_resp, false, false)
            .unwrap()
            .as_bytes(),
        sbk.as_bytes()
    );
}

/// DESL pads the third key with zeros; a password over 14 octets has no LMOWFv1.
#[test]
fn desl_and_lm_limits() {
    let k = a::<16>("a4f49c406510bdcab6824ee7c30fd852");
    let d = desl(&k, &a::<8>(SERVER_CHALLENGE)).unwrap();
    assert_eq!(
        d,
        a::<24>("67c43011f30298a2ad35ece64f16331c44bdbed927841f94")
    );
    assert!(lmowf_v1(&[b'a'; 15]).is_err());
    assert!(lmowf_v1(&[b'a'; 14]).is_ok());
    assert!(cryptokit::ntlm::des_7(&[0u8; 8], &[0u8; 8]).is_err());
    assert!(response_v1(&cryptokit::ntlm::Key::new(&[0u8; 15]), &[0u8; 8]).is_err());
}

/// 4.2.2.4: sealing without extended session security.
#[test]
fn v1_wrap_ex() {
    let key = seal_key_legacy(&RANDOM_SESSION_KEY, false, false);
    assert_eq!(key.as_bytes(), RANDOM_SESSION_KEY);
    let mut rc4 = Rc4::new(key.as_bytes());
    let mut msg = plaintext();
    let sig = seal_legacy(&mut rc4, 0, [0; 4], &mut msg);
    assert_eq!(msg, h("56fe04d861f9319af0d7238a2e3b4d457fb8"));
    assert_eq!(sig, a::<16>("01000000 45c844e5 09dcd1df 2e459d36"));
    // the MAC alone, on a fresh stream advanced over the message
    let mut rc4 = Rc4::new(key.as_bytes());
    rc4.apply_keystream(&mut [0u8; 18]);
    assert_eq!(
        mac_legacy(&mut rc4, 0, [0; 4], &plaintext()),
        a::<16>("01000000 45c844e5 09dcd1df 2e459d36")
    );
    // a sequence number is XORed into the last four octets
    let mut rc4 = Rc4::new(key.as_bytes());
    rc4.apply_keystream(&mut [0u8; 18]);
    let sig = mac_legacy(&mut rc4, 0x0102_0304, [0; 4], &plaintext());
    assert_eq!(&sig[12..], [0x2e ^ 4, 0x45 ^ 3, 0x9d ^ 2, 0x36 ^ 1]);
}

/// The LM key and datagram sealing keys of 3.4.5.3 are not in a numerical example, so they are shown by their octets.
#[test]
fn legacy_seal_key_shapes() {
    let k: [u8; 16] = core::array::from_fn(|i| u8::try_from(i + 1).unwrap());
    assert_eq!(
        seal_key_legacy(&k, true, true).as_bytes(),
        [1, 2, 3, 4, 5, 6, 7, 0xa0]
    );
    assert_eq!(
        seal_key_legacy(&k, false, true).as_bytes(),
        [1, 2, 3, 4, 5, 0xe5, 0x38, 0xb0]
    );
    assert_eq!(seal_key_legacy(&k, true, false).as_bytes(), k);
}

/// 4.2.3: NTLM v1 with client challenge (extended session security).
#[test]
fn v1_ess_values_and_wrap_ex() {
    let nt = ntowf_v1("Password");
    let sbk = session_base_key_v1(&nt);
    let sc: [u8; 8] = a(SERVER_CHALLENGE);
    let cc: [u8; 8] = a(CLIENT_CHALLENGE);
    let (ntr, lmr) = response_v1_ess(&nt, &sc, &cc).unwrap();
    assert_eq!(
        lmr,
        a::<24>("aaaaaaaaaaaaaaaa 0000000000000000 0000000000000000")
    );
    assert_eq!(
        ntr,
        a::<24>("7537f803ae367128ca458204bde7caf81e97ed2683267232")
    );
    let kxk = kxkey_v1_ess(&sbk, &sc, &lmr);
    assert_eq!(kxk.as_bytes(), h("eb93429a8bd952f8b89c55b87f475edc"));
    // 4.2.3.4: the seal key is cut to 56 bits, the sign key comes from the random session key
    let mut kk = [0u8; 16];
    kk.copy_from_slice(kxk.as_bytes());
    let seal = seal_key_ess(&kk, Strength::Bits56, Mode::Client);
    assert_eq!(seal.as_bytes(), h("04dd7f014d8504d265a25cc86a3a7c06"));
    // 4.2.3.4 prints the sign key as MD5 of the RandomSessionKey and the constant, but that value is the one of
    // 4.2.4.4; the printed 60e799be... is the MD5 over the key exchange key, which is the exported session key when no
    // key exchange is negotiated (the seal key above is cut from the same key)
    let sign = sign_key(&kk, Mode::Client);
    assert_eq!(sign.as_bytes(), h("60e799be5c72fc92922ae8ebe961fb8d"));
    let mut rc4 = Rc4::new(seal.as_bytes());
    let mut msg = plaintext();
    let sig = seal_ess(&mut rc4, &sign, 0, &mut msg, false);
    assert_eq!(msg, h("a02372f65302 73f3aa1eb90190ce5200c99d"));
    assert_eq!(sig, a::<16>("01000000 ff2aeb52f681793a 00000000"));
    assert_eq!(mac_ess(&sign, 0, &plaintext()), sig);
    // the server's keys use the other constants
    assert_ne!(
        sign_key(&RANDOM_SESSION_KEY, Mode::Server).as_bytes(),
        sign.as_bytes()
    );
    assert_ne!(
        seal_key_ess(&kk, Strength::Bits56, Mode::Server).as_bytes(),
        seal.as_bytes()
    );
    // the strengths differ
    assert_ne!(
        seal_key_ess(&kk, Strength::Bits128, Mode::Client).as_bytes(),
        seal.as_bytes()
    );
    assert_ne!(
        seal_key_ess(&kk, Strength::Bits40, Mode::Client).as_bytes(),
        seal.as_bytes()
    );
}

/// 4.2.4: NTLM v2.
#[test]
fn v2_values_and_wrap_ex() {
    let nt = ntowf_v2("Password", "User", "Domain");
    assert_eq!(nt.as_bytes(), h("0c868a403bfd7a93a3001ef22ef02e3f"));
    let sc: [u8; 8] = a(SERVER_CHALLENGE);
    let cc: [u8; 8] = a(CLIENT_CHALLENGE);
    let mut server_name = h("02000c00");
    server_name.extend("Domain".encode_utf16().flat_map(u16::to_le_bytes));
    server_name.extend(h("01000c00"));
    server_name.extend("Server".encode_utf16().flat_map(u16::to_le_bytes));
    server_name.extend([0u8; 4]);
    let r = response_v2(&nt, &nt, &sc, &cc, &[0; 8], &server_name);
    assert_eq!(
        r.session_base_key.as_bytes(),
        h("8de40ccadbc14a82f15cb0ad0de95ca3")
    );
    assert_eq!(
        r.lm_challenge_response,
        a::<24>("86c35097ac9cec102554764a57cccc19 aaaaaaaaaaaaaaaa")
    );
    assert_eq!(r.nt_proof_str, a::<16>("68cd0ab851e51c96aabc927bebef6a1c"));
    // temp of 4.2.4.1.3: version bytes, zero time, the client challenge, the AV pairs, four zero octets at the end
    assert_eq!(&r.temp[..8], [1, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(&r.temp[16..24], &cc);
    assert_eq!(&r.temp[28..32], h("02000c00"));
    assert_eq!(r.temp.len(), 28 + server_name.len() + 4);
    assert_eq!(&r.temp[r.temp.len() - 8..], [0u8; 8]);
    assert_eq!(r.nt_challenge_response().len(), 16 + r.temp.len());
    assert_eq!(format!("{r:?}"), "ResponseV2 { .. }");
    // 4.2.4.2.3: the key exchange key is the session base key
    let mut k = RANDOM_SESSION_KEY;
    Rc4::new(r.session_base_key.as_bytes()).apply_keystream(&mut k);
    assert_eq!(k, a::<16>("c5dad2544fc9799094ce1ce90bc9d03e"));
    // 4.2.4.4
    let seal = seal_key_ess(&RANDOM_SESSION_KEY, Strength::Bits128, Mode::Client);
    assert_eq!(seal.as_bytes(), h("59f600973cc4960a25480a7c196e4c58"));
    let sign = sign_key(&RANDOM_SESSION_KEY, Mode::Client);
    assert_eq!(sign.as_bytes(), h("4788dc861b4782f35d43fd98fe1a2d39"));
    let mut rc4 = Rc4::new(seal.as_bytes());
    let mut msg = plaintext();
    let sig = seal_ess(&mut rc4, &sign, 0, &mut msg, true);
    assert_eq!(msg, h("54e50165bf1936dc996020c1811b0f06fb5f"));
    assert_eq!(sig, a::<16>("01000000 7fb38ec5c55d4976 00000000"));
    assert_eq!(
        &mac_ess(&sign, 0, &plaintext())[4..12],
        h("7035285 1f2564309")
    );
    let mut rc4 = Rc4::new(seal.as_bytes());
    rc4.apply_keystream(&mut [0u8; 18]);
    assert_eq!(mac_ess_encrypted(&mut rc4, &sign, 0, &plaintext()), sig);
    // the sequence number is in the signature, little-endian
    assert_eq!(
        &mac_ess(&sign, 0x0a0b_0c0d, b"m")[12..],
        [0x0d, 0x0c, 0x0b, 0x0a]
    );
}

#[test]
fn policy_and_debug() {
    use cryptokit::policy::{Alg, AlgSet, Policy};
    cryptokit::ntlm::check_policy(&Policy::PERMISSIVE).unwrap();
    let mut off = Policy::PERMISSIVE;
    off.algs = AlgSet::ALL.without(Alg::Ntlm);
    assert!(cryptokit::ntlm::check_policy(&off).is_err());
    assert!(cryptokit::ntlm::check_policy(&Policy::FIPS).is_err());
    assert_eq!(format!("{:?}", ntowf_v1("secret")), "Key { .. }");
}
