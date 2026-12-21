//! The RSA of the RDP exchange (MS-RDPBCGR 5.3.3.1.2, 5.3.3.1.3, 5.3.4.1): little-endian integers, the 63-octet signature
//! block, the `(bitlen / 8) + 8` buffer, over 512-bit keys.
//!
//! **Published values.** The Terminal Services signing key (5.3.3.1.1: modulus, private exponent and the public exponent
//! `0xC0887B5B`); the Proprietary Certificate of 4.1.4, a complete dump whose 72-octet signature was made with that key (the
//! hash of its first six fields verifies under the public key, and signing the same hash with the private key reproduces
//! the printed signature byte for byte); the 512-bit keys, the sample client random and the sample hash of the Java programs
//! of 4.8 and 4.9. 4.8 and 4.9 print the program text and not its output, so the ciphertext and the signature of those two
//! are **oracle data**: an independent Python implementation (`pow`) of the program text, labelled as computed.
#![cfg(all(feature = "rdpsec", feature = "rsa"))]
#![allow(
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::many_single_char_names,
    clippy::assert_is_empty
)]

use cryptokit::Error;
use cryptokit::policy::{Alg, AlgSet, Policy};
use cryptokit::random::{Random, RandomError};
use cryptokit::rdpsec::{
    SIGNATURE_BLOCK_LEN, decrypt_client_random, decrypt_client_random_under_policy,
    encrypt_client_random, encrypt_client_random_under_policy, exchange_buffer_len,
    proprietary_certificate_hash, reverse_octets, sign_proprietary_certificate,
    sign_proprietary_certificate_under_policy, signature_block, verify_proprietary_certificate,
    verify_proprietary_certificate_under_policy,
};
use cryptokit::rsa::RsaPrivateKey;

fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// 5.3.3.1.1: the 512-bit Terminal Services signing key, little-endian.
const TS_N: &str = "3d3a5ebd72433ec94dbbc11e4aba5fcb3e882087eff5c1e2d7b76b9af2524595ce63656b583afeef7ce7bffe3df65c7d6c5e06091af561bb2093095f056dea87";
const TS_D: &str = "87a71932da11875558001616256568f8243ee6fae9674994cf92cc3399e80860179a129f24ddb12499c73ab80a7b0ddd350779170b519bb3c7100113e73ff35f";
const TS_E: &str = "5b7b88c0";

fn ts_d() -> Vec<u8> {
    h(TS_D)
}

/// 4.1.4: the Proprietary Certificate of the Server MCS Connect Response, `serverCertificate`.
const CERT_4_1_4: &str = "01000000010000000100000006005c005253413148000000000200003f000000
01000100cb81feba6d61c35505d55f2e87f87194d6f1a5cbf15f0c3df8700296
c4fb9bc83c2d55aee8ff3275ea6879e5a201fd31a0b11f55a61fc1f6d1838863
265612bc000000000000000008004800e9e1d628468b4ef50adffdee2199acb4
e18f5f815782ef9d965263271829dbb34afd9ada42adb56921890e1dc04c1aa8
aa713e0f54b99ae499683f6cd67684610000000000000000";

fn cert() -> Vec<u8> {
    h(CERT_4_1_4)
}

/// The first six fields: `dwVersion`, `dwSigAlgId`, `dwKeyAlgId`, `wPublicKeyBlobType`, `wPublicKeyBlobLen`,
/// `PublicKeyBlob` (12 + 4 + 92 octets).
fn first_six(c: &[u8]) -> &[u8] {
    &c[..12 + 4 + 0x5c]
}

fn signature_of(c: &[u8]) -> &[u8] {
    // wSignatureBlobType, wSignatureBlobLen (0x48), then 72 octets
    assert_eq!(&c[108..112], [0x08, 0x00, 0x48, 0x00]);
    &c[112..112 + 72]
}

/// The modulus of the certificate's key: 64 octets and the 8 of padding (`keylen` 72), and the exponent.
fn cert_key(c: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let blob = &c[16..16 + 0x5c];
    assert_eq!(&blob[..4], b"RSA1");
    (blob[20..20 + 72].to_vec(), blob[16..20].to_vec())
}

#[test]
fn the_certificate_of_4_1_4_verifies_under_the_ts_key() {
    let c = cert();
    assert_eq!(c.len(), 184, "serverCertLen of 4.1.4");
    let hash = proprietary_certificate_hash(first_six(&c));
    // the oracle value: MD5 of the first 108 octets
    assert_eq!(hash.to_vec(), h("406ac06d77a1a7f72e8f81ab4d24a6c5"));
    verify_proprietary_certificate(&hash, signature_of(&c), &h(TS_N), &h(TS_E)).unwrap();
    // the signature without its 8 octets of padding verifies too
    verify_proprietary_certificate(&hash, &signature_of(&c)[..64], &h(TS_N), &h(TS_E)).unwrap();
}

#[test]
fn signing_the_hash_reproduces_the_published_signature() {
    let c = cert();
    let hash = proprietary_certificate_hash(first_six(&c));
    let sig = sign_proprietary_certificate(&hash, &h(TS_N), &h(TS_E), &ts_d()).unwrap();
    assert_eq!(sig.len(), exchange_buffer_len(512));
    assert_eq!(sig, signature_of(&c));
}

#[test]
fn a_changed_certificate_or_signature_does_not_verify() {
    let c = cert();
    let hash = proprietary_certificate_hash(first_six(&c));
    // one flipped bit in the modulus changes the hash
    let mut bad = c.clone();
    bad[40] ^= 1;
    let bad_hash = proprietary_certificate_hash(first_six(&bad));
    assert_ne!(bad_hash, hash);
    assert!(
        verify_proprietary_certificate(&bad_hash, signature_of(&c), &h(TS_N), &h(TS_E)).is_err()
    );
    // one flipped bit in the signature
    for i in [0usize, 31, 63] {
        let mut sig = signature_of(&c).to_vec();
        sig[i] ^= 0x04;
        assert!(verify_proprietary_certificate(&hash, &sig, &h(TS_N), &h(TS_E)).is_err());
    }
    // a signature above the modulus is refused, not reduced
    let mut over = signature_of(&c).to_vec();
    over[63] = 0xff;
    assert!(verify_proprietary_certificate(&hash, &over, &h(TS_N), &h(TS_E)).is_err());
    // the wrong key
    assert!(
        verify_proprietary_certificate(&hash, signature_of(&c), &cert_key(&c).0, &cert_key(&c).1)
            .is_err()
    );
}

/// The decrypted signature must be a 63-octet integer: a block whose octets above the 63rd are not zero does not verify,
/// even when its first 63 octets are the right block.
#[test]
fn a_signature_whose_decryption_has_a_64th_octet_does_not_verify() {
    let hash: [u8; 16] = h("f5cc18ee45e94da67902ca765133e17f").try_into().unwrap();
    let key = RsaPrivateKey::from_be_bytes(
        &reverse_octets(&h(TS_N)),
        &reverse_octets(&h(TS_E)),
        &reverse_octets(&ts_d()),
    )
    .unwrap();
    let mut block = signature_block(&hash).to_vec();
    block.push(0x01); // the 64th octet of the little-endian integer; still below the modulus (its top octet is 0x87)
    let s = key.decrypt_raw(&reverse_octets(&block)).unwrap();
    let sig = reverse_octets(&s);
    assert!(verify_proprietary_certificate(&hash, &sig, &h(TS_N), &h(TS_E)).is_err());
    // with the 64th octet zero it is the ordinary signature and verifies
    block[63] = 0;
    let s = key.decrypt_raw(&reverse_octets(&block)).unwrap();
    verify_proprietary_certificate(&hash, &reverse_octets(&s), &h(TS_N), &h(TS_E)).unwrap();
}

#[test]
fn the_signature_block_layout() {
    // 5.3.3.1.2: the 16 octets of hash, 0x00, 45 octets of 0xFF, 0x01 (63 octets); the example hash of 5.3.3.1.2
    let hash: [u8; 16] = h("f5cc18ee45e94da67902ca765133e17f").try_into().unwrap();
    let block = signature_block(&hash);
    assert_eq!(block.len(), SIGNATURE_BLOCK_LEN);
    let mut want = hash.to_vec();
    want.push(0x00);
    want.extend_from_slice(&[0xff; 45]);
    want.push(0x01);
    assert_eq!(block.to_vec(), want);
    assert_eq!(block[16], 0);
    assert_eq!(block[17], 0xff);
    assert_eq!(block[61], 0xff);
    assert_eq!(block[62], 1);
}

#[test]
fn the_sample_of_4_9_signs_and_verifies() {
    // 4.9: the sample hash, signed with the TS key; the program prints the signed bytes, which are computed here
    let hash: [u8; 16] = h("f5cc18ee45e94da67902ca765133e17f").try_into().unwrap();
    let sig = sign_proprietary_certificate(&hash, &h(TS_N), &h(TS_E), &ts_d()).unwrap();
    // oracle data (Python pow over the program's integers), 64 octets of signature and 8 of zero
    assert_eq!(
        sig,
        h(
            "0fc43bc6e7f59ea76d1959c2598c9bac3a1d8c420f011aae69f87dfa9551a6ff
           9d75b67132cd35bfe6f36595bd3ae2f10d1319e6103519e22131e82900b7f70f
           0000000000000000"
        )
    );
    verify_proprietary_certificate(&hash, &sig, &h(TS_N), &h(TS_E)).unwrap();
}

/// 4.8: the 512-bit key of the Java program, its sample client random.
const N8: &str = "37a870fe9ab9a854cb9879447ab9eb3806ea26a147ea19705df352887021b59e50b4e1f51ad82d514d1aad797c8946b0cc667402d8285d9dd7cafc600f38f9b3";
const D8: &str = "c107e7d4d3388d36f59e8b960d5565082825a32ec768d644852d32f672a89bba5e8282f05c0ceb6b126aa74515ce41e003e5e66ddffd58610b07a47bb3f37194";
const E8: &str = "01000100";

fn client_random_4_8() -> [u8; 32] {
    let mut r = [0u8; 32];
    r[0] = 0xff;
    r[1] = 0xee;
    r[31] = 0xff;
    r
}

#[test]
fn the_client_random_of_4_8_encrypts_and_decrypts() {
    let n = h(N8);
    let r = client_random_4_8();
    let c = encrypt_client_random(&n, &h(E8), &r).unwrap();
    // 5.3.4.1: (512 / 8) + 8 = 72 octets, the last 8 zero
    assert_eq!(c.len(), 72);
    assert_eq!(c[64..], [0u8; 8]);
    // oracle data (Python pow over the program's integers)
    assert_eq!(
        c[..64],
        h(
            "c0129666be28607bb0b403feda386ab9399d10a276b88b4ce4259a229ee00134
           d4c13738b7ef500955c5b335179ebd9e45933cd85de67ca9c3702e18f2237109"
        )[..]
    );
    let back = decrypt_client_random(&n, &h(E8), &h(D8), &c).unwrap();
    assert_eq!(back.as_bytes(), r);
    // the ciphertext without the padding decrypts too
    let back = decrypt_client_random(&n, &h(E8), &h(D8), &c[..64]).unwrap();
    assert_eq!(back.as_bytes(), r);
    // the modulus with the 8 octets of padding of the public key structure gives the same result
    let mut padded = n.clone();
    padded.extend_from_slice(&[0; 8]);
    assert_eq!(encrypt_client_random(&padded, &h(E8), &r).unwrap(), c);
}

#[test]
fn the_server_refuses_what_is_not_a_client_random() {
    let n = h(N8);
    // a ciphertext that is not below the modulus
    assert!(decrypt_client_random(&n, &h(E8), &h(D8), &[0xff; 64]).is_err());
    // a value that encrypts fine but is longer than 32 octets: 33 octets of plaintext
    let long = reverse_octets(&{
        let mut v = vec![0u8; 63];
        v[32] = 1; // octet 33 of the little-endian integer
        v
    });
    // encrypt through the public exponent by hand: reuse the 4.9 helper path (a signature of that block is not a
    // ciphertext, so use the TS key's public operation, which is the same RSA)
    let sig =
        cryptokit::rsa::RsaPublicKey::from_be_bytes(&reverse_octets(&n), &reverse_octets(&h(E8)))
            .unwrap()
            .encrypt_raw(&long)
            .unwrap();
    let err = decrypt_client_random(&n, &h(E8), &h(D8), &reverse_octets(&sig)).unwrap_err();
    assert!(matches!(err, Error::Invalid(_)));
}

struct SplitMix(u64);

impl Random for SplitMix {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        for b in out {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            *b = (z ^ (z >> 31)).to_le_bytes()[0];
        }
        Ok(())
    }
}

/// A key generated here, 512 bits with the exponent 65537: signed raw as 5.3.3.1.2 says (the 63-octet block as a
/// little-endian integer, `s = m^d mod n`, the result little-endian), verified as 5.3.3.1.3 says, and used for the
/// exchange of 5.3.4.1. The key's own `decrypt_raw` and `encrypt_raw` do the arithmetic, so this checks the RSA
/// module at that size and exponent with the layout of the specification and not the helpers of `rdpsec` alone.
#[test]
fn a_generated_512_bit_key_signs_and_exchanges_raw() {
    let mut rng = SplitMix(0x7264_7073);
    for _ in 0..4 {
        let key = RsaPrivateKey::generate(512, &[0x01, 0x00, 0x01], &mut rng).unwrap();
        let public = key.public_key();
        assert_eq!(public.modulus_bits(), 512);
        assert_eq!(public.modulus_len(), 64);
        assert_eq!(exchange_buffer_len(public.modulus_bits()), 72);
        let hash: [u8; 16] = core::array::from_fn(|i| u8::try_from(i * 7 + 3).unwrap());
        // sign: s = m^d mod n over the little-endian block
        let m = reverse_octets(&signature_block(&hash));
        let s_be = key.decrypt_raw(&m).unwrap();
        let mut s_le = reverse_octets(&s_be);
        s_le.resize(72, 0);
        // verify: m' = s^e mod n, read little-endian it is the block
        let back_be = public.encrypt_raw(&reverse_octets(&s_le)).unwrap();
        let back_le = reverse_octets(&back_be);
        assert_eq!(back_le[..63], signature_block(&hash));
        assert_eq!(back_le[63], 0);
        assert_eq!(back_le[17..62], [0xff; 45]);
        // the client random: encrypted with the public key, decrypted with the private one, little-endian throughout
        let r: [u8; 32] = core::array::from_fn(|i| u8::try_from(255 - i).unwrap());
        let c_be = public.encrypt_raw(&reverse_octets(&r)).unwrap();
        let p_be = key.decrypt_raw(&c_be).unwrap();
        let p_le = reverse_octets(&p_be);
        assert_eq!(p_le[..32], r);
        assert!(p_le[32..].iter().all(|&b| b == 0));
        // the key is a key: a tampered signature does not give the block back
        let mut bad = s_le.clone();
        bad[10] ^= 0x10;
        let wrong = public.encrypt_raw(&reverse_octets(&bad)).unwrap();
        assert_ne!(reverse_octets(&wrong)[..63], signature_block(&hash));
    }
}

#[test]
fn the_policy_variants_apply_the_rules() {
    let n = h(N8);
    let r = client_random_4_8();
    let c = encrypt_client_random(&n, &h(E8), &r).unwrap();
    let hash: [u8; 16] = h("f5cc18ee45e94da67902ca765133e17f").try_into().unwrap();
    let sig = sign_proprietary_certificate(&hash, &h(TS_N), &h(TS_E), &ts_d()).unwrap();
    // the permissive profile is the plain function
    let p = Policy::PERMISSIVE;
    assert_eq!(
        encrypt_client_random_under_policy(&n, &h(E8), &r, &p).unwrap(),
        c
    );
    assert_eq!(
        decrypt_client_random_under_policy(&n, &h(E8), &h(D8), &c, &p)
            .unwrap()
            .as_bytes(),
        r
    );
    assert_eq!(
        sign_proprietary_certificate_under_policy(&hash, &h(TS_N), &h(TS_E), &ts_d(), &p).unwrap(),
        sig
    );
    verify_proprietary_certificate_under_policy(&hash, &sig, &h(TS_N), &h(TS_E), &p).unwrap();
    // each of the two algorithms switches it off, and the FIPS profile (a 512-bit key, no RDP, no unpadded RSA) refuses
    for off in [Alg::RdpStandardSecurity, Alg::RsaNoPadding] {
        let mut q = Policy::PERMISSIVE;
        q.algs = AlgSet::ALL.without(off);
        assert!(matches!(
            encrypt_client_random_under_policy(&n, &h(E8), &r, &q),
            Err(Error::Policy(_))
        ));
        assert!(matches!(
            decrypt_client_random_under_policy(&n, &h(E8), &h(D8), &c, &q),
            Err(Error::Policy(_))
        ));
        assert!(matches!(
            sign_proprietary_certificate_under_policy(&hash, &h(TS_N), &h(TS_E), &ts_d(), &q),
            Err(Error::Policy(_))
        ));
        assert!(matches!(
            verify_proprietary_certificate_under_policy(&hash, &sig, &h(TS_N), &h(TS_E), &q),
            Err(Error::Policy(_))
        ));
    }
    assert!(encrypt_client_random_under_policy(&n, &h(E8), &r, &Policy::FIPS).is_err());
    // a key floor in the profile refuses the 512-bit key (the primitive does not)
    let mut floor = Policy::PERMISSIVE;
    floor.rsa_min_verify_bits = 1024;
    floor.rsa_min_sign_bits = 1024;
    assert!(matches!(
        encrypt_client_random_under_policy(&n, &h(E8), &r, &floor),
        Err(Error::Policy(_))
    ));
    assert!(matches!(
        sign_proprietary_certificate_under_policy(&hash, &h(TS_N), &h(TS_E), &ts_d(), &floor),
        Err(Error::Policy(_))
    ));
}

#[test]
fn reverse_octets_is_an_involution() {
    let v: Vec<u8> = (0..=255u8).collect();
    assert_eq!(reverse_octets(&reverse_octets(&v)), v);
    assert_eq!(reverse_octets(&[1, 2, 3]), [3, 2, 1]);
    assert!(reverse_octets(&[]).is_empty());
    assert_eq!(exchange_buffer_len(512), 72);
    assert_eq!(exchange_buffer_len(1024), 136);
}
