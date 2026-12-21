//! GOST 28147-89 (feature `gost28147`): the record examples of RFC 9189 appendix A.2.1 (CNT with the `CryptoPro` key meshing
//! and `gost28147IMIT`, parameter set `id-tc26-gost-28147-param-Z`) and, with `gost3410`, the key exchange of appendix
//! A.2.2 (`KEG_28147`, `CPDivers`, `KExp28147`).
#![cfg(feature = "gost28147")]
#![allow(clippy::pedantic, clippy::too_many_lines)]

use cryptokit::gost28147::{Cnt, Gost28147, Imit, ParamSet};

#[allow(dead_code)]
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    assert!(s.len() % 2 == 0);
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// RFC 9189 appendix A.2.1: the keys are the all-zero encryption key and the all-ones MAC key, the IV zero.
#[test]
fn rfc_9189_a2_1_records() {
    let set = ParamSet::Tc26Z;
    let mut mac = Imit::new(Gost28147::new(&[0xff; 32], set).unwrap(), &[0; 8], true);
    let mut enc = Cnt::new(Gost28147::new(&[0; 32], set).unwrap(), &[0; 8], true);

    // seqnum 0: 7 octets of zeros
    let frag = [0u8; 7];
    mac.update(&0u64.to_be_bytes());
    mac.update(&[0x17, 0x03, 0x03, 0x00, 0x07]);
    mac.update(&frag);
    let m0 = mac.value().unwrap();
    assert_eq!(m0.to_vec(), unhex("30 01 34 a1"), "MAC of record 0");
    let mut ct0 = frag.to_vec();
    ct0.extend_from_slice(&m0);
    enc.apply(&mut ct0);
    assert_eq!(ct0, unhex("86 71 cd bf 3c 1a ae 0f 62 4b 04"), "record 0");

    // seqnum 1: 2048 octets of zeros
    let frag = vec![0u8; 2048];
    mac.update(&1u64.to_be_bytes());
    mac.update(&[0x17, 0x03, 0x03, 0x08, 0x00]);
    mac.update(&frag);
    let m1 = mac.value().unwrap();
    assert_eq!(m1.to_vec(), unhex("f7 c3 8b 8a"), "MAC of record 1");
    let mut ct1 = frag;
    ct1.extend_from_slice(&m1);
    enc.apply(&mut ct1);
    // the printed ciphertext after the 5-octet header: octets 0..16 and the tail from 0x7f0
    assert_eq!(
        ct1[..11],
        unhex("cf aa 0c b4 2f a5 a4 7a 13 3d 73")[..],
        "record 1 head"
    );
    assert_eq!(
        ct1[11..27],
        unhex("b9 f2 c0 b0 4f 8c a2 55 52 f8 56 bc be 6a 58 fa")[..]
    );
    let tail = unhex("3e e2 c7 6f a2 30 a0 44 be 21 dc 8e 1a 96 f9 a8 88 1f ad 83 45 96 96 84 47");
    assert_eq!(ct1[0x7f0 - 5..], tail[..], "record 1 tail");
}

/// RFC 9189 appendix A.2.2: `KEG_28147 (d_eph, Q_s, H)`, the export of the pre-master secret with `KExp28147`, and the
/// import by the server. The curve is `id-tc26-gost-3410-12-512-paramSetA`; `VKO_256` of RFC 7836 applies to it.
#[cfg(feature = "gost3410")]
#[test]
fn rfc_9189_a2_2_keg_28147_and_kexp() {
    use cryptokit::gost3410::{ParamSet as Curve, PublicKey, SecretKey, vko_256};
    use cryptokit::gost28147::{cryptopro_kek_diversify, kexp28147, kimp28147};

    let qx = unhex(
        "16DB0566C0278AC8204143994824236D 97F36A13D5433E990B2EAC859D2E9B7A \
         E054794655389158B8242923E3841B14 24FD89F221701C89D9A3BF6A9F946795",
    );
    let qy = unhex(
        "D01E80DEC5BD23C8BC6B85F12BBB1635 A5AE7AD50DE24FB8FD02CB285A4AE65A \
         7D6FBB99AAFFDA80629826F2F7F73282 220444761615A06D082077C4A00FD4CF",
    );
    let d_eph = unhex(
        "C96486B1A3732389A162F5AD0145D537 43C9AC27D42ACF1091CE7EF67E6C3CCA \
         0F6C879B2DA3C1607648BAEB96471BD2 078DF5CAAA4FA83ECC0FFD6D3C8E5D56",
    );
    let h = unhex("FBF39D10E800AF70E7AA22C110DA94A9 9A5898D84527C7CBDEC11E5339906A1A");
    let pms = unhex("CE0DD6B67042 12152BE4695A7E89F64C 8929A40DBF0A5A55C2CE002B06BAB62F");
    assert_eq!(pms.len(), 32);

    let mut xy = qx;
    xy.extend_from_slice(&qy);
    let q = PublicKey::from_xy_be_bytes(Curve::Gc512A, &xy).unwrap();
    let d = SecretKey::from_be_bytes(Curve::Gc512A, &d_eph).unwrap();
    let ukm: [u8; 8] = h[..8].try_into().unwrap();
    // R = VKO_256 (d, Q, int (UKM)); int is little-endian and vko_256 takes the integer little-endian
    let r = vko_256(&d, &q, &ukm).unwrap();
    let r32: [u8; 32] = r.as_bytes().try_into().unwrap();
    let want_kexp = unhex("3FD999D1684A15CC9BDD5A35067AF698 17150022E09554AC791A60F161F55349");
    // the "K_EXP" the RFC prints is the VKO_256 output R itself; the export key is CPDivers (UKM, R)
    assert_eq!(
        r32.to_vec(),
        want_kexp,
        "VKO_256 (d, Q, int (UKM)) is the printed K_EXP"
    );
    let div = cryptopro_kek_diversify(&r32, &ukm, ParamSet::Tc26Z);
    assert_ne!(div.as_bytes(), &r32);
    let cipher = Gost28147::new(div.as_bytes(), ParamSet::Tc26Z).unwrap();
    let cek: [u8; 32] = pms.as_slice().try_into().unwrap();
    let pmsexp = kexp28147(&cipher, &ukm, &cek);
    assert_eq!(
        pmsexp.to_vec(),
        unhex(
            "FBF39D10E800AF70 D622D167A5642E29 525A295CB9F28F96 F28B0EFAA7D3A2BE \
             E149B01178C2DFD5 4C933657"
        )
    );
    let back = kimp28147(&cipher, &pmsexp).unwrap();
    assert_eq!(back.as_bytes()[..], pms[..]);
}

/// RFC 8891 appendix B: Magma is this cipher with `id-tc26-gost-28147-param-Z`, the key read as big-endian words and the
/// block as one big-endian integer. The key is converted word by word, the block reversed.
#[cfg(feature = "magma")]
#[test]
fn magma_is_gost_28147_with_param_z_and_big_endian_integers() {
    use cryptokit::blockcipher::BlockCipher;
    use cryptokit::magma::Magma;
    let magma_key = unhex("ffeeddccbbaa99887766554433221100 f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    let mut key = magma_key.clone();
    for w in key.chunks_exact_mut(4) {
        w.reverse();
    }
    let c = Gost28147::new(&key, ParamSet::Tc26Z).unwrap();
    let m = Magma::new(&magma_key).unwrap();
    for seed in 0u8..16 {
        let mut a = [0u8; 8];
        for (i, b) in a.iter_mut().enumerate() {
            *b = seed.wrapping_mul(37).wrapping_add(i as u8 * 11);
        }
        let mut via_28147 = a;
        c.encrypt_block(&mut via_28147);
        let mut reversed = a;
        reversed.reverse();
        m.encrypt_block(&mut reversed);
        reversed.reverse();
        assert_eq!(via_28147, reversed, "seed {seed}");
    }
}

#[test]
fn ecb_round_trips_and_every_set_differs() {
    use cryptokit::blockcipher::BlockCipher;
    let key: Vec<u8> = (0..32).collect();
    let mut outs = Vec::new();
    for set in ParamSet::ALL {
        let c = Gost28147::new(&key, set).unwrap();
        let mut b = [1, 2, 3, 4, 5, 6, 7, 8];
        c.encrypt_block(&mut b);
        outs.push(b);
        c.decrypt_block(&mut b);
        assert_eq!(b, [1, 2, 3, 4, 5, 6, 7, 8]);
    }
    for i in 0..outs.len() {
        for j in 0..i {
            assert_ne!(outs[i], outs[j], "sets {i} and {j}");
        }
    }
    assert!(Gost28147::new(&key[..31], ParamSet::Test).is_err());
}

#[test]
fn cfb_round_trip_and_cnt_is_an_involution_that_streams() {
    use cryptokit::gost28147::{cfb_decrypt_in_place, cfb_encrypt_in_place};
    let key: Vec<u8> = (100..132).collect();
    let c = Gost28147::new(&key, ParamSet::CryptoProA).unwrap();
    let iv = [9u8; 8];
    let plain: Vec<u8> = (0..64).map(|i| i as u8).collect();
    let mut d = plain.clone();
    cfb_encrypt_in_place(&c, &iv, &mut d).unwrap();
    assert_ne!(d, plain);
    assert!(cfb_encrypt_in_place(&c, &iv, &mut d[..7]).is_err());
    cfb_decrypt_in_place(&c, &iv, &mut d).unwrap();
    assert_eq!(d, plain);

    // CNT, with and without meshing, over 3000 octets, in pieces of different sizes
    let long: Vec<u8> = (0..3000).map(|i| (i * 13) as u8).collect();
    for meshing in [false, true] {
        let mut whole = long.clone();
        Cnt::new(c.clone(), &iv, meshing).apply(&mut whole);
        let mut pieces = long.clone();
        let mut s = Cnt::new(c.clone(), &iv, meshing);
        for (i, chunk) in pieces.chunks_mut(7 + i_len(meshing)).enumerate() {
            let _ = i;
            s.apply(chunk);
        }
        assert_eq!(whole, pieces, "meshing {meshing}");
        Cnt::new(c.clone(), &iv, meshing).apply(&mut whole);
        assert_eq!(whole, long);
    }
    // meshing changes the stream only after 1024 octets
    let (mut a, mut b) = (vec![0u8; 2048], vec![0u8; 2048]);
    Cnt::new(c.clone(), &iv, false).apply(&mut a);
    Cnt::new(c.clone(), &iv, true).apply(&mut b);
    assert_eq!(a[..1024], b[..1024]);
    assert_ne!(a[1024..1032], b[1024..1032]);
}

fn i_len(m: bool) -> usize {
    usize::from(m) * 3
}

#[test]
fn imit_is_streamable_prefix_stable_and_refuses_the_empty_message() {
    use cryptokit::gost28147::imit;
    let key: Vec<u8> = (7..39).collect();
    let c = Gost28147::new(&key, ParamSet::CryptoProB).unwrap();
    let iv = [3u8; 8];
    let m: Vec<u8> = (0..100).map(|i| (i * 5) as u8).collect();
    for cut in [0, 1, 7, 8, 9, 63, 64, 99] {
        let mut s = Imit::new(c.clone(), &iv, false);
        s.update(&m[..cut]);
        s.update(&m[cut..]);
        assert_eq!(s.value().unwrap(), imit(&c, &iv, &m).unwrap(), "cut {cut}");
    }
    assert!(imit(&c, &iv, &[]).is_err());
    // zero padding: a message and the same message with zero octets appended to a block boundary agree
    let mut padded = m.clone();
    padded.extend_from_slice(&[0; 4]);
    assert_eq!(imit(&c, &iv, &m).unwrap(), imit(&c, &iv, &padded).unwrap());
    // the value does not consume the state
    let mut s = Imit::new(c.clone(), &iv, true);
    s.update(&m);
    assert_eq!(s.value().unwrap(), s.value().unwrap());
    // a different IV or message changes the MAC
    assert_ne!(imit(&c, &[0; 8], &m).unwrap(), imit(&c, &iv, &m).unwrap());
}

#[test]
fn key_wrap_round_trips_and_detects_tampering() {
    use cryptokit::gost28147::{cryptopro_unwrap, cryptopro_wrap, kexp28147, kimp28147};
    let kek: [u8; 32] = core::array::from_fn(|i| i as u8 ^ 0x5a);
    let cek: [u8; 32] = core::array::from_fn(|i| (i * 3) as u8);
    let ukm = [1, 2, 3, 4, 5, 6, 7, 8];
    let c = Gost28147::new(&kek, ParamSet::CryptoProA).unwrap();
    let w = kexp28147(&c, &ukm, &cek);
    assert_eq!(kimp28147(&c, &w).unwrap().as_bytes(), &cek);
    for i in [0, 8, 39, 40, 43] {
        let mut bad = w;
        bad[i] ^= 1;
        assert!(kimp28147(&c, &bad).is_err(), "byte {i}");
    }
    assert!(kimp28147(&c, &w[..43]).is_err());
    let w = cryptopro_wrap(&kek, &ukm, &cek, ParamSet::CryptoProA);
    assert_eq!(
        cryptopro_unwrap(&kek, &w, ParamSet::CryptoProA)
            .unwrap()
            .as_bytes(),
        &cek
    );
    let mut bad = w;
    bad[20] ^= 0x80;
    assert!(cryptopro_unwrap(&kek, &bad, ParamSet::CryptoProA).is_err());
    assert_ne!(w, kexp28147(&c, &ukm, &cek));
}

#[test]
fn cryptopro_diversify_checks_its_input_and_is_deterministic() {
    use cryptokit::gost28147::cryptopro_diversify;
    let k: [u8; 32] = core::array::from_fn(|i| i as u8);
    assert!(cryptopro_diversify(&k, &[1, 2, 3], ParamSet::CryptoProA).is_err());
    assert!(cryptopro_diversify(&k, &[0; 41], ParamSet::CryptoProA).is_err());
    let a = cryptopro_diversify(&k, b"diversification!", ParamSet::CryptoProA).unwrap();
    let b = cryptopro_diversify(&k, b"diversification!", ParamSet::CryptoProA).unwrap();
    let c = cryptopro_diversify(&k, b"diversification?", ParamSet::CryptoProA).unwrap();
    assert_eq!(a, b);
    assert_ne!(a, c);
    // 4 octets are cloned to 40: D and D|D|... are the same data
    let d4 = cryptopro_diversify(&k, &[1, 2, 3, 4], ParamSet::Test).unwrap();
    let d8 = cryptopro_diversify(&k, &[1, 2, 3, 4, 1, 2, 3, 4], ParamSet::Test).unwrap();
    assert_eq!(d4, d8);
}

/// The counter of RFC 5830 section 6.1 (without meshing) written out with 64-bit integers: `N3` is added `C2` modulo
/// `2^32` and `N4` is added `C1` modulo `2^32 - 1` (a sum of `2^32 - 1` stays), over 3000 blocks so that `N4` wraps about a
/// dozen times and the end-around carry decides the stream. `C1 = 01010104` and `C2 = 01010101` (RFC 5830 appendix A).
#[test]
fn cnt_counter_arithmetic_matches_a_model_across_the_carry() {
    use cryptokit::blockcipher::BlockCipher;
    for set in [ParamSet::Tc26Z, ParamSet::CryptoProA, ParamSet::Test] {
        let key: Vec<u8> = (0u8..32)
            .map(|i| i.wrapping_mul(37).wrapping_add(5))
            .collect();
        let iv = [0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87];
        let c = Gost28147::new(&key, set).unwrap();
        let mut y = iv;
        c.encrypt_block(&mut y);
        let le = |b: &[u8]| u32::from_le_bytes(b.try_into().unwrap());
        let (mut n3, mut n4) = (u64::from(le(&y[..4])), u64::from(le(&y[4..])));
        let mut want = Vec::new();
        for _ in 0..3000 {
            n3 = (n3 + 0x0101_0101) % (1 << 32);
            let s = n4 + 0x0101_0104;
            n4 = if s > 0xffff_ffff { s - 0xffff_ffff } else { s };
            let mut b = [0u8; 8];
            b[..4].copy_from_slice(&(n3 as u32).to_le_bytes());
            b[4..].copy_from_slice(&(n4 as u32).to_le_bytes());
            c.encrypt_block(&mut b);
            want.extend_from_slice(&b);
        }
        let mut got = vec![0u8; want.len()];
        Cnt::new(Gost28147::new(&key, set).unwrap(), &iv, false).apply(&mut got);
        assert_eq!(got, want, "{set:?}");
    }
}
