//! Hybrid key establishment (RFC 10024 TLS groups, RFC 10042 SSH methods, RFC 9980 `OpenPGP` composite KEMs): sizes and code
//! points the RFCs state, the order of the parts recomputed from the components, error paths and policy.
//!
//! **What kind of evidence this is.** RFC 10024 and RFC 10042 print no test vectors, so for the TLS groups and the SSH
//! methods there is no published answer to compare with. The tests here recompute each message and secret from this crate's
//! own ML-KEM, X25519 and NIST-curve functions with a scripted random source, laying the parts out by the RFC's text. That is
//! a check of the concatenation order, the draw order and the lengths against an independent reading of the RFC, but the
//! components are the crate's own: it is **self-consistency, not an independent oracle**. The independent evidence is the
//! RFC 9980 samples (`tests/hybrid_rfc9980.rs`), which exercise the same ML-KEM, X25519 and X448 components and the `OpenPGP`
//! combiner against third-party values.

#![cfg(feature = "hybrid")]
#![allow(clippy::pedantic)]

use cryptokit::error::Error;
use cryptokit::hybrid::{
    OPENPGP_DOMAIN_SEPARATOR, OpenPgpKem, OpenPgpKemPublicKey, OpenPgpKemSecretKey, SshClientKey,
    SshMethod, TlsClientKey, TlsGroup, openpgp_multi_key_combine, ssh_exchange_hash,
    ssh_server_reply, ssh_server_reply_under_policy, tls_encapsulate, tls_encapsulate_under_policy,
};
use cryptokit::policy::{Alg, Policy};
use cryptokit::random::{Random, RandomError};
use cryptokit::{mlkem, p256, p384, sha2, sha3, x25519};

/// Hands out the octets it was given, in order, and fails when they run out.
struct Script(Vec<u8>);

impl Script {
    fn bytes(n: usize, seed: u8) -> Vec<u8> {
        let mut x = seed;
        (0..n)
            .map(|_| {
                x = x.wrapping_mul(167).wrapping_add(13);
                x
            })
            .collect()
    }
}

impl Random for Script {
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

fn mlkem_keys(
    set: mlkem::ParameterSet,
    d: &[u8],
    z: &[u8],
) -> (mlkem::EncapsulationKey, mlkem::DecapsulationKey) {
    mlkem::generate_from_seed(set, d.try_into().unwrap(), z.try_into().unwrap())
}

// ---- TLS -----------------------------------------------------------------------------------------------------

#[test]
fn tls_groups_have_the_rfc_10024_code_points_names_and_sizes() {
    // RFC 10024 sections 4.1 to 4.3 and 7: (group, code point, client share, server share, shared secret)
    let table = [
        (
            TlsGroup::X25519MlKem768,
            4588,
            "X25519MLKEM768",
            1216,
            1120,
            64,
        ),
        (
            TlsGroup::SecP256r1MlKem768,
            4587,
            "SecP256r1MLKEM768",
            1249,
            1153,
            64,
        ),
        (
            TlsGroup::SecP384r1MlKem1024,
            4589,
            "SecP384r1MLKEM1024",
            1665,
            1665,
            80,
        ),
    ];
    for (group, code, name, client, server, secret) in table {
        assert_eq!(group.code_point(), code);
        assert_eq!(TlsGroup::from_code_point(code), Some(group));
        assert_eq!(group.name(), name);
        assert_eq!(group.client_share_len(), client, "{name}");
        assert_eq!(group.server_share_len(), server, "{name}");
        assert_eq!(group.shared_secret_len(), secret, "{name}");
        let (key, share) =
            TlsClientKey::generate(group, &mut Script(Script::bytes(400, 1))).unwrap();
        assert_eq!(share.len(), client);
        assert_eq!(key.group(), group);
        let (server_share, secret_s) =
            tls_encapsulate(group, &share, &mut Script(Script::bytes(400, 2))).unwrap();
        assert_eq!(server_share.len(), server);
        assert_eq!(secret_s.len(), secret);
        assert_eq!(
            key.decapsulate(&server_share).unwrap().as_bytes(),
            secret_s.as_bytes()
        );
    }
    assert_eq!(TlsGroup::from_code_point(4586), None);
    assert_eq!(TlsGroup::from_code_point(4590), None);
}

#[test]
fn x25519mlkem768_puts_mlkem_first_in_the_shares_and_the_secret() {
    // generate draws the X25519 scalar (32), then ML-KEM d and z (32 each); the server draws its scalar then m
    let client_rng = Script::bytes(96, 3);
    let (scalar, d, z) = (&client_rng[..32], &client_rng[32..64], &client_rng[64..96]);
    let (ek, dk) = mlkem_keys(mlkem::ParameterSet::MlKem768, d, z);
    let client_pk = x25519::SecretKey::from_random_octets(scalar.try_into().unwrap()).public_key();
    let (key, share) =
        TlsClientKey::generate(TlsGroup::X25519MlKem768, &mut Script(client_rng.clone())).unwrap();
    // RFC 10024 4.1: the encapsulation key, then the X25519 share
    assert_eq!(&share[..1184], ek.as_bytes());
    assert_eq!(&share[1184..], &client_pk);

    let server_rng = Script::bytes(64, 4);
    let (server_scalar, m) = (&server_rng[..32], &server_rng[32..]);
    let (server_share, secret) = tls_encapsulate(
        TlsGroup::X25519MlKem768,
        &share,
        &mut Script(server_rng.clone()),
    )
    .unwrap();
    let server_sk = x25519::SecretKey::from_random_octets(server_scalar.try_into().unwrap());
    let (ciphertext, pq) = mlkem::encapsulate_with_message(&ek, m.try_into().unwrap());
    // 4.2: the ML-KEM ciphertext, then the server's X25519 share
    assert_eq!(&server_share[..1088], &ciphertext[..]);
    assert_eq!(&server_share[1088..], &server_sk.public_key());
    // 4.3: the ML-KEM secret, then the X25519 secret
    let classical = x25519::diffie_hellman(&server_sk, &client_pk).unwrap();
    assert_eq!(&secret.as_bytes()[..32], pq.as_bytes());
    assert_eq!(&secret.as_bytes()[32..], classical.as_bytes());
    assert_eq!(
        key.decapsulate(&server_share).unwrap().as_bytes(),
        secret.as_bytes()
    );
    let again = mlkem::decapsulate(&dk, &ciphertext).unwrap();
    assert_eq!(again.as_bytes(), pq.as_bytes());
}

#[test]
fn the_nist_groups_put_the_curve_first() {
    // (group, ML-KEM set, curve share length, curve secret length)
    for (group, set, point, secret_len) in [
        (
            TlsGroup::SecP256r1MlKem768,
            mlkem::ParameterSet::MlKem768,
            65,
            32,
        ),
        (
            TlsGroup::SecP384r1MlKem1024,
            mlkem::ParameterSet::MlKem1024,
            97,
            48,
        ),
    ] {
        let n = secret_len;
        let client_rng = Script::bytes(n + 64, 5);
        let (scalar, d, z) = (
            &client_rng[..n],
            &client_rng[n..n + 32],
            &client_rng[n + 32..],
        );
        let (ek, _dk) = mlkem_keys(set, d, z);
        let (key, share) = TlsClientKey::generate(group, &mut Script(client_rng.clone())).unwrap();
        let ec_pk = if n == 32 {
            p256::SecretKey::from_random_octets(scalar)
                .unwrap()
                .public_key()
                .to_sec1_uncompressed()
                .to_vec()
        } else {
            p384::SecretKey::from_random_octets(scalar)
                .unwrap()
                .public_key()
                .to_sec1_uncompressed()
                .to_vec()
        };
        // RFC 10024 4.1: the uncompressed curve point, then the encapsulation key
        assert_eq!(&share[..point], &ec_pk[..]);
        assert_eq!(&share[point..], ek.as_bytes());

        let server_rng = Script::bytes(n + 32, 6);
        let (server_scalar, m) = (&server_rng[..n], &server_rng[n..]);
        let (server_share, secret) =
            tls_encapsulate(group, &share, &mut Script(server_rng.clone())).unwrap();
        let (ciphertext, pq) = mlkem::encapsulate_with_message(&ek, m.try_into().unwrap());
        // 4.2: the server's curve point, then the ciphertext; 4.3: the x-coordinate, then the ML-KEM secret
        let (server_pk, x) = if n == 32 {
            let sk = p256::SecretKey::from_random_octets(server_scalar).unwrap();
            let peer = p256::PublicKey::from_sec1_uncompressed(&ec_pk).unwrap();
            (
                sk.public_key().to_sec1_uncompressed().to_vec(),
                p256::ecdh(&sk, &peer).unwrap().as_bytes().to_vec(),
            )
        } else {
            let sk = p384::SecretKey::from_random_octets(server_scalar).unwrap();
            let peer = p384::PublicKey::from_sec1_uncompressed(&ec_pk).unwrap();
            (
                sk.public_key().to_sec1_uncompressed().to_vec(),
                p384::ecdh(&sk, &peer).unwrap().as_bytes().to_vec(),
            )
        };
        assert_eq!(&server_share[..point], &server_pk[..]);
        assert_eq!(&server_share[point..], &ciphertext[..]);
        assert_eq!(&secret.as_bytes()[..n], &x[..]);
        assert_eq!(&secret.as_bytes()[n..], pq.as_bytes());
        assert_eq!(
            key.decapsulate(&server_share).unwrap().as_bytes(),
            secret.as_bytes()
        );
    }
}

#[test]
fn tls_input_checks() {
    for group in TlsGroup::ALL {
        let (key, share) =
            TlsClientKey::generate(group, &mut Script(Script::bytes(400, 7))).unwrap();
        let (server_share, secret) =
            tls_encapsulate(group, &share, &mut Script(Script::bytes(400, 8))).unwrap();
        // wrong lengths (the length checks of RFC 10024 4.2: illegal_parameter)
        for bad in [0, 1, share.len() - 1] {
            assert!(
                tls_encapsulate(group, &share[..bad], &mut Script(Script::bytes(400, 9))).is_err()
            );
        }
        let mut long = share.clone();
        long.push(0);
        assert!(tls_encapsulate(group, &long, &mut Script(Script::bytes(400, 9))).is_err());
        assert!(
            key.decapsulate(&server_share[..server_share.len() - 1])
                .is_err()
        );
        assert!(key.decapsulate(&[]).is_err());
        // a ciphertext of the right length that was not made for this key: implicit rejection, a different secret
        let mut bad = server_share.clone();
        let at = if group == TlsGroup::X25519MlKem768 {
            5
        } else {
            server_share.len() - 5
        };
        bad[at] ^= 0x80;
        let other = key.decapsulate(&bad).unwrap();
        assert_ne!(other.as_bytes(), secret.as_bytes());
        // the random source failing is an error
        assert!(TlsClientKey::generate(group, &mut Script(vec![0x11; 8])).is_err());
        assert!(tls_encapsulate(group, &share, &mut Script(vec![0x11; 8])).is_err());
        // an ML-KEM encapsulation key with a coefficient not below q fails the check of FIPS 203 section 7.2
        let ek_at = if group == TlsGroup::X25519MlKem768 {
            0
        } else {
            group.client_share_len() - group.mlkem().encapsulation_key_len()
        };
        let mut bad = share.clone();
        bad[ek_at] = 0xff;
        bad[ek_at + 1] = 0xff;
        assert!(tls_encapsulate(group, &bad, &mut Script(Script::bytes(400, 9))).is_err());
        // a classical share that is no valid point or has small order
        let share_at = if group == TlsGroup::X25519MlKem768 {
            1184
        } else {
            0
        };
        let width = group.client_share_len() - group.mlkem().encapsulation_key_len();
        let mut bad = share.clone();
        for b in &mut bad[share_at..share_at + width] {
            *b = 0;
        }
        assert!(
            tls_encapsulate(group, &bad, &mut Script(Script::bytes(400, 9))).is_err(),
            "{group:?}"
        );
    }
    // the compressed form is not allowed in TLS (RFC 10024 4.1: the uncompressed representation)
    let (_, share) = TlsClientKey::generate(
        TlsGroup::SecP256r1MlKem768,
        &mut Script(Script::bytes(400, 7)),
    )
    .unwrap();
    let point = p256::PublicKey::from_sec1_uncompressed(&share[..65]).unwrap();
    let mut compressed = point.to_sec1_compressed().to_vec();
    compressed.extend_from_slice(&share[65..]);
    assert!(
        tls_encapsulate(
            TlsGroup::SecP256r1MlKem768,
            &compressed,
            &mut Script(Script::bytes(400, 9))
        )
        .is_err()
    );
}

#[test]
fn tls_policy() {
    let group_policy = |p: &Policy, g: TlsGroup| g.check_under_policy(p).is_ok();
    for g in TlsGroup::ALL {
        assert!(group_policy(&Policy::PERMISSIVE, g));
        // CNSA 2.0 as read here has no hybrids
        assert!(!group_policy(&Policy::CNSA2, g));
    }
    // FIPS: the NIST curve groups, not the X25519 group (X25519 is not allowed by the profile)
    assert!(!group_policy(&Policy::FIPS, TlsGroup::X25519MlKem768));
    assert!(group_policy(&Policy::FIPS, TlsGroup::SecP256r1MlKem768));
    assert!(group_policy(&Policy::FIPS, TlsGroup::SecP384r1MlKem1024));
    // each member is needed
    let mut p = Policy::PERMISSIVE;
    p.algs = p.algs.without(Alg::HybridKem);
    assert!(!group_policy(&p, TlsGroup::SecP256r1MlKem768));
    let mut p = Policy::PERMISSIVE;
    p.algs = p.algs.without(Alg::MlKem);
    assert!(!group_policy(&p, TlsGroup::SecP256r1MlKem768));
    let mut p = Policy::PERMISSIVE;
    p.algs = p.algs.without(Alg::Ecdh);
    assert!(!group_policy(&p, TlsGroup::SecP256r1MlKem768));
    assert!(group_policy(&p, TlsGroup::X25519MlKem768));
    let mut p = Policy::PERMISSIVE;
    p.algs = p.algs.without(Alg::X25519);
    assert!(!group_policy(&p, TlsGroup::X25519MlKem768));
    assert!(group_policy(&p, TlsGroup::SecP256r1MlKem768));
    // the ML-KEM floor
    let mut p = Policy::PERMISSIVE;
    p.mlkem_min_param = 1024;
    assert!(!group_policy(&p, TlsGroup::SecP256r1MlKem768));
    assert!(group_policy(&p, TlsGroup::SecP384r1MlKem1024));
    // the variants refuse before doing anything
    let err = TlsClientKey::generate_under_policy(
        TlsGroup::X25519MlKem768,
        &mut Script(Script::bytes(400, 1)),
        &Policy::CNSA2,
    )
    .unwrap_err();
    assert!(matches!(err, Error::Policy(_)));
    let (_, share) = TlsClientKey::generate_under_policy(
        TlsGroup::SecP256r1MlKem768,
        &mut Script(Script::bytes(400, 1)),
        &Policy::FIPS,
    )
    .unwrap();
    assert!(
        tls_encapsulate_under_policy(
            TlsGroup::SecP256r1MlKem768,
            &share,
            &mut Script(Script::bytes(400, 2)),
            &Policy::CNSA2
        )
        .is_err()
    );
    assert!(
        tls_encapsulate_under_policy(
            TlsGroup::SecP256r1MlKem768,
            &share,
            &mut Script(Script::bytes(400, 2)),
            &Policy::FIPS
        )
        .is_ok()
    );
}

// ---- SSH -----------------------------------------------------------------------------------------------------

fn ssh_string(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(&(field.len() as u32).to_be_bytes());
    out.extend_from_slice(field);
}

#[test]
fn ssh_methods_are_named_as_in_rfc_10042() {
    let table = [
        (
            SshMethod::Mlkem768Nistp256Sha256,
            "mlkem768nistp256-sha256",
            32,
        ),
        (
            SshMethod::Mlkem1024Nistp384Sha384,
            "mlkem1024nistp384-sha384",
            48,
        ),
        (SshMethod::Mlkem768X25519Sha256, "mlkem768x25519-sha256", 32),
    ];
    for (method, name, hash_len) in table {
        assert_eq!(method.name(), name);
        assert_eq!(SshMethod::from_name(name), Some(method));
        assert_eq!(method.hash_len(), hash_len);
    }
    assert_eq!(SshMethod::from_name("mlkem768x25519"), None);
    assert_eq!(cryptokit::hybrid::SSH_MSG_KEX_HYBRID_INIT, 30);
    assert_eq!(cryptokit::hybrid::SSH_MSG_KEX_HYBRID_REPLY, 31);
}

#[test]
fn ssh_mlkem768x25519_is_laid_out_and_hashed_as_rfc_10042_says() {
    let client_rng = Script::bytes(96, 11);
    let (scalar, d, z) = (&client_rng[..32], &client_rng[32..64], &client_rng[64..]);
    let (ek, _) = mlkem_keys(mlkem::ParameterSet::MlKem768, d, z);
    let client_pk = x25519::SecretKey::from_random_octets(scalar.try_into().unwrap()).public_key();
    let (client, c_init) = SshClientKey::generate(
        SshMethod::Mlkem768X25519Sha256,
        &mut Script(client_rng.clone()),
    )
    .unwrap();
    // 2.1: C_INIT = C_PK2 || C_PK1, the ML-KEM key then the X25519 key
    assert_eq!(c_init.len(), 1184 + 32);
    assert_eq!(
        c_init.len(),
        SshMethod::Mlkem768X25519Sha256.client_init_len()
    );
    assert_eq!(&c_init[..1184], ek.as_bytes());
    assert_eq!(&c_init[1184..], &client_pk);

    let server_rng = Script::bytes(64, 12);
    let (server_scalar, m) = (&server_rng[..32], &server_rng[32..]);
    let (s_reply, k) = ssh_server_reply(
        SshMethod::Mlkem768X25519Sha256,
        &c_init,
        &mut Script(server_rng.clone()),
    )
    .unwrap();
    let server_sk = x25519::SecretKey::from_random_octets(server_scalar.try_into().unwrap());
    let (ciphertext, k_pq) = mlkem::encapsulate_with_message(&ek, m.try_into().unwrap());
    // 2.1: S_REPLY = S_CT2 || S_PK1
    assert_eq!(s_reply.len(), 1088 + 32);
    assert_eq!(
        s_reply.len(),
        SshMethod::Mlkem768X25519Sha256.server_reply_len()
    );
    assert_eq!(&s_reply[..1088], &ciphertext[..]);
    assert_eq!(&s_reply[1088..], &server_sk.public_key());
    // 2.4: K = HASH(K_PQ || K_CL), both as fixed-length octet strings, HASH = SHA-256
    let k_cl = x25519::diffie_hellman(&server_sk, &client_pk).unwrap();
    let mut input = k_pq.as_bytes().to_vec();
    input.extend_from_slice(k_cl.as_bytes());
    assert_eq!(k.as_bytes(), &sha2::sha256(&input)[..]);
    assert_eq!(client.finish(&s_reply).unwrap().as_bytes(), k.as_bytes());

    // 2.5: H over the eight strings, K encoded as a string
    let (v_c, v_s, i_c, i_s, k_s) = (
        b"SSH-2.0-client",
        b"SSH-2.0-server",
        b"kexinit-c",
        b"kexinit-s",
        b"host-key",
    );
    let h = ssh_exchange_hash(
        SshMethod::Mlkem768X25519Sha256,
        v_c,
        v_s,
        i_c,
        i_s,
        k_s,
        &c_init,
        &s_reply,
        &k,
    );
    let mut data = Vec::new();
    for f in [
        &v_c[..],
        v_s,
        i_c,
        i_s,
        k_s,
        &c_init,
        &s_reply,
        k.as_bytes(),
    ] {
        ssh_string(&mut data, f);
    }
    assert_eq!(h, sha2::sha256(&data).to_vec());
    // and `to_ssh_string` is that encoding of K
    let mut expected = Vec::new();
    ssh_string(&mut expected, k.as_bytes());
    assert_eq!(k.to_ssh_string().as_bytes(), &expected[..]);
}

#[test]
fn ssh_nist_methods_hash_with_sha256_and_sha384() {
    for (method, set, n, point) in [
        (
            SshMethod::Mlkem768Nistp256Sha256,
            mlkem::ParameterSet::MlKem768,
            32,
            65,
        ),
        (
            SshMethod::Mlkem1024Nistp384Sha384,
            mlkem::ParameterSet::MlKem1024,
            48,
            97,
        ),
    ] {
        let client_rng = Script::bytes(n + 64, 13);
        let (scalar, d, z) = (
            &client_rng[..n],
            &client_rng[n..n + 32],
            &client_rng[n + 32..],
        );
        let (ek, _) = mlkem_keys(set, d, z);
        let (client, c_init) =
            SshClientKey::generate(method, &mut Script(client_rng.clone())).unwrap();
        let ec_pk = if n == 32 {
            p256::SecretKey::from_random_octets(scalar)
                .unwrap()
                .public_key()
                .to_sec1_uncompressed()
                .to_vec()
        } else {
            p384::SecretKey::from_random_octets(scalar)
                .unwrap()
                .public_key()
                .to_sec1_uncompressed()
                .to_vec()
        };
        // C_PK2 || C_PK1: the ML-KEM key first, in the SSH methods (the opposite of the TLS NIST groups)
        assert_eq!(&c_init[..ek.as_bytes().len()], ek.as_bytes());
        assert_eq!(&c_init[ek.as_bytes().len()..], &ec_pk[..]);
        assert_eq!(c_init.len(), method.client_init_len());

        let server_rng = Script::bytes(n + 32, 14);
        let (server_scalar, m) = (&server_rng[..n], &server_rng[n..]);
        let (s_reply, k) =
            ssh_server_reply(method, &c_init, &mut Script(server_rng.clone())).unwrap();
        let (ciphertext, k_pq) = mlkem::encapsulate_with_message(&ek, m.try_into().unwrap());
        assert_eq!(&s_reply[..ciphertext.len()], &ciphertext[..]);
        assert_eq!(s_reply.len(), ciphertext.len() + point);
        let k_cl = if n == 32 {
            let sk = p256::SecretKey::from_random_octets(server_scalar).unwrap();
            p256::ecdh(
                &sk,
                &p256::PublicKey::from_sec1_uncompressed(&ec_pk).unwrap(),
            )
            .unwrap()
            .as_bytes()
            .to_vec()
        } else {
            let sk = p384::SecretKey::from_random_octets(server_scalar).unwrap();
            p384::ecdh(
                &sk,
                &p384::PublicKey::from_sec1_uncompressed(&ec_pk).unwrap(),
            )
            .unwrap()
            .as_bytes()
            .to_vec()
        };
        // K = HASH(K_PQ || K_CL) with K_CL the fixed-width x-coordinate (32 or 48 octets, RFC 10042 2.4)
        let mut input = k_pq.as_bytes().to_vec();
        input.extend_from_slice(&k_cl);
        let expected = if n == 32 {
            sha2::sha256(&input).to_vec()
        } else {
            sha2::sha384(&input).to_vec()
        };
        assert_eq!(k.as_bytes(), &expected[..]);
        assert_eq!(k.len(), method.hash_len());
        assert_eq!(client.finish(&s_reply).unwrap().as_bytes(), k.as_bytes());
        let h = ssh_exchange_hash(method, b"a", b"b", b"c", b"d", b"e", &c_init, &s_reply, &k);
        assert_eq!(h.len(), method.hash_len());
    }
}

#[test]
fn ssh_accepts_compressed_points_and_checks_lengths_first() {
    let method = SshMethod::Mlkem768Nistp256Sha256;
    let (client, c_init) =
        SshClientKey::generate(method, &mut Script(Script::bytes(400, 15))).unwrap();
    // the point may be compressed (RFC 10042 2.3.1), on both messages
    let ek_len = 1184;
    let point = p256::PublicKey::from_sec1_uncompressed(&c_init[ek_len..]).unwrap();
    let mut compressed_init = c_init[..ek_len].to_vec();
    compressed_init.extend_from_slice(&point.to_sec1_compressed());
    let (s_reply, k) = ssh_server_reply(
        method,
        &compressed_init,
        &mut Script(Script::bytes(400, 16)),
    )
    .unwrap();
    assert_eq!(client.finish(&s_reply).unwrap().as_bytes(), k.as_bytes());
    let spoint = p256::PublicKey::from_sec1_uncompressed(&s_reply[1088..]).unwrap();
    let mut compressed_reply = s_reply[..1088].to_vec();
    compressed_reply.extend_from_slice(&spoint.to_sec1_compressed());
    assert_eq!(
        client.finish(&compressed_reply).unwrap().as_bytes(),
        k.as_bytes()
    );
    // lengths other than the sum of the two parts are refused before any key is used (the length-extension rule of 2.1)
    for bad in [
        0,
        ek_len,
        ek_len + 1,
        ek_len + 32,
        ek_len + 34,
        ek_len + 64,
        ek_len + 66,
        c_init.len() + 1,
    ] {
        let mut m = c_init.clone();
        m.resize(bad.max(1), 7);
        m.truncate(bad);
        if bad == c_init.len() {
            continue;
        }
        assert!(
            ssh_server_reply(method, &m, &mut Script(Script::bytes(400, 16))).is_err(),
            "C_INIT of {bad}"
        );
    }
    for bad in [0, 1088, 1088 + 32, s_reply.len() + 1, s_reply.len() - 2] {
        let mut m = s_reply.clone();
        m.resize(bad.max(1), 7);
        m.truncate(bad);
        assert!(client.finish(&m).is_err(), "S_REPLY of {bad}");
    }
    // a corrupt ML-KEM key, and an off-curve point
    let mut bad = c_init.clone();
    bad[0] = 0xff;
    bad[1] = 0xff;
    assert!(ssh_server_reply(method, &bad, &mut Script(Script::bytes(400, 16))).is_err());
    let mut bad = c_init.clone();
    bad[ek_len + 40] ^= 1;
    assert!(ssh_server_reply(method, &bad, &mut Script(Script::bytes(400, 16))).is_err());
    // an all-zero X25519 share
    let method = SshMethod::Mlkem768X25519Sha256;
    let (_, init) = SshClientKey::generate(method, &mut Script(Script::bytes(400, 15))).unwrap();
    let mut bad = init.clone();
    for b in &mut bad[1184..] {
        *b = 0;
    }
    assert!(ssh_server_reply(method, &bad, &mut Script(Script::bytes(400, 16))).is_err());
}

#[test]
fn ssh_policy() {
    for m in SshMethod::ALL {
        assert!(m.check_under_policy(&Policy::PERMISSIVE).is_ok());
        assert!(m.check_under_policy(&Policy::CNSA2).is_err());
    }
    assert!(
        SshMethod::Mlkem768X25519Sha256
            .check_under_policy(&Policy::FIPS)
            .is_err()
    );
    assert!(
        SshMethod::Mlkem768Nistp256Sha256
            .check_under_policy(&Policy::FIPS)
            .is_ok()
    );
    assert!(
        SshClientKey::generate_under_policy(
            SshMethod::Mlkem768X25519Sha256,
            &mut Script(Script::bytes(400, 1)),
            &Policy::CNSA2
        )
        .is_err()
    );
    let (_, init) = SshClientKey::generate_under_policy(
        SshMethod::Mlkem768Nistp256Sha256,
        &mut Script(Script::bytes(400, 1)),
        &Policy::PERMISSIVE,
    )
    .unwrap();
    assert!(
        ssh_server_reply_under_policy(
            SshMethod::Mlkem768Nistp256Sha256,
            &init,
            &mut Script(Script::bytes(400, 2)),
            &Policy::CNSA2
        )
        .is_err()
    );
}

// ---- OpenPGP -------------------------------------------------------------------------------------------------

#[test]
fn openpgp_combiner_is_sha3_256_over_the_rfc_9980_layout() {
    assert_eq!(&OPENPGP_DOMAIN_SEPARATOR[..], b"OpenPGPCompositeKDFv1");
    assert_eq!(
        OPENPGP_DOMAIN_SEPARATOR[..4],
        [0x4f, 0x70, 0x65, 0x6e],
        "4F 70 65 6E 50 47 50 43 ..."
    );
    for (scheme, n, id) in [
        (OpenPgpKem::MlKem768X25519, 32, 35u8),
        (OpenPgpKem::MlKem1024X448, 56, 36),
    ] {
        assert_eq!(scheme.algorithm_id(), id);
        assert_eq!(OpenPgpKem::from_algorithm_id(id), Some(scheme));
        let (ml, ecdh, ct, pk) = (
            Script::bytes(32, 1),
            Script::bytes(n, 2),
            Script::bytes(n, 3),
            Script::bytes(n, 4),
        );
        let kek = openpgp_multi_key_combine(scheme, &ml, &ecdh, &ct, &pk).unwrap();
        let mut input = Vec::new();
        for part in [&ml, &ecdh, &ct, &pk] {
            input.extend_from_slice(part);
        }
        input.push(id);
        input.extend_from_slice(b"OpenPGPCompositeKDFv1");
        input.push(21);
        assert_eq!(kek.as_bytes(), &sha3::sha3_256(&input)[..]);
        // wrong lengths
        assert!(openpgp_multi_key_combine(scheme, &ml[..31], &ecdh, &ct, &pk).is_err());
        assert!(openpgp_multi_key_combine(scheme, &ml, &ecdh[..n - 1], &ct, &pk).is_err());
        assert!(openpgp_multi_key_combine(scheme, &ml, &ecdh, &ct[1..], &pk).is_err());
        assert!(
            openpgp_multi_key_combine(scheme, &ml, &ecdh, &ct, &[pk.clone(), vec![0]].concat())
                .is_err()
        );
        // every input and the algorithm ID matter
        for which in 0..4 {
            let mut parts = [ml.clone(), ecdh.clone(), ct.clone(), pk.clone()];
            parts[which][0] ^= 1;
            let other =
                openpgp_multi_key_combine(scheme, &parts[0], &parts[1], &parts[2], &parts[3])
                    .unwrap();
            assert_ne!(other.as_bytes(), kek.as_bytes(), "input {which}");
        }
    }
}

#[test]
fn openpgp_round_trip_and_sizes() {
    for scheme in [OpenPgpKem::MlKem768X25519, OpenPgpKem::MlKem1024X448] {
        let secret =
            OpenPgpKemSecretKey::generate(scheme, &mut Script(Script::bytes(400, 21))).unwrap();
        let public = secret.public_key();
        assert_eq!(public.as_bytes().len(), scheme.public_key_len());
        assert_eq!(secret.to_bytes().len(), scheme.secret_key_len());
        // 1216 = 32 + 1184, 1624 = 56 + 1568 (RFC 9980 Tables 3 and 4)
        assert_eq!(
            scheme.public_key_len(),
            if scheme == OpenPgpKem::MlKem768X25519 {
                1216
            } else {
                1624
            }
        );
        assert_eq!(
            scheme.secret_key_len(),
            if scheme == OpenPgpKem::MlKem768X25519 {
                96
            } else {
                120
            }
        );
        let (ciphertext, kek) = public
            .encapsulate(&mut Script(Script::bytes(400, 22)))
            .unwrap();
        assert_eq!(ciphertext.len(), scheme.ciphertext_len());
        assert_eq!(
            secret.decapsulate(&ciphertext).unwrap().as_bytes(),
            kek.as_bytes()
        );
        // the key reloaded from its material is the same key
        let again = OpenPgpKemSecretKey::from_bytes(scheme, secret.to_bytes().as_bytes()).unwrap();
        assert_eq!(again.public_key().as_bytes(), public.as_bytes());
        assert_eq!(
            again.decapsulate(&ciphertext).unwrap().as_bytes(),
            kek.as_bytes()
        );
        // lengths and checks
        assert!(secret.decapsulate(&ciphertext[1..]).is_err());
        assert!(OpenPgpKemSecretKey::from_bytes(scheme, &[0; 10]).is_err());
        assert!(OpenPgpKemPublicKey::from_bytes(scheme, &public.as_bytes()[1..]).is_err());
        let n = scheme.ecdh_len();
        let mut bad = public.as_bytes().to_vec();
        bad[n] = 0xff;
        bad[n + 1] = 0xff;
        assert!(OpenPgpKemPublicKey::from_bytes(scheme, &bad).is_err());
        // a small-order ECDH ciphertext is refused
        let mut zero = ciphertext.clone();
        zero[..n].fill(0);
        assert!(secret.decapsulate(&zero).is_err());
        // an all-zero ECDH public key is refused on encapsulation
        let mut zero_pk = public.as_bytes().to_vec();
        zero_pk[..n].fill(0);
        let weak = OpenPgpKemPublicKey::from_bytes(scheme, &zero_pk).unwrap();
        assert!(
            weak.encapsulate(&mut Script(Script::bytes(400, 22)))
                .is_err()
        );
        // policy
        assert!(
            public
                .encapsulate_under_policy(&mut Script(Script::bytes(400, 22)), &Policy::CNSA2)
                .is_err()
        );
        assert!(
            public
                .encapsulate_under_policy(&mut Script(Script::bytes(400, 22)), &Policy::FIPS)
                .is_err()
        );
        assert!(
            public
                .encapsulate_under_policy(&mut Script(Script::bytes(400, 22)), &Policy::PERMISSIVE)
                .is_ok()
        );
        assert!(
            secret
                .decapsulate_under_policy(&ciphertext, &Policy::CNSA2)
                .is_err()
        );
        assert!(
            secret
                .decapsulate_under_policy(&ciphertext, &Policy::PERMISSIVE)
                .is_ok()
        );
    }
}

#[test]
fn nothing_secret_reaches_debug() {
    let (key, share) = TlsClientKey::generate(
        TlsGroup::SecP256r1MlKem768,
        &mut Script(Script::bytes(400, 31)),
    )
    .unwrap();
    let (server_share, secret) = tls_encapsulate(
        TlsGroup::SecP256r1MlKem768,
        &share,
        &mut Script(Script::bytes(400, 32)),
    )
    .unwrap();
    assert_eq!(
        key.decapsulate(&server_share).unwrap().as_bytes(),
        secret.as_bytes()
    );
    let pgp = OpenPgpKemSecretKey::generate(
        OpenPgpKem::MlKem768X25519,
        &mut Script(Script::bytes(400, 33)),
    )
    .unwrap();
    let material = pgp.to_bytes();
    let text = format!("{key:?} {secret:?} {pgp:?} {material:?}");
    for window in [
        &secret.as_bytes()[..8],
        &material.as_bytes()[..8],
        &material.as_bytes()[40..48],
    ] {
        let hex: String = window.iter().map(|b| format!("{b:02x}")).collect();
        let dec = format!("{window:?}");
        assert!(
            !text.contains(&hex) && !text.contains(&dec),
            "Debug leaks {hex}"
        );
    }
    assert!(text.contains("HybridSecret(..)"));
}
