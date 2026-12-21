//! The SSH key derivation (RFC 4253 section 7.2): the keys, IVs and integrity keys of a connection from the shared
//! secret `K`, the exchange hash `H` and the session identifier.
//!
//! `K1 = HASH (K || H || X || session_id)`, `K2 = HASH (K || H || K1)`, `K3 = HASH (K || H || K1 || K2)`, ..., the key
//! the first octets of `K1 || K2 || K3 || ...`; `X` is a letter, `A` to `F` for the six values of the section. `HASH` is
//! the hash of the key exchange method, so it is a type parameter. `K` is hashed **as the exchange gives it**: RFC 4253
//! says it is "encoded as mpint", so the caller passes the `mpint` encoding of RFC 4251 (this module does not encode it,
//! and the sources for that encoding were not read here). In the FIPS mode it takes a hash of this crate and runs the
//! self-test of that hash, which is the whole of its self-test (IG 10.3.A Note18).

#![allow(
    clippy::doc_markdown,
    reason = "algorithm and standard names (BLAKE2b, KMAC128, prf+, PBKDF2) are prose, not code"
)]

use crate::ct;
use crate::error::Error;
use crate::hash::Hash;

/// `X` for the initial IV, client to server.
pub const IV_CLIENT_TO_SERVER: u8 = b'A';
/// `X` for the initial IV, server to client.
pub const IV_SERVER_TO_CLIENT: u8 = b'B';
/// `X` for the encryption key, client to server.
pub const ENCRYPTION_KEY_CLIENT_TO_SERVER: u8 = b'C';
/// `X` for the encryption key, server to client.
pub const ENCRYPTION_KEY_SERVER_TO_CLIENT: u8 = b'D';
/// `X` for the integrity key, client to server.
pub const INTEGRITY_KEY_CLIENT_TO_SERVER: u8 = b'E';
/// `X` for the integrity key, server to client.
pub const INTEGRITY_KEY_SERVER_TO_CLIENT: u8 = b'F';

/// The key material `X` of RFC 4253 section 7.2 into `out`, as many octets as `out` holds.
///
/// `k` is `K` as the exchange hashes it (the `mpint` encoding), `exchange_hash` is `H` and `session_id` the first `H`.
///
/// # Errors
///
/// [`Error::Fips`] in the FIPS mode for a hash that is not an approved one of this crate, or a failed self-test.
pub fn derive<H: Hash>(
    k: &[u8],
    exchange_hash: &[u8],
    letter: u8,
    session_id: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    // SP 800-135 Rev. 1 section 5.2: approved in the SSH protocol with a hash of FIPS 180. IG 10.3.A Note18: the
    // self-tests of the SHA functions are the self-test of the SSH KDF.
    #[cfg(feature = "fips-mode")]
    {
        crate::fips::restrict(
            H::MODULE_HASH.is_some() && matches!(H::BLOCK_LEN, 64 | 128),
            "FIPS mode: the SSH key derivation needs a hash of FIPS 180 of this crate (SP 800-135 Rev. 1 section 5.2)",
        )?;
        crate::fips::require(H::MODULE_HASH.map_or(&[], |hash| hash.0))?;
    }
    let h = H::OUTPUT_LEN;
    let blocks = out.len().div_ceil(h);
    // allocated at its final size, so that no earlier allocation is left unwiped by growth
    let mut keys = ct::Secret::new(alloc::vec![0u8; blocks * h]);
    // `K || H`, then every block after the first hashes `K || H || K1 || ... || Ki` (RFC 4253 section 7.2): one running
    // hasher takes each block as it is made and a copy of it is finished, so the work is linear in `out` and not
    // quadratic (the hasher is wiped when it drops, like the one it replaces).
    let mut running = H::new();
    running.update(k);
    running.update(exchange_hash);
    for i in 0..blocks {
        let mut hash = running.clone();
        if i == 0 {
            hash.update(&[letter]);
            hash.update(session_id);
        }
        let d = hash.finalize_reset();
        keys[i * h..(i + 1) * h].copy_from_slice(d.as_bytes());
        running.update(d.as_bytes());
    }
    out.copy_from_slice(&keys[..out.len()]);
    Ok(())
}

/// [`derive()`] after the rules of `policy`: [`crate::policy::Alg::Kbkdf`] allowed and the hash in `mac_hashes`.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`derive()`].
pub fn derive_under_policy<H: Hash>(
    k: &[u8],
    exchange_hash: &[u8],
    letter: u8,
    session_id: &[u8],
    out: &mut [u8],
    policy: &crate::policy::Policy,
) -> Result<(), Error> {
    policy.check_alg(crate::policy::Alg::Kbkdf)?;
    policy.check_mac_hash_type::<H>()?;
    derive::<H>(k, exchange_hash, letter, session_id, out)
}

#[cfg(all(test, feature = "sha2"))]
mod tests {
    use super::*;
    use crate::hash::Hash;
    use crate::sha2::Sha256;
    use alloc::{vec, vec::Vec};

    /// The running hasher gives what RFC 4253 section 7.2 writes, `K_n = HASH(K || H || K_1 || ... || K_(n-1))`, built
    /// here the long way for every length from nothing to ten blocks.
    #[test]
    fn the_running_hasher_is_the_rfc_construction() {
        let (k, h, sid) = (b"shared secret K".as_slice(), [7u8; 32], [9u8; 32]);
        let mut first = k.to_vec();
        first.extend_from_slice(&h);
        first.push(b'C');
        first.extend_from_slice(&sid);
        let mut want: Vec<u8> = Sha256::digest(&first).as_bytes().to_vec();
        for _ in 1..10 {
            let mut input = k.to_vec();
            input.extend_from_slice(&h);
            input.extend_from_slice(&want);
            want.extend_from_slice(Sha256::digest(&input).as_bytes());
        }
        for len in [0, 1, 31, 32, 33, 64, 65, 100, 255, 256, 320] {
            let mut out = vec![0u8; len];
            derive::<Sha256>(k, &h, b'C', &sid, &mut out).unwrap();
            assert_eq!(out, want[..len], "len {len}");
        }
    }

    /// The key so far, which is hashed into each next block and is the key material itself, is one guard of the whole
    /// length (here three blocks), and the octets wiped are exactly those.
    #[test]
    fn the_key_so_far_is_wiped() {
        let (drops, octets) = (ct::observe::nonzero_drops(), ct::observe::vec_octets());
        derive::<Sha256>(b"K", b"H", b'C', b"sid", &mut [0u8; 70]).unwrap();
        assert_eq!(ct::observe::nonzero_drops() - drops, 1);
        assert_eq!(ct::observe::vec_octets() - octets, 96);
    }
}
