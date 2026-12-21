//! Shared helpers for the hash, MAC and KDF integration tests.
#![allow(dead_code, reason = "each test crate uses a different subset")]

/// Decode hex, ignoring ASCII whitespace.
pub fn unhex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert!(digits.len() % 2 == 0, "odd hex length");
    digits
        .chunks(2)
        .map(|p| {
            let hi = (p[0] as char).to_digit(16).expect("hex digit");
            let lo = (p[1] as char).to_digit(16).expect("hex digit");
            u8::try_from(hi * 16 + lo).unwrap()
        })
        .collect()
}

/// Lower-case hex.
pub fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::new(), |mut s, x| {
        write!(s, "{x:02x}").unwrap();
        s
    })
}

/// A deterministic test pattern, byte i = (7i + 3) mod 256.
pub fn pattern(n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| u8::try_from((i * 7 + 3) & 0xff).unwrap())
        .collect()
}

use tlskit::bignum::Uint;
use tlskit::hash::Hash;
use tlskit::rsa::{HashAlg, RsaHasher};
use tlskit::sha1::Sha1;
use tlskit::sha2::{Sha256, Sha384, Sha512};

pub fn sha1(msg: &[u8]) -> Vec<u8> {
    Sha1::digest(msg).as_bytes().to_vec()
}

pub fn sha256(msg: &[u8]) -> Vec<u8> {
    Sha256::digest(msg).as_bytes().to_vec()
}

pub fn sha384(msg: &[u8]) -> Vec<u8> {
    Sha384::digest(msg).as_bytes().to_vec()
}

pub fn sha512(msg: &[u8]) -> Vec<u8> {
    Sha512::digest(msg).as_bytes().to_vec()
}

pub fn digest(alg: HashAlg, msg: &[u8]) -> Vec<u8> {
    match alg {
        HashAlg::Sha1 => sha1(msg),
        HashAlg::Sha256 => sha256(msg),
        HashAlg::Sha384 => sha384(msg),
        HashAlg::Sha512 => sha512(msg),
    }
}

/// The caller-side hasher the RSA code asks for, over the crate's own hash module.
pub struct TestHasher;

impl RsaHasher for TestHasher {
    fn digest(&self, alg: HashAlg, parts: &[&[u8]]) -> Vec<u8> {
        digest(alg, &parts.concat())
    }
}

pub const ALL_HASHES: [HashAlg; 4] = [
    HashAlg::Sha1,
    HashAlg::Sha256,
    HashAlg::Sha384,
    HashAlg::Sha512,
];

pub fn uint_hex(s: &str) -> Uint {
    Uint::from_be_bytes(&unhex(&if s.len() % 2 == 1 {
        format!("0{s}")
    } else {
        s.to_string()
    }))
    .unwrap()
}

/// `SplitMix64`: a deterministic generator for tests. Not a CSPRNG.
pub struct Rng(pub u64);

impl Rng {
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A value in `0..n`.
    pub fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next_u64() % n as u64).unwrap()
    }

    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next_u64().to_le_bytes()[0]).collect()
    }

    pub fn nonzero_bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n)
            .map(|_| {
                loop {
                    let b = self.next_u64().to_le_bytes()[0];
                    if b != 0 {
                        break b;
                    }
                }
            })
            .collect()
    }

    /// A number with exactly `bits` bits (top bit set).
    pub fn uint(&mut self, bits: usize) -> Uint {
        let mut b = self.bytes(bits.div_ceil(8));
        let extra = b.len() * 8 - bits;
        b[0] &= 0xff >> extra;
        b[0] |= 0x80 >> extra;
        Uint::from_be_bytes(&b).unwrap()
    }
}

const SMALL_PRIMES: [u64; 12] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];

/// Miller-Rabin with the fixed bases 2..37, after trial division by the same primes.
pub fn is_probable_prime(n: &Uint) -> bool {
    for p in SMALL_PRIMES {
        let p = Uint::from_u64(p);
        if *n == p {
            return true;
        }
        if n.rem(&p).unwrap().is_zero() {
            return false;
        }
    }
    let one = Uint::one();
    let n1 = n.sub(&one).unwrap();
    let mut s = 0;
    while !n1.bit(s) {
        s += 1;
    }
    let d = n1.shr(s);
    'bases: for a in SMALL_PRIMES {
        let mut x = Uint::from_u64(a).mod_exp(&d, n).unwrap();
        if x == one || x == n1 {
            continue;
        }
        for _ in 1..s {
            x = x.mod_mul(&x, n).unwrap();
            if x == n1 {
                continue 'bases;
            }
        }
        return false;
    }
    true
}

fn gen_prime(rng: &mut Rng, bits: usize, e: &Uint) -> Uint {
    loop {
        let mut cand = rng.uint(bits);
        // both top bits set, so a product of two has the full width; odd
        if !cand.bit(bits - 2) {
            cand = cand.add(&Uint::one().shl(bits - 2).unwrap()).unwrap();
        }
        if !cand.is_odd() {
            cand = cand.add(&Uint::one()).unwrap();
        }
        let pm1 = cand.sub(&Uint::one()).unwrap();
        if pm1.rem(e).unwrap().is_zero() {
            continue;
        }
        if is_probable_prime(&cand) {
            return cand;
        }
    }
}

/// Big-endian `(n, e, d)` of a test-only key with a `bits`-bit modulus. Deterministic in `seed`.
pub struct TestKey {
    pub n: Vec<u8>,
    pub e: Vec<u8>,
    pub d: Vec<u8>,
}

pub fn gen_key(seed: u64, bits: usize, e: u64) -> TestKey {
    let mut rng = Rng(seed);
    let eu = Uint::from_u64(e);
    loop {
        let p = gen_prime(&mut rng, bits / 2, &eu);
        let q = gen_prime(&mut rng, bits / 2, &eu);
        if p == q {
            continue;
        }
        let phi = p
            .sub(&Uint::one())
            .unwrap()
            .mul(&q.sub(&Uint::one()).unwrap())
            .unwrap();
        let Ok(d) = eu.mod_inverse(&phi) else {
            continue;
        };
        return TestKey {
            n: p.mul(&q).unwrap().to_be_bytes(),
            e: eu.to_be_bytes(),
            d: d.to_be_bytes(),
        };
    }
}

pub mod rfc8448;
pub mod rfc8448_trace;
pub mod tls13_peer;

/// A session store behind a `Mutex`, the lock the core leaves to the caller (`tls::SharedSessionStore`). Tests keep
/// the `Arc` to look inside the store with [`Locked::lock`].
pub struct Locked<S>(std::sync::Mutex<S>);

impl<S: tlskit::resume::SessionStore + Send + 'static> Locked<S> {
    /// Wraps `store`.
    pub fn new(store: S) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self(std::sync::Mutex::new(store)))
    }

    /// The store, locked for the caller.
    pub fn lock(&self) -> std::sync::MutexGuard<'_, S> {
        self.0.lock().unwrap()
    }

    /// A facade handle to this store; the `Arc` stays with the caller.
    pub fn handle(self: &std::sync::Arc<Self>) -> tlskit::tls::SessionStoreHandle {
        tlskit::tls::SessionStoreHandle::shared(self.clone())
    }
}

impl<S: tlskit::resume::SessionStore + Send + 'static> tlskit::tls::SharedSessionStore
    for Locked<S>
{
    fn with(&self, f: &mut dyn FnMut(&mut dyn tlskit::resume::SessionStore)) -> bool {
        match self.0.try_lock() {
            Ok(mut store) => {
                f(&mut *store);
                true
            }
            Err(_) => false,
        }
    }
}
