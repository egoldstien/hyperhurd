# Guide: using cryptokit

An orientation for someone who has the crate and wants to know where to look. It points at the notes that hold the detail
and does not repeat them. The crate-level documentation (`cargo doc --open`) carries the feature matrix; the module
documentation carries a runnable example for the most used entry points.

**This crate is not FIPS 140-3 validated.** It has no CMVP certificate, no CAVP algorithm certificate and no software
integrity test, and no review or audit of any kind has been done. Read the section "The FIPS mode" before you rely on a
sentence that contains the word "approved".

## What it is

Cryptographic primitives written from the published specifications, with no third-party dependency (dev-dependencies
included), no `unsafe` (also in the tests), `no_std` with `alloc`, Rust 1.85 or newer (`docs/msrv.md`). It is a library of
parts for protocol crates (`tlskit`, `sshkit`, `rdpkit`, the `pkix` family), not a protocol and not an application
toolkit: no I/O, no clock, no random source, no ASN.1, no certificate or key file formats, no TLS record layer.

The owner's rule is that it is **an implementation, not a preference**: if a protocol uses an algorithm, size or
parameter, it is here, even when that is a 512-bit RSA key or DES. What a deployment refuses is policy, below.

## Choosing features

There is one Cargo feature per primitive (`Cargo.toml`; the table in the crate documentation lists all of them with what
each needs and turns on).

    [dependencies]
    cryptokit = { version = "0.2", default-features = false, features = ["sha2", "hkdf", "gcm", "x25519", "ed25519"] }

* `default` is everything except the legacy and test-aid features.
* `full` is everything except `fips-mode`.
* **Legacy, in `full` only:** `sha1`, `md5`, `md4`, `md2`, `des`, `rc2`, `cast128`, `rc5`, `dsa`, `ecc-p192`, `kerberos`,
  `kerberos-camellia`, `ntlm`, `rdpsec`; `selftest` is a test aid. A legacy primitive is never reached by a default
  feature (`AGENTS.md`, invariant 9).
* `fips-mode` is in neither set: asking for everything adds no gate.
* A feature pulls in only what it needs (`hkdf` needs `hmac`, `ed25519` needs `sha2`); CI builds every feature alone.
* Tests: `cargo test --all-features`. Plain `cargo test` leaves the legacy primitives out.

## Which module for which protocol

Modules are named for the primitive, not the protocol, and carry no protocol framing: building a TLS `Finished` or an SSH
packet is the caller's. The table says where the *parts* are. For each primitive's evidence (which vector, which oracle)
see `docs/vectors.md`; for what a protocol uses that is **not** here see `docs/notes/protocol-coverage.md`.

| Protocol | Take these modules | Notes |
|---|---|---|
| **TLS 1.0 to 1.3, DTLS** | `sha2`, `hmac`, `hkdf`, `tlsprf` (1.0 to 1.2 PRFs), `aes` with `gcm` / `ccm` / `cbc`, `chacha`, `aead::Aead`, `x25519`, `x448`, `p256`/`p384`/`p521`, `ffdhe` and `dh`, `rsa` (PKCS #1 v1.5, PSS, RSAES), `ecdsa`, `ed25519`, `ed448`, `mlkem`, `hybrid` (RFC 10024 groups), `mldsa`, `slhdsa` | The TLS 1.3 `HKDF-Expand-Label` and the CBC padding of TLS 1.2 stay in `tlskit`. GOST suites: `gostsym`, `gost3410`, `streebog`, `kuznyechik`, `magma`, `mgm`. |
| **SSH** | `sshkdf`, `x25519`, `p256`/`p384`/`p521`, `ecdsa`, `ed25519`, `rsa`, `dsa` (`ssh-dss`), `dh` and `dh::gex` with `modp` (group exchange), `hybrid` (RFC 10042), `aes` with `gcm`/`ctr`/`cbc`, `hmac`, `ssh-chacha`, and for the legacy names `blowfish`, `twofish`, `serpent`, `idea` with `cbc`/`ctr` | `bcrypt-pbkdf` (with `aes`/`ctr` or `ssh-chacha`) decrypts `openssh-key-v1` private keys. `sntrup761x25519` is not built (no readable specification); `chacha20-poly1305@openssh.com` is built but its packet form is unverified against OpenSSH (`docs/notes/ssh-ciphers.md`). |
| **IKE and IPsec** | `ikeprf` (`prf+`), `hmac`, `xcbc`, `cmac` (`aes_cmac_prf_128`), `aes` with `cbc`/`ctr`/`gcm`/`ccm`, `modp` (Oakley, MODP and RFC 5114 groups), `ffdhe`, `dh`, `ecdsa`, `gostsym` (KTREE) | IKEv2 ML-KEM is not built. |
| **DNSSEC** | `rsa` (RSASHA1, RSASHA256, RSASHA512, RSAMD5), `dsa` and `dsa::dns`, `ecdsa` (`p256`, `p384`, RFC 6605), `ed25519` and `ed448`, `gost3410` with `gost341194` and `streebog`, `mldsa`, `sha1`/`sha2` for DS digests and NSEC3, `hmac` for TSIG | DNS wire formats and key tags are `dnskit`'s. |
| **Kerberos** | `kerberos`, `kerberos-camellia`, `cts`, `des`, `md4`, `hmac`, `pbkdf2`, `cmac` | RC4 is not in this crate: the caller implements `streamcipher::StreamCipher` (`docs/notes/cipher.md`). |
| **NTLM** | `ntlm`, `md4`, `md5`, `hmac`, `des`, `crc32` | Same RC4 rule. MS-NLMP only; CredSSP exchanges are `rdpkit`'s. |
| **RDP** | `rdpsec` (Standard Security, MS-RDPBCGR 5.3), `rsa`, `sha1`, `md5`, `hmac`; `ntlm` for CredSSP | |
| **OpenPGP** | `hybrid` (RFC 9980 composite KEMs), `composite` (RFC 9980 signatures), `keywrap`, `ed25519`, `ed448`, `x25519`, `x448`, `rsa`, `dsa`, `ecdsa`, `mlkem`, `mldsa`, `slhdsa`, `gcm`, `ocb`, `cfb`, `camellia`, `hkdf`, `argon2` (the Argon2 S2K), `sha2`, `sha3` | Packet framing is the caller's. |
| **PKCS and CMS** | `rsa` (PKCS #1: v1.5, PSS, OAEP, CRT keys, key generation), `pkcs12` (RFC 7292 derivation), `pbes` (PBES1, PBES2, PBMAC1 without ASN.1), `pbkdf2`, `scrypt`, `keywrap`, `aes` with `cbc`/`gcm`/`ccm`, `hmac` | The ASN.1 structures are not here. |
| **Passwords** | `argon2`, `scrypt`, `pbkdf2`, `blake2` | Bound the memory with `argon2_bounded` and `scrypt_bounded` when parameters come from a file or a peer. |

## Conventions that hold everywhere

* **Plain and `_under_policy`.** `f(...)` does what a protocol permits; `f_under_policy(..., &Policy)` first applies a
  caller's refusals. There is no global policy.
* **Traits that make things generic.** `hash::Hash` (SHA-1/2/3, MD4/5, BLAKE2, Streebog and GOST R 34.11-94 implement it;
  HMAC, HKDF, PBKDF2 and the PRFs are generic over it), `blockcipher::BlockCipher` (AES, DES, Camellia, ARIA, SEED,
  Kuznyechik, Magma and the rest; CBC, CTR, CMAC, CCM, GCM, key wrap, CTS, ECB, CFB and OFB are generic over it),
  `aead::Aead` (seal and open in place, nonce supplied by the caller), `prf::Prf`.
* **Caller-supplied callbacks for what the crate will not choose.** RSA takes an `rsa::RsaHasher` and deterministic ECDSA
  an `ecdsa::Hmac`, so the key code does not pick a hash implementation (the examples in those modules show the
  adapters). RC4 comes in through `streamcipher::StreamCipher`.
* **Keys.** Private keys are built from octets the caller drew (`from_random_octets`, `from_seed`) or from a stored
  encoding (`from_bytes`). Public keys validate on parse (a point off the curve, a Diffie-Hellman value outside its range,
  an ML-KEM key with a coefficient not below `q` are refused).
* **A failed check is one error.** A failed AEAD tag, an RSAES-OAEP padding failure and an ML-DSA verification do not say
  why.

## The policy layer

`policy::Policy` is a small `Copy` value: the algorithm families, hashes and curves a deployment allows and the floors for
RSA, finite-field primes, AES keys, tags, HMAC keys, KDF salts, iterations and memory, and ML-KEM and ML-DSA parameter
sets. Three profiles are constants: `Policy::PERMISSIVE` (what the plain functions do), `Policy::FIPS` (the input limits
of the FIPS mode, as data) and `Policy::CNSA2` (the algorithm set of an IETF CNSA 2.0 profile draft, partial). A custom
profile is a copy with a field changed:

    let mut p = Policy::PERMISSIVE;
    p.rsa_min_sign_bits = 3072;

**A plain function does not refuse a weak key or hash; sign through a `*_under_policy` variant if you want to be refused.**
A policy refuses, it never makes anything safer, and it cannot see a key's origin. The runnable example is in the
`policy` module documentation; `docs/notes/policy.md` says what each module accepts, what moved into policy and what stays
refused in the primitive (malformed input and properties every protocol needs).

## The FIPS mode

Two features, in neither `default` nor `full` (`selftest` is in `full`):

* `selftest`: a known-answer test per approved algorithm, run on demand with `selftest::run_all()`, and a latched error
  state. It changes nothing until you call it.
* `fips-mode` (implies `selftest`): after `fips::enable()` (a one-way switch for the program), each approved operation
  first runs the self-tests of its algorithm, output stops after a failure, what is not approved is refused with
  `Error::Fips` (or a panic where the function cannot return an error), and a new key pair passes a pair-wise consistency
  test.

**This is not a FIPS 140-3 validation and does not make a product compliant.** There is no module boundary, no software
integrity test, no DRBG and no entropy source here (the crate draws no randomness), no periodic self-test and no CAVP
testing. In the mode AES-GCM cannot encrypt with a caller's IV, X25519, ChaCha20-Poly1305 and the Brainpool curves are
refused, and so is everything without a known-answer test. The feature matrix shows each feature's status; the whole
account is `docs/notes/fips-selftests.md`.

## The error model

One `#[non_exhaustive]` enum, `Error`, and `Result<T>`:

| Variant | Meaning |
|---|---|
| `Truncated` | the input ended early; more octets might complete it |
| `Invalid(&'static str)` | the input breaks a rule of the specification |
| `Unsupported(&'static str)` | well formed, but asks for something not implemented |
| `TooLong(&'static str)` | a length or count over a limit |
| `Fips(&'static str)` | the FIPS mode refused (only after `fips::enable`) |
| `Policy(&'static str)` | a `Policy` of the caller refused |

Payloads are fixed strings that name a rule, **never the input**, so an error cannot put a key or a plaintext in a log; the
types are `Copy`. `mlkem::MlKemError` and `random::RandomError` are their own types (and the first converts into `Error`).
Match with a wildcard arm: the enums grow. A few functions that cannot return an error panic in the FIPS mode with a message
starting `cryptokit: FIPS mode:`; `docs/notes/fips-selftests.md` lists them. `docs/notes/noleak.md` is the test that no
`Debug`, `Display` or error carries secret octets.

## Randomness

The crate draws none. Where a function needs random octets it takes them from the caller, in one of two shapes:

* **Octets as arguments**: `x25519::SecretKey::from_random_octets([u8; 32])`, `dh::SecretKey::from_random_octets`,
  `ed25519::SecretKey::from_seed`, `ecdsa` nonces, RSA OAEP seeds and PSS salts. Wherever a candidate can be refused
  (a Diffie-Hellman exponent above the range) the doc says to draw fresh octets and call again, never to retry with the
  same ones.
* **`random::Random`**: a trait with one method, `fill(&mut self, &mut [u8]) -> Result<(), RandomError>`, for the functions
  that draw more than once or an amount that depends on the input (`mlkem::generate` and `encapsulate`, the `hybrid`
  exchanges, `composite`, RSA key generation). ML-DSA takes a closure of the same shape.

A source that fails must return the error and must not fill the buffer with a value it would also give later.
Implement it over your operating system's generator (`random` module documentation has a runnable example). The FIPS
requirement that key generation use an approved DRBG cannot be seen by the mode: the quality of the randomness is entirely
the caller's responsibility.

## Secrets and wiping

* **Constant time.** Code that touches a secret has no branch or table index on it and compares MACs, tags and shared
  secrets with `ct::eq`. Table lookups that a secret reaches (the small ciphers) scan the whole table. The matrix column
  "Constant time" names the exceptions (scrypt and Argon2 index memory by data by design; RC5 needs a constant-time
  rotate; MD2 makes no claim; public-input verification paths are variable time). This is a source-level design
  claim backed by review and a timing harness (`docs/notes/secret-flow.md` function by function,
  `docs/notes/constant-time.md` for what the measurement shows and cannot show); Rust promises nothing here.
* **Wiping.** Secret types (`Secret<T>`, keys, shared secrets, digests, cipher key schedules) overwrite themselves on drop
  with `ct::zeroize`, and the temporaries that hold secrets are wiped (`docs/notes/secret-flow.md`, "Wiping of
  temporaries"; the inventory is checked by `tests/noleak.rs`). **Best effort**: with `unsafe` forbidden there are no volatile
  writes, so a compiler that proves a buffer dead could drop the store, and copies the compiler made in registers or on
  the stack are not reached. Wipe your own copies of keys you pass in.
* **No secret in `Debug`.** Secret types print a redacted form.

## The guarantees, and how they are checked

| Guarantee | Check |
|---|---|
| no third-party dependency, none in dev or build | `tests/smoke.rs::manifest_declares_no_dependency` |
| `unsafe` forbidden (lint table) | `tests/smoke.rs::manifest_forbids_unsafe` |
| `no_std` with `alloc` | `tests/smoke.rs::library_is_no_std`; CI builds with `--no-default-features` |
| every feature builds alone | the `features` job of `.github/workflows/ci.yml` |
| the feature table is complete | `tests/feature_matrix.rs`; regenerate with `python tools/feature_matrix.py --write` |
| the roadmap rows name real tests | `tests/roadmap_rows.rs` |
| mutation and Miri runs | `docs/notes/assurance.md` (weekly) |

## Where to go next

| For | Read |
|---|---|
| what is proven and what is not built | `ROADMAP.md`, `docs/vectors.md`, `docs/sources.md` |
| what protocols use that is missing | `docs/notes/protocol-coverage.md` |
| per-feature design notes | `docs/notes/` (`ec-curves.md`, `ec-binary.md`, `gost.md`, `hybrid.md`, `slhdsa.md`, `rsa-ext.md`, `kdf-round8.md`, `cipher.md`, `modes-aead.md`) |
| the policy, the FIPS mode, secrets | `docs/notes/policy.md`, `docs/notes/fips-selftests.md`, `docs/notes/secret-flow.md` |
| module layout and adding a module | `docs/layout.md`, `CONTRIBUTING.md` |
| releasing | `RELEASE.md` |
