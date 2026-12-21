# Backends: one interface over native and platform cryptography

A sketch from 2026-12-12, at the owner's request: `cryptokit` as the interface to the first-party code, and later to
other cryptographic modules (an OS API, a CMVP-validated module) as optional backends, so that `tlskit` and the other
consumers choose. **Nothing here is built or decided** (`ROADMAP.md`, D9).

## The default

The fully native, first-party implementation (owner, 2026-12-12). It needs no feature, no backend crate and no
platform library; any other backend is reached only when a consumer names it, and runs the same vector suites
(`docs/vectors.md`).

## Shape

    consumer (tlskit, sshkit, ...)
        |  takes a provider value
    cryptokit            traits + the native implementation; no dependency, no unsafe, no_std
        |  implemented also by
    cryptokit-cng        Windows CNG; std; unsafe confined to one ffi module
    cryptokit-<other>    one crate per module, each optional

**Backends are crates, not features.** Cargo unifies features across a build, so two dependents that asked for
different backends would get both, and something would have to pick. A backend also needs `unsafe` and `std`, which the
core does not allow. `tlskit` has the precedent: `unsafe` lives in one module of `tlskit-io`. The one-crate
recommendation of `PLAN.md` still holds for the native code.

## What the interface has to allow

A validated module, a TPM or a key store keeps keys inside itself. An interface that takes and returns key bytes cannot
use one properly, so:

- **Keys and secrets are opaque associated types.** A shared secret goes into the KDF and comes out as an AEAD key
  without the bytes passing through the caller.
- **Every operation can fail**, hashing included, and a backend says what it does not support.
- **No silent fallback.** A backend asked for something it lacks returns an error; it never uses the native code.
- **A provider is a value**, not a global or a build setting.

For example:

```rust
pub trait KeyExchange {
    /// A private key, possibly only a handle.
    type Secret;
    /// A shared secret, usable as KDF input.
    type Shared;
    fn generate(&mut self, group: Group) -> Result<(Self::Secret, Vec<u8>), Error>;
    fn agree(&mut self, secret: Self::Secret, peer: &[u8]) -> Result<Self::Shared, Error>;
}
```

Today's `tlskit` traits do not do this: `Hash::new` cannot fail, keys are built from byte slices, outputs are bytes.
They stay as the concrete native API (what `tlskit` re-exports); the provider traits are a layer above, implemented for
the native code with those types.

## DPAPI is a different thing

DPAPI (`CryptProtectData`) encrypts data at rest for a user or a machine
(<https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata>). It offers no hashes, ciphers
for a protocol, or key exchange, so it is not a backend for TLS. It fits a separate sealing capability ("keep this
secret for this user"), of use to `sshkit` key files and agents and to `pemkit` consumers.

## FIPS

FIPS 140-3 sets requirements for a *cryptographic module* (FIPS 140-3 §1), and CMVP validates particular modules.
Calling a validated module through `cryptokit` validates nothing else: the native backend is not validated, and a
consumer can claim to use validated cryptography only if the operations that need it, key derivation and random
generation included, run in that module in its approved mode. Which Windows builds hold a certificate, and whether CNG
can derive the TLS 1.3 key schedule without exporting secrets, are **unverified**; the second is the first thing a
prototype should answer.

A backend over OpenSSL's FIPS provider or a PKCS #11 module would link code from outside the portfolio. That needs its
own owner decision against the no-third-party rule; an OS API does not add a crate.

## What it costs tlskit

Its engines name concrete types (`Aes`, `Sha256`, `p256`, ...) several hundred times. Passing a provider through the
configuration and the engines is its own piece of work, **not part of 0.2.0**: 0.2.0 moves code and re-exports it;
a provider comes in a later release. External signing keys need none of this: `tlskit`'s `Authenticator` and `Signer`
traits and `Random` are already seams.

## Order

1. Move the native code as planned.
2. Prototype `cryptokit-cng` for one suite (SHA-384, HKDF, AES-256-GCM, P-384) beside the native code.
3. Write the provider traits from the two, not from one.
4. Thread a provider through `tlskit`.
