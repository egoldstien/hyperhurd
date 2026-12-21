# Secrets

`pemkit` has no `tlskit` and so no `ct::zeroize`. `zeroize::zeroize` fills a slice with zero, then calls
`core::hint::black_box` on it and a `compiler_fence`; `zeroize_vec` does the same for the whole allocation including spare
capacity. **This is best effort.** It stops the optimiser dropping the stores as dead; it cannot reach a copy the compiler
made earlier, memory that was reallocated while growing, swapped pages, or the caller's own copies.

Covered: `pem::Block::data` on drop; the base64 working buffer and a partial decode on error; `key::RsaPrivate`, `EcPrivate`,
`CurvePrivate` and `OtherPrivate` secret fields on drop; the `Secret` buffer returned by the writers and used inside the reader for the
`privateKey` octets; the writers' intermediate encodings (a wiping `Buf`).

Not covered: the caller's PEM `String`, the `String` returned by `write::*_pem` (it holds base64 of a private key), values
moved out with `mem::take`, the `Vec` growth of `der::flatten`'s output while it grows, and the clones the caller makes.

`Debug` of every key type shows the kind and public facts only (modulus bits, curve OID, algorithm OID; for `CurvePrivate`
the algorithm and whether a public key is present). The public key containers (`spki::PublicKeyInfo`, `RsaPublic`) hold no
secret, derive `Debug` and are not wiped. Errors are
`Copy` enums over `&'static str` and never carry input octets (`tests/noleak.rs` checks hex, upper-case hex, `0x` and
decimal-list renderings). The structs implement `Drop`, so fields cannot be moved out; clone or `mem::take`.

Not mutation-tested: the wipe itself (no safe test can observe freed memory); `noleak::the_wipe_helpers_zero_what_they_are_given`
checks only that the buffer handed in reads zero.
