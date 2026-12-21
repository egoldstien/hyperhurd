# Porting x509read

`D:/code/berkit/crates/x509read` was an untracked work in progress (read only; nothing was edited or committed in
berkit). Its source (`cert.rs` 778 lines, `error.rs`, `lib.rs`, `tests/read.rs` 572 lines, and the `## x509read` section of
berkit's ROADMAP) was read and copied into this crate under new names. The history of intent:

- **Intent.** Read one RFC 5280 certificate by calling berkit's DER parser for identifier and length octets and walking
  tags; return slices borrowed from the input; never check a signature, decide trust or compare names. A broken
  extension value is reported on its own and the rest of the certificate is returned.
- **Kept.** The tag walk, optional-field order, the encoded-default refusals, `Unparsed`, the `StructureKind` error design,
  borrowed slices, the DER `SET OF` order check, 40 real certificates reading with no unparsed extension.
- **Changed.**
  - A `Policy` threads through the read; strict stays the default. Three flags: version, `SET OF` order, encoded default
    `critical` (`policy.md`). New limits: depth 32, contents 16 MiB, at most 1024 extensions (the duplicate check compares
    pairs, so the cap bounds its cost).
  - Duplicate detection compares `extnID` alone, so a duplicate is found even when one of the two is malformed, and no
    longer parses each earlier extension's value again (which made it cost the sum of value sizes per pair).
  - Types: `AlgorithmIdentifier` (oid, parameters encoding, whole encoding), `SubjectPublicKeyInfo` (raw encoding, algorithm,
    key bits), `Time` with the Unix instant, `Version::Other`, `Certificate.signature_value` as a `BitString`.
  - Times are checked for a real calendar day at read time.
  - Extension values have typed decoders; names render as RFC 4514; an object identifier table.
  - The `x509read` accessors `signature` and `signature_algorithm_oid` became `tbs.signature.oid` and
    `signature_algorithm.oid`; `Attributes` and `Rdns` iterators are unchanged in shape.
- **Not ported.** Nothing of x509read's behaviour was dropped. Its `tests/read.rs` was read for what it covered, and the
  tests here were written again against the new API with the same rules plus the new ones.
- **A claim corrected.** The tlskit-der note says `x509read` does not check the SET OF order. It does (`SetOfOrder`); the
  OpenSSL certificate that note observed was in DER order (`oracles.md`).
- **Consumers.** `tlskit-der` and `certpath` name `x509read`; moving them to `x509kit` means changing the dependency line
  and the renamed fields above.
