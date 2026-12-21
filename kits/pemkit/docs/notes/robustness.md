# Robustness

`tests/hostile.rs`, every call under `catch_unwind` and a 10 s bound per case:

- every strict prefix of every key (9 files: two RSA, six EC, RFC 7468 Figure 12), as DER through all four loaders in both
  encodings (a prefix is never accepted), and as PEM text (a prefix shorter than the text minus its last newline is never a key);
- every single-bit flip of every key DER through all loaders and both encodings (survived; some flips still parse as a
  different valid key, which is correct for a reader that does no arithmetic);
- damaged PEM text: every byte replaced by one of eight troublesome ASCII values;
- depth bombs of 1 to 40, 64, 100, 200, 511, 512, 513, 1000, 3000 and 5000 levels: definite, indefinite and unclosed
  SEQUENCEs, as the whole input, inside a PKCS 8 shell and inside an `ECPrivateKey` field, and constructed OCTET STRING nesting;
- fifteen crafted length fields (4-, 8- and 9-octet lengths, `ff`, indefinite, overrun, a tag of 11 octets, empty input);
- 14 000+ well-framed inputs of every shape of 0 to 3 elements from a pool of 24 (plus the same inside a PKCS 8 shell);
- pathological PEM: a million line ends, CRs and CRLFs, 10 000 BEGIN lines, 4096 valid blocks, a megabyte line, 100 000 short
  lines, a 100 000-character label, 100 000 END lines, colons, non-ASCII, NUL; 2000 random texts over a PEM-ish alphabet.

Added with the public key containers and the RFC 8410 keys (the `key_files` list gained the four OpenSSL curve keys and the
two RFC 8410 examples, and `all_loaders` also runs `spki::parse_der` and `spki::parse_rsa_public`):

- the same prefix, bit-flip and damaged-text sweeps over 11 public key files (`public_files`: OpenSSL's eight, the bare RSA
  key, RFC 7468 Figure 15 and the RFC 8410 Ed25519 public key), with `spki::parse_pem` and `parse_pem_all` in both encodings;
- depth bombs (1 to 40, then 100, 511, 512, 513, 1000, 5000) as the `privateKey` and `publicKey` of an RFC 8410 package, as the
  `parameters` and the key of an SPKI (a shallow bomb is a valid `parameters` element, a deep one is refused), the constructed
  `CurvePrivateKey` bound checked exactly (BER accepts 8 constructed levels, DER none), crafted length fields in both
  positions, and 3 x 24 x 24 well-framed package shapes plus 24 x 24 SPKI shapes.

Bounds in the code: berkit `Limits` depth 32 and 16 MiB content (`der::LIMITS`), constructed-string nesting 8, PEM bounds
(`docs/notes/pem.md` item 8). Memory is bounded by the input size (a `Vec` of children per element, the base64 buffer).
Not done: coverage-guided fuzzing (no first-party fuzzer, no third-party allowed).
