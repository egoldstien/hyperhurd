# The `SubjectPublicKeyInfo` container: what `pemkit` does and what `x509kit` does

Decision record, 2026-12-04. Question: should `pemkit` parse and write a stand-alone `SubjectPublicKeyInfo` (the `PUBLIC KEY`
block, RFC 7468 section 13)? **Yes, as a neutral container only.** The evidence:

| Evidence | What it shows |
|---|---|
| `x509kit` (`D:\code\x509kit`, head e23b2a8) has `SubjectPublicKeyInfo::decode` (`src/spki.rs`), `KeyKind`, `rsa_public_key` and `ec_public_key` | The typed interpretation exists there. It **borrows** its input (`SubjectPublicKeyInfo<'a>` holds slices of the caller's buffer), has **no PEM layer and no writer**, and reads certificates, which is its job |
| `x509kit`'s `Cargo.toml` and `src` do not name `pemkit` | No dependency in either direction today; `pemkit` must not gain one on `x509kit` (owner rules in `PLAN.md`: the one dependency is `berkit`) |
| `docs/notes/tlskit-der-move.md`: `tlskit-der` keeps its own `spki` "until the `spki` row of `pemkit`'s ROADMAP is built" | A consumer is waiting for an owned, PEM-reading and writing container |
| RFC 7468 section 13 (read): the `PUBLIC KEY` label, BER with DER preferred, a `SubjectPublicKeyInfo` of RFC 5280 section 4.1.2.7 | The container is a PEM-level concern, the same family as the private key labels this crate already reads and writes |
| RFC 5280 section 4.1.2.7 (read) | The text only says the OIDs and key encodings are in RFC 3279, RFC 4055 and RFC 4491, none of which was read; so `pemkit` interprets no key bits (`x509kit` does it from its own reading) |

## The line

`pemkit::spki::PublicKeyInfo { algorithm_oid, parameters, key_bits }` is the three pieces RFC 5280 Appendix A.1 gives
(`algorithm` split into its OID and its optional `parameters` element, whole; the `subjectPublicKey` BIT STRING as octets).
It is owned, public (nothing is wiped), compares equal field by field and **does not interpret `key_bits`**: it does not
decode an `RSAPublicKey` out of an RSA key, take a curve from the parameters, or check a point or a key length.

Interpretation of the key bits lives in `x509kit` (`rsa_public_key`, `ec_public_key`, `KeyKind`). A consumer that has a
`PublicKeyInfo` and wants typed access calls `x509kit::SubjectPublicKeyInfo::decode(&pemkit::spki::write_der(&info)?)`;
neither crate depends on the other.

`pemkit` does validate, because it writes: a valid OID, `parameters` that are exactly one well formed element, a non-empty
whole-octet key. Three constructors build the pieces for the algorithms whose public encodings were read:

| Constructor | Pieces | Read |
|---|---|---|
| `PublicKeyInfo::from_rsa(&RsaPublic)` | `rsaEncryption`, NULL parameters, the DER `RSAPublicKey` | RFC 8017 A.1 paragraph 2 and A.1.1 |
| `PublicKeyInfo::from_ec(curve_oid, point)` | `id-ecPublicKey`, the `namedCurve` OID as parameters, the `ECPoint` | RFC 5480 section 2.1.1 paragraph 5, section 2.2 |
| `PublicKeyInfo::from_curve(kind, key)` | the RFC 8410 OID, no parameters, the key | RFC 8410 sections 3 and 4 |

`RSA PUBLIC KEY` blocks (a bare `RSAPublicKey`; the label is a convention, `docs/sources.md`) are read by `spki::parse_pem`
and returned as the `rsaEncryption` `SubjectPublicKeyInfo` that holds them, so a consumer sees one shape. `EC` has no bare
public key label here.

## Encodings and refusals

Strict DER by default, BER on request (`Encoding`), as for the private keys; RFC 7468 section 13 says the data MUST be BER,
DER preferred. A constructed BIT STRING is `Unsupported` in both modes (berkit's policy, as for `publicKey` in PKCS 8). A
BIT STRING with unused bits or without octets is refused: every public key of the algorithms read is a whole number of octets
(RFC 8410 section 4 paragraph 4; RFC 5480 section 2.2 for the `ECPoint`), and a key BIT STRING of other algorithms with a
non-zero unused count would be refused here although valid ASN.1; none is known to this crate.

## Oracle

`tests/data/{rsa512,p256,p384,p521,ed25519,x25519,ed448,x448}.pub.pem` and `rsa512.pk1pub.pem` are OpenSSL 3.5.6 output
(`openssl pkey -pubout`, `openssl rsa -RSAPublicKey_out`; `docs/notes/oracles.md`). Each parses and is written back byte
for byte, and the constructors build the same bytes from the numbers the oracle printed.
