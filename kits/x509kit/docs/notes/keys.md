# Keys and the escaper (requests from the `tlskit-pki` adapter)

Added 2026-12-04 at the owner's approval of four requests logged in `tlskit/docs/notes/tlskit-pki.md`. Additions only: no
existing public item changed. Sources read through `primarysource` are in `docs/sources.md`; rows are in `ROADMAP.md` (M3, M5).

## Stand-alone `SubjectPublicKeyInfo::decode`

`decode(&[u8])` (strict, `Policy::STRICT` limits) and `decode_with(&[u8], &Policy)` read the DER of a `PUBLIC KEY` block
(RFC 7468 section 13) with no certificate around it. Exactly one element: empty input, truncation and any trailing octet are
errors; BER forms (indefinite length, non-minimal length) are refused because berkit runs in DER mode. RFC 7468 section 13
says the PEM data MUST be BER with DER preferred, so a BER-only `PUBLIC KEY` is an error here, as is a BER certificate; that is
this crate's strictness, not a statement of the RFC. The three `Policy` deviation flags do not concern this structure; only
the limits are used. The returned value equals the one the certificate reader returns for the same octets.

## `rsa_public_key`

`RsaPublicKey { modulus, exponent }` are the INTEGER contents as encoded (a modulus with the top bit set starts with `00`);
`modulus_magnitude()` and `exponent_magnitude()` drop one pad octet. Rules: parameters exactly `NULL` (RFC 3279 section 2.3.1
MUST; RFC 8017 A.1 SHALL, both read), whole-octet key bits, one DER SEQUENCE of two INTEGERs, minimal integers, each greater
than zero. Decisions:

- **No policy flag for absent parameters.** `Policy` has public fields and is not `#[non_exhaustive]`, so adding one would break
  every struct-literal construction. Some encoders omit the NULL; a later `Policy` change (an owner decision) can add a flag.
- **Positivity is this crate's rule.** RFC 8017 A.1.1 names `n` and `e` and states no sign or size. A zero or negative value is
  `StructureKind::NotPositive`. Nothing else about the numbers is checked (primality, odd `e`, size of `n`).

## `ec_public_key`

`EcPublicKey { curve, point, form }`. The parameters must be present and be an object identifier (RFC 5480 2.1.1: MUST always be
present; `implicitCurve` is NULL and `specifiedCurve` a SEQUENCE, both MUST NOT be used). The curve is `Curve::Secp256r1`,
`Secp384r1`, `Secp521r1` for the three table entries, otherwise `Curve::Unknown(oid)`; the enum is `#[non_exhaustive]` so the
other twelve RFC 5480 2.1.1.1 curves can become variants later (open row). `point` is the whole ECPoint including the first octet;
`form` is `Uncompressed` for `04` and `Compressed` for `02` or `03`; any other first octet, hybrid `06` and `07` included, is
`StructureKind::PointFormat` (RFC 5480 2.2: MUST be rejected). **No point validation**: length for the curve, coordinates below
the field prime and membership on the curve are the caller's, and SEC1 itself (the meaning of 02 and 03) was not read.

## Errors

New `StructureKind` values (the enum is `#[non_exhaustive]`): `WrongKeyAlgorithm`, `KeyParameters`, `KeyBitString`,
`PointFormat`, `NotPositive`. Offsets count from the first octet of `SubjectPublicKeyInfo::encoding`; for a key read through a
certificate that is the start of the SPKI, not of the certificate.

## RFC 4514 escaper

`display::escape_rfc4514(&str, &mut impl fmt::Write)` and `display::Escaped(&str)` are the renderer's escaper made public, and it
now escapes the C1 controls U+0080 to U+009F as the two UTF-8 octets (`\C2\9B` for the 8-bit CSI), which the renderer used to leave
in the text. RFC 4514 2.4 requires escaping only the null, the leading space or `#`, the trailing space and the seven characters;
the controls are escaped under "other characters may be escaped". A name that carried a C1 character used to render it raw; it now
renders escaped (`names::rfc_4514_escapes_the_characters_of_section_2_4` has no C1 case, `escape::the_name_renderer_escapes_c1_controls`
does). That is a deliberate output change, and the output is display only.

## Not done

Hybrid-point rejection is by first octet only; DSA, RSASSA-PSS and Ed25519 key rules (`algorithms::*` stubs); a `Policy` flag
for absent RSA parameters; the twelve other named curves; point-length rules per curve.
