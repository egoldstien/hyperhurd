# Names

`Name`, `Rdn` and `Attribute` borrow from the input. A name is only built after every RDN and attribute was walked, so its
iterators never meet a damaged element (the tlskit-der request for an error item is answered by construction; the fuzz
sweeps confirm no iterator ends early on a read certificate). Attribute values stay encodings; `typed_value()` is the strict
view (alphabet checks), because real certificates carry PrintableStrings with `*` and `_` and a reader must not refuse them.

**SET OF order (D2).** Strict by default (`policy.md`, `oracles.md`).

**RFC 4514 (`display::Rfc4514`).** RFC 4514 is the LDAP string form (§2 read). RFC 5280 does not cite it in §7.1 (grep) and
only cites it informatively and in Appendix C paragraph 7 for its examples; RFC 5280 §7.1 defines the comparison, which is not
string comparison. So the output is display only: two names can print the same, and one name can print several ways (the
attributes of a multi-valued RDN may be in any order, RFC 4514 §2.2). Choices: attribute order is the encoded order; the nine
short names are the ones §3 lists; values of unlisted types and values with no UTF-8 string form here (TeletexString, other
types, strings that break their alphabet or UTF-8) use the `#` hex form of §2.4 paragraph 1; control characters U+0000 to
U+001F and U+007F are escaped as `\XX` although §2.4 requires only NUL; an object identifier arc of any size prints as its exact
decimal value (see below); at most 256 RDNs are printed. The RFC 5280 C.1 issuer prints as
`CN=Example CA,DC=example,DC=com`: RFC 5280 writes the descriptors in lower case, which RFC 4514 treats as the same.

**Wide object identifier arcs.** `display::Oid` converts an arc that does not fit 128 bits to decimal by schoolbook
arithmetic on the subidentifier octets: seven bits of each octet, most significant first (X.690 8.19.2, read); a second arc
under arc 2 has 80 taken off the first subidentifier (8.19.4, read). The digits are held in 240 limbs of 10^9 on the stack
(no allocation), so the bound is 1024 subidentifier octets (`display::MAX_ARC_OCTETS`, 7,168 bits, 2,158 digits); a wider
arc, which a registry never assigns, still prints as `<arc:HEX>`, and the cost stays at most about 250 limb operations
per octet. The output has no leading zero, so each arc is a `number` and the whole a `numericoid` of RFC 4512 1.4
(`number = DIGIT / ( LDIGIT 1*DIGIT )`, `numericoid = number 1*( DOT number )`, grep); RFC 4514 2.3 and 3 take the
production from RFC 4512. Tests build the encoding from the decimal text (division by 128 on the digits, the other direction
from the library) and compare at every length from 1 to 1024 octets.

**TeletexString: what is known** (the mapping decision stays with the owner, `ROADMAP.md` M7). RFC 4514 2.4 paragraph 1 says
a value whose syntax has no LDAP-specific string encoding restricted to UTF-8 is written in the `#` form, which is what this
crate prints for TeletexString. RFC 4517 3.3.6 paragraph 11 says converting a Directory String from BER must convert the
characters of the chosen alternative to UTF-8 "consistent with the Transcode step" of RFC 4518, and RFC 4518 2.1 says that for
TeletexString "there is no standard for mapping ... the mapping is left a local matter" and that its use is NOT RECOMMENDED.
RFC 5280 8 paragraph 22 says some legacy implementations put ISO 8859-1 text in a TeletexString, that TeletexString is a larger
set that encodes some characters differently, and that the comparison rules of 7.1 assume the ASN.1 encoding (so Latin-1 text
gives false positives and negatives); 7.1 paragraph 1 makes support for TeletexString optional. What the two oracles do: OpenSSL
3.5.6 treats a T61String as ISO 8859-1 when it prints (`more_legacy_names.der`: octet `E9` prints as `é`, and when OpenSSL
writes a name from Latin-1 text under `string_mask = default` it chooses T61String; for a character beyond Latin-1 it chooses
BMPString, and for an emoji UTF8String, never UniversalString), and the Python pkix reader does the same
(`oracles_more::second_reader_differential`, eight disagreements, all this and the dotted-decimal rule). A mapping to
ISO 8859-1 would be exact for those certificates and wrong for any real T.61 text with escape sequences or diacritic prefix
octets; the `#` form is never wrong and never readable. No change was made.

**TeletexString: the opt-in rendering (2026-12-05).** The default is unchanged: `display::Rfc4514` prints a `TeletexString`
in the `#` form. `Rfc4514::with_teletex(display::TeletexDisplay::Latin1)` (a `display::Rfc4514With`) prints the value of a
`TeletexString` attribute that has an RFC 4514 short name as ISO 8859-1: each octet is the character of the same number
(U+0000 to U+00FF), escaped by the same rules as any other string (`\,`, a leading space or `#`, a trailing space,
and every control character U+0000 to U+001F, U+007F and U+0080 to U+009F as hex, so `85` prints `\C2\85`; U+00A0 is
printed as it is). An attribute type with no short name stays in the `#` form in both modes, as does every value that is
not a `TeletexString`. This is what OpenSSL 3.5.6 and the Python pkix reader print for the fixtures (`more_legacy_names.der`,
octet `E9` as `é`), so the two modes bracket what the oracles do; it is wrong for T.61 text that uses escape sequences or
prefix octets for diacritical marks, which is why it is not the default. `TeletexDisplay` is `#[non_exhaustive]`: a
decision of the owner for a different default, or a real T.61 table, adds a variant or changes `Default` without breaking
a caller. The decision itself stays open (`ROADMAP.md` M7). Tests: `names::teletex_display_defaults_to_hex_and_latin1_is_opt_in`,
`names::latin1_teletex_is_escaped_like_any_other_string`, `names::the_teletex_mode_changes_nothing_but_teletex_values_of_listed_types`;
mutants in `mutations-profile-bounds.md`.
