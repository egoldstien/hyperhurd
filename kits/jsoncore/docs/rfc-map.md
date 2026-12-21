# RFC map

The spine, each line read through the `primarysource` `rfc_*` tools on 2026-12-20. `rfc_info RFC8259`: Internet
Standard (STD 90), current, obsoletes RFC 7159, 5 verified errata, 3 held for document update, 8 rejected.

| Ref | What it fixes here |
|---|---|
| RFC 8259 section 2 | `JSON-text = ws value ws`; `ws` is exactly space, HT, LF, CR. Any other byte, a comment, or a BOM is outside the grammar. |
| RFC 8259 section 3 | Literal names are lowercase `false`, `null`, `true` only. |
| RFC 8259 section 4 | "The names within an object SHOULD be unique"; behaviour on duplicates is "unpredictable". This is why the duplicate-key policy is stated and chosen by the caller. |
| RFC 8259 section 5 | Arrays: zero or more values, comma separated, no trailing comma. |
| RFC 8259 section 6 | `number = [ minus ] int [ frac ] [ exp ]`; no leading zeros; `Infinity` and `NaN` "are not permitted"; implementations may limit range and precision; integers in -(2^53)+1 to 2^53-1 are the interoperable range. |
| RFC 8259 section 7 | Strings: quotation mark, `\` and U+0000 to U+001F MUST be escaped; `\uXXXX` with hex either case; non-BMP as a surrogate pair; `unescaped = %x20-21 / %x23-5B / %x5D-10FFFF`. |
| RFC 8259 section 8.1 | UTF-8 MUST be used between systems; a generator MUST NOT add a BOM; a parser MAY ignore one. |
| RFC 8259 section 8.2 | The ABNF admits `"\uDEAD"` (an unpaired surrogate); behaviour on receipt is "unpredictable". |
| RFC 8259 section 8.3 | Names compare by code unit after unescaping, so `"a\\b"` equals `"a\u005Cb"`. |
| RFC 8259 section 9 | A parser MUST accept every conforming text, MAY accept extensions, MAY limit text size, depth, number range and precision, string length and contents. |
| RFC 8259 section 10 | A generator's output MUST strictly conform to the grammar. |
| RFC 8259 section 12 | `eval()` of JSON is unacceptable; U+2028 and U+2029 are legal JSON but not legal in a JavaScript string literal. |

Errata read (verified): eid 7600 (leading zeros apply to the integer component only, `0.1` and `1e05` follow the
ABNF), eid 7603 (a string is code points, and a lone surrogate is allowed by the ABNF), eid 5318 (the solidus is
listed as an escape but is not excluded from `unescaped`, so `/` may appear raw or escaped). Rejected eid 6208 and
eid 5218 are not applied. The ABNF governs where prose and grammar disagree.
