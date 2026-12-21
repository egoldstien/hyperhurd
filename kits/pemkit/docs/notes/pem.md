# PEM decisions

Sources: `docs/sources.md` (RFC 7468 §2 to §14 and the appendices, RFC 4648 §3.5, §4, §10, errata 4508 read).

1. **Boundaries.** `-----BEGIN ` label `-----` and the END line, exactly (RFC 7468 §2¶3), case-sensitive (erratum 4508 and
   its note: nearly all implementations enforce it). The label follows the §3¶9 production, including the empty label.
   The END label must equal the BEGIN label: §2¶2 says a parser MAY disregard a mismatch; this one refuses (`LabelMismatch`).
2. **Whitespace.** Any of CRLF, CR, LF ends a line (§2¶6); blanks (HT, SP) at the end of a line are ignored (§2¶7); the
   base64 text may not contain blank lines or inner whitespace (Figure 3 and Figure 1's `base64line`). §2¶1 says parsers
   SHOULD ignore whitespace and non-base64 characters inside; **this crate does not**: it takes the strict reading so a
   damaged key is an error, not a different key (§14¶2 on ambiguity). Deliberate, recorded deviation from a SHOULD.
3. **Line width.** 64 on output (§2¶8 MUST for generators). On input any width is accepted if every non-final line is a whole
   number of four-character groups (§2¶8 MAY), up to 1024 characters (policy).
4. **Text outside the boundaries.** `Mode::Strict` (default): text before the first block is ignored (§2¶1), blank lines are
   allowed everywhere, any other text between or after blocks is `Garbage` (the `tlskit-der` brief: reject garbage between).
   `Mode::Lenient`: all text outside the boundaries is ignored, because §5.2 says tools emit explanatory text before and
   after the boundaries of certificates. Inside a block and on the boundary lines both modes are equally strict.
5. **Headers** (`Proc-Type:`, any colon in the body) are refused: §2¶5. The key loader maps such a block to
   `KeyError::Encrypted` when the text contains `ENCRYPTED`, otherwise it stays a PEM error.
6. **Base64.** Padding required, only at the end, pad bits must be zero (RFC 4648 §3.5¶2: a decoder MAY reject; policy).
7. **Labels.** `Label::of` is exact. Standard labels per RFC 7468 §4; `EC PRIVATE KEY` per RFC 5915 §4¶4; `RSA PRIVATE KEY`
   by convention, **unverified** (no RFC read names it). The legacy spellings §5.1¶4, §6¶4, §8¶4 discourage are not aliases;
   §7¶4 permits treating `NEW CERTIFICATE REQUEST` as `CERTIFICATE REQUEST` (MAY) and this crate does not.
8. **Bounds** (policies, not from an RFC): 16 MiB of text, 4096 blocks, 1024 characters per base64 line. Lines are read lazily,
   so a text of only line ends costs no memory.
9. **Contents.** `Block::data` is whatever the base64 held: §5.1 and §10 to §13 say BER (DER preferred); this layer does not
   look inside. Decoded octets and the base64 working buffer are wiped (best effort, `docs/notes/secrets.md`).
