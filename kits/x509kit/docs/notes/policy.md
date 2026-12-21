# Policy

`Policy::STRICT` (the default) refuses everything a DER certificate must not contain. `Policy::LENIENT` turns on the three
flags and keeps the limits. A flag widens one deviation and nothing else; none makes the reader panic, read out of bounds
or allocate.

| Flag | Strict | Flag on | Why it exists |
|---|---|---|---|
| `accept_any_version` | an encoded v1 and any integer beyond v3 are errors | read as `V1` and `Version::Other(n)` (non-negative); fields after the version are treated like v3 | RFC 5280 §4.1.2.1 advises accepting any version (outline only, unread); X.690 §11.5 forbids encoding the DEFAULT |
| `accept_unordered_set_of` | attributes of a multi-valued RDN out of DER order are `SetOfOrder` | any order | encoders that do not sort; D2 |
| `accept_encoded_default_critical` | the extension is `Unparsed` | parsed with `critical == false` | encoders that write `BOOLEAN FALSE` |

Limits: `limits` is berkit's `Limits` (depth 32, contents 16 MiB, the strict default; a certificate nests about 7 deep),
`max_extensions` 1024. The extension value is checked under the same depth limit as the certificate.

Decision for the owner: which policy a display tool should use. This crate cannot know; it ships strict.
