# Sources

| Document | Used for | Held where |
|---|---|---|
| `openspecs:MS-MCI` sections 2 and 3 | MSZIP framing, signature, history, size caps | `primarysource` `openspecs_read`, read 2026-12-20 |
| RFC 1951 | inflate | `primarysource` `rfc_read`; not yet read for this project |
| "Microsoft Cabinet Format" (`previous-versions/bb417343`) | CFHEADER, CFFOLDER, CFFILE, CFDATA, Checksum Method | Not in `primarysource` (`msdocs_search` for it found nothing, 2026-12-20). Layouts here come from `cabread` (`D:\code\cabread\docs\sources.md`), which read the page 2026-11-14: `unconfirmed (from memory)` for this project |
| 1997 cabinet LZX chapter, same page | LZX block layer, slot table | Not in `primarysource`. As above; wimkit's `lzx.rs` header lists where makecab vectors contradict the chapter |
| FCIAddFile / `TCOMPfromLZXWindow` | typeCompress values | Not in `primarysource`; as `cabread` |
| `[MS-PATCH]` | LZX DELTA, a variant; evidence for corrections only | `openspecs`; not used as a source of cabinet LZX |

Import the cabinet page into `primarysource` (a `ps-*` session) before any row anchored on it is marked `[ok]`.
