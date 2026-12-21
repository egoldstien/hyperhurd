# error: the alert code points and the error type

| Source | Status | Facts confirmed |
|---|---|---|
| RFC 9846 section 6 | read | The `AlertLevel` and `AlertDescription` enumerations with their code points (0, 10, 20, 22, 40, 42 to 51, 70, 71, 80, 86, 90, 109, 110, 112, 113, 115, 116, 117, 120); in 6, that every listed alert is fatal and an unknown alert type is an error alert; the closure alerts are `close_notify` and `user_canceled` (6.1) |
| RFC 9846 section 6.2 | read | The meaning of each error alert, to choose which one a failure maps to |
| RFC 5246, the alert section (number unverified) | not read | The TLS 1.2 alert list. Alerts that only TLS 1.2 defines (for example the renegotiation, decompression and legacy certificate ones) are not named in `Alert`; they arrive as `Alert::Unknown(code)` until the `tls12` rows read them |
| RFC 6347, the handling of invalid records (section number unverified) | not read | DTLS handling of invalid records (silent discard), for the `record` rows |

Decisions: `Alert` is `#[non_exhaustive]` and total over `u8` (`from_u8` never fails), so an unlisted code from a peer
cannot become an `Error` by itself. `Error::Alert` carries the alert the engine must send or received. `Error`
payloads are `&'static str`, so no input octet can appear in a message. The `level` octet is not modelled: RFC 9846
section 6 says the severity is implicit in 1.3; the TLS 1.2 and DTLS record rows will add it where the older text
makes it meaningful.
