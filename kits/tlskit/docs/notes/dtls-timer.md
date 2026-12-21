# dtls_timer: the DTLS 1.2 retransmission state machine

`src/dtls_timer.rs`, tests in `tests/dtls_timer.rs`. Sans-I/O and clock-free: the caller passes `now_ms: u64`.

## Status of the source

RFC 6347 (DTLS 1.2) is OBSOLETE by RFC 9147, which is DTLS 1.3 only; no current text restates DTLS 1.2, so RFC 6347
remains the only specification of this machine. Updated by RFC 10015, 7507, 7905, 8996, 9146 (listed by `rfc_info`;
none of them read for this module). Nine errata are on file for RFC 6347 and none is verified; they were not read.

## Read

| Source | Status | Facts confirmed |
|---|---|---|
| RFC 6347 §4.2.4 (`rfc_read`; cite: `RFC 6347 §4.2.4 "Timeout and Retransmission" ... span sha256:e91a647a6d182414`) | read | flights of Figures 1 and 2; Figure 3 states and edges; client starts in PREPARING, server in WAITING with empty buffers and no timer; three exits from WAITING (timer expiry, retransmitted peer flight, next flight; partial reads change nothing); the sender of the last flight MUST answer a peer retransmission for at least twice the TCP default MSL; app data of a new epoch MAY shortcut the timer |
| RFC 6347 §4.2.4.1 (`rfc_read`; cite: `RFC 6347 §4.2.4.1 "Timer Values" ... span sha256:90ada75cefc65c0c`) | read | initial timer 1 s, doubling up to no less than 60 s; keep the value until a lossless transmission; reset after long idleness is optional |
| RFC 9293 §3.4.2¶2 (`rfc_grep` line L1107) | paragraph located | MSL is taken to be 2 minutes, hence the 240 000 ms default hold |
| RFC 9147 | not read | only its status |
| RFC 6347 rehandshake edges (HelloRequest) | read, not modelled | |
| RFC 6347 §4.2.4¶28 shortcut (new-epoch data triggers retransmission) | read, not built | callers may feed `PeerDuplicate` |

## Decisions (not in the RFC)

- `max_retransmits` (default 10) is this crate's choice; the RFC gives no count. Unverified against other stacks.
- Duplicate-triggered retransmission is allowed at most once per `dup_min_interval_ms` (default 500) since the last
  transmission of the flight; a duplicate-triggered retransmission neither counts against the budget nor doubles the
  timer. This is the amplification bound: one flight per interval whatever the peer sends.
- A duplicate with nothing buffered (a server before its first flight) does nothing.
- SENDING is observable only after a `Retransmit` action, until the caller reports `FlightSent`; the timer starts at
  that report.
- Deviations from the task's event shape: `PeerFlightReceived` carries a third field `last` (the machine cannot know a
  flight is final); `FlightSent` carries `last`; the extra action `Release` marks the end of the hold; failure leaves the
  state `Finished` with `failed() == true`. A complete flight with `new == false` is a duplicate.
- The RFC's reset-after-idleness is not implemented; the timer resets on the next flight (a lossless exchange).
- Time never panics: `saturating_*` everywhere, a backwards `now_ms` fires nothing, one call fires at most one expiry.

## Mutation checks (each applied once, run, reverted)

| Mutation | Failed tests |
|---|---|
| doubling by 3 | backoff, jump, reset |
| remove the cap | backoff |
| `>=` to `>` on the budget | fails_after_the_maximum_count, exhaustive |
| drop the duplicate rate limit | held last flight, amplification, jump |
| ignore the deadline | early firing, amplification, held, jump |
| no timer reset on next flight | reset, last flight without hold |
| partial flight treated as complete | partial, server, exhaustive |
| no hold answering / hold never set | held, exhaustive |
| `wrapping_add` for the deadline | jump |
| retransmit count reset on expiry | fails_after_the_maximum_count |
| rate-limit clock not updated in hold | held |

## Open

The wire-up to the `dtls` engine is the row `dtls::retransmission_with_caller_clock`, left to the engine's owner.
