# `Send` for the client engines and the facade

Branch `ctsend`, 2026-12-04. No protocol fact was needed; no `primarysource` document was read for this change.

## Goal and result

`tls::Client<A>` and every engine under it can be moved to another thread. `tests/send.rs` asserts it at compile time
(`fn assert_send<T: Send>() {}`, one call per public type) for the facade, `tls12::{Client, Handshake}`,
`tls13::{Client, Handshake}`, `dtls::Client`, `tls::Config` and its builder, the record senders and receivers (TLS 1.2,
TLS 1.3, DTLS), the three signers, `MemorySessionStore`, `CookieGenerator` and the server configuration types. `A`
is the caller's `Authenticator`: the client is `Send` exactly when it is.

The server engines followed (section "The server engines" below, owner decision D16): `tls12_server::{Server, ServerHandshake}`,
`tls13_server::{Server, ServerHandshake}`, `dtls_server::Server` and the two shared caches `SessionCache12` and `TicketLedger`.

## What blocked it

Found by writing the assertions first and reading the compiler's chain of "required because it appears within".

| Blocker | Where | Fix |
|---|---|---|
| `Box<dyn Random>` (both `tls::Random` and `tls12::Random`) | every constructor that takes the caller's randomness: `tls::Client::{new, new_at}`, `tls12::{Client, Handshake}`, `dtls::Client`, `dtls_server::Server`, `signer::RsaPssSigner`, `tls::FailClosedRandom` | `Box<dyn Random + Send>` |
| `Box<dyn Entropy>` | `Tls12Sender::set_entropy`, `DtlsSender::set_entropy` | `Box<dyn Entropy + Send>` |
| `Box<dyn Signer>` | `tls12_server::Credential::{signer, ecdhe}` | `Box<dyn Signer + Send>` |
| `Rc<Cell<bool>>`, the "random source failed" flag shared by `FailClosedRandom` and `RandomFailure` | `tls.rs` | `Arc<AtomicBool>` (relaxed ordering: one flag, no data published through it) |
| `Rc<RefCell<dyn SessionStore>>` in `SessionStoreHandle` | `tls.rs`, held by `Config` and by the client | `Arc<dyn SharedSessionStore>`, see below |
| `Rc<RefCell<Box<dyn Random>>>` shared by the TLS 1.2 handshake and the record sender (one source for the CBC explicit IVs) | `tls12_cbc::share` | removed: the client lends its engine's source to the sender for each record (`Tls12Sender::write_with_entropy`, `tls12_cbc::Lent`); the draws happen in the same order as before |

## API breaks (all compile-time, none silent)

1. The boxed trait objects above need `+ Send`. A caller who passes `Box::new(x)` with `x: Send` changes nothing; a caller
   whose source holds an `Rc` or a `RefCell` shared through an `Rc` must change it (tests: `Rc<RefCell<Vec<..>>>` logs
   became `Arc<Mutex<..>>`). `&mut dyn Random` parameters are untouched. Alternatives considered: a `Send` supertrait on
   `Random`, `Entropy` and `Signer` (fewer signatures change, but every implementor must be `Send` even when it is never
   boxed or moved); chosen against.
2. `tls::SessionStoreHandle::{new, shared}` take a `SharedSessionStore` (`new(impl SharedSessionStore + 'static)`,
   `shared(Arc<dyn SharedSessionStore>)`) instead of a `SessionStore` and an `Rc<RefCell<dyn SessionStore>>`.
   `SharedSessionStore: Send + Sync` has one method, `with(&self, f: &mut dyn FnMut(&mut dyn SessionStore)) -> bool`,
   which runs `f` under the caller's lock or returns `false` when the store is busy (a `try_lock`). Behaviour is as before:
   a busy store fails `Client::new_at` and is skipped by `handle_input`, which keeps the ticket for a later call.
   `tlskit_io::store::LockedStore<S>` is the `Mutex` implementation; `tests/common::Locked` is the test one.
3. `tls::RandomFailure` and `FailClosedRandom` are now `Send` and `Sync`; nothing else about them changed.

`Tls12Sender::write_with_entropy` is `pub(crate)`; `Tls12Sender::set_entropy` stays public for callers that drive the
record layer themselves.

## Evidence

* `tests/send.rs`: the compile-time assertions, and `send_connections_run_on_another_thread`, which builds a TLS 1.3
  facade client, moves it into `std::thread::spawn` and drives it there. Failure shown (2026-12-04): before the fixes the same file did not compile, with `Rc<Cell<bool>>`, `Rc<RefCell<dyn
  SessionStore>>`, `dyn Random`, `dyn Entropy`, `Rc<RefCell<VecDeque<..>>>` named as the types that cannot be sent; a mutation that
  drops `+ Send` from one field only broke the build elsewhere, so it is not claimed.
* Every existing test passes against the changed signatures (the facade, resumption, CBC, DTLS, no-leak and RDP suites).
  The order in which the TLS 1.2 client draws randomness did not change (`tests/tls12_cbc.rs`, `tests/tls12.rs` scripted
  sources).
* `Config` is now `Send + Sync` as a by-product (`Arc` and `Sync` store); it was neither.

## Not checked

* A target without atomics (`target_has_atomic = "ptr"` false) cannot build `alloc::sync::Arc`; the CI target
  `x86_64-unknown-none` has them. The crate declares no such target.
* No data race can be shown by a compile-time assertion: `Send` here is the compiler's, over safe code only.

## The server engines (branch `serversend`, 2026-12-05)

No protocol fact was needed; no `primarysource` document was read for this change.

The server engines held nothing that was not `Send` except the two shared resumption caches. `SessionCache12` and
`TicketLedger` were cheap-to-clone handles over `Rc<RefCell<VecDeque<..>>>`, shared by every connection of one server through
`&self` methods. They now take the treatment the client's `SessionStoreHandle` got: the state is a plain struct
(`tls12_server_resume::CacheState12`, `tls13_server_resume::LedgerState`), the lock is a trait the caller implements
(`SharedCache12`, `SharedLedger`: `Send + Sync`, one method `with(&self, f: &mut dyn FnMut(&mut State))`), and the cache is a
handle over `Arc<dyn Shared..>`. The `no_std` core still holds no lock. `tlskit_io::store::{LockedCache12, LockedLedger}` are the
`Mutex` implementations (a poisoned lock still serves: the state holds sessions and ticket identities only);
`tests/cache_support::{cache12, ledger13}` are the test ones.

Decisions inside the decision:

* **`with` waits, and runs `f` exactly once.** Unlike the client's `SharedSessionStore::with` (a `try_lock`, because the facade
  must not block inside a call), a server cache is on the path of every handshake and the critical section is a few
  comparisons, so a busy lock is waited for. A busy-skipping `remove` would leave the id of a failed connection resumable
  (RFC 5246 section 7.2.2 as already cited in `tls12_server_resume`), and a busy-skipping ledger would let a ticket be replayed.
  An implementation that does not run `f` fails safe: the cache finds nothing and stores nothing (a full handshake) and the
  ledger reports every ticket spent and refuses to spend (`TicketLedger::is_spent` is `true`, `spend` is `false`).
* **The spend is the decision.** `Resumption13::accept` used to test `is_spent` in `open_ticket` and spend after the binder
  verified: two steps, so two connections on two threads could both pass the test before either spent. `LedgerState::spend` is
  now test-and-insert in one step under the lock and returns whether this call spent the ticket; `accept` moves on to the
  next identity (a full handshake if there is none) when it did not. The early `is_spent` stays as a cheap refusal.
* **No lock-free default.** A convenience that keeps the old call shape and is still `Send` would need a handle that clones to
  shared state without a lock, which safe `no_std` code cannot build (no `Mutex`, and `UnsafeCell` is `unsafe`). A handle that
  owns its state and does not share would silently break the "every connection of one server shares one cache" contract, so it
  was not added. A single-threaded caller uses the same `Locked*` types; an uncontended `Mutex` is cheap.

### API breaks (compile-time)

1. `SessionCache12::new(capacity)` is `SessionCache12::new(lock: impl SharedCache12 + 'static)`, with
   `SessionCache12::shared(Arc<dyn SharedCache12>)` to keep access; the capacity moves to `CacheState12::new(capacity)`. In a
   program that links `tlskit-io`: `LockedCache12::new(64).handle()`.
2. `TicketLedger::new(capacity)` is `TicketLedger::new(lock: impl SharedLedger + 'static)` and `TicketLedger::shared(..)`, with
   `LedgerState::new(capacity)`; `LockedLedger::new(256).handle()`.
3. `SessionCache12` and `TicketLedger` are `Send + Sync` and still `Clone` (a clone shares the state). `len`, `is_empty` and
   `contains` are unchanged in shape. `SessionCache12::insert` is unchanged.

Call sites updated: `tlskit-cli/src/listen.rs`; `tests/{audit_tls12,audit_tls13,facade_resume,loopback,noleak,review12}.rs`
through `tests/cache_support::{cache12, ledger13}` (`review12` too).

### Evidence

* `tests/send.rs::the_server_engines_are_send`: the nine compile-time assertions (the stub's comments, now live). The only
  types that failed them before the change were the two caches and, through them, `Resumption12`, `Resumption13` and every
  server holding one; no other field of the server engines needed a change.
* `tests/loopback.rs::tls13_a_ticket_resumes_once_across_threads`: one ticket, two (client, server) pairs built on the main
  thread and moved to two threads that start together on a `Barrier`, one shared ledger; exactly one server resumes, the other
  does a full handshake, and the ledger holds one spent ticket. The existing sequential refusal
  (`resumption_sequence13`, step 3) is unchanged.
* `tlskit-io/tests/store::the_server_caches_are_shared_through_their_handles_across_threads`: four threads insert through
  handles of one `LockedCache12`; the caller sees all four through `lock()`; a poisoned lock still serves.
* Unit tests in `tls12_server_resume` and `tls13_server_resume` keep their eviction, replace and "a handle shares the state"
  checks over a test `Mutex`; the ledger's now also checks that a second `spend` of the same identity is refused.
* Mutations (one at a time, 2026-12-05, each reverted; "killed" means the named test failed):
  1. `LedgerState::spend` does not record the ticket: killed by the unit test `the_ledger_remembers_until_its_time_and_refuses_when_full`,
     `loopback::tls13_a_ticket_resumes_once_across_threads` and `loopback::tls13_client_server_loopback`.
  2. `LedgerState::spend` without its "already spent" check (always true): killed by the unit test above.
  3. `Resumption13::accept` ignores the result of `spend` (the check-then-spend race): killed by
     `loopback::tls13_a_ticket_resumes_once_across_threads` in 6 of 6 runs (both connections resume); the sequential
     tests do not see it, because `open_ticket`'s early `is_spent` still refuses a ticket spent earlier.
  4. `Resumption12::fresh` always true (expiry ignored for cached sessions and tickets): killed by the unit test
     `a_ticket_round_trips_and_expires` and `loopback::tls12_resumption_falls_back_to_a_full_handshake`.
  5. `SessionCache12::remove` does nothing (a failed connection's id stays resumable): killed by
     `loopback::tls12_a_failed_connection_makes_the_server_forget_the_session`.

### Not checked

* The threaded test shows one winner for a ticket presented on two threads; it cannot show the absence of every
  interleaving that matters, only that the check-and-spend step is one critical section (a mutant that splits it is listed
  below).
