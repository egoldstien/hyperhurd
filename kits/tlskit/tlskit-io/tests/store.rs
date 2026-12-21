//! `LockedStore`: the `Mutex` implementation of the facade's `SharedSessionStore`.

use std::sync::Arc;

use tlskit::resume::{MemorySessionStore, Policy12};
use tlskit::tls::SharedSessionStore;
use tlskit_io::store::LockedStore;

fn store() -> Arc<LockedStore<MemorySessionStore>> {
    LockedStore::new(MemorySessionStore::new(4, Policy12::default()))
}

/// The facade reaches the store only through `with`: it runs the closure once under the lock and says so, and it
/// refuses (without running the closure) while the caller holds the lock, which the facade treats as "busy".
#[test]
fn a_busy_store_is_not_waited_for_and_a_free_one_runs_the_closure_once() {
    let s = store();
    let mut ran = 0;
    assert!(s.with(&mut |st| {
        ran += 1;
        assert!(st.get12("a.test", 0).is_none());
    }));
    assert_eq!(ran, 1);
    let held = s.lock();
    let mut ran_while_held = 0;
    assert!(!s.with(&mut |_| ran_while_held += 1));
    assert_eq!(ran_while_held, 0);
    drop(held);
    assert!(s.with(&mut |_| ran += 1));
    assert_eq!(ran, 2);
}

/// A panic while the lock was held does not lock the store out for good: a missing ticket is a full handshake.
#[test]
fn a_poisoned_store_is_still_usable() {
    let s = store();
    let s2 = s.clone();
    let _ = std::thread::spawn(move || {
        let _g = s2.lock();
        panic!("poison the lock");
    })
    .join();
    let mut ran = false;
    assert!(s.with(&mut |_| ran = true));
    assert!(ran);
    assert_eq!(s.lock().ticket_count(), 0);
}

/// The handle keeps the store alive and shares it with the caller's `Arc`.
#[test]
fn a_handle_shares_the_callers_store() {
    let s = store();
    let _handle = s.handle();
    assert_eq!(Arc::strong_count(&s), 2);
}

fn assert_send_sync<T: Send + Sync>() {}

#[test]
fn the_store_and_its_handle_cross_threads() {
    assert_send_sync::<LockedStore<MemorySessionStore>>();
    assert_send_sync::<tlskit::tls::SessionStoreHandle>();
}

/// The server-side caches: a handle over `LockedCache12` and `LockedLedger` shares the caller's state from any thread,
/// and a lock poisoned by a panic elsewhere still serves.
#[test]
fn the_server_caches_are_shared_through_their_handles_across_threads() {
    use tlskit::tls12_server_resume::SessionCache12;
    use tlskit::tls13_server_resume::TicketLedger;
    use tlskit_io::store::{LockedCache12, LockedLedger};

    assert_send_sync::<LockedCache12>();
    assert_send_sync::<LockedLedger>();
    assert_send_sync::<SessionCache12>();
    assert_send_sync::<TicketLedger>();

    let cache = LockedCache12::new(8);
    let ledger = LockedLedger::new(8);
    let threads: Vec<_> = (0u8..4)
        .map(|i| {
            let c = cache.handle();
            std::thread::spawn(move || {
                c.insert(&[i; 32], &[i; 48], 0xc02b, true, 1, None);
                assert!(c.contains(&[i; 32]));
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    assert_eq!(cache.lock().len(), 4);
    assert_eq!(cache.handle().len(), 4);
    assert!(ledger.lock().is_empty());

    // A panic with the lock held poisons it; the caches still serve.
    let (c2, l2) = (cache.clone(), ledger.clone());
    let _ = std::thread::spawn(move || {
        let _a = c2.lock();
        let _b = l2.lock();
        panic!("poison both locks");
    })
    .join();
    assert!(cache.handle().contains(&[1; 32]));
    assert_eq!(cache.handle().len(), 4);
    assert!(ledger.handle().is_empty());
}
