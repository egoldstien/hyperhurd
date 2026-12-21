//! The `tlskit-io` clock row: milliseconds from a monotonic origin.

use std::time::Duration;
use tlskit_io::clock::MonotonicClock;

#[test]
fn the_clock_starts_near_zero_and_never_goes_back() {
    let c = MonotonicClock::new();
    let mut last = c.now_ms();
    assert!(last < 1000, "starts near its origin");
    for _ in 0..1000 {
        let now = c.now_ms();
        assert!(now >= last);
        last = now;
    }
}

#[test]
fn the_clock_counts_milliseconds() {
    let c = MonotonicClock::new();
    let before = c.now_ms();
    std::thread::sleep(Duration::from_millis(60));
    let spent = c.now_ms() - before;
    // Sleep may overshoot, never undershoot; the upper bound is loose for a loaded machine.
    assert!((55..5000).contains(&spent), "spent {spent} ms");
    // A copy counts from the same origin.
    let copy = c;
    assert!(copy.now_ms() >= c.now_ms().saturating_sub(5));
}
