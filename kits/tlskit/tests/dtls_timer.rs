//! Tests of the DTLS 1.2 retransmission state machine (RFC 6347 section 4.2.4), through the public API only.

use tlskit::dtls_timer::{Action, Config, Event, Retransmitter, Role, State};

const SENT: Event = Event::FlightSent { last: false };
const SENT_LAST: Event = Event::FlightSent { last: true };
const PARTIAL: Event = Event::PeerFlightReceived {
    complete: false,
    new: true,
    last: false,
};
const NEXT: Event = Event::PeerFlightReceived {
    complete: true,
    new: true,
    last: false,
};
const NEXT_LAST: Event = Event::PeerFlightReceived {
    complete: true,
    new: true,
    last: true,
};

fn big_budget() -> Config {
    Config {
        max_retransmits: 1000,
        ..Config::default()
    }
}

#[test]
fn starting_states_follow_the_role() {
    let c = Retransmitter::new(Role::Client, Config::default());
    assert_eq!(c.state(), State::Preparing);
    assert_eq!(c.next_deadline(), None);
    let s = Retransmitter::new(Role::Server, Config::default());
    assert_eq!(s.state(), State::Waiting);
    assert_eq!(s.next_deadline(), None);
}

#[test]
fn backoff_is_1_2_4_and_capped() {
    let mut m = Retransmitter::new(Role::Client, big_budget());
    let mut now = 5_000;
    assert_eq!(m.handle_event(now, SENT), Action::None);
    let mut deltas = Vec::new();
    for _ in 0..9 {
        let d = m.next_deadline().unwrap();
        deltas.push(d - now);
        now = d;
        assert_eq!(m.handle_timeout(now), Action::Retransmit);
        assert_eq!(m.state(), State::Sending);
        assert_eq!(m.next_deadline(), None);
        assert_eq!(m.handle_event(now, SENT), Action::None);
        assert_eq!(m.state(), State::Waiting);
    }
    assert_eq!(
        deltas,
        [1000, 2000, 4000, 8000, 16000, 32000, 60000, 60000, 60000]
    );
    assert_eq!(m.interval_ms(), 60_000);
}

#[test]
fn timer_does_not_fire_early() {
    let mut m = Retransmitter::new(Role::Client, Config::default());
    m.handle_event(0, SENT);
    assert_eq!(m.handle_timeout(999), Action::None);
    assert_eq!(m.state(), State::Waiting);
    assert_eq!(m.handle_timeout(1000), Action::Retransmit);
}

#[test]
fn fails_after_the_maximum_count() {
    let cfg = Config {
        max_retransmits: 3,
        ..Config::default()
    };
    let mut m = Retransmitter::new(Role::Client, cfg);
    let mut now = 0;
    m.handle_event(now, SENT);
    for n in 1..=3 {
        now = m.next_deadline().unwrap();
        assert_eq!(m.handle_timeout(now), Action::Retransmit);
        assert_eq!(m.retransmits(), n);
        m.handle_event(now, SENT);
    }
    now = m.next_deadline().unwrap();
    assert_eq!(m.handle_timeout(now), Action::Fail);
    assert!(m.failed());
    assert_eq!(m.state(), State::Finished);
    assert_eq!(m.next_deadline(), None);
    assert_eq!(m.handle_timeout(u64::MAX), Action::None);
    assert_eq!(m.handle_event(u64::MAX, Event::PeerDuplicate), Action::None);
}

#[test]
fn next_flight_resets_the_timer() {
    let mut m = Retransmitter::new(Role::Client, big_budget());
    m.handle_event(0, SENT);
    for _ in 0..3 {
        let d = m.next_deadline().unwrap();
        m.handle_timeout(d);
        m.handle_event(d, SENT);
    }
    assert_eq!(m.interval_ms(), 8000);
    assert_eq!(m.handle_event(20_000, NEXT), Action::None);
    assert_eq!(m.state(), State::Preparing);
    assert_eq!(m.next_deadline(), None);
    assert_eq!((m.interval_ms(), m.retransmits()), (1000, 0));
    m.handle_event(20_100, SENT);
    assert_eq!(m.next_deadline(), Some(21_100));
}

#[test]
fn partial_flight_changes_nothing() {
    let mut m = Retransmitter::new(Role::Client, big_budget());
    m.handle_event(0, SENT);
    let d = m.next_deadline().unwrap();
    m.handle_timeout(d);
    m.handle_event(d, SENT);
    let (dl, iv) = (m.next_deadline(), m.interval_ms());
    assert_eq!(m.handle_event(d + 10, PARTIAL), Action::None);
    assert_eq!(m.state(), State::Waiting);
    assert_eq!((m.next_deadline(), m.interval_ms()), (dl, iv));
}

#[test]
fn duplicate_retransmits_without_backoff_or_count() {
    let mut m = Retransmitter::new(Role::Client, Config::default());
    m.handle_event(0, SENT);
    assert_eq!(
        m.handle_event(600, Event::PeerDuplicate),
        Action::Retransmit
    );
    assert_eq!(m.state(), State::Sending);
    assert_eq!(m.retransmits(), 0);
    assert_eq!(m.interval_ms(), 1000);
    m.handle_event(610, SENT);
    assert_eq!(m.next_deadline(), Some(1610));
    // A complete flight that is not new is a duplicate too.
    let rep = Event::PeerFlightReceived {
        complete: true,
        new: false,
        last: false,
    };
    assert_eq!(m.handle_event(1200, rep), Action::Retransmit);
}

#[test]
fn duplicates_cannot_amplify() {
    let cfg = Config::default();
    let mut m = Retransmitter::new(Role::Client, cfg);
    m.handle_event(0, SENT);
    // A burst inside one interval: nothing before the minimum interval has passed.
    for t in 0..cfg.dup_min_interval_ms {
        assert_eq!(
            m.handle_event(t, Event::PeerDuplicate),
            Action::None,
            "t={t}"
        );
    }
    // A sustained flood, one duplicate per millisecond for 10 s: at most one retransmission per interval.
    let mut sent = 0u64;
    for t in cfg.dup_min_interval_ms..10_000 {
        if m.handle_event(t, Event::PeerDuplicate) == Action::Retransmit {
            sent += 1;
            m.handle_event(t, SENT);
        }
        let _ = m.handle_timeout(t);
        if m.state() == State::Sending {
            m.handle_event(t, SENT);
        }
    }
    assert!(sent <= 10_000 / cfg.dup_min_interval_ms, "sent {sent}");
    assert!(sent >= 5, "sent {sent}");
}

#[test]
fn duplicate_while_sending_or_preparing_is_ignored() {
    let mut m = Retransmitter::new(Role::Client, Config::default());
    assert_eq!(m.handle_event(9000, Event::PeerDuplicate), Action::None);
    m.handle_event(0, SENT);
    m.handle_event(9000, Event::PeerDuplicate);
    assert_eq!(m.state(), State::Sending);
    assert_eq!(m.handle_event(9001, Event::PeerDuplicate), Action::None);
}

#[test]
fn last_flight_is_held_and_answers_retransmissions() {
    let cfg = Config::default();
    let mut m = Retransmitter::new(Role::Client, cfg);
    m.handle_event(0, SENT);
    m.handle_event(10, NEXT);
    assert_eq!(m.state(), State::Preparing);
    assert_eq!(m.handle_event(20, SENT_LAST), Action::Done);
    assert_eq!(m.state(), State::Finished);
    assert_eq!(m.next_deadline(), Some(20 + cfg.hold_ms));
    assert_eq!(m.handle_timeout(1_000), Action::None);
    // answered without the caller reporting FlightSent, and rate limited
    assert_eq!(m.handle_event(30, Event::PeerDuplicate), Action::None);
    assert_eq!(
        m.handle_event(1_000, Event::PeerDuplicate),
        Action::Retransmit
    );
    assert_eq!(m.state(), State::Finished);
    assert_eq!(m.handle_event(1_001, Event::PeerDuplicate), Action::None);
    // the hold ends
    assert_eq!(m.handle_timeout(20 + cfg.hold_ms - 1), Action::None);
    assert_eq!(m.handle_timeout(20 + cfg.hold_ms), Action::Release);
    assert_eq!(m.next_deadline(), None);
    assert_eq!(m.handle_event(999_999, Event::PeerDuplicate), Action::None);
    assert_eq!(m.handle_timeout(u64::MAX), Action::None);
}

#[test]
fn receiving_the_last_flight_finishes_without_hold() {
    let mut m = Retransmitter::new(Role::Client, Config::default());
    m.handle_event(0, SENT);
    assert_eq!(m.handle_event(100, NEXT_LAST), Action::Done);
    assert_eq!(m.state(), State::Finished);
    assert_eq!(m.next_deadline(), None);
    assert_eq!(m.handle_event(5000, Event::PeerDuplicate), Action::None);
}

#[test]
fn server_with_nothing_buffered_ignores_duplicates() {
    let mut m = Retransmitter::new(Role::Server, Config::default());
    assert_eq!(m.handle_event(10_000, Event::PeerDuplicate), Action::None);
    assert_eq!(m.handle_timeout(u64::MAX), Action::None);
    assert_eq!(m.handle_event(1, PARTIAL), Action::None);
    assert_eq!(m.state(), State::Waiting);
    assert_eq!(m.handle_event(2, NEXT), Action::None);
    assert_eq!(m.state(), State::Preparing);
}

#[test]
fn full_handshake_flight_patterns() {
    // Client: flight 1, 3 (after HelloVerifyRequest), 5, then the server's flight 6 is the last.
    let mut c = Retransmitter::new(Role::Client, Config::default());
    c.handle_event(0, SENT);
    assert_eq!(c.handle_event(50, NEXT), Action::None);
    c.handle_event(60, SENT);
    assert_eq!(c.handle_event(120, NEXT), Action::None);
    c.handle_event(130, SENT);
    assert_eq!(c.handle_event(200, NEXT_LAST), Action::Done);
    // Server: receives 1, sends 2, receives 3, sends 4, receives 5, sends 6 as the last flight.
    let mut s = Retransmitter::new(Role::Server, Config::default());
    for t in [0u64, 100, 200] {
        assert_eq!(s.handle_event(t, NEXT), Action::None);
        assert_eq!(s.state(), State::Preparing);
        let last = t == 200;
        let a = s.handle_event(t + 1, Event::FlightSent { last });
        assert_eq!(a == Action::Done, last);
    }
    assert_eq!(s.state(), State::Finished);
    assert!(s.next_deadline().is_some());
    // Resumed handshake: the client's last flight (3) is held.
    let mut c = Retransmitter::new(Role::Client, Config::default());
    c.handle_event(0, SENT);
    assert_eq!(c.handle_event(10, NEXT), Action::None);
    assert_eq!(c.handle_event(20, SENT_LAST), Action::Done);
}

#[test]
fn time_going_backwards_or_jumping_never_panics() {
    let mut m = Retransmitter::new(Role::Client, big_budget());
    m.handle_event(1_000_000, SENT);
    // backwards: nothing fires, nothing panics
    assert_eq!(m.handle_timeout(0), Action::None);
    assert_eq!(m.handle_event(0, Event::PeerDuplicate), Action::None);
    assert_eq!(m.state(), State::Waiting);
    // one huge jump yields one retransmission, not a burst
    assert_eq!(m.handle_timeout(u64::MAX), Action::Retransmit);
    assert_eq!(m.handle_timeout(u64::MAX), Action::None);
    assert_eq!(m.handle_event(u64::MAX, SENT), Action::None);
    assert_eq!(m.next_deadline(), Some(u64::MAX));
    assert_eq!(m.interval_ms(), 2000);
    let cfg = Config {
        max_ms: u64::MAX,
        initial_ms: u64::MAX,
        max_retransmits: 5,
        ..Config::default()
    };
    let mut m = Retransmitter::new(Role::Client, cfg);
    m.handle_event(u64::MAX, SENT);
    assert_eq!(m.handle_timeout(u64::MAX), Action::Retransmit);
    assert_eq!(m.interval_ms(), u64::MAX);
    m.handle_event(0, SENT);
    assert_eq!(m.handle_event(5, Event::PeerDuplicate), Action::None);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum S {
    Prep,
    Sending,
    Wait,
    WaitEmpty,
    Done,
    Hold,
    Failed,
}

fn build(s: S) -> Retransmitter {
    let cfg = Config {
        max_retransmits: 0,
        ..Config::default()
    };
    let cfg = if s == S::Failed {
        cfg
    } else {
        Config::default()
    };
    match s {
        S::Prep => Retransmitter::new(Role::Client, cfg),
        S::Sending => {
            let mut m = Retransmitter::new(Role::Client, cfg);
            m.handle_event(0, SENT);
            assert_eq!(m.handle_timeout(1000), Action::Retransmit);
            m
        }
        S::Wait => {
            let mut m = Retransmitter::new(Role::Client, cfg);
            m.handle_event(0, SENT);
            m
        }
        S::WaitEmpty => Retransmitter::new(Role::Server, cfg),
        S::Done => {
            let mut m = Retransmitter::new(Role::Client, cfg);
            m.handle_event(0, SENT);
            m.handle_event(1, NEXT_LAST);
            m
        }
        S::Hold => {
            let mut m = Retransmitter::new(Role::Client, cfg);
            m.handle_event(0, SENT_LAST);
            m
        }
        S::Failed => {
            let mut m = Retransmitter::new(Role::Client, cfg);
            m.handle_event(0, SENT);
            assert_eq!(m.handle_timeout(1000), Action::Fail);
            m
        }
    }
}

#[test]
fn exhaustive_state_transitions() {
    use Action as A;
    use State as T;
    #[derive(Clone, Copy, Debug)]
    enum Ev {
        Sent,
        SentLast,
        Partial,
        Next,
        NextLast,
        Dup,
        Timeout,
    }
    let states = [
        S::Prep,
        S::Sending,
        S::Wait,
        S::WaitEmpty,
        S::Done,
        S::Hold,
        S::Failed,
    ];
    let events = [
        Ev::Sent,
        Ev::SentLast,
        Ev::Partial,
        Ev::Next,
        Ev::NextLast,
        Ev::Dup,
        Ev::Timeout,
    ];
    let base = |s: S| match s {
        S::Prep => T::Preparing,
        S::Sending => T::Sending,
        S::Wait | S::WaitEmpty => T::Waiting,
        S::Done | S::Hold | S::Failed => T::Finished,
    };
    let expected = |s: S, e: Ev| -> (T, A) {
        match (s, e) {
            (S::Prep, Ev::Sent) | (S::Sending, Ev::Sent | Ev::SentLast) => (T::Waiting, A::None),
            (S::Prep, Ev::SentLast) | (S::Wait | S::WaitEmpty, Ev::NextLast) => {
                (T::Finished, A::Done)
            }
            (S::Wait | S::WaitEmpty, Ev::Next) => (T::Preparing, A::None),
            (S::Wait, Ev::Dup | Ev::Timeout) => (T::Sending, A::Retransmit),
            (S::Hold, Ev::Dup) => (T::Finished, A::Retransmit),
            (S::Hold, Ev::Timeout) => (T::Finished, A::Release),
            _ => (base(s), A::None),
        }
    };
    for s in states {
        for e in events {
            let mut m = build(s);
            let now = 600;
            let got = match e {
                Ev::Sent => m.handle_event(now, SENT),
                Ev::SentLast => m.handle_event(now, SENT_LAST),
                Ev::Partial => m.handle_event(now, PARTIAL),
                Ev::Next => m.handle_event(now, NEXT),
                Ev::NextLast => m.handle_event(now, NEXT_LAST),
                Ev::Dup => m.handle_event(now, Event::PeerDuplicate),
                Ev::Timeout => m.handle_timeout(1_000_000),
            };
            assert_eq!((m.state(), got), expected(s, e), "{s:?} + {e:?}");
        }
    }
}

#[test]
fn deterministic_for_the_same_inputs() {
    fn run(seed: u64) -> Vec<(State, Action, Option<u64>)> {
        let mut x = seed;
        let mut rnd = move || {
            x = x
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            x >> 33
        };
        let mut m = Retransmitter::new(Role::Client, Config::default());
        let mut out = Vec::new();
        let mut now = 0u64;
        for _ in 0..2000 {
            let r = rnd();
            // time sometimes goes backwards or leaps
            now = match r % 7 {
                0 => now.saturating_sub(r % 5000),
                1 => now.saturating_add(r % 1_000_000),
                _ => now.saturating_add(r % 900),
            };
            let a = match rnd() % 7 {
                0 => m.handle_event(now, SENT),
                1 => m.handle_event(now, SENT_LAST),
                2 => m.handle_event(now, PARTIAL),
                3 => m.handle_event(now, NEXT),
                4 => m.handle_event(now, NEXT_LAST),
                5 => m.handle_event(now, Event::PeerDuplicate),
                _ => m.handle_timeout(now),
            };
            out.push((m.state(), a, m.next_deadline()));
        }
        out
    }
    assert_eq!(run(1), run(1));
    assert_eq!(run(99), run(99));
    assert_ne!(run(1), run(99));
}
