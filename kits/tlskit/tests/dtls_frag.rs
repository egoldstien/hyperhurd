//! Tests for `dtls_frag`: DTLS 1.2 handshake header, fragmentation, reassembly, flight buffer, transcript form.

use tlskit::Error;
use tlskit::dtls_frag::{
    Accepted, FlightBuffer, Fragment, HEADER_LEN, Limits, Reassembler, fragment_message,
    max_fragment_for_mtu, transcript_form,
};

mod common;

/// xorshift64*, enough to shuffle.
struct Prng(u64);
impl Prng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
    }
    fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = self.below(i + 1);
            v.swap(i, j);
        }
    }
}

fn reasm() -> Reassembler {
    Reassembler::new(Limits::default()).unwrap()
}

fn feed(r: &mut Reassembler, frags: &[Vec<u8>]) {
    for f in frags {
        r.accept(&Fragment::parse(f).unwrap()).unwrap();
    }
}

#[test]
fn header_layout_and_round_trip() {
    let f = Fragment {
        msg_type: 11,
        length: 0x0001_0203,
        message_seq: 0x0405,
        fragment_offset: 0x0000_0006,
        body: &[0xaa, 0xbb],
    };
    let enc = f.encode().unwrap();
    assert_eq!(enc, [11, 1, 2, 3, 4, 5, 0, 0, 6, 0, 0, 2, 0xaa, 0xbb]);
    assert_eq!(Fragment::parse(&enc).unwrap(), f);
    // offset + fragment length past length is refused both ways
    let bad = Fragment {
        fragment_offset: 0x0001_0203,
        ..f
    };
    assert!(bad.encode().is_err());
    let mut wire = enc.clone();
    wire[6] = 0xff;
    assert!(matches!(Fragment::parse(&wire), Err(Error::Invalid(_))));
    // trailing octets in a single-fragment parse, but parse_all splits two
    let mut two = enc.clone();
    two.extend_from_slice(&enc);
    assert!(Fragment::parse(&two).is_err());
    assert_eq!(Fragment::parse_all(&two).unwrap().len(), 2);
    // an unfragmented message is the degenerate case
    let whole = fragment_message(2, 0, b"abc", 1000).unwrap();
    assert_eq!(whole.len(), 1);
    assert_eq!(&whole[0][6..9], &[0, 0, 0]);
}

#[test]
fn truncation_at_every_length() {
    let enc = fragment_message(1, 7, &common::pattern(40), 1000)
        .unwrap()
        .remove(0);
    for n in 0..enc.len() {
        assert_eq!(Fragment::parse(&enc[..n]), Err(Error::Truncated), "len {n}");
        assert_eq!(Fragment::parse_all(&enc[..n]).is_ok(), n == 0);
    }
    assert!(Fragment::parse(&enc).is_ok());
}

#[test]
fn fragments_fit_and_cover_for_every_size() {
    let body = common::pattern(150);
    for max in HEADER_LEN + 1..=body.len() + HEADER_LEN + 3 {
        let frags = fragment_message(3, 0, &body, max).unwrap();
        let mut next = 0usize;
        for fr in &frags {
            assert!(fr.len() <= max);
            let p = Fragment::parse(fr).unwrap();
            assert_eq!((p.msg_type, p.message_seq, p.length), (3, 0, 150));
            assert_eq!(p.fragment_offset as usize, next, "contiguous");
            assert_ne!(p.body.len(), 0);
            next += p.body.len();
        }
        assert_eq!(next, 150);
        assert_eq!(frags.len(), 150usize.div_ceil(max - HEADER_LEN));
        let mut r = reasm();
        feed(&mut r, &frags);
        let m = r.pop().unwrap();
        assert_eq!((m.msg_type, m.message_seq, m.body), (3, 0, body.clone()));
    }
    assert!(fragment_message(3, 0, &body, HEADER_LEN).is_err());
    assert!(fragment_message(3, 0, &body, 0).is_err());
}

#[test]
fn empty_message_is_one_fragment() {
    let frags = fragment_message(14, 4, &[], 100).unwrap();
    assert_eq!(frags.len(), 1);
    assert_eq!(frags[0].len(), HEADER_LEN);
    let mut r = reasm();
    for seq in 0..4u16 {
        r.accept(&Fragment {
            msg_type: 0,
            length: 0,
            message_seq: seq,
            fragment_offset: 0,
            body: &[],
        })
        .unwrap();
        assert!(r.pop().is_some());
    }
    feed(&mut r, &frags);
    assert_eq!(r.pop().unwrap().body, Vec::<u8>::new());
}

#[test]
fn shuffled_and_duplicated_delivery() {
    let mut rng = Prng(0x1234_5678_9abc_def1);
    for round in 0..200 {
        let nmsg = 1 + rng.below(5);
        let bodies: Vec<Vec<u8>> = (0..nmsg)
            .map(|i| common::pattern(rng.below(200) + i))
            .collect();
        let mut all: Vec<Vec<u8>> = Vec::new();
        for (i, b) in bodies.iter().enumerate() {
            let max = HEADER_LEN + 1 + rng.below(60);
            let frags = fragment_message(
                20 + u8::try_from(i).unwrap(),
                u16::try_from(i).unwrap(),
                b,
                max,
            )
            .unwrap();
            for f in &frags {
                all.push(f.clone());
                while rng.below(3) == 0 {
                    all.push(f.clone());
                }
            }
        }
        rng.shuffle(&mut all);
        let mut r = reasm();
        let mut got = Vec::new();
        for f in &all {
            r.accept(&Fragment::parse(f).unwrap()).unwrap();
            while let Some(m) = r.pop() {
                got.push(m);
            }
        }
        assert_eq!(got.len(), nmsg, "round {round}");
        for (i, m) in got.iter().enumerate() {
            assert_eq!(usize::from(m.message_seq), i, "strict order");
            assert_eq!(m.body, bodies[i]);
        }
        assert_eq!(r.buffered_bytes(), 0);
    }
}

#[test]
fn delivery_waits_for_next_receive_seq() {
    let mut r = reasm();
    feed(&mut r, &fragment_message(1, 1, b"second", 100).unwrap());
    assert!(r.pop().is_none(), "seq 1 must not pass seq 0");
    assert_eq!(r.next_receive_seq(), 0);
    feed(&mut r, &fragment_message(1, 0, b"first", 100).unwrap());
    assert_eq!(r.pop().unwrap().body, b"first");
    assert_eq!(r.pop().unwrap().body, b"second");
    assert!(r.pop().is_none());
    // a retransmission of a delivered message is discarded
    let again = fragment_message(1, 0, b"first", 100).unwrap();
    assert_eq!(
        r.accept(&Fragment::parse(&again[0]).unwrap()).unwrap(),
        Accepted::Stale
    );
    assert_eq!(r.buffered_bytes(), 0);
}

#[test]
fn overlapping_fragments_with_identical_bytes_are_accepted() {
    let body = common::pattern(100);
    let mut r = reasm();
    // coarse fragmentation then a finer retransmission offset by a few octets (PMTU change)
    let a = fragment_message(5, 0, &body, HEADER_LEN + 40).unwrap();
    r.accept(&Fragment::parse(&a[0]).unwrap()).unwrap();
    let b = fragment_message(5, 0, &body, HEADER_LEN + 7).unwrap();
    feed(&mut r, &b);
    assert_eq!(r.pop().unwrap().body, body);
    // an arbitrary overlap built by hand
    let mut r = reasm();
    for (o, e) in [(30usize, 70usize), (0, 40), (60, 100), (10, 90)] {
        let f = Fragment {
            msg_type: 5,
            length: 100,
            message_seq: 0,
            fragment_offset: u32::try_from(o).unwrap(),
            body: &body[o..e],
        };
        r.accept(&f).unwrap();
    }
    assert_eq!(r.pop().unwrap().body, body);
}

#[test]
fn conflicting_overlap_is_refused_and_changes_nothing() {
    let body = common::pattern(100);
    for conflict_at in [30usize, 39, 40, 69] {
        let mut r = reasm();
        let first = Fragment {
            msg_type: 5,
            length: 100,
            message_seq: 0,
            fragment_offset: 30,
            body: &body[30..70],
        };
        r.accept(&first).unwrap();
        let mut evil = body[0..100].to_vec();
        evil[conflict_at] ^= 1;
        let f = Fragment {
            msg_type: 5,
            length: 100,
            message_seq: 0,
            fragment_offset: 0,
            body: &evil,
        };
        assert_eq!(
            r.accept(&f),
            Err(Error::Invalid("conflicting overlapping fragments"))
        );
        // the honest rest still completes the message with the original bytes
        let rest = Fragment {
            msg_type: 5,
            length: 100,
            message_seq: 0,
            fragment_offset: 0,
            body: &body,
        };
        r.accept(&rest).unwrap();
        assert_eq!(r.pop().unwrap().body, body);
    }
    // a differing byte outside the overlap is not a conflict
    let mut r = reasm();
    r.accept(&Fragment {
        msg_type: 5,
        length: 100,
        message_seq: 0,
        fragment_offset: 0,
        body: &body[..50],
    })
    .unwrap();
    r.accept(&Fragment {
        msg_type: 5,
        length: 100,
        message_seq: 0,
        fragment_offset: 50,
        body: &body[50..],
    })
    .unwrap();
    assert!(r.pop().is_some());
}

#[test]
fn length_type_and_range_changes_are_refused() {
    let mut r = reasm();
    let ok = Fragment {
        msg_type: 5,
        length: 100,
        message_seq: 0,
        fragment_offset: 0,
        body: &[1; 10],
    };
    r.accept(&ok).unwrap();
    let longer = Fragment { length: 101, ..ok };
    assert_eq!(
        r.accept(&longer),
        Err(Error::Invalid("message length changed"))
    );
    let shorter = Fragment { length: 99, ..ok };
    assert_eq!(
        r.accept(&shorter),
        Err(Error::Invalid("message length changed"))
    );
    let other_type = Fragment { msg_type: 6, ..ok };
    assert_eq!(
        r.accept(&other_type),
        Err(Error::Invalid("message type changed"))
    );
    let past = Fragment {
        fragment_offset: 95,
        ..ok
    };
    assert_eq!(
        r.accept(&past),
        Err(Error::Invalid("fragment past message length"))
    );
    // still usable afterwards
    r.accept(&Fragment {
        fragment_offset: 10,
        body: &[2; 90],
        ..ok
    })
    .unwrap();
    assert_eq!(r.pop().unwrap().body.len(), 100);
}

#[test]
fn memory_caps() {
    let limits = Limits {
        max_message_len: 1000,
        max_buffered_bytes: 2500,
        max_future_messages: 3,
    };
    // oversize declared length is an error, not an allocation
    let mut r = Reassembler::new(limits).unwrap();
    let big = Fragment {
        msg_type: 1,
        length: 0x00ff_ffff,
        message_seq: 0,
        fragment_offset: 0,
        body: &[0],
    };
    assert_eq!(r.accept(&big), Err(Error::TooLong("handshake message")));
    assert_eq!(r.buffered_bytes(), 0);
    // sequence window: next + 3 accepted, next + 4 dropped, far values dropped
    for seq in 1..=3u16 {
        let f = Fragment {
            msg_type: 1,
            length: 600,
            message_seq: seq,
            fragment_offset: 0,
            body: &[7],
        };
        let want = if seq <= 2 {
            Accepted::Buffered
        } else {
            Accepted::Dropped
        };
        // seq 1, 2 fit in 2500 (1200); seq 3 would make 1800, still fits: so adjust expectations below
        let _ = want;
        assert_eq!(r.accept(&f).unwrap(), Accepted::Buffered);
    }
    assert_eq!(r.buffered_bytes(), 1800);
    let f4 = Fragment {
        msg_type: 1,
        length: 600,
        message_seq: 4,
        fragment_offset: 0,
        body: &[7],
    };
    assert_eq!(r.accept(&f4).unwrap(), Accepted::Dropped);
    let far = Fragment {
        message_seq: 30000,
        ..f4
    };
    assert_eq!(r.accept(&far).unwrap(), Accepted::Dropped);
    assert_eq!(r.buffered_messages(), 3);
    // byte cap: a fourth future message does not fit in the bytes either
    let mut r = Reassembler::new(Limits {
        max_future_messages: 8,
        ..limits
    })
    .unwrap();
    let mut kept = 0;
    for seq in 1..=8u16 {
        let f = Fragment {
            msg_type: 1,
            length: 1000,
            message_seq: seq,
            fragment_offset: 0,
            body: &[7],
        };
        if r.accept(&f).unwrap() == Accepted::Buffered {
            kept += 1;
        }
        assert!(r.buffered_bytes() <= 2500);
    }
    assert_eq!(kept, 2);
    // the awaited message always fits: future ones are evicted for it
    let cur = Fragment {
        msg_type: 1,
        length: 1000,
        message_seq: 0,
        fragment_offset: 0,
        body: &[9; 1000],
    };
    assert_eq!(r.accept(&cur).unwrap(), Accepted::Buffered);
    assert!(r.buffered_bytes() <= 2500);
    assert_eq!(r.pop().unwrap().message_seq, 0);
    // stale and wrapped sequence numbers cost nothing
    let stale = Fragment {
        message_seq: 0xffff,
        ..cur
    };
    assert_eq!(r.accept(&stale).unwrap(), Accepted::Stale);
    // limits that cannot work are refused
    assert!(
        Reassembler::new(Limits {
            max_message_len: 10,
            max_buffered_bytes: 5,
            max_future_messages: 1
        })
        .is_err()
    );
    assert!(
        Reassembler::new(Limits {
            max_message_len: 10,
            max_buffered_bytes: 50,
            max_future_messages: 0
        })
        .is_err()
    );
}

#[test]
fn many_disjoint_ranges_are_bounded() {
    let mut r = reasm();
    let mut dropped = 0;
    for i in 0..1000u32 {
        let f = Fragment {
            msg_type: 1,
            length: 4000,
            message_seq: 0,
            fragment_offset: i * 4,
            body: &[1],
        };
        if r.accept(&f).unwrap() == Accepted::Dropped {
            dropped += 1;
        }
    }
    assert_eq!(dropped, 1000 - 256);
}

#[test]
fn transcript_form_ignores_fragmentation() {
    let body = common::pattern(90);
    let t = transcript_form(11, 3, &body).unwrap();
    assert_eq!(&t[..HEADER_LEN], &[11, 0, 0, 90, 0, 3, 0, 0, 0, 0, 0, 90]);
    assert_eq!(&t[HEADER_LEN..], &body[..]);
    // equals the single-fragment encoding and the reassembled message re-framed
    assert_eq!(fragment_message(11, 3, &body, 1000).unwrap()[0], t);
    let mut r = reasm();
    for s in 0..3 {
        feed(&mut r, &fragment_message(0, s, b"x", 100).unwrap());
        r.pop().unwrap();
    }
    feed(
        &mut r,
        &fragment_message(11, 3, &body, HEADER_LEN + 4).unwrap(),
    );
    let m = r.pop().unwrap();
    assert_eq!(
        transcript_form(m.msg_type, m.message_seq, &m.body).unwrap(),
        t
    );
    assert!(transcript_form(1, 0, &vec![0; 0x0100_0000]).is_err());
}

#[test]
fn flight_buffer_keeps_fragments_for_retransmission() {
    let mut fb = FlightBuffer::new();
    assert!(fb.is_empty());
    fb.push_message(2, 1, &common::pattern(50), HEADER_LEN + 20)
        .unwrap();
    fb.push_message(14, 2, &[], HEADER_LEN + 20).unwrap();
    assert_eq!(fb.fragments().len(), 3 + 1);
    let first = fb.fragments().to_vec();
    // a rejected push leaves the flight alone
    assert!(fb.push_message(2, 3, b"x", HEADER_LEN).is_err());
    assert_eq!(fb.fragments(), &first[..]);
    // retransmission is byte-identical and still reassembles
    let mut r = reasm();
    feed(&mut r, &[transcript_form(1, 0, b"h").unwrap()]);
    r.pop().unwrap();
    feed(&mut r, fb.fragments());
    assert_eq!(r.pop().unwrap().body, common::pattern(50));
    assert_eq!(r.pop().unwrap().msg_type, 14);
    fb.begin_flight();
    assert!(fb.is_empty());
}

#[test]
fn mtu_arithmetic() {
    assert_eq!(max_fragment_for_mtu(1200, 13 + 8 + 16).unwrap(), 1163);
    assert!(max_fragment_for_mtu(40, 41).is_err());
    assert!(max_fragment_for_mtu(50, 38).is_err());
    assert_eq!(max_fragment_for_mtu(50, 37).unwrap(), 13);
    let frags =
        fragment_message(1, 0, &[0; 5000], max_fragment_for_mtu(1200, 37).unwrap()).unwrap();
    assert!(frags.iter().all(|f| f.len() + 37 <= 1200));
}
