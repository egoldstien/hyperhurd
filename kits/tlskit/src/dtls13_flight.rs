//! The DTLS 1.3 flight layer (RFC 9147 sections 5.2, 5.5, 5.7, 5.8 and 7): handshake messages become fragments in
//! records, flights are retransmitted with the state machine of section 5.8.1, and `ACK` records (section 7) are
//! sent and read.
//!
//! Private to the DTLS 1.3 engines ([`crate::dtls13_client`], [`crate::dtls13_server`]). It owns the record layer
//! ([`crate::dtls13`]), the reassembler ([`crate::dtls_frag`]) and the timers; it knows nothing of what a handshake
//! message means. The engine hands it whole TLS handshake messages (type and body) with the epoch each is sent in, and
//! takes back whole messages in `message_seq` order with the epoch they arrived in.
//!
//! * One [`Flight`] is a list of messages sent together. The main handshake flight and each post-handshake message
//!   category (`NewSessionTicket`, `KeyUpdate`) run their own state machine (section 5.8.4). A flight is kept as
//!   messages, not records, so a retransmission is fragmented to the current datagram size and leaves out the byte
//!   ranges an `ACK` named (section 5.8.1 paragraph 5, section 7.2). A retransmission has the epoch of the original
//!   (section 4.2.1 paragraph 3) and the same `message_seq` (section 5.2 paragraph 5), and new record numbers.
//! * Which byte ranges a record carried is remembered per record number, so that an `ACK` of a record number marks
//!   exactly those ranges (section 7.2: "this requires implementations to track which messages appear in which
//!   records"). A record number in any `ACK` counts, whichever flight or transmission it came from.
//! * At most ten records go out in one transmission (section 5.8.3 paragraph 2); the rest of a longer flight follows
//!   when an `ACK` shows the first part arrived, or at the next timer expiry (the start moves on, so a peer that never
//!   acknowledges still receives all of it).

#![allow(clippy::doc_markdown)] // protocol message names such as ClientHello are not code
#![allow(clippy::many_single_char_names)] // fragment ranges are `(s, e)` pairs
use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::dtls_frag::{Accepted, Fragment, HEADER_LEN, Limits, Message, Reassembler};
use crate::dtls_timer;
use crate::dtls13::{
    ContentType13, Datagram, Discard13, Dtls13Receiver, Dtls13Sender, PLAINTEXT_HEADER_LEN,
    SealOptions,
};
use crate::error::{Alert, Error, Result};
use crate::record::Tls13Suite;
use crate::wire::{Reader, Writer};

/// `msg_type` values this layer must tell apart (RFC 9147 section 5.2).
pub(crate) const CLIENT_HELLO: u8 = 1;
pub(crate) const SERVER_HELLO: u8 = 2;

/// RFC 9147 section 5.8.3 paragraph 2: no more than ten records in one transmission.
pub(crate) const MAX_RECORDS_PER_TRANSMISSION: usize = 10;

/// How many sent records a flight remembers for `ACK` matching (the oldest are forgotten first).
const SENT_CAP: usize = 4096;

/// How many record numbers a pending `ACK` lists (the newest are kept).
const ACK_CAP: usize = 1024;

/// The octets a protected record adds to its content: the unified header with a 16-bit sequence number and a length
/// (5), the inner content type (1) and the AEAD tag (16, all suites here).
pub(crate) const PROTECTED_OVERHEAD: usize = 5 + 1 + 16;

/// The smallest datagram that can hold one fragment of one octet in a protected record.
pub(crate) const MIN_PMTU: usize = PROTECTED_OVERHEAD + HEADER_LEN + 1;

/// After this many unanswered retransmissions of one flight the next ones use a smaller datagram (RFC 9147 section
/// 4.4 paragraph 12: "2-3 seems appropriate"; the same rule as [`crate::dtls::BACKOFF_AFTER`]).
pub(crate) const BACKOFF_AFTER: u32 = crate::dtls::BACKOFF_AFTER;

/// The lowest retransmit timer a measured round trip may set (milliseconds): a loopback round trip of zero must not
/// make the timer spin.
const MIN_TIMER_MS: u64 = 100;

/// What kind of flight a message list is: each kind has its own state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// The handshake flights, one after another.
    Main,
    /// A `NewSessionTicket` (several may be outstanding, section 5.8.4 paragraph 4).
    Ticket,
    /// A `KeyUpdate` (one at a time).
    KeyUpdate,
    /// A `NewConnectionId` (one at a time, RFC 9147 section 9 paragraph 4).
    NewCid,
    /// A `RequestConnectionId` (one at a time, section 9 paragraph 9).
    RequestCid,
    /// One step of post-handshake client authentication: a `CertificateRequest`, or the client's response to one
    /// (section 5.8.4 paragraph 4: several may be outstanding).
    Auth,
}

struct OutMsg {
    seq: u16,
    typ: u8,
    body: Vec<u8>,
    epoch: u64,
    /// Sorted, disjoint, non-adjacent half-open byte ranges of `body` a peer acknowledged.
    acked: Vec<(usize, usize)>,
}

impl OutMsg {
    fn gaps(&self) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        let mut at = 0usize;
        for &(s, e) in &self.acked {
            if s > at {
                out.push((at, s));
            }
            at = at.max(e);
        }
        if at < self.body.len() {
            out.push((at, self.body.len()));
        }
        out
    }

    fn complete(&self) -> bool {
        self.gaps().is_empty()
    }
}

struct Sent {
    epoch: u64,
    seq: u64,
    msg: usize,
    from: usize,
    to: usize,
}

struct Flight {
    kind: Kind,
    msgs: Vec<OutMsg>,
    sent: VecDeque<Sent>,
    interval: u64,
    deadline: Option<u64>,
    retransmits: u32,
    started: u64,
    retransmitted: bool,
    /// Where the next timer transmission starts: `(message, octet)`, so that a message longer than one transmission
    /// is walked through even when no `ACK` arrives.
    cursor: (usize, usize),
    last_ack_emit: Option<u64>,
    last_dup_emit: Option<u64>,
    any_acked: bool,
    /// The loss shortcut of section 5.8.1 paragraph 10 was used for this flight.
    shortcut: bool,
}

/// One item the layer hands to the engine.
pub(crate) enum Rx {
    /// A complete handshake message in order, with the epoch of the record that completed it.
    Handshake { msg: Message, epoch: u64 },
    /// One application data record, with the epoch it was protected in (1 is early data).
    Data { data: Vec<u8>, epoch: u64 },
    /// A `return_routability_check` record (RFC 9853), protected.
    Rrc { data: Vec<u8> },
    /// An alert record. `protected` is false for a plaintext (unauthenticated) one.
    Alert {
        data: Vec<u8>,
        protected: bool,
        epoch: u64,
        seq: u64,
    },
}

/// The result of reading one datagram.
#[derive(Default)]
pub(crate) struct Received {
    pub(crate) items: Vec<Rx>,
    /// A record repeated a handshake fragment of a message already delivered: the peer retransmitted.
    pub(crate) duplicate: bool,
}

/// Limits and timers of the layer.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LinkConfig {
    pub(crate) pmtu: usize,
    pub(crate) min_pmtu: usize,
    pub(crate) timer: dtls_timer::Config,
    pub(crate) reassembly: Limits,
}

#[allow(clippy::struct_excessive_bools)] // independent protocol flags
pub(crate) struct Link {
    pub(crate) tx: Dtls13Sender,
    pub(crate) rx: Dtls13Receiver,
    reasm: Reassembler,
    cfg: LinkConfig,
    pmtu: usize,
    /// The retransmit timer a new flight starts with (the initial value, or 1.5 times a measured round trip).
    base_interval: u64,
    next_send_seq: u16,
    flights: Vec<Flight>,
    completed: VecDeque<(Kind, u16)>,
    /// The epoch ACKs, alerts and application data are sent in: the highest the engine has switched to.
    pub(crate) active_tx: u64,
    ack_list: Vec<(u64, u64)>,
    ack_flag: bool,
    ack_due: Option<u64>,
    /// After the handshake an ACK drains the list (section 7 paragraph 6: once for each record).
    pub(crate) handshake_over: bool,
    /// `current message sequence, contiguous prefix received`: to tell an out-of-order piece from the next one.
    prefix: (u16, usize),
    /// The epoch and sequence number of a valid closure alert: later records are ignored (section 5.10 paragraph 2).
    closed_at: Option<(u64, u64)>,
    out: VecDeque<Vec<u8>>,
    /// Send an empty `ACK` when records arrive for an epoch that has no keys yet (section 7.1 paragraph 8).
    pub(crate) ack_without_keys: bool,
    /// Repeat the `ACK`, backing off, while the peer's flight is incomplete and this side has nothing to retransmit (a
    /// client after the ServerHello). Without it a server held by the three-times limit of section 5.1 and a lost
    /// datagram leave both sides waiting: the server may not send, and the client has no reason to.
    pub(crate) repeat_ack: bool,
    repeat_due: Option<u64>,
    repeats: u32,
    /// The highest epoch of a protected record that authenticated.
    pub(crate) rx_seen: u64,
    retire_tx: Option<u64>,
    last_nokey_ack: Option<u64>,
    amp_limited: bool,
    /// When a protected record was last received, or a message or application data last sent.
    last_activity: u64,
    /// The highest `(epoch, sequence)` of the protected records accepted so far.
    newest: Option<(u64, u64)>,
    /// The datagram being read carried a record newer than every one before it.
    dg_newest: bool,
    rx_bytes: u64,
    tx_bytes: u64,
    dg_disruption: bool,
    dg_new_flight: bool,
    dg_no_keys: usize,
    /// Whether a plaintext hello is a message this side waits for (a client before the ServerHello): any other is
    /// an unauthenticated forgery or a stale repeat and is dropped, never a reason to end the association.
    pub(crate) hellos_expected: bool,
}

fn overhead(epoch: u64) -> usize {
    if epoch == 0 {
        PLAINTEXT_HEADER_LEN
    } else {
        PROTECTED_OVERHEAD
    }
}

impl Link {
    pub(crate) fn new(cfg: LinkConfig) -> Result<Self> {
        if cfg.pmtu < MIN_PMTU || cfg.min_pmtu < MIN_PMTU {
            return Err(Error::Invalid("path MTU below the DTLS 1.3 minimum"));
        }
        let t = cfg.timer;
        if t.initial_ms == 0 || t.max_ms < t.initial_ms || t.max_retransmits == 0 {
            return Err(Error::Invalid("retransmission timer settings"));
        }
        Ok(Self {
            tx: Dtls13Sender::new(),
            rx: Dtls13Receiver::new(),
            reasm: Reassembler::new(cfg.reassembly)?,
            pmtu: cfg.pmtu,
            base_interval: t.initial_ms,
            cfg,
            next_send_seq: 0,
            flights: Vec::new(),
            completed: VecDeque::new(),
            active_tx: 0,
            ack_list: Vec::new(),
            ack_flag: false,
            ack_due: None,
            handshake_over: false,
            prefix: (0, 0),
            closed_at: None,
            out: VecDeque::new(),
            ack_without_keys: false,
            repeat_ack: false,
            repeat_due: None,
            repeats: 0,
            rx_seen: 0,
            retire_tx: None,
            last_nokey_ack: None,
            amp_limited: false,
            last_activity: 0,
            newest: None,
            dg_newest: false,
            rx_bytes: 0,
            tx_bytes: 0,
            dg_disruption: false,
            dg_new_flight: false,
            dg_no_keys: 0,
            hellos_expected: false,
        })
    }

    pub(crate) const fn pmtu(&self) -> usize {
        self.pmtu
    }

    /// Sets the datagram size (the caller's transport reported a smaller path MTU, section 4.4).
    pub(crate) fn set_pmtu(&mut self, pmtu: usize) -> Result<()> {
        if pmtu < MIN_PMTU {
            return Err(Error::Invalid("path MTU below the DTLS 1.3 minimum"));
        }
        self.pmtu = pmtu;
        self.cfg.min_pmtu = self.cfg.min_pmtu.min(pmtu);
        Ok(())
    }

    pub(crate) fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        self.out.pop_front()
    }

    /// Makes the next message this side sends carry `seq` (a server that answered a `ClientHello` statelessly
    /// continues after the `HelloRetryRequest`).
    pub(crate) fn set_next_message_seq(&mut self, seq: u16) {
        self.next_send_seq = seq;
    }

    /// The `message_seq` the next message this side sends will carry.
    pub(crate) const fn next_message_seq(&self) -> u16 {
        self.next_send_seq
    }

    pub(crate) fn take_completed(&mut self) -> Option<(Kind, u16)> {
        self.completed.pop_front()
    }

    pub(crate) fn has_flight(&self, kind: Kind) -> bool {
        self.flights.iter().any(|f| f.kind == kind)
    }

    /// Advances the next expected `message_seq` of the peer to `seq` without delivering anything (a server that read
    /// the ClientHello without a reassembler of its own).
    pub(crate) fn skip_receive_to(&mut self, seq: u16) -> Result<()> {
        while self.reasm.next_receive_seq() != seq {
            let at = self.reasm.next_receive_seq();
            let f = Fragment {
                msg_type: CLIENT_HELLO,
                length: 0,
                message_seq: at,
                fragment_offset: 0,
                body: &[],
            };
            self.reasm.accept(&f)?;
            self.reasm
                .pop()
                .ok_or(Error::Invalid("reassembler state"))?;
        }
        Ok(())
    }

    /// Sends one message as plaintext fragments with `message_seq` `seq` and keeps nothing: no flight, no timer (the
    /// stateless `HelloRetryRequest` of section 5.1).
    pub(crate) fn send_oneshot(&mut self, typ: u8, seq: u16, body: &[u8]) -> Result<()> {
        let len = u32::try_from(body.len()).map_err(|_| Error::TooLong("handshake message"))?;
        let mut at = 0usize;
        let mut first = true;
        while first || at < body.len() {
            first = false;
            let room = self.pmtu.saturating_sub(PLAINTEXT_HEADER_LEN + HEADER_LEN);
            let take = (body.len() - at).min(room.max(1));
            let frag = Fragment {
                msg_type: typ,
                length: len,
                message_seq: seq,
                fragment_offset: u32::try_from(at).map_err(|_| Error::TooLong("offset"))?,
                body: &body[at..at + take],
            }
            .encode()?;
            let mut dg = Datagram::new();
            self.tx
                .write_plaintext(ContentType13::Handshake, &frag, false, &mut dg)?;
            self.out.push_back(dg.into_vec());
            at += take;
        }
        Ok(())
    }

    /// Cancels the main flight: the peer's response is the implicit acknowledgement (section 7.2).
    pub(crate) fn implicit_ack_main(&mut self, now: u64) {
        if let Some(i) = self.flights.iter().position(|f| f.kind == Kind::Main) {
            let f = self.flights.remove(i);
            self.sample_rtt(&f, now);
            let seq = f.msgs.first().map_or(0, |m| m.seq);
            self.completed.push_back((Kind::Main, seq));
        }
    }

    /// Ends the flight of kind [`Kind::Auth`] whose first message has `message_seq` `seq`: the peer's response is its
    /// implicit acknowledgement (RFC 9147 section 7.1 paragraph 4, the server's post-handshake CertificateRequest).
    pub(crate) fn implicit_ack_seq(&mut self, seq: u16, now: u64) {
        if let Some(i) = self
            .flights
            .iter()
            .position(|f| f.kind == Kind::Auth && f.msgs.first().is_some_and(|m| m.seq == seq))
        {
            let f = self.flights.remove(i);
            self.sample_rtt(&f, now);
            self.completed.push_back((Kind::Auth, seq));
        }
    }

    fn sample_rtt(&mut self, f: &Flight, now: u64) {
        if !f.retransmitted && f.retransmits == 0 {
            let rtt = now.saturating_sub(f.started);
            let t = rtt
                .saturating_mul(3)
                .div_ceil(2)
                .max(MIN_TIMER_MS)
                .min(self.cfg.timer.max_ms);
            self.base_interval = t;
        }
    }

    /// The association is in use at `now`. After an idle time of ten times the current retransmit timer, with nothing
    /// outstanding, the timer returns to its initial value (RFC 9147 section 5.8.2 paragraph 5).
    pub(crate) fn touch(&mut self, now: u64) {
        if self.flights.is_empty()
            && now.saturating_sub(self.last_activity) >= self.base_interval.saturating_mul(10)
        {
            self.base_interval = self.cfg.timer.initial_ms;
        }
        self.last_activity = self.last_activity.max(now);
    }

    /// Whether the last datagram read carried a protected record that authenticated, passed the replay window and is
    /// newer by epoch and sequence number than every record before it (RFC 9146 section 6).
    pub(crate) const fn newest_in_datagram(&self) -> bool {
        self.dg_newest
    }

    /// Forgets [`Link::newest_in_datagram`] before a datagram that may not be read at all.
    pub(crate) fn clear_newest(&mut self) {
        self.dg_newest = false;
    }

    /// Sends the main flight again at once, because application data from the peer overtook its Finished (RFC 9147
    /// section 5.8.1 paragraph 10): once for each flight. True when it was sent.
    ///
    /// # Errors
    ///
    /// The errors of the record layer.
    pub(crate) fn shortcut_main(&mut self, now: u64) -> Result<bool> {
        let Some(i) = self.flights.iter().position(|f| f.kind == Kind::Main) else {
            return Ok(false);
        };
        let f = &mut self.flights[i];
        if core::mem::replace(&mut f.shortcut, true) {
            return Ok(false);
        }
        // Its round trip can no longer be measured (section 5.8.2 paragraph 5).
        f.retransmitted = true;
        self.emit_from(i, now, true)?;
        Ok(true)
    }

    /// Queues the messages as a new flight of `kind` and sends it. A new main flight replaces the previous one (its
    /// response arrived) and clears the pending acknowledgements, which covered the flight it answers.
    ///
    /// # Errors
    ///
    /// `Error::TooLong` when `message_seq` would wrap (erratum 8048: a new association is needed); the errors of the
    /// record layer.
    pub(crate) fn start_flight(
        &mut self,
        kind: Kind,
        messages: Vec<(u8, Vec<u8>, u64)>,
        now: u64,
    ) -> Result<u16> {
        if kind == Kind::Main {
            self.flights.retain(|f| f.kind != Kind::Main);
            self.ack_list.clear();
            self.ack_flag = false;
            self.ack_due = None;
        }
        self.touch(now);
        let first = self.next_send_seq;
        let mut msgs = Vec::new();
        for (typ, body, epoch) in messages {
            if self.next_send_seq == u16::MAX {
                return Err(Error::TooLong(
                    "message_seq would wrap: end the association",
                ));
            }
            msgs.push(OutMsg {
                seq: self.next_send_seq,
                typ,
                body,
                epoch,
                acked: Vec::new(),
            });
            self.next_send_seq += 1;
        }
        self.flights.push(Flight {
            kind,
            msgs,
            sent: VecDeque::new(),
            interval: self.base_interval,
            deadline: None,
            retransmits: 0,
            started: now,
            retransmitted: false,
            cursor: (0, 0),
            last_ack_emit: None,
            last_dup_emit: None,
            any_acked: false,
            shortcut: false,
        });
        let i = self.flights.len() - 1;
        self.emit(i, now)?;
        Ok(first)
    }

    /// Sends the unacknowledged fragments of flight `i` (at most ten records) and arms its timer.
    fn emit(&mut self, i: usize, now: u64) -> Result<()> {
        self.emit_from(i, now, false)
    }

    /// `from_start`: begin at the first unacknowledged fragment instead of where the last transmission stopped.
    fn emit_from(&mut self, i: usize, now: u64, from_start: bool) -> Result<()> {
        let mut pending: Vec<(usize, usize, usize)> = Vec::new();
        for (mi, m) in self.flights[i].msgs.iter().enumerate() {
            for (s, e) in m.gaps() {
                pending.push((mi, s, e));
            }
        }
        if pending.is_empty() {
            self.flights[i].deadline = None;
            return Ok(());
        }
        let start = if from_start {
            0
        } else {
            rotate_to(&mut pending, self.flights[i].cursor)
        };
        let n = pending.len();
        let mut records = 0usize;
        let mut dg = Datagram::new();
        let mut visited = 0usize;
        let mut next_cursor = (0, 0);
        let mut blocked = false;
        'outer: while visited < n {
            let idx = (start + visited) % n;
            let (mi, s, e) = pending[idx];
            let (typ, seq, epoch) = {
                let m = &self.flights[i].msgs[mi];
                (m.typ, m.seq, m.epoch)
            };
            let mut at = s;
            while at < e {
                if records >= MAX_RECORDS_PER_TRANSMISSION {
                    next_cursor = (mi, at);
                    break 'outer;
                }
                let mut room = self.datagram_cap().saturating_sub(dg.len());
                if room < overhead(epoch) + HEADER_LEN + 1 {
                    if !dg.is_empty() && !self.try_out(core::mem::take(&mut dg).into_vec()) {
                        blocked = true;
                        break 'outer;
                    }
                    room = self.datagram_cap();
                    if room < overhead(epoch) + HEADER_LEN + 1 {
                        blocked = true;
                        break 'outer;
                    }
                }
                let take = (e - at).min(room - overhead(epoch) - HEADER_LEN);
                let len = u32::try_from(self.flights[i].msgs[mi].body.len())
                    .map_err(|_| Error::TooLong("handshake message"))?;
                let frag = Fragment {
                    msg_type: typ,
                    length: len,
                    message_seq: seq,
                    fragment_offset: u32::try_from(at).map_err(|_| Error::TooLong("offset"))?,
                    body: &self.flights[i].msgs[mi].body[at..at + take],
                }
                .encode()?;
                let number = self.tx.next_sequence(epoch);
                if epoch == 0 {
                    self.tx
                        .write_plaintext(ContentType13::Handshake, &frag, false, &mut dg)?;
                } else {
                    self.tx.write(
                        epoch,
                        ContentType13::Handshake,
                        &frag,
                        SealOptions::default(),
                        &mut dg,
                    )?;
                }
                if let Some(number) = number {
                    let f = &mut self.flights[i];
                    f.sent.push_back(Sent {
                        epoch,
                        seq: number,
                        msg: mi,
                        from: at,
                        to: at + take,
                    });
                    if f.sent.len() > SENT_CAP {
                        f.sent.pop_front();
                    }
                }
                records += 1;
                at += take;
            }
            visited += 1;
        }
        if !blocked && !dg.is_empty() && !self.try_out(dg.into_vec()) {
            blocked = true;
        }
        let f = &mut self.flights[i];
        f.cursor = if blocked || visited >= n {
            (0, 0)
        } else {
            next_cursor
        };
        f.deadline = Some(now + f.interval);
        Ok(())
    }

    /// The largest datagram that may be queued now: the path size, or what the amplification limit still allows.
    fn datagram_cap(&self) -> usize {
        if self.amp_limited {
            let left = (3 * self.rx_bytes).saturating_sub(self.tx_bytes);
            self.pmtu.min(usize::try_from(left).unwrap_or(usize::MAX))
        } else {
            self.pmtu
        }
    }

    /// Queues a flight datagram unless the amplification limit forbids it (RFC 9147 section 5.1 paragraph 14: before
    /// the client's address is validated, send at most three times what it sent).
    fn try_out(&mut self, d: Vec<u8>) -> bool {
        let len = d.len() as u64;
        if self.amp_limited && self.tx_bytes + len > 3 * self.rx_bytes {
            return false;
        }
        self.tx_bytes += len;
        self.out.push_back(d);
        true
    }

    /// Turns the three-times limit of section 5.1 on or off (a server before the client's address is validated).
    pub(crate) fn set_amplification_limit(&mut self, on: bool, received_so_far: u64) {
        if on {
            self.rx_bytes += received_so_far;
        }
        self.amp_limited = on;
    }

    /// Mid-handshake with the peer's keys in use and nothing of ours outstanding.
    fn awaiting_rest(&self) -> bool {
        !self.handshake_over && self.active_tx >= 2 && self.flights.is_empty()
    }

    /// When the layer next needs [`Link::handle_timeout`].
    pub(crate) fn next_deadline(&self) -> Option<u64> {
        self.flights
            .iter()
            .filter_map(|f| f.deadline)
            .chain(self.ack_due)
            .chain(self.repeat_due.filter(|_| self.awaiting_rest()))
            .min()
    }

    /// Runs what is due at `now`: retransmission of every flight whose timer expired (with the exponential back-off
    /// of section 5.8.2 and the smaller record size of section 4.4 paragraph 12), and a pending `ACK`.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when a flight used up its retransmission budget: the peer is not answering.
    pub(crate) fn handle_timeout(&mut self, now: u64) -> Result<()> {
        for i in 0..self.flights.len() {
            let Some(d) = self.flights[i].deadline else {
                continue;
            };
            if now < d {
                continue;
            }
            let f = &mut self.flights[i];
            f.retransmits += 1;
            f.retransmitted = true;
            if f.retransmits > self.cfg.timer.max_retransmits {
                return Err(Error::Invalid("handshake retransmission budget spent"));
            }
            f.interval = f.interval.saturating_mul(2).min(self.cfg.timer.max_ms);
            let r = f.retransmits;
            if r > BACKOFF_AFTER && (r - 1) % BACKOFF_AFTER == 0 {
                self.pmtu = (self.pmtu / 2).max(self.cfg.min_pmtu);
            }
            self.emit(i, now)?;
        }
        if self.ack_due.is_some_and(|d| now >= d) {
            self.ack_due = None;
            self.ack_flag = true;
        }
        if self.repeat_due.is_some_and(|d| now >= d) {
            self.repeat_due = None;
            self.ack_flag |= self.awaiting_rest();
        }
        self.finish_receive(now)
    }

    /// Retransmits the main flight because the peer repeated its own (section 5.8.1 paragraph 7, case 3), unless an
    /// `ACK` showed part of it arrived or it was just sent: at most once per `dup_min_interval_ms`.
    pub(crate) fn retransmit_main(&mut self, now: u64) -> Result<()> {
        let Some(i) = self.flights.iter().position(|f| f.kind == Kind::Main) else {
            return Ok(());
        };
        let min = self.cfg.timer.dup_min_interval_ms;
        let f = &self.flights[i];
        if f.any_acked
            || f.last_dup_emit.is_some_and(|t| now < t.saturating_add(min))
            || now < f.started.saturating_add(min)
        {
            return Ok(());
        }
        self.flights[i].last_dup_emit = Some(now);
        self.emit(i, now)
    }

    /// Asks for an `ACK` of the records received so far, sent by [`Link::finish_receive`].
    pub(crate) fn request_ack(&mut self) {
        self.ack_flag = true;
    }

    /// Sends the `ACK` that was asked for, if any.
    pub(crate) fn finish_receive(&mut self, now: u64) -> Result<()> {
        if !core::mem::take(&mut self.ack_flag) {
            return Ok(());
        }
        self.ack_due = None;
        if self.repeat_ack
            && self.repeat_due.is_none()
            && self.awaiting_rest()
            && self.repeats < self.cfg.timer.max_retransmits
        {
            let wait = self
                .base_interval
                .saturating_mul(1 << self.repeats.min(16))
                .min(self.cfg.timer.max_ms);
            self.repeat_due = Some(now + wait);
            self.repeats += 1;
        }
        self.send_ack()
    }

    fn send_ack(&mut self) -> Result<()> {
        let epoch = self.active_tx;
        let room = self.pmtu.saturating_sub(overhead(epoch) + 2);
        let fit = (room / 16).min(ACK_CAP);
        let take = self.ack_list.len().min(fit);
        let start = self.ack_list.len() - take;
        let mut w = Writer::new();
        w.vec16(|w| {
            for &(e, s) in &self.ack_list[start..] {
                w.bytes(&e.to_be_bytes());
                w.bytes(&s.to_be_bytes());
            }
            Ok(())
        })?;
        let mut dg = Datagram::new();
        if epoch == 0 {
            self.tx
                .write_plaintext(ContentType13::Ack, w.as_slice(), false, &mut dg)?;
        } else {
            self.tx.write(
                epoch,
                ContentType13::Ack,
                w.as_slice(),
                SealOptions::default(),
                &mut dg,
            )?;
        }
        self.out.push_back(dg.into_vec());
        if self.handshake_over {
            self.ack_list.clear();
        }
        Ok(())
    }

    /// Sends an alert record in the active epoch (alerts are never retransmitted, section 5.10).
    pub(crate) fn send_alert(&mut self, desc: Alert, fatal: bool) {
        let data = [if fatal { 2 } else { 1 }, desc.to_u8()];
        let mut dg = Datagram::new();
        let epoch = self.active_tx;
        let r = if epoch == 0 {
            self.tx
                .write_plaintext(ContentType13::Alert, &data, false, &mut dg)
        } else {
            self.tx.write(
                epoch,
                ContentType13::Alert,
                &data,
                SealOptions::default(),
                &mut dg,
            )
        };
        if r.is_ok() {
            self.out.push_back(dg.into_vec());
        }
    }

    /// Seals application data in the active epoch as one record in one datagram.
    pub(crate) fn send_app(&mut self, data: &[u8]) -> Result<()> {
        self.send_app_in(self.active_tx, data)
    }

    /// Seals `data` as a `return_routability_check` record in the active epoch and returns the datagram without queueing
    /// it (the engine decides which path it goes to).
    pub(crate) fn seal_rrc(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let mut dg = Datagram::new();
        self.tx.write(
            self.active_tx,
            ContentType13::ReturnRoutabilityCheck,
            data,
            SealOptions::default(),
            &mut dg,
        )?;
        Ok(dg.into_vec())
    }

    /// Queues a datagram for the current path.
    pub(crate) fn push_out(&mut self, d: Vec<u8>) {
        self.out.push_back(d);
    }

    /// Seals application data in `epoch` (1 for early data) as one record in one datagram.
    pub(crate) fn send_app_in(&mut self, epoch: u64, data: &[u8]) -> Result<()> {
        if data.len() + PROTECTED_OVERHEAD > self.pmtu {
            return Err(Error::TooLong("application data does not fit one datagram"));
        }
        let mut dg = Datagram::new();
        self.tx.write(
            epoch,
            ContentType13::ApplicationData,
            data,
            SealOptions::default(),
            &mut dg,
        )?;
        self.out.push_back(dg.into_vec());
        Ok(())
    }

    /// Records a valid closure alert: records after it by epoch and sequence number are ignored.
    pub(crate) fn note_closure(&mut self, epoch: u64, seq: u64) {
        self.closed_at = Some((epoch, seq));
    }

    /// Starts reading a datagram of `len` octets. Its records are read one at a time with [`Link::receive_record`], so
    /// that keys a record installs (the ServerHello) serve the records after it in the same datagram; the datagram is
    /// closed with [`Link::end_datagram`].
    pub(crate) fn begin_datagram(&mut self, len: usize) {
        self.rx_bytes += len as u64;
        self.dg_newest = false;
        self.dg_disruption = false;
        self.dg_new_flight = false;
        self.dg_no_keys = 0;
    }

    /// Reads the first record of `rest`. Returns what it carried and how many octets it took (all of `rest` when it
    /// cannot be framed).
    ///
    /// # Errors
    ///
    /// An `Error::Alert` for a fault in an authenticated record (a handshake record that does not parse, fragments
    /// that contradict each other, an `ACK` naming an epoch above its own, a hello in a protected record, the
    /// forgery limit). Invalid records are dropped without an error (section 4.5.2).
    pub(crate) fn receive_record(&mut self, now: u64, rest: &[u8]) -> Result<(Received, usize)> {
        let mut got = Received::default();
        let used = match crate::dtls13::parse_record(rest, 0) {
            Ok((_, used)) => used,
            Err(_) => rest.len(),
        };
        let out = self.rx.open_datagram(&rest[..used]);
        for d in &out.discarded {
            if *d == Discard13::NoCipherState {
                self.dg_no_keys += 1;
            }
        }
        if out.close_required {
            return Err(Error::Alert(Alert::BadRecordMac));
        }
        for rec in out.records {
            if self
                .closed_at
                .is_some_and(|c| (rec.epoch, rec.sequence) > c)
            {
                continue;
            }
            if rec.protected {
                self.rx_seen = self.rx_seen.max(rec.epoch);
                self.touch(now);
                let number = (rec.epoch, rec.sequence);
                if self.newest.is_none_or(|n| number > n) {
                    self.newest = Some(number);
                    self.dg_newest = true;
                }
            }
            match rec.content_type {
                ContentType13::Handshake => {
                    self.dg_new_flight = true;
                    let mut disruption = false;
                    self.on_handshake(&rec, &mut got, &mut disruption)?;
                    self.dg_disruption |= disruption;
                }
                ContentType13::Ack => self.on_ack(now, &rec)?,
                ContentType13::ReturnRoutabilityCheck => {
                    if rec.protected {
                        got.items.push(Rx::Rrc { data: rec.data });
                    }
                }
                ContentType13::ApplicationData => {
                    if rec.protected {
                        got.items.push(Rx::Data {
                            data: rec.data,
                            epoch: rec.epoch,
                        });
                    }
                }
                ContentType13::Alert => {
                    if self.closed_at.is_none() {
                        got.items.push(Rx::Alert {
                            data: rec.data.clone(),
                            protected: rec.protected,
                            epoch: rec.epoch,
                            seq: rec.sequence,
                        });
                    }
                }
            }
        }
        Ok((got, used))
    }

    /// Ends a datagram: decides whether an `ACK` is due now (a disruption, or records that could not be read for lack
    /// of keys) or after a quarter of the retransmit timer (section 7.1 paragraph 2).
    pub(crate) fn end_datagram(&mut self, now: u64) {
        if self.dg_new_flight {
            self.repeats = 0;
            self.repeat_due = None;
        }
        if self.dg_disruption {
            self.ack_flag = true;
        } else if self.dg_new_flight && !self.handshake_over && self.ack_due.is_none() {
            self.ack_due = Some(now + self.base_interval / 4);
        }
        if self.dg_no_keys > 0
            && self.ack_without_keys
            && self
                .last_nokey_ack
                .is_none_or(|t| now >= t.saturating_add(self.cfg.timer.dup_min_interval_ms))
        {
            self.last_nokey_ack = Some(now);
            self.ack_flag = true;
        }
    }

    fn on_handshake(
        &mut self,
        rec: &crate::dtls13::Dtls13Received,
        got: &mut Received,
        disruption: &mut bool,
    ) -> Result<()> {
        let protected = rec.protected;
        let frags = match Fragment::parse_all(&rec.data) {
            Ok(f) => f,
            Err(_) if !protected => return Ok(()),
            Err(_) => return Err(Error::Alert(Alert::DecodeError)),
        };
        let mut ackable = !frags.is_empty();
        for f in &frags {
            let hello = matches!(f.msg_type, CLIENT_HELLO | SERVER_HELLO);
            if hello == protected || (hello && !self.hellos_expected) {
                // A hello is never protected and nothing else is plaintext.
                if protected {
                    return Err(Error::Alert(Alert::UnexpectedMessage));
                }
                ackable = false;
                if hello
                    && !protected
                    && usize::from(f.message_seq.wrapping_sub(self.reasm.next_receive_seq()))
                        >= 0x8000
                {
                    // A repeat of a hello already read: the peer is retransmitting (section 5.8.1 paragraph 7).
                    got.duplicate = true;
                }
                continue;
            }
            let before = self.reasm.next_receive_seq();
            match self.reasm.accept(f) {
                Ok(Accepted::Buffered) => {
                    if f.message_seq == before {
                        if self.prefix.0 != before {
                            self.prefix = (before, 0);
                        }
                        if f.fragment_offset as usize > self.prefix.1 {
                            *disruption = true;
                        } else {
                            self.prefix.1 =
                                self.prefix.1.max(f.fragment_offset as usize + f.body.len());
                        }
                    } else {
                        // Not the next expected message: a sign of disruption (section 7.1 paragraph 2).
                        *disruption = true;
                    }
                }
                Ok(Accepted::Stale) => got.duplicate = true,
                Ok(Accepted::Dropped) => ackable = false,
                Err(_) if !protected => ackable = false,
                Err(Error::TooLong(_)) => return Err(Error::Alert(Alert::DecodeError)),
                Err(_) => return Err(Error::Alert(Alert::IllegalParameter)),
            }
        }
        while let Some(m) = self.reasm.pop() {
            self.prefix = (m.message_seq.wrapping_add(1), 0);
            got.items.push(Rx::Handshake {
                msg: m,
                epoch: rec.epoch,
            });
        }
        if ackable {
            let key = (rec.epoch, rec.sequence);
            if let Err(at) = self.ack_list.binary_search(&key) {
                self.ack_list.insert(at, key);
                if self.ack_list.len() > ACK_CAP {
                    self.ack_list.remove(0);
                }
            }
        }
        Ok(())
    }

    fn on_ack(&mut self, now: u64, rec: &crate::dtls13::Dtls13Received) -> Result<()> {
        let mut r = Reader::new(&rec.data);
        let list = match r.vec16() {
            Ok(mut l) => {
                let all = l.rest();
                (r.finish().is_ok() && all.len() % 16 == 0).then_some(all)
            }
            Err(_) => None,
        };
        let Some(list) = list else {
            return if rec.protected {
                Err(Error::Alert(Alert::DecodeError))
            } else {
                Ok(())
            };
        };
        let numbers: Vec<(u64, u64)> = list
            .chunks_exact(16)
            .map(|c| {
                let mut e = [0u8; 8];
                e.copy_from_slice(&c[..8]);
                let mut s = [0u8; 8];
                s.copy_from_slice(&c[8..]);
                (u64::from_be_bytes(e), u64::from_be_bytes(s))
            })
            .collect();
        // Erratum 8108: an ACK may not name an epoch above its own. A protected ACK that does is fatal; a plaintext
        // one is unauthenticated and is ignored whole instead of letting a forged record end the association.
        // After the handshake an ACK goes out in its sender's highest epoch (section 7 paragraph 7), and the two
        // directions update their keys independently: a peer that never sent a KeyUpdate acknowledges, from epoch 3,
        // records this side sent in epoch 4 and later. There the bound is the highest epoch this side has sent in.
        let bound = if rec.epoch < 3 {
            rec.epoch
        } else {
            rec.epoch.max(self.active_tx)
        };
        if numbers.iter().any(|&(e, _)| e > bound) {
            return if rec.protected {
                Err(Error::Alert(Alert::IllegalParameter))
            } else {
                Ok(())
            };
        }
        // Flights an ACK touched, and whether it told them something new.
        let mut partial: Vec<(usize, bool)> = Vec::new();
        for &(e, s) in &numbers {
            for (fi, f) in self.flights.iter_mut().enumerate() {
                let hits: Vec<(usize, usize, usize)> = f
                    .sent
                    .iter()
                    .filter(|x| x.epoch == e && x.seq == s)
                    .map(|x| (x.msg, x.from, x.to))
                    .collect();
                for (mi, from, to) in hits {
                    let m = &mut f.msgs[mi];
                    let merged = merge(&m.acked, from, to);
                    let new = merged != m.acked;
                    m.acked = merged;
                    f.any_acked = true;
                    match partial.iter_mut().find(|p| p.0 == fi) {
                        Some(p) => p.1 |= new,
                        None => partial.push((fi, new)),
                    }
                }
            }
        }
        // Flights that are now fully acknowledged finish; the others resend what is missing.
        let mut finished: Vec<usize> = Vec::new();
        for (fi, f) in self.flights.iter().enumerate() {
            if f.msgs.iter().all(OutMsg::complete) {
                finished.push(fi);
            }
        }
        for fi in finished.into_iter().rev() {
            let f = self.flights.remove(fi);
            self.sample_rtt(&f, now);
            let seq = f.msgs.first().map_or(0, |m| m.seq);
            self.completed.push_back((f.kind, seq));
            partial.retain(|p| p.0 != fi);
            for p in &mut partial {
                if p.0 > fi {
                    p.0 -= 1;
                }
            }
        }
        // An ACK that named something new for a flight is progress: send what is still missing at once. One that
        // names nothing new (an empty ACK, a repeat) is a sign of a live peer that lacks something; it is answered
        // at most once per `dup_min_interval_ms`, so that a stream of ACKs cannot be used to make the sender flood.
        let min = self.cfg.timer.dup_min_interval_ms;
        let targets: Vec<(usize, bool)> = if numbers.is_empty() {
            (0..self.flights.len()).map(|i| (i, false)).collect()
        } else {
            partial
        };
        for (fi, progress) in targets {
            if !progress
                && self.flights[fi]
                    .last_ack_emit
                    .is_some_and(|t| now < t.saturating_add(min))
            {
                continue;
            }
            self.flights[fi].last_ack_emit = Some(now);
            self.emit_from(fi, now, true)?;
        }
        Ok(())
    }

    /// Retires the sending states below `epoch` now, or as soon as no flight is outstanding (a retransmission needs
    /// the epoch of the original).
    pub(crate) fn retire_tx_before_when_idle(&mut self, epoch: u64) {
        self.retire_tx = Some(epoch);
        self.maybe_retire();
    }

    pub(crate) fn maybe_retire(&mut self) {
        if let Some(e) = self.retire_tx {
            if self.flights.is_empty() {
                self.tx.retire_epochs_before(e);
                self.retire_tx = None;
            }
        }
    }

    pub(crate) fn install_tx(
        &mut self,
        epoch: u64,
        suite: Tls13Suite,
        secret: &[u8],
    ) -> Result<()> {
        self.tx.install_epoch(epoch, suite, secret)
    }

    pub(crate) fn install_rx(
        &mut self,
        epoch: u64,
        suite: Tls13Suite,
        secret: &[u8],
    ) -> Result<()> {
        self.rx.install_epoch(epoch, suite, secret)
    }

    /// Drops every outstanding flight (the association is over).
    pub(crate) fn clear(&mut self) {
        self.flights.clear();
        self.ack_due = None;
        self.repeat_due = None;
        self.ack_flag = false;
    }

    pub(crate) fn pending_acks(&self) -> usize {
        self.ack_list.len()
    }
}

/// The index in `pending` (sorted `(message, from, to)` gaps) at which a transmission that continues at `cursor`
/// starts; a gap the cursor falls inside is split, the part before it going to the end of the round.
fn rotate_to(pending: &mut Vec<(usize, usize, usize)>, cursor: (usize, usize)) -> usize {
    let (cm, co) = cursor;
    let Some(k) = pending.iter().position(|&(m, _, e)| (m, e) > (cm, co)) else {
        return 0;
    };
    let (m, s, e) = pending[k];
    if m == cm && s < co {
        pending[k] = (m, co, e);
        pending.insert(k, (m, s, co));
        return k + 1;
    }
    k
}

fn merge(ranges: &[(usize, usize)], a: usize, b: usize) -> Vec<(usize, usize)> {
    let (mut s, mut e) = (a, b);
    let mut out = Vec::with_capacity(ranges.len() + 1);
    let mut placed = false;
    for &(rs, re) in ranges {
        if re < s {
            out.push((rs, re));
        } else if rs > e {
            if !placed {
                out.push((s, e));
                placed = true;
            }
            out.push((rs, re));
        } else {
            s = s.min(rs);
            e = e.max(re);
        }
    }
    if !placed {
        out.push((s, e));
    }
    out
}
