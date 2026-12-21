# Changelog

## 0.2.0 (2026-12-19)

### Added

- Examples `dhcp_extract`, `tcp_follow` and `convert` under `crates/pcapkit/examples/`, run by `tests/examples.rs`
  over generated captures; `cargo build --examples` is added to the gates and to CI.
- `tests/scaling.rs`: checks that flow iteration, `decode::layers`, `OverlapTracker` (many datagrams, many fragments
  per datagram) and conversion stay linear, from the state and output sizes for N and 8N seeded packets, and, as
  ignored tests (`cargo test --release --test scaling -- --ignored`), from wall time.
- Conversion carries the frame check sequence length both ways: a pcap header's FCS len becomes `if_fcslen` (in bits),
  and a pcapng `if_fcslen` or the FCS bits of `epb_flags` becomes the pcap header's FCS len and P bit when one length
  holds for every packet. `Losses::fcs_length` is now set only when it cannot be carried: lengths that differ between
  packets or interfaces, an odd number of octets, more than 15 words, or an unreadable `if_fcslen`.
  `pcap::Header::with_fcs_len_words`.
- `Hash` for `flow::Format`, `flow::Direction`, `net::IpVersion`, `net::Layer`, `net::csum::Verdict` and `pcapng::Endian`;
  `Default` and `Hash` for `net::tcp::Control`; `PartialEq` and `Eq` for `pcapng::PacketRecord`.

- `pcapng::OptionAnomalies` and `option_anomalies()` on `SectionHeader`, `InterfaceDescription`, `EnhancedPacket` and
  `ObsoletePacket`: options of a length their table does not allow, options given twice that may appear once, and a
  repeated `opt_endofopt`, each counted with the first offending code (draft-ietf-opsawg-pcapng-06, 3.5 and the option
  tables of 4.1, 4.2, 4.3 and Appendix A). A lenient reader never fails on them.

### Changed

- `net::overlap::Scope::vlans` is now `[ScopeTag; MAX_VLAN_DEPTH]`, the whole ordered tag stack (tag protocol
  identifier and VLAN id of each tag), not VLAN ids alone. A service tag and a customer tag with the same id, or the
  same tags in another order or depth, are different scopes, so identical fragments on them are no longer flagged
  `DUPLICATE_FRAGMENT` or `OVERLAPPING_FRAGMENT` against each other. New `net::overlap::ScopeTag`.
- `Anomalies::time_backwards` of the flow view is judged per interface (of a pcapng section): a packet is backwards
  only against the previous packet on its own interface, so interleaved interfaces with unsynchronised clocks are not
  flagged.
- The flow view reports `BAD_LENGTH` rather than `TRUNCATED` for an IPv4 Total Length or IPv6 Payload Length beyond
  the data of a frame whose captured length equals its original length, as `decode::layers` does.
- A strict `pcapng::Reader` or `Feeder` (the default) now stops with `ErrorKind::BadOption` at the first such anomaly
  in a section header, interface description or packet block, in file order; a repeated `opt_endofopt` is
  `BadOption { code: 0, length: 0 }`. Before, only `if_tsresol` and `if_tsoffset` were checked and files with, for
  example, a two-octet `if_fcslen` were read. `Reader::lenient` and `Feeder::strictness(false)` read them as before.
- `pcapkit convert` reports interfaces without packets that were not carried over on standard output, as
  `not carried over: N interfaces without packets`, like every other loss; it was a warning on standard error.

- `pcapng::Writer` refuses an `epb_hash` or `epb_verdict` option shorter than its algorithm or verdict type needs
  (draft-ietf-opsawg-pcapng-06, 4.3, 3.5) and an `epb_flags` word with the reserved bits 12 to 15 set (4.3.1).
- A zero UDP checksum is judged from the header alone. Over IPv4 it means none was generated and is no longer reported
  as `CHECKSUM_UNVERIFIABLE` for a fragmented, cut or over-long datagram; over IPv6 it is always `BAD_CHECKSUM`
  (RFC 8200 8.1), including when a routing header or Home Address option made the checksum unverifiable before.
- `TRUNCATED` is no longer set on a first fragment because its UDP Length exceeds the fragment; it means the capture
  was cut.
- `decode::layers` reports `BAD_LENGTH` rather than `TRUNCATED` when an IPv4 Total Length or IPv6 Payload Length
  exceeds the data of a frame that was captured whole. The flow view makes the same distinction.

- `pcapkit info` and `pcapkit list` name the file in a read failure, and `info` prints an `incomplete:` line on
  standard output when the file stopped reading before its end, so a saved report no longer looks whole.

### Documented

- `ROADMAP.md`: the TCP concatenation helper of `docs/capturing.md` is 34 lines of code, not the 20 the `hv.extract.tcp`
  row said; the rows `link.vlan`, `link.unsupported`, `flow.iter`, `hv.extract.udp` and `hv.extract.tcp` now cite the audit
  tests in `crates/pcapkit/tests/flow_audit.rs`, and say that 9100 is not a tag (the IANA "Ethertypes" registry has no
  record for it) and that a later fragment has no ports and never matches a port filter.

### Fixed

- `pcapkit` reserves the size of the input file before reading it, so a file near the 1 GiB cap no longer needs
  about half as much memory again while it grows the buffer.
- Converting a pcapng file no longer keeps one list entry per packet to count `epb_flags` frame check sequence
  lengths; the output is unchanged.
- `pcapkit list --udp-port` and `--tcp-port` given a value that is not text say "not a port number" rather than
  "needs a port number".
- `pcapkit convert` says "is a directory" when the output is one, on every platform, with and without `--force`.
- `pcapkit convert --force` no longer fails when an earlier run left a `<out>.<pid>.tmp` file behind; it picks
  another temporary name and leaves the leftover alone.
- `pcapkit info` writes what it has printed before it warns of an unsupported section, so the two keep their order
  on a terminal or a shared log.

- `flow::convert` gives a pcapng file with no packets the timestamp resolution of its first interface, as it already
  gave it the link type and snapshot length. A nanosecond pcap with no packets came back from pcapng as a microsecond file.
- `net::tcp::Segment::header_len` and `options`, `net::ip6::ExtHeader::options` and `net::ip4::Packet::fragment_span`
  no longer panic, or overflow, on a value built by hand from the public fields; they answer with a length of zero or no options.
- Audit of the network decoders against the primary texts. A second Destination Options header on one side of a
  routing header sets `EXT_ORDER` (RFC 8200 4.1). A zero IPv6 Payload Length before a hop-by-hop header with no
  well-formed Jumbo Payload option is `Error::BadLength`, not `UnsupportedJumbogram`, and a Jumbo Payload option beside
  a non-zero Payload Length sets `BAD_LENGTH` (RFC 2675 3). An IPv4 Security, Stream Identifier or route option of
  the wrong length sets `OPTION_BAD_SIZE` (RFC 791 3.1, erratum 716).

### Tests

- `tests/roundtrip_props.rs`: a seeded generator of valid pcap (both byte orders and resolutions, snapshot lengths,
  link types, FCS bits) and pcapng (several sections of either byte order, several interfaces including late ones, binary
  and decimal `if_tsresol`, `if_tsoffset`, packet options, Simple Packet and unknown blocks) checks, over 300 and 400
  captures, that the readers and writers agree with the model, that conversion in both directions keeps packet octets,
  original lengths and timestamps, that `Losses` cover what an independent reading shows to be gone, that conversion is
  byte-identical across runs, and that every prefix of every capture reads as a prefix, within the input and under the
  smallest caps the file fits in, or fails.
- Eight tests close gaps found by breaking the reader and writer code on purpose.
- Thirty-three tests close gaps found by breaking the network, transport, overlap, link and flow code on purpose (180 mutations, 39 survived, 37 now fail a test and 2 are equivalent); most are in `tests/net_boundaries.rs`.
- The README example is compiled and run, and checked against the README text (`tests/readme_example.rs`); `tests/public_values.rs`
  covers values built by hand.

## 0.1.1 (2026-12-14)

### Added

- `Flags::DUPLICATE_FRAGMENT` and `limits::MAX_DIGESTS_PER_DATAGRAM`.

### Changed

- `OverlapTracker` flags an exact repeat of a fragment as `DUPLICATE_FRAGMENT` instead of `OVERLAPPING_FRAGMENT`. A
  repeat of a fragment cut short by the capture is still flagged as an overlap.

### Fixed

- `INCOMPLETE_HEADER_CHAIN` is raised for a cut ICMPv6, ESP, encapsulated IP or post-authentication-header chain, not
  only TCP and UDP, and `ip6::parse` now reports cut TCP options.
- A SNAP header is no longer read beyond the 802.3 length field.
- The payload of an IPv6 packet whose extension chain cannot be walked ends at the Payload Length.
- A UDP Length beyond the IP payload is flagged `BAD_LENGTH` even when the capture is cut short.
- The IPv6 Home Address destination option is no longer flagged as unrecognised.

## 0.1.0 (2026-12-13)

First release.

### Added

- Classic pcap reader (strict and lenient), incremental stream reader and writer.
- pcapng reader, incremental feeder and writer, with configurable limits.
- Ethernet II and VLAN decoding; IPv4, IPv6, UDP and TCP decoders; checksum verification.
- Flow view over either format, port filtering and pcap/pcapng conversion.
- `pcapkit` command-line tool (`info`, `list`, `convert`), in the `pcapkit-cli` package.
- `pcapng::WriteError::Poisoned`: a writer whose sink failed refuses further writes.
- `decode::layers`: one call from captured bytes and link type to link, VLAN tags, network, transport and payload,
  with anomalies including bad checksums.
- Frame check sequence reporting from the pcap header, pcapng `if_fcslen` and `epb_flags`, kept apart from the payload.
- IPv4 and IPv6 header encoders.
- Transport checksums verified past a routing header of type 0, 2, 3 or 4, and with an IPv6 Home Address option.
- Overlapping IPv4 and IPv6 fragments are flagged, with bounded state.
- Lenient pcapng reading returns what a packet block holds when its captured length runs past it.
- The obsolete pcapng Packet Block is read as a packet.
- Conversion to pcap reports interfaces without packets and drop counts; `pcapkit` warns of dropped interfaces and of
  sections whose version it does not read.
- `pcapkit::limits`: every cap in one place.
