# Public API review

A review of the `pcapkit` crate's public items ahead of a possible 0.2, written against the source at the commit that
adds this file. Nothing in the "Recommendations" sections has been applied: each would break a caller that compiles
today, so each is a decision for the release, not a drive-by. What was safe to change is listed first.

## Changed without a break

- `net::tcp::Segment::header_len` and `options`, `net::ip6::ExtHeader::options` and `net::ip4::Packet::fragment_span`
  panicked (or overflowed) on a value a caller built from the public fields. They now answer with zero or no options.
  Decoders never produced such values, which is why no input could reach the panic. `tests/public_values.rs` covers
  them.
- `Hash` added to `flow::Format`, `flow::Direction`, `net::IpVersion`, `net::Layer`, `net::csum::Verdict` and
  `pcapng::Endian`; `Default` and `Hash` to `net::tcp::Control`; `PartialEq` and `Eq` to `pcapng::PacketRecord`.
- Added `pcapng::OptionAnomalies` (`#[non_exhaustive]`, `Default`, `PartialEq`, `Eq`, `Copy`; fields `invalid_length`,
  `first_invalid_length`, `repeated`, `first_repeated`, `repeated_end`; `is_clean()`) and the methods
  `option_anomalies()` on `SectionHeader`, `InterfaceDescription`, `EnhancedPacket` and `ObsoletePacket`. They are
  computed from the stored options, so no public struct gained a field. Semver: a minor addition. The behavioural
  change is that a strict reader now returns the existing `ErrorKind::BadOption` for these anomalies; no enum or
  struct changed.
- The README example is now compiled, run and compared with the README text.

## What was checked and found sound

- Every public item has documentation: `missing_docs` is a warning in the lint table and the gates run with
  `-D warnings`.
- Every error type that can be returned has `Display` and `std::error::Error`: `flow::Error`, `flow::ConvertError`,
  `link::Error`, `net::Error`, `net::ip4::EncodeError`, `net::ip6::EncodeError`, `pcap::Error`, `pcap::WriteError`,
  `pcapng::Error`, `pcapng::WriteError`. `pcapng::ErrorKind` has `Display`. `source` is wired where an `io::Error` or
  another error is held.
- No public function contains an explicit `panic!`, `unwrap` or `assert!` outside tests, so `# Panics` sections are not
  owed (clippy's `missing_panics_doc` is on). Indexing in public functions was read: after the fixes above, every
  index is guarded by a length the decoder established or by the walk of `ExtHeaders`, which never yields fewer than
  eight octets.
- `#[non_exhaustive]` is already on `flow::Error`, `flow::ConvertError`, `link::Unsupported`, `pcap::Error`,
  `pcap::WriteError`, `pcapng::ErrorKind`, `pcapng::Block` and `pcapng::WriteError`.

## Enums that will probably grow

Adding a variant to any of these breaks a caller's exhaustive `match`. Recommendation for all: add
`#[non_exhaustive]` in 0.2 (it is itself a breaking change, so it belongs in the release that breaks).

| Item | Hazard | Recommendation |
|---|---|---|
| `link::Error` | New decode failures are likely (it only covers truncation and tag depth). | `#[non_exhaustive]` |
| `net::Error` | As above; grows with every header the crate reads. | `#[non_exhaustive]` |
| `net::ip4::EncodeError`, `net::ip6::EncodeError` | Encoders will gain checks. | `#[non_exhaustive]` |
| `net::Layer` | A new decoded layer (ICMP, for one) is a new variant. | `#[non_exhaustive]` |
| `net::tcp::TcpOption` | The option list is open-ended; a new option kind is a new variant. | `#[non_exhaustive]` |
| `net::Network`, `net::Transport` | A new transport (ICMP, SCTP) is a new variant. | `#[non_exhaustive]` |
| `link::Link`, `link::Protocol` | A decoded link type or network protocol beyond Ethernet and IP is a new variant. | `#[non_exhaustive]` |
| `flow::Protocol` | As above. | `#[non_exhaustive]` |
| `flow::Format` | A third capture format is conceivable (the plan lists ETL as not built). | `#[non_exhaustive]` |
| `net::ip6::FinalDestination` | Further routing header types add forms. | `#[non_exhaustive]` |
| `net::csum::Verdict` | Unlikely to grow. | Leave exhaustive. |
| `flow::Direction`, `net::IpVersion`, `link::TagKind`, `pcap::ByteOrder`, `pcapng::Endian` | Closed by their definitions. | Leave exhaustive. |
| `pcap::Resolution` | Two values today; the draft defines two magic numbers. | Leave exhaustive. |

## Structs with public fields

Public fields let a caller write a struct literal and match on every field, so adding a field breaks them. For a struct
only the crate produces, the usual fix is `#[non_exhaustive]` (callers read, never build); for a struct a caller must
build, a constructor or builder.

| Item | Hazard | Recommendation |
|---|---|---|
| `flow::Packet`, `flow::Anomalies`, `flow::Losses`, `flow::Converted` | Produced by the crate only; `Losses` and `Anomalies` have grown in the past and will again (a flag per new loss). | `#[non_exhaustive]` on all four. |
| `decode::Layers`, `decode::Anomalies` | Produced by the crate only. | `#[non_exhaustive]` |
| `decode::Captured` | Built by callers (`new`, `pcap`, `pcapng` exist and the doc example assigns `fcs_len` afterwards). | Keep fields public, add `#[non_exhaustive]`; callers already use the constructors. |
| `pcap::Record`, `pcap::RecordFlags`, `pcap::HeaderAnomalies` | Produced by the crate only. | `#[non_exhaustive]` |
| `pcap::Options`, `pcapng::Limits` | Built by callers; each has already gained a cap and will again. | Keep fields public (they are configuration), add `#[non_exhaustive]` and keep `Default` and the `strict` and `lenient` constructors as the way in. |
| `pcapng::PacketRecord`, `pcapng::RawOption` | Built by callers for the writer. | A constructor, then `#[non_exhaustive]`. |
| `pcapng::SectionHeader`, `InterfaceDescription`, `EnhancedPacket`, `SimplePacket`, `ObsoletePacket`, `PacketRef`, `Block::Unknown` | Produced by the crate only. | `#[non_exhaustive]` |
| `pcapng::Error` | Two public fields (`offset`, `kind`). | `#[non_exhaustive]`; readers use the fields, nobody builds it. |
| `net::ip4::Header`, `net::ip4::Packet`, `net::ip6::Header`, `net::ip6::Packet`, `net::tcp::Segment`, `net::udp::Datagram`, `net::ip6::ExtHeader` | Fields are public and some are tied together (`raw` and `payload`; `raw` and the other fields of `ip4::Header`, where `encode` ignores `checksum` and takes only the options from `raw`). A hand-built value can be inconsistent, which is how the panics fixed above arose. `ip4::Header` is also the encoder's input, so it is both read and built. | Make the fields of the decoded `Packet`, `Segment`, `Datagram` and `ExtHeader` private behind accessors; give the encoders their own builder types (`ip4::HeaderBuilder`) rather than the decoded `Header`. |
| `Timestamp` | The documentation says `nanos` is always below one billion, but both fields are public, so `Timestamp { secs: 0, nanos: 2_000_000_000 }` compiles. Every method defends itself (`None`), so it is safe, only misleading. | Private fields with `secs()` and `nanos()` accessors, or reword the field doc as "should be". |
| `Fragment`, `FragmentSpan`, `net::overlap::Scope` | Plain values. | Acceptable; add `#[non_exhaustive]` only to `Scope`, which names what keys a datagram and may gain a field. |

## Tuple newtypes

`LinkType(pub u32)`, `link::MacAddr(pub [u8; 6])`, `net::tcp::Control(pub u8)` and `pcapng::Resolution(pub u8)` expose
their representation. For `LinkType` and `MacAddr` that is intended and useful (any number is a link type; "unknown
numbers are kept"). `Control(pub u8)` lets a caller build a value with the reserved bits of the octet the type does not
name; `Control::has` takes a raw `u8` and so accepts masks of several bits. `pcapng::Resolution(pub u8)` can hold
values `units_per_second` refuses (`None`). Recommendation: keep `LinkType` and `MacAddr`; leave the others, since the
public field is the documented way to construct them, and say so in their documentation.

## Naming and consistency

These are inconsistent today, in ways a caller notices when using both formats. Each fix renames or reshapes a public
item.

- **The same name for different things.** Two `Options` in the same crate with unrelated meanings (`pcap::Options`
  is reader configuration; `pcapng::Options` is a block's option list; `net::ip4::Options`, `net::ip6::Options` and
  `net::tcp::Options` are iterators). Two `Resolution` (`pcap::Resolution` is an enum of two values;
  `pcapng::Resolution` is a byte). Two `WriteError`, two `EncodeError`, three `Header` and three `Packet`
  (`flow`, `net::ip4`, `net::ip6`). Recommendation: leave module-qualified names where the module says what it is,
  but rename `pcap::Options` to `pcap::ReadOptions` and `pcapng::Options` to `pcapng::OptionList`, which are the two a
  caller imports together.
- **Constructors that differ between the formats.** `pcap::Reader::new` returns `Result`, `pcapng::Reader::new` returns
  `Self` and reports at the first block. `pcap::Reader::lenient` and `pcapng::Reader::lenient` both exist, but only
  pcapng has `strictness(bool)`; pcap takes `with_options(Options)`. Recommendation: pick one shape (the pcap one,
  `with_options`, is the more extensible) for both.
- **Return shapes of `next_block`.** `pcapng::Reader::next_block` returns `Option<Result<Block, Error>>`;
  `pcapng::Feeder::next_block` returns `Result<Option<Block>, Error>`, because a feeder can lack data (which is `Ok(None)`)
  rather than be at the end. The two read alike at the call site and mean different things, though each states its meaning in its own
  documentation. Recommendation: rename the feeder's to `poll`.
- **Streaming finish.** `pcap::StreamReader::finish(&mut self)` marks the end and returns nothing; `pcapng::Feeder::finish(self)`
  consumes the feeder and returns `Result<(), Error>`. Recommendation: make `StreamReader::finish` consume and report
  trailing bytes the way the feeder does.
- **Constant naming.** `pcapng::BLOCK_*` and `OPT_*` are prefixed; `pcap::linktype::*` and `link::ethertype::*` are
  modules of constants; `net::protocol::*` is a module; `limits::MAX_*` are loose. Link type constants are free
  constants of type `LinkType` rather than associated constants (`LinkType::ETHERNET`). Recommendation: associated
  constants on `LinkType`, keeping the module as a re-export during 0.2.
- **`pcapkit::name()`.** A public function returning the package name has no use to a caller of a parsing library and
  commits the crate to carrying it. Recommendation: remove in 0.2.
- **`flow::Error::Pcap` and `flow::Error::Pcapng`** hold the format's own error, while `flow::ConvertError::Read` wraps
  `flow::Error`. A caller must unwrap two levels. Acceptable; noted.

## Missing trait implementations a caller would expect

Adding an implementation is not a break, but each is a design choice (what the text looks like, what equality means),
so none was added here.

| Item | Missing | Note |
|---|---|---|
| `Timestamp`, `LinkType`, `pcap::Resolution`, `pcapng::Resolution`, `pcap::ByteOrder`, `pcapng::Endian`, `net::Layer`, `net::csum::Verdict`, `flow::Direction`, `link::TagKind` | `Display` | `LinkType` and `Timestamp` are printed by the CLI field by field. A `Display` for `LinkType` that names registered numbers needs the table of names, which is a decision. |
| `net::Flags` | `Display`, `BitOrAssign`, `BitAnd`, `Not`, `FromIterator`, `Extend` | Only `BitOr` exists; `insert` and `remove` stand in. `BitOrAssign` is safe to add. |
| `flow::Losses` | `is_empty()`, `Display` | The CLI formats its own warnings from the fields; `flow::Anomalies` has both. |
| `flow::Anomalies`, `decode::Anomalies`, `pcap::RecordFlags`, `pcap::HeaderAnomalies` | `Hash` | Only if used as keys. |
| `flow::Packets`, `net::overlap::OverlapTracker`, `pcap::Writer`, `pcapng::Writer` | `Clone` | `Packets` holds an `OverlapTracker`, which could be `Clone`; the writers hold a sink. A cloned tracker forks the state it flags overlaps with. |
| `flow::ConvertError`, `pcap::WriteError`, `pcapng::WriteError` | `Clone`, `PartialEq` | They can hold an `io::Error`, which has neither. A test comparing errors has to use `matches!`. |
| `LinkType` | `From<u32>`, `From<LinkType> for u32` | The field is public so a caller can already write the conversion. |

## Documentation

- The `net` module says "Every decoder ... allocates nothing" and "No input makes a decoder panic". Both hold for
  decoders. The encoders (`ip4::Header::encode`, `ip6::Header::encode`) append to a `Vec`, and the sentence does not
  mention them. Reword when `net` is next edited.
- `limits.rs` documents that `MAX_VLAN_DEPTH`, `MAX_EXT_HEADERS` and the overlap tracker's caps are fixed. Making them
  configurable (as the pcap and pcapng caps are) would be additive; the table would then need its "Change it with"
  column filled.
- `README.md`'s limits section and `docs/sources.md` agree with the code on the unsupported link types and the absent
  reassembly; no change was needed.
