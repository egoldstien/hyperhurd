# pcapkit plan

Written 2026-12-05. `pcapkit` is a Rust library that reads and writes packet capture files (classic pcap and pcapng)
and decodes the link, network and transport headers inside them (Ethernet with VLAN tags, IPv4, IPv6 with its extension
headers, UDP, TCP). It exists so `D:\code\pxekit` can turn packets captured on a Hyper-V host into replayable fixtures
(`hv.fixtures`, `hv.arch-observed` in pxekit's `ROADMAP.md`). `ROADMAP.md` holds the rows, `docs/sources.md` the sources
and their reading status, `docs/plan.md` the portfolio position.

**Status of the sources, stated first because it shapes everything.** The RFC corpus of the `primarysource` server holds
the IP, IPv6, UDP and TCP texts and no capture-file format. pcap, pcapng and the link-type registry are Internet-Drafts
(`draft-ietf-opsawg-pcap-09`, `-pcapng-06`, `-pcaplinktype-18`), read from `D:\reference\draft`: work in progress, and the
link-type one has expired. IEEE 802.3 and 802.1Q are in no corpus and **were not read**; the Ethernet and VLAN layouts come
from RFC 9542 3, RFC 7133 Appendix A, RFC 6325 4.1.1 and the IANA registries. `docs/sources.md` records each.

**Status of the build (2026-12-13).** The library `crates/pcapkit` and the command-line tool `crates/pcapkit-cli`
(`pcapkit info`, `list`, `convert`) are written. `ROADMAP.md` says which rows are closed by a test and what the others
still miss.

## Scope

- **Classic pcap files** (`pcap`): a file header, then records, each a timestamped captured packet with a captured
  length and an original length. Read and write. Both byte orders and both timestamp resolutions the source defines.
- **pcapng files** (`pcapng`): the block-structured format: section, interface description and packet blocks, options,
  several sections and several interfaces per file, unknown blocks and options skipped by their stated length. Read and
  write.
- **Link-layer decode** (`link`): Ethernet II framing and 802.1Q VLAN tags (including stacked tags) over the link types
  a Hyper-V capture produces; others are reported as `Unsupported(link_type)` with the raw bytes, never guessed.
- **Network and transport decode** (`net`): IPv4 header with options skipped by length; IPv6 fixed header and the
  extension-header chain (RFC 8200 4); fragment *recognition* for both families; UDP; TCP header with options walked by
  length. Checksums are verified on request and never repaired.
- **Flow view** (`flow`): a thin iterator that yields, per captured packet, the timestamp, the interface, the
  addresses and ports and the transport payload slice. This is what pxekit needs: "the UDP payload from 0.0.0.0:68 to
  255.255.255.255:67 at time t".
- **Writer for fixtures' sake** (`pcap`/`pcapng` writers): so a test can build a hostile or minimal capture and so
  `pxeserve`'s simulated transport can emit what it saw.
- **Windows conversions as far as documented** (`pktmon`): `pktmon` produces ETL; Microsoft documents a conversion to
  pcapng. v1 reads **the pcapng that pktmon writes** and documents the capture commands. It does not parse ETL (see
  below), and it records pktmon-specific facts (extra blocks, options, link type, timestamps) only from a real capture
  (`hv.capture.pktmon`, owner decision D2).

## Boundaries

- **Sans-I/O at the core.** The parsers take `&[u8]` (a whole file) or push input in chunks and return decoded items;
  no sockets, no clock, no randomness, no file system in the decode path (`hostile.noio`). The writers take a
  caller-provided `std::io::Write` sink, the only I/O-flavoured API; chunked reading is fed bytes (`StreamReader`,
  `Feeder`), and no `std::io::Read` adapter is built. Only the command-line crate opens files.
- **pxekit-independent.** `pcapkit` has no dependency on any pxekit crate and `pxekit-fixtures` has none on `pcapkit`.
  The conversion "capture to fixture text" belongs to pxekit's side (a small tool that depends on both) so neither
  project learns the other's format. `pcapkit` supplies timestamps, endpoints and payload slices; it does not know DHCP,
  TFTP or HTTP.
- **Decode is not interpretation.** Application protocols are out. The payload of UDP and TCP is a byte slice.
- **Not a security tool.** The crate is for lab captures a person took. It is still hostile-input safe because a
  capture is a file from elsewhere (`hostile.*`).
- **Layering inside the crate** (one library crate `pcapkit`, modules; split only if D1 says so): `pcap`, `pcapng`,
  `link`, `net`, `flow` and the shared `types`; errors sit with their module. Each module has one entry in
  `docs/layout.md`.
- **Format conversion and a command-line tool.** `flow::convert` turns pcap into pcapng and back, listing what was lost;
  `crates/pcapkit-cli` reads, lists and converts files.

## What is deliberately not built (v1)

- **No live capture.** No Npcap, WinDivert, raw sockets or ETW session control. Capture is done by `pktmon`,
  Wireshark or `tcpdump`; `docs/` records the commands, the crate reads the result.
- **No BPF**, no display filters, no capture filters. A caller filters the iterator.
- **No TCP stream reassembly and no IP fragment reassembly in v1.** TCP segments are decoded one by one with their
  sequence numbers; fragments are recognised and flagged, their payload not stitched. Justification: the pxekit fixtures
  need DHCP and TFTP datagrams, which are single UDP packets, and the HTTP Boot exchange can be fixtured segment by
  segment. Reassembly is the part of a packet library that hostile input attacks (unbounded state, overlapping
  fragments, sequence games), and v1 has no need to carry that risk. Rows `reasm.ip` and `reasm.tcp` exist in the matrix
  as `[deferred]` with their hostile requirements written down so the decision is revisitable (owner decision D3).
- **No ETL parsing.** `pktmon` writes ETL (an Event Tracing for Windows log); Microsoft's tool converts it. The
  Open Specifications corpus (`openspecs`) holds no ETL file-format document (searched 2026-12-05: only the `EVENT_HEADER`
  flag table in MS-DTYP, unrelated to file layout), so parsing ETL would mean reverse engineering. Not built; the
  conversion is `pktmon`'s own (D2).
- **No decryption**, no TLS record parsing, no tunnel decapsulation (GRE, VXLAN, Geneve, IPsec). A tunnel is an
  `Unsupported` payload.
- **No link types beyond Ethernet in v1** except as `Unsupported(n)`: no 802.11, no Linux cooked capture, no raw IP, no
  loopback, until a real capture of the owner's needs one.
- **No compression** of captures (gzip, zstd). A caller decompresses first.
- **No writing of pktmon or ETL.** The writer emits pcap and pcapng only.
- **No packet crafting API.** `ip4::Header::encode` and `ip6::Header::encode` write a header from its fields; nothing
  builds whole packets.
- **No time-zone or wall-clock conversion.** A timestamp is a count since the epoch the source defines, with a
  resolution; formatting is the caller's.

## Hostile input

A capture file is data from somewhere else, and every length in it is a claim. The crate must return an error or a
shorter reading, never panic, never size an allocation or a loop from an unchecked field, and never read past the
buffer. The matrix rows, each with a test that builds the bad input by hand: `hostile.truncate` (every prefix of
every valid file), `hostile.alloc` (a block or record length of 4 GiB), `hostile.snaplen` (a snaplen that lies:
smaller than the stored length, zero, or larger than the file), `hostile.caplen` (captured length above original length
or above the snaplen), `hostile.blocklen` (a pcapng block whose leading and trailing lengths disagree, or that is not a
multiple of the alignment the source states, or that overlaps the next), `hostile.optloop` (an option list with no end
option, with a zero-length option that never advances, or running off its block), `hostile.sections` (a section whose
length claim skips past the file, or a million empty sections), `hostile.iface` (a packet block naming an interface
that was never described), `hostile.ext-loop` (an IPv6 extension chain that does not end, or is deeper than a cap),
`hostile.hdrlen` (an IPv4 IHL or a TCP data offset smaller than the minimum or larger than the packet),
`hostile.fragment` (offsets that overflow), `hostile.vlan-nest` (stacked tags beyond a cap), `hostile.ts` (timestamps
that overflow when converted, or run backwards), `hostile.fuzz` (a deterministic mutation corpus of the fixtures in the
normal test run) and `hostile.noio`. Hard caps (maximum record length, block length, options per block, extension
headers, VLAN depth, interfaces, sections) are public constants in the `limits` module.

## Name

`pcapkit` and `pcapkit-cli` were free on crates.io on 2026-12-13 and the owner asked for 0.1.0 to be
published. It is not registered in `D:\code\PORTFOLIO.md`; see
`docs/plan.md`.

## Ladder

M0 find and read the primary texts, say plainly which are not in any corpus, and write `docs/sources.md` and the
`src.*` rows to close. M1 classic pcap read and write with the hostile baseline. M2 pcapng read and write. M3 link,
IPv4, IPv6, UDP and TCP decode and the flow view. M4 the Hyper-V capture path: pktmon-produced pcapng, a real capture
read, the extraction pxekit consumes. M5 hardening (fuzz corpus, `cargo fuzz` target set outside CI) and the deferred
rows' decision. Rows that wait for an unread primary text or for a real capture come last in their milestone.
