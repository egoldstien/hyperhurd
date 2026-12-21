# pcapkit sources: the specification spine

Written 2026-12-05 (M0 start), brought up to the built code 2026-12-13. **In primarysource** means a tool of the `primarysource` MCP server serves it, with a
ref (the RFC series: `rfc_*`); status and counts below were read through `rfc_info` on this date. **Not in any corpus**
means searched and absent; the entry says where the primary text lives. **Web-read** means reached only through a
summarising fetch or search snippet, so it is a lead, not verified text. **Unverified** is the state of everything
this project knows about a format only from memory or from a secondary mention: the capture formats were in this state on
2026-12-05 and have been read since (below). At that date the plan and the matrix deliberately
state **no** byte layout, magic number, block type, option code, link-type value or EtherType from such a source
(`ROADMAP.md`, rows `src.*`). Nothing here quotes a specification.

## How the catalog was reached

- `rfc_search` (documents scope, obsolete included) for "pcapng packet capture file format": **no document**. A sections
  search for "libpcap pcap savefile link-layer header type" returned only unrelated RFCs (link-layer address options,
  neighbour discovery). So neither pcap nor pcapng is an RFC in the corpus, and a search of RFC text is not a way to read them.
- `rfc_info` and `rfc_outline` for RFC 791, 8200, 768, 9293, 894, 1042, 1071, 9868 and 9673 (status, update graph,
  errata counts, section numbers).
- `openspecs_search` for ETL, Event Tracing for Windows, NDIS packet capture and pktmon: **no hit on a file-format
  document**. The hits were the `EVENT_HEADER_FLAG_*` flag table in MS-DTYP 2.3.2, unrelated trace settings in MS-TSTS and
  example captures inside MS-RDPEUDP and MS-RDPERP (a packet dump in an RDP spec is not a capture-format spec).
- The sibling project `D:\code\pxekit`: `PLAN.md`, `ROADMAP.md` (rows `hv.fixtures`, `hv.arch-observed`,
  owner decision D7), `docs/research/hyperv-network-boot.md` section 4.4 (capture steps), and, read only, branch
  `fixtures` at `D:\temp\claude\pxe-fix` (commit 128ebb0): crate `pxekit-fixtures`, a plain-text fixture format with
  `time_us`, endpoints, protocol and a `Provenance` of real or synthetic, parsed and written with `std` only. That format
  is pxekit's; `pcapkit` supplies what it stores and does not depend on it (`PLAN.md` boundaries, owner decision D8).

## RFCs (in primarysource)

| Source | Used for | State |
|---|---|---|
| RFC 791 (STD 5) Internet Protocol | `ip4.*` | Current Internet Standard, 1981-09; updated by RFC 1349, 2474, 6864; 10 verified errata, `rfc_info` and `rfc_errata` agreeing on 2026-12-13 (579, 583, 716, 5037, 6184, 6356, 7560, 7561, 8691, 9142; the technical ones are 716, 6356 and 8691) |
| RFC 8200 (STD 86) IPv6 | `ip6.*`, `udp.header`, `csum.verify` | Current; obsoletes RFC 2460; updated by **RFC 9673** (hop-by-hop processing); 2 verified errata (5256 editorial, 5945 technical, both read). Sections 3, 4, 4.1 to 4.7, 8.1 per the outline |
| RFC 9293 (STD 7) TCP | `tcp.*` | Current; **obsoletes RFC 793** (and 879, 2873, 6093, 6429, 6528, 6691); 4 verified errata. 3.1 header, 3.2 options, 3.4 sequence numbers, 3.8 data communication |
| RFC 768 (STD 6) UDP | `udp.header` | Current; updated by **RFC 9868** (UDP transport options in the surplus area after the UDP data); no errata as of 2026-10-29. The text has no numbered sections |
| RFC 9868 Transport Options for UDP | `udp.header` surplus area | Proposed Standard, 2025-10; only the surplus-area definition is used, to report `trailer`, never to parse options in v1 |
| RFC 894 (STD 41) IP over Ethernet | `link.ethernet` | Current; 2 verified errata; the text has no numbered sections |
| RFC 1042 (STD 43) IP over IEEE 802 | `link.unsupported` | Current; obsoletes RFC 948; 1 verified erratum; reported, not decoded in v1 |
| RFC 1071 Computing the Internet checksum | `csum.verify` | Informational, not a standard; updated by RFC 1141; 3 verified errata |
| RFC 9542 3, RFC 7133 Appendix A, RFC 6325 4.1.1 | `link.ethernet`, `link.vlan` | Used for the Ethernet and tag layouts (see "Link layer, as implemented"). They restate the IEEE formats for their own protocols and are **not** IEEE 802.3 or 802.1Q |

## Capture formats (not in any corpus; unverified)

The heading above is as written on 2026-12-05. Since then the three drafts were imported and read from
`D:\reference\draft` (the `primarysource` draft collection). All three are Internet-Drafts, work in progress. The IEEE
texts are still in no corpus and were not read.

| Source | Used for | Text read | State |
|---|---|---|---|
| `draft-ietf-opsawg-pcap-09`, "PCAP Capture File Format", 2026-09-20 | `pcap.*` | `D:\reference\draft`; sha256 `5990e4bb032e396568266dcdc3dc7cb8befc059e49f6d8d5376f28a848a82a4d` | **Read.** Active draft, expires 2027-03-24. It gives no example capture |
| `draft-ietf-opsawg-pcapng-06`, "PCAP Now Generic (pcapng) Capture File Format", 2026-09-19 | `ng.*` | `D:\reference\draft`; sha256 `0c95e9e7061fdae8a5c95b57e8f299e758de7fffbf0da43015a8cbd678d2539c` | **Read** for the blocks and options the crate interprets. Active draft, expires 2027-03-23 |
| `draft-ietf-opsawg-pcaplinktype-18`, "Link-Layer Types for PCAP-related Capture File Formats", 2026-04-07 | `pcap.linktype`, `link.unsupported` | `D:\reference\draft`; sha256 `3836c1c7b83e8d4a1ca05f8d4743d85a83455d6ed16ec6f247b630d349c327f2` | **Read** (initial registry, 2.2.1). **Expired 2026-10-09**, though the datatracker still listed it Active on 2026-12-05 |
| Ethernet II framing | `link.ethernet` | RFC 9542 3, RFC 7133 Appendix A, RFC 894 and the IANA "Ethertypes" registry | **IEEE 802.3 was not read** (in no corpus). The layout is the IETF and IANA restatement of it |
| 802.1Q VLAN tag | `link.vlan` | RFC 7133 Appendix A, RFC 6325 4.1.1 and the IANA "Ethertypes" registry | **IEEE 802.1Q was not read** (in no corpus). Same reservation |
| EtherType values | `link.ethernet`, `link.vlan` | The IANA "Ethertypes" registry (`ieee-802-numbers`) | **Read** from IANA's copy; the registry of record is IEEE's, which was not read |
| IP protocol numbers | `ip4.header`, `ip6.ext` | IANA "Assigned Internet Protocol Numbers" (`protocol-numbers`) | **Read** 2026-12-13 (below); every number the code names agrees |

## Windows capture path (partly web-read)

The `pktmon` pages have since been read from the `primarysource` msdocs collection; `docs/capturing.md` records each
page's date and hash. The Hyper-V rows remain second-hand.

| Source | Used for | State |
|---|---|---|
| Microsoft Learn `pktmon`, `pktmon start`, `pktmon filter add`, `pktmon etl2pcap` | `hv.capture.howto`, `hv.capture.pktmon` | **Read** 2026-12-13 (`msdocs:pktmon`, `msdocs:pktmon-command`, `msdocs:pktmon-start`, `msdocs:pktmon-filter-add`, `msdocs:pktmon-etl2pcap`). The conversion verb is `etl2pcap`. By default `start` logs 128 bytes of each packet. Not run on a host |
| ETL (Event Tracing for Windows log) file layout | `etl.parse` | **Not in `openspecs`** (searched). No primary document found; reverse engineering is out of scope. The pcapng that `pktmon` writes is the supported input (owner decision D2) |
| Microsoft-specific blocks and options inside a `pktmon`-written pcapng | `hv.capture.pktmon` | **Unknown until a real file is read.** Nothing about them is assumed |
| Hyper-V network adapter and switch behaviour | `hv.capture.howto` | pxekit's research document `docs/research/hyperv-network-boot.md` section 3 and 4.4; it is that project's source, cited second-hand here |

## Facts this file refuses to record

Until the drafts were read (2026-12-05) this repository stated no magic number, block size, option code, block type,
link-type number, EtherType or tag layout. They are now recorded in the code, each module naming the draft or document
above it was read from. The rule stands for what is still unread: nothing about IEEE 802.3, IEEE 802.1Q or the content
of a `pktmon`-written file is taken from memory.

## Read 2026-12-05 (three read-only subagent passes, results recorded here)

Each item below was read through `rfc_read`, `rfc_errata` or `rfc_info`; the subagents edited nothing. Section refs are
the ones the rows cite. RFC 894 and RFC 1042 have unnumbered sections and are cited by paragraph.

| Source | Read | Used by | Notes |
|---|---|---|---|
| RFC 791 3.1, 3.2 and errata | yes | `ip4.*` | Errata 716 (Stream ID length is 4) and 6356 (use the first fragment's IHL) are technical |
| RFC 6864 4, 4.1 | yes (4.2 onward not read) | `ip4.header` | Atomic datagram definition; ID ignored when atomic |
| RFC 1858 3, 4 and RFC 3128 2, 3 | yes | `ip4.fragment`, `hostile.fragment` | Tiny and overlapping fragment attacks; offset-1 rule is insufficient alone |
| RFC 8200 3, 4, 4.1, 4.2, 4.5, 8.1 | yes | `ip6.*`, `udp.header`, `csum.verify` | Erratum 5945 (technical, 4.5) was read on 2026-12-13 (below); 5256 editorial |
| RFC 9673 5.1, 5.2 | yes (4, 8 not read) | `ip6.ext` | Router-side relaxations; a passive decoder flags |
| RFC 5722 4 (erratum 3089), RFC 6946 4, RFC 7112 5 | yes (RFC 5722 3, RFC 7112 7 not read) | `ip6.fragment`, `hostile.fragment` | Overlap discards; atomic fragments stand alone; first fragment must hold the whole chain |
| RFC 9293 3.1, 3.2 and errata | yes | `tcp.*`, `csum.verify` | No erratum touches 3.1 or 3.2; the tool's banner claiming otherwise was contradicted by its lists |
| RFC 7323 2.2, 2.3, 3.2 | yes (4, 5 not read) | `tcp.options` | Window scale kind 3 length 3; timestamps kind 8 length 10 |
| RFC 768, RFC 9868 7 to 10, 14, 18 | yes (9868 11 not read) | `udp.header` | Surplus area and the length rules; erratum 8834 verified |
| RFC 1071 1, RFC 1624 3 | yes (1071 4.2 on not read) | `csum.verify` | The C code in RFC 1071 4.1 is wrong (errata 560, 4918) |
| RFC 894, RFC 1042 and errata | yes | `link.ethernet`, `link.unsupported` | RFC 894 errata 570 and 5141 fix "minimum" to "maximum"; RFC 1042 errata 1329 and 1330 are held |
| RFC 826, RFC 792, RFC 4443 2.1 | framing only | `link.unsupported` | Reported, not decoded |
| ISO/IEC TR 9577 Annex D (in the iso corpus) | yes | `link.unsupported` | Confirms SNAP identification; does not define the LLC SAP value, which is RFC 1042's |
| RFC 8618 1, 9, 15, RFC 8497 3.6 | yes | none (pointers) | Informative references only; no byte layouts. RFC 8618 lists `https://www.tcpdump.org/` for pcap and `https://github.com/pcapng/pcapng` (commit 3c35b6a, March 2019) for pcapng: **leads for `src.pcap` and `src.pcapng`, not sources**; the pcap man page `https://www.tcpdump.org/manpages/pcap.3pcap.html` is its normative reference. RFC 8497 mentions the media type `vnd.tcpdump.pcap` only |

## Read 2026-12-13: errata and protocol numbers

### RFC 791 errata count

On 2026-12-05 `rfc_info` gave 9 verified errata and `rfc_errata` listed 10. On 2026-12-13 `rfc_info` gives 10, and
`rfc_errata` (status `all`) gives 10 verified, 8 held for document update and 4 rejected. The verified ones are the ten
numbers in the RFC table above. The 9 could not be reproduced, and why it differed is not known. Erratum 8691 (section
1.3) is also marked technical: it changes which module derives an ARPANET address and touches no decoder rule.

### RFC 8200 erratum 5945

Verified, technical, section 4.5; reported 2019-12-24, verified 2020-02-03. Read in full from
`https://errata.rfc-editor.org/eid5945/` (`rfc_errata` cuts the corrected text off); sha256 of the page's `main` text as
the browser rendered it: `285f34a42781476b44c1684eef8ffe65ac1dca09171ef25c26381a1261ebe6bd`. It says it replaces errata
5170, 5171, 5172 and 5173.

- The original packet has two parts, not three: the Per-Fragment headers and the Fragmentable Part.
- The Fragmentable Part is everything after the Per-Fragment headers: the extension headers only the final destination
  processes, the upper-layer header and the data. Fragment Offset counts from its start.
- The first fragment must still hold the extension headers, if any, and the upper-layer header.
- The field definitions, the reassembly rules and the error conditions are unchanged.

**No decoder rule changes.** `src/net/ip6.rs` already counts the offset from the end of the headers ahead of the
Fragment header, walks what follows the Fragment header only at offset 0, and checks the 65,535 limit and the first
fragment's header chain as before. At a non-zero offset `upper_protocol` is the Fragment header's Next Header value,
which names the first header of the Fragmentable Part: that may be an extension header (60) and not the upper-layer
protocol.

### IP protocol numbers

IANA "Assigned Internet Protocol Numbers", `https://www.iana.org/assignments/protocol-numbers`, file updated
2026-03-09, read whole with `iana_read` (`protocol-number`; span sha256 prefix `3db2ea460b1d48f5`; imported file fetched
2026-12-05, sha256 prefix `87719866f1d7`).

`net::protocol` against it: 0 HOPOPT, 6 TCP, 17 UDP, 43 IPv6-Route, 44 IPv6-Frag, 50 ESP, 51 AH, 58 IPv6-ICMP, 59
IPv6-NoNxt, 60 IPv6-Opts. **No mismatch.**

The registry also marks 50, 51, 135 (Mobility Header), 139 (HIP), 140 (Shim6), 147 (BIT-EMU), 253 and 254 in its IPv6
extension header column. The IPv6 walk steps over 0, 43, 44 and 60 only and reports any of those others as the
upper-layer protocol. The IPv6 Extension Header Types registry (`ipv6-parameters`) is not imported and was not read.

## Link layer, as implemented (read 2026-12-13)

IEEE 802.3 and 802.1Q are still in no corpus and **were not read**. `src/link.rs` takes the Ethernet and tag layouts from IETF documents
that restate them, which is second-hand: where an IEEE text is obtained it replaces these. The RFC table above
says the same.

| Source | Read | Gives |
|---|---|---|
| RFC 9542 section 3, figures 2 and 3 | `rfc_read` | Destination, source, then an EtherType (0x0600 or more) or a frame length; LLC and SNAP after a length; 0x8870 as a length indication |
| RFC 7133 appendix A, figures A-1 to A-4 (no errata) | `rfc_read` | Widths of the two addresses and the type field; C-TAG (0x8100) and S-TAG (0x88a8) with 3 bits of priority, 1 of CFI or DEI, 12 of VLAN identifier; S-TAG outside C-TAG |
| RFC 6325 section 4.1.1; RFC 7780 section 7 | `rfc_read` | The same C-TAG layout; the middle bit is DEI since 802.1Q-2011 |
| IANA "Ethertypes" (`ieee-802-numbers`, file updated 2024-11-03) | `iana_lookup`, `iana_read` | 0x0000 to 0x05DC is a length; 0x0800, 0x0806, 0x86DD, 0x8100, 0x88A8 |
| RFC 1042 | `rfc_grep` | SNAP: DSAP and SSAP 170, control 3, organisation code, EtherType |
| `draft-ietf-opsawg-pcaplinktype-18` section 2.2.1 | local text | `LINKTYPE_ETHERNET` is 1 |

The VLAN depth cap of 4 is a decision of this crate; the sources show at most two tags.
