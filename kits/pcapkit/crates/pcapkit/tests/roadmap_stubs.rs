//! Stubs for ROADMAP.md rows. Each stays `#[ignore]` with its row id until the row is built.
//! A built row's stub becomes a comment line here and ROADMAP.md names the real test in the owning crate.

#[test]
#[ignore = "src.pcap: not complete; see ROADMAP.md"]
fn src_pcap() {}

#[test]
#[ignore = "src.pcapng: not complete; see ROADMAP.md"]
fn src_pcapng() {}

#[test]
#[ignore = "src.linktypes: not complete; see ROADMAP.md"]
fn src_linktypes() {}

#[test]
#[ignore = "src.ieee8023: not complete; see ROADMAP.md"]
fn src_ieee8023() {}

#[test]
#[ignore = "src.ieee8021q: not complete; see ROADMAP.md"]
fn src_ieee8021q() {}

#[test]
#[ignore = "src.pktmon: not complete; see ROADMAP.md"]
fn src_pktmon() {}

#[test]
#[ignore = "src.recheck: not complete; see ROADMAP.md"]
fn src_recheck() {}

#[test]
#[ignore = "src.errata: not complete; see ROADMAP.md"]
fn src_errata() {}

// pcap.header: built; the real tests are named in ROADMAP.md.

// pcap.byteorder: built; the real tests are named in ROADMAP.md.

// pcap.tsres: built; the real tests are named in ROADMAP.md.

// pcap.record: built; the real tests are named in ROADMAP.md.

// pcap.snaplen: built; the real tests are named in ROADMAP.md.

// pcap.linktype: built; the real tests are named in ROADMAP.md.

// pcap.stream: built; the real tests are named in ROADMAP.md.

// pcap.write: built; the real tests are named in ROADMAP.md.

// pcap.roundtrip: built; the real tests are named in ROADMAP.md.

// ng.block: built; the real tests are named in ROADMAP.md.

// ng.shb: built; the real tests are named in ROADMAP.md.

// ng.idb: built; the real tests are named in ROADMAP.md.

// ng.epb: built; the real tests are named in ROADMAP.md.

// ng.spb: built; the real tests are named in ROADMAP.md.

// ng.options: built; the real tests are named in ROADMAP.md.

// ng.tsresol: built; the real tests are named in ROADMAP.md.

// ng.sections: built; the real tests are named in ROADMAP.md.

// ng.unknown: built; the real tests are named in ROADMAP.md.

// ng.stream: built; the real tests are named in ROADMAP.md.

// ng.write: built; the real tests are named in ROADMAP.md.

// ng.roundtrip: built; the real tests are named in ROADMAP.md.

#[test]
#[ignore = "link.ethernet: not complete; see ROADMAP.md"]
fn link_ethernet() {}

// link.vlan: built; the real tests are named in ROADMAP.md.

// link.unsupported: built; the real tests are named in ROADMAP.md.

// ip4.header: built; the real tests are named in ROADMAP.md.

// ip4.fragment: built; the real tests are named in ROADMAP.md.

// ip6.header: built; the real tests are named in ROADMAP.md.

// ip6.ext: built; the real tests are named in ROADMAP.md.

// ip6.fragment: built; the real tests are named in ROADMAP.md.

// udp.header: built; the real tests are named in ROADMAP.md.

// tcp.header: built; the real tests are named in ROADMAP.md.

// tcp.options: built; the real tests are named in ROADMAP.md.

// csum.verify: built; the real tests are named in ROADMAP.md.

// decode.layers: built; the real tests are named in ROADMAP.md.

// flow.iter: built; the real tests are named in ROADMAP.md.

#[test]
#[ignore = "hv.capture.howto: not complete; see ROADMAP.md"]
fn hv_capture_howto() {}

#[test]
#[ignore = "hv.capture.pktmon: not built; see ROADMAP.md"]
fn hv_capture_pktmon() {}

#[test]
#[ignore = "hv.capture.sample: not built; see ROADMAP.md"]
fn hv_capture_sample() {}

// hv.extract.udp: built; the real tests are named in ROADMAP.md.

// hv.extract.tcp: built; the real tests are named in ROADMAP.md.

// ts.convert: built; the real tests are named in ROADMAP.md.

// hostile.truncate: built; the real tests are named in ROADMAP.md.

// hostile.alloc: built; the real tests are named in ROADMAP.md.

// hostile.snaplen: built; the real tests are named in ROADMAP.md.

// hostile.caplen: built; the real tests are named in ROADMAP.md.

// hostile.noio: built; the real tests are named in ROADMAP.md.

// hostile.blocklen: built; the real tests are named in ROADMAP.md.

// hostile.optloop: built; the real tests are named in ROADMAP.md.

// hostile.sections: built; the real tests are named in ROADMAP.md.

// hostile.iface: built; the real tests are named in ROADMAP.md.

// hostile.hdrlen: built; the real tests are named in ROADMAP.md.

// hostile.ext-loop: built; the real tests are named in ROADMAP.md.

// hostile.fragment: built; the real tests are named in ROADMAP.md.

// hostile.vlan-nest: built; the real tests are named in ROADMAP.md.

// hostile.ts: built; the real tests are named in ROADMAP.md.

#[test]
#[ignore = "hostile.fuzz: not complete; see ROADMAP.md"]
fn hostile_fuzz() {}

// hostile.limits: built; the real tests are named in ROADMAP.md.

#[test]
#[ignore = "reasm.ip: deferred; see ROADMAP.md"]
fn reasm_ip() {}

#[test]
#[ignore = "reasm.tcp: deferred; see ROADMAP.md"]
fn reasm_tcp() {}

#[test]
#[ignore = "etl.parse: deferred; see ROADMAP.md"]
fn etl_parse() {}
