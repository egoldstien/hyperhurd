//! pcapkit: reader and writer for packet capture files (classic pcap and pcapng) and a decoder
//! for the headers inside them.
//!
//! The decode path is sans-I/O: it takes byte slices and returns values or errors. See the
//! repository `PLAN.md` for scope and `ROADMAP.md` for the obligation matrix.

pub mod decode;
pub mod flow;
pub mod limits;
pub mod link;
pub mod net;
pub mod pcap;
pub mod pcapng;
mod types;

pub use types::{LinkType, Timestamp};

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "pcapkit");
    }
}
