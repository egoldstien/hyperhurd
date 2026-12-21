//! Named link-layer header types, with the numbers of the initial registry in
//! `draft-ietf-opsawg-pcaplinktype-18`, section 2.2.1.
//!
//! Only a few are named. Any other number is kept as it is in [`LinkType`].

use crate::LinkType;

/// `LINKTYPE_NULL`: BSD loopback encapsulation.
pub const NULL: LinkType = LinkType(0);
/// `LINKTYPE_ETHERNET`: IEEE 802.3 Ethernet.
pub const ETHERNET: LinkType = LinkType(1);
/// `LINKTYPE_PPP`.
pub const PPP: LinkType = LinkType(9);
/// `LINKTYPE_RAW`: IP without link-layer headers.
pub const RAW: LinkType = LinkType(101);
/// `LINKTYPE_IEEE802_11`.
pub const IEEE802_11: LinkType = LinkType(105);
/// `LINKTYPE_LOOP`: OpenBSD loopback encapsulation.
pub const LOOP: LinkType = LinkType(108);
/// `LINKTYPE_LINUX_SLL`: Linux "cooked" capture encapsulation.
pub const LINUX_SLL: LinkType = LinkType(113);
/// `LINKTYPE_IPV4`: IPv4 without link-layer headers.
pub const IPV4: LinkType = LinkType(228);
/// `LINKTYPE_IPV6`: IPv6 without link-layer headers.
pub const IPV6: LinkType = LinkType(229);
/// `LINKTYPE_LINUX_SLL2`: Linux cooked capture encapsulation, version 2.
pub const LINUX_SLL2: LinkType = LinkType(276);
