#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

pub mod bls;
pub mod eltorito;
pub mod grub;
mod lines;
pub mod loader;
pub mod mbr;
pub mod sbat;
pub mod sector;
pub mod vbr;
pub mod version;
pub mod win;

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}
