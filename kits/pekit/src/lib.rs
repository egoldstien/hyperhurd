#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

pub mod bytes;
pub mod cert;
pub mod debug;
pub mod digest;
pub mod error;
pub mod header;
pub mod image;
pub mod limits;
pub mod section;

pub use error::{Error, Result};
pub use image::Image;
pub use limits::Limits;

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "pekit");
    }
}
