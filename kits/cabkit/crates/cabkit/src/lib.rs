//! A bounded, sans-I/O reader for Microsoft cabinet (MSCF) files: MSZIP and LZX, in safe Rust

pub mod cab;
pub mod error;
pub mod inflate;
pub mod limits;
pub mod lzx;
pub mod mszip;

pub use error::Error;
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
        assert_eq!(super::name(), "cabkit");
    }
}
