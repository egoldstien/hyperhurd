#![doc = include_str!("../README.md")]
#![no_std]

pub mod auth;
pub mod boot;
pub mod error;
pub mod esp;
pub mod ffs;
pub mod fv;
pub mod guid;
pub mod sig;
pub mod text;
pub mod var;
pub mod varstore;

pub use error::Error;
pub use guid::Guid;

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "efikit");
    }
}
