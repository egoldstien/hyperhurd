#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

pub mod authorize;
pub mod evaluate;
pub mod hash;
pub mod ieit;
pub mod mode;
pub mod model;
pub mod ms;
pub mod revocation;
pub mod sbat;
pub mod seam;
pub mod types;
pub mod verdict;

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "sbkit");
    }
}
