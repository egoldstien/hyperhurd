//! Strict, bounded, dependency-free RFC 8259 JSON codec.

mod encode;
mod error;
mod options;
mod parse;
mod value;

pub use encode::encode;
pub use error::{Error, ErrorKind, LimitKind};
pub use options::{BigIntegers, DuplicateKeys, EncodeOptions, Limits, Options};
pub use parse::parse;
pub use value::{Number, Value};

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "jsoncore");
    }
}
