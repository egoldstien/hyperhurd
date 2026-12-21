//! Caching symbol-server proxy with an MCP interface: resolves PDBs by GUID and age from local stores, a cache or an allow-listed upstream

pub mod key;
pub mod net;
pub mod pdb;
pub mod pe;
pub mod resolver;
pub mod store;

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "symkit");
    }
}
