//! Disk image conversion and inspection in Rust: raw, VHD, VHDX, later qcow2; the qemu-img role

pub mod vhd;

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "imgkit");
    }
}
