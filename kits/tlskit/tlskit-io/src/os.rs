//! The operating-system CSPRNG, the only `unsafe` in the workspace (owner decision 2026-12-04).
//!
//! The foreign functions are declared by hand (no `libc` crate; the workspace has no third-party dependency), from
//! the vendors' documentation, read on 2026-12-04: Windows `BCryptGenRandom` (Microsoft Learn), Linux `getrandom(2)`
//! (man7.org), and `getentropy(3)` (the FreeBSD manual page; the Apple, `NetBSD` and `DragonFly` pages were not read, so
//! those targets are unverified). Anything else returns an error: a missing source fails closed.
#![allow(unsafe_code)]

use tlskit::tls::RandomError;

/// Fills `out` completely with cryptographically secure random octets from the operating system.
///
/// # Errors
///
/// [`RandomError`] when the system call fails (or the target has no source declared here). `out` may then hold
/// partial output and must not be used.
pub fn fill_random(out: &mut [u8]) -> Result<(), RandomError> {
    sys::fill(out).map_err(|()| RandomError)
}

#[cfg(windows)]
mod sys {
    use core::ffi::c_void;

    #[link(name = "bcrypt")]
    unsafe extern "system" {
        // NTSTATUS BCryptGenRandom(BCRYPT_ALG_HANDLE, PUCHAR, ULONG, ULONG); a status below zero is a failure.
        fn BCryptGenRandom(alg: *mut c_void, buf: *mut u8, len: u32, flags: u32) -> i32;
    }

    /// `BCRYPT_USE_SYSTEM_PREFERRED_RNG`: `hAlgorithm` must then be NULL.
    const USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

    pub(super) fn fill(out: &mut [u8]) -> Result<(), ()> {
        for chunk in out.chunks_mut(1 << 30) {
            let len = u32::try_from(chunk.len()).map_err(|_| ())?;
            // SAFETY: `chunk` is a live, exclusively borrowed buffer of `len` octets, which is all the function
            // writes; the algorithm handle is NULL as the flag requires; the function keeps no pointer.
            let status = unsafe {
                BCryptGenRandom(
                    core::ptr::null_mut(),
                    chunk.as_mut_ptr(),
                    len,
                    USE_SYSTEM_PREFERRED_RNG,
                )
            };
            if status < 0 {
                return Err(());
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod sys {
    use core::ffi::{c_uint, c_void};
    use std::io::{ErrorKind, Read};

    unsafe extern "C" {
        // ssize_t getrandom(void *buf, size_t buflen, unsigned int flags); libc since glibc 2.25, always in musl.
        fn getrandom(buf: *mut c_void, buflen: usize, flags: c_uint) -> isize;
    }

    pub(super) fn fill(out: &mut [u8]) -> Result<(), ()> {
        let mut done = 0;
        while done < out.len() {
            // Up to 256 octets never come back short or interrupted once the pool is initialised (man page).
            let chunk = &mut out[done..];
            let want = chunk.len().min(256);
            // SAFETY: `chunk` is a live, exclusively borrowed buffer of at least `want` octets, which is the most
            // the call writes; flags 0 asks for the blocking urandom source; the call keeps no pointer.
            let n = unsafe { getrandom(chunk.as_mut_ptr().cast(), want, 0) };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                match e.kind() {
                    ErrorKind::Interrupted => continue,
                    // ENOSYS: a kernel before 3.17. The file is the documented alternative.
                    ErrorKind::Unsupported => {
                        return std::fs::File::open("/dev/urandom")
                            .and_then(|mut f| f.read_exact(&mut out[done..]))
                            .map_err(|_| ());
                    }
                    _ => return Err(()),
                }
            }
            // A short count is a partial fill: take it and ask again. Zero would spin forever, so it is a failure.
            let n = usize::try_from(n).map_err(|_| ())?;
            if n == 0 || n > want {
                return Err(());
            }
            done += n;
        }
        Ok(())
    }
}

#[cfg(any(
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
mod sys {
    use core::ffi::{c_int, c_void};

    unsafe extern "C" {
        // int getentropy(void *buf, size_t buflen); buflen at most 256, 0 on success.
        fn getentropy(buf: *mut c_void, buflen: usize) -> c_int;
    }

    pub(super) fn fill(out: &mut [u8]) -> Result<(), ()> {
        for chunk in out.chunks_mut(256) {
            // SAFETY: `chunk` is a live, exclusively borrowed buffer of `chunk.len()` (at most 256) octets, which is
            // all the call writes; it keeps no pointer.
            let r = unsafe { getentropy(chunk.as_mut_ptr().cast(), chunk.len()) };
            if r != 0 {
                return Err(());
            }
        }
        Ok(())
    }
}

#[cfg(not(any(
    windows,
    target_os = "linux",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
)))]
mod sys {
    pub(super) fn fill(_out: &mut [u8]) -> Result<(), ()> {
        Err(())
    }
}
