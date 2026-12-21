//! The password and the derived key: both redact `Debug` and are wiped on drop (best effort, the same
//! `pemkit::zeroize` helpers the key structs use, `docs/notes/secrets.md` of pemkit).

use core::fmt;
use pemkit::zeroize::{Secret, zeroize_vec};

/// A password, an octet string (RFC 8018 section 5.2 treats `P` as octets). `Debug` shows nothing, not even the
/// length. The caller's own copy of the password is not reached.
pub struct Password(Vec<u8>);

impl Password {
    /// Copy `bytes` into a wiping buffer.
    #[must_use]
    pub fn new(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }

    /// The octets, for the key derivation.
    pub(crate) fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl From<&str> for Password {
    fn from(text: &str) -> Self {
        Self::new(text.as_bytes())
    }
}

impl Drop for Password {
    fn drop(&mut self) {
        zeroize_vec(&mut self.0);
    }
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Password(<redacted>)")
    }
}

/// Key material from PBKDF2 or `EVP_BytesToKey`. `Debug` shows nothing, not even the length.
pub struct DerivedKey(Secret);

impl DerivedKey {
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self(Secret::new(bytes))
    }

    /// The octets. The name is a reminder that the caller now holds a view of a secret.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.0.expose()
    }
}

impl fmt::Debug for DerivedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DerivedKey(<redacted>)")
    }
}

/// A buffer wiped on every exit path, including `?` returns.
pub(crate) struct Wiped(pub Vec<u8>);

impl Drop for Wiped {
    fn drop(&mut self) {
        zeroize_vec(&mut self.0);
    }
}
