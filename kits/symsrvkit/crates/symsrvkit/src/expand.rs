//! Expands a compressed symbol file (`name.pd_`, a Microsoft cabinet holding one file) with the sibling `cabkit`
//! reader, under hard caps on the compressed size, the expanded size and the number of files in the cabinet
//! (`docs/architecture.md` section 2; `docs/protocol.md` rows 11 to 13). The member's name is never used.

use std::io::{self, Read};

use cabkit::{Error, Limits, cab::Cabinet};

use crate::resolver::FetchError;

/// The caps on one compressed file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompressedLimits {
    /// The most bytes of cabinet read from an upstream.
    pub max_compressed: u64,
    /// The most bytes a cabinet may expand to, checked before and while it is expanded.
    pub max_expanded: u64,
}

impl Default for CompressedLimits {
    /// 256 MiB of cabinet and 1 GiB expanded.
    fn default() -> Self {
        Self {
            max_compressed: 256 << 20,
            max_expanded: 1 << 30,
        }
    }
}

/// Reads at most `limits.max_compressed` bytes of cabinet from `body`.
///
/// # Errors
///
/// [`FetchError::TooLarge`] when the body is longer; [`FetchError::Failed`] when it cannot be read to its end.
pub fn read_cabinet(body: &mut dyn Read, limits: &CompressedLimits) -> Result<Vec<u8>, FetchError> {
    let mut bytes = Vec::new();
    let mut capped = body.take(limits.max_compressed.saturating_add(1));
    match capped.read_to_end(&mut bytes) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::FileTooLarge => return Err(FetchError::TooLarge),
        Err(_) => return Err(FetchError::Failed),
    }
    if bytes.len() as u64 > limits.max_compressed {
        return Err(FetchError::TooLarge);
    }
    Ok(bytes)
}

/// The one file of the cabinet `bytes`.
///
/// # Errors
///
/// [`FetchError::TooLarge`] when the file would be larger than the cap, [`FetchError::Rejected`] when `bytes` is not
/// a cabinet holding exactly one file that decodes within the caps and the ratio limit.
pub fn expand(bytes: &[u8], limits: &CompressedLimits) -> Result<Vec<u8>, FetchError> {
    let cap = usize::try_from(limits.max_expanded).unwrap_or(usize::MAX);
    let cab_limits = Limits {
        max_input: bytes.len(),
        max_folders: 1,
        max_files: 1,
        max_member: cap,
        max_output: cap,
        ..Limits::default()
    };
    let refuse = |e: Error| match e {
        Error::LimitExceeded("member size" | "folder output") => FetchError::TooLarge,
        _ => FetchError::Rejected,
    };
    let cabinet = Cabinet::parse(bytes, &cab_limits).map_err(refuse)?;
    let [file] = cabinet.files() else {
        return Err(FetchError::Rejected);
    };
    let name = file.name.to_owned();
    cabinet.member(&name, &cab_limits).map_err(refuse)
}
