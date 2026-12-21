//! A GPT with 4096-byte logical blocks, written by util-linux `sfdisk` 2.42.4 (not by this project), on 2026-12-13 in
//! WSL (Arch Linux), on a plain file in a temporary directory; no block device was involved. Made with:
//!
//! ```text
//! truncate -s 8M disk.img
//! sfdisk --sector-size 4096 --no-reread --no-tell-kernel disk.img <<'L'
//! label: gpt
//! label-id: 11111111-2222-3333-4444-555555555555
//! start=256, size=512, type=U, uuid=AAAAAAAA-0001-4000-8000-000000000001, name="diskkit-esp"
//! start=768, size=1024, type=L, uuid=AAAAAAAA-0002-4000-8000-000000000002, name="diskkit-data", attrs="RequiredPartition GUID:63"
//! L
//! head -c $((6*4096)) disk.img > head.bin
//! tail -c $((5*4096)) disk.img > tail.bin
//! ```
//!
//! `head.bin` is LBA 0 to 5 (protective MBR, primary header, 16,384-byte entry array) and `tail.bin` the last five
//! blocks (backup array and header). Every other byte of `disk.img` was zero, so [`image`] rebuilds the whole file
//! (SHA-256 `a128d99b2fa5b9449a51134d45142e2345c5da118c81def9f725d5e097eae7ee`, checked when it was made). Two runs of
//! the commands gave identical bytes. The expected values in the tests are what `sfdisk --json` printed for it.

/// The logical block size of the image.
pub const BLOCK: usize = 4096;
/// The image length in bytes: 2048 blocks.
pub const LEN: usize = 8 * 1024 * 1024;

pub const HEAD: &[u8] = include_bytes!("head.bin");
pub const TAIL: &[u8] = include_bytes!("tail.bin");

/// The whole disk image.
pub fn image() -> Vec<u8> {
    let mut d = vec![0u8; LEN];
    d[..HEAD.len()].copy_from_slice(HEAD);
    d[LEN - TAIL.len()..].copy_from_slice(TAIL);
    d
}
