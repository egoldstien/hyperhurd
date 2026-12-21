//! The disk an image file stands for: the file's own bytes, or the virtual disk inside a VHDX (`vhdkit`). Both are
//! read with positioned reads from a file opened read-only; the image is never loaded whole and never written.

use std::fs::{File, OpenOptions};

use diskkit::source::{ByteSource, Error};
use vhdkit::disk::{Image, OpenOptions as VhdxOptions};
use vhdkit::header::FileTypeIdentifier;

/// An image file opened read-only.
pub struct ImageFile {
    file: File,
    len: u64,
}

impl ImageFile {
    pub fn open(path: &str) -> Result<Self, String> {
        let file = OpenOptions::new()
            .read(true)
            .open(path)
            .map_err(|e| format!("{path}: {e}"))?;
        let len = file.metadata().map_err(|e| format!("{path}: {e}"))?.len();
        Ok(Self { file, len })
    }

    /// Fill `buf` from `offset`. `None` when the range is outside the file, `Some(Err)` when reading failed.
    fn fill(&self, offset: u64, buf: &mut [u8]) -> Option<Result<(), ()>> {
        if offset.checked_add(buf.len() as u64)? > self.len {
            return None;
        }
        let mut done = 0usize;
        while done < buf.len() {
            match read_some(&self.file, &mut buf[done..], offset + done as u64) {
                // the file shrank under us
                Ok(0) | Err(_) => return Some(Err(())),
                Ok(n) => done += n,
            }
        }
        Some(Ok(()))
    }
}

#[cfg(windows)]
fn read_some(file: &File, buf: &mut [u8], at: u64) -> std::io::Result<usize> {
    use std::os::windows::fs::FileExt;
    file.seek_read(buf, at)
}

#[cfg(unix)]
fn read_some(file: &File, buf: &mut [u8], at: u64) -> std::io::Result<usize> {
    use std::os::unix::fs::FileExt;
    file.read_at(buf, at)
}

impl vhdkit::ByteSource for ImageFile {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), vhdkit::Error> {
        match self.fill(offset, buf) {
            Some(Ok(())) => Ok(()),
            Some(Err(())) => Err(vhdkit::Error::Source),
            None => Err(vhdkit::Error::Truncated),
        }
    }
}

/// The bytes a partition table or a volume is read from.
pub enum Disk {
    /// The file as it is.
    Raw(ImageFile),
    /// The virtual disk of a VHDX file.
    Vhdx(Box<Image<ImageFile>>),
}

impl Disk {
    /// The file's own bytes, whatever they hold.
    pub fn raw(path: &str) -> Result<Self, String> {
        ImageFile::open(path).map(Self::Raw)
    }

    /// The disk the file stands for: the virtual disk when the file starts with the VHDX file type identifier,
    /// else the file itself.
    ///
    /// A VHDX whose log must be replayed is replayed in memory (`vhdkit`; the file is not changed). A differencing
    /// VHDX is refused: its parent is named by a path inside the image, and no such path is followed.
    pub fn detect(path: &str) -> Result<Self, String> {
        let file = ImageFile::open(path)?;
        if FileTypeIdentifier::read(&file).is_err() {
            return Ok(Self::Raw(file));
        }
        let image = Image::open(file, &VhdxOptions::new().with_log_replay(true))
            .map_err(|e| format!("{path}: not a usable VHDX: {e}"))?;
        if image.has_parent() {
            return Err(format!(
                "{path}: differencing VHDX (it has a parent) is not supported: no parent path from an image is followed"
            ));
        }
        if image.log_replayed() {
            warn!(
                "fatkit-cli: {path}: the VHDX log was replayed in memory; the file was not changed"
            );
        }
        Ok(Self::Vhdx(Box::new(image)))
    }

    /// The logical sector size the image records; a raw image records none.
    pub fn sector_size(&self) -> Option<u32> {
        match self {
            Self::Raw(_) => None,
            Self::Vhdx(image) => Some(image.logical_sector_size()),
        }
    }
}

impl ByteSource for Disk {
    fn len(&self) -> u64 {
        match self {
            Self::Raw(file) => file.len,
            Self::Vhdx(image) => image.virtual_size(),
        }
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        let out = Error::OutOfRange {
            offset,
            len: buf.len() as u64,
        };
        let end = offset.checked_add(buf.len() as u64).ok_or(out)?;
        if end > ByteSource::len(self) {
            return Err(out);
        }
        match self {
            Self::Raw(file) => match file.fill(offset, buf) {
                Some(Ok(())) => Ok(()),
                _ => Err(Error::Source),
            },
            // the range was checked above, so any failure is the image's own
            Self::Vhdx(image) => image.read_at(offset, buf).map_err(|_| Error::Source),
        }
    }
}
