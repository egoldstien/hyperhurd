//! [`FileSource`]: a file opened read-only and read by position, as a [`ByteSource`] (`part.file`; PLAN.md owner
//! decision 3). Built only with the `std` feature, on Windows and Unix.
//!
//! This is the one module of the crate that does I/O. It opens exactly the path it is given, never writes, never creates
//! or truncates, and reads only the ranges asked for.

use crate::source::{self, ByteSource};
use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

/// A file opened read-only and read by position. Reads share no cursor, so `&FileSource` can be read from anywhere.
///
/// The length is the file's length when it was opened. A file that shrinks afterwards gives [`source::Error::Source`]
/// for the bytes it lost; bytes appended afterwards are not part of the source.
#[derive(Debug)]
pub struct FileSource {
    file: File,
    len: u64,
}

impl FileSource {
    /// Open the regular file at `path` for reading only. Symbolic links are followed. On Windows the file is opened with
    /// read, write and delete sharing, so a program that holds it open is never blocked.
    ///
    /// # Errors
    /// Any I/O error, and an error of kind [`io::ErrorKind::Other`] when the path is not a regular file (a directory, a
    /// device, a FIFO).
    pub fn open<P: AsRef<Path>>(path: P) -> io::Result<Self> {
        let path = path.as_ref();
        // Checked before `open`, so that opening a FIFO cannot block.
        if !std::fs::metadata(path)?.is_file() {
            return Err(not_regular());
        }
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE.
            options.share_mode(7);
        }
        let file = options.open(path)?;
        // Checked again on the handle: the path may have been replaced in between.
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(not_regular());
        }
        Ok(Self {
            file,
            len: meta.len(),
        })
    }

    /// One positioned read, which may return fewer bytes than asked.
    fn read_some(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        #[cfg(windows)]
        {
            std::os::windows::fs::FileExt::seek_read(&self.file, buf, offset)
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::FileExt::read_at(&self.file, buf, offset)
        }
    }
}

fn not_regular() -> io::Error {
    io::Error::other("not a regular file")
}

impl ByteSource for FileSource {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), source::Error> {
        let want = buf.len() as u64;
        let out = source::Error::OutOfRange { offset, len: want };
        let end = offset.checked_add(want).ok_or(out)?;
        if end > self.len {
            return Err(out);
        }
        let mut done = 0usize;
        while done < buf.len() {
            // `done < buf.len()` and `offset + buf.len()` fits, so this cannot overflow.
            match self.read_some(&mut buf[done..], offset + done as u64) {
                // The file shrank since it was opened.
                Ok(0) => return Err(source::Error::Source),
                Ok(n) => done += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return Err(source::Error::Source),
            }
        }
        Ok(())
    }
}
