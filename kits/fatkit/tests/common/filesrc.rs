//! A raw file as a byte source: opened read-only, read through positioned reads, never loaded whole.
#![allow(dead_code)]

use fatkit::{ByteSource, Error};

pub struct FileSource {
    pub file: std::fs::File,
    pub len: u64,
}

impl ByteSource for FileSource {
    fn len(&self) -> u64 {
        self.len
    }

    #[cfg(windows)]
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        use std::os::windows::fs::FileExt;
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(Error::Truncated)?;
        if end > self.len {
            return Err(Error::Truncated);
        }
        let mut done = 0;
        while done < buf.len() {
            let n = self
                .file
                .seek_read(&mut buf[done..], offset + done as u64)
                .map_err(|_| Error::Source)?;
            if n == 0 {
                return Err(Error::Truncated);
            }
            done += n;
        }
        Ok(())
    }

    #[cfg(unix)]
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        use std::os::unix::fs::FileExt;
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(Error::Truncated)?;
        if end > self.len {
            return Err(Error::Truncated);
        }
        self.file
            .read_exact_at(buf, offset)
            .map_err(|_| Error::Source)
    }
}

impl FileSource {
    pub fn open(path: &std::path::Path) -> Self {
        let file = std::fs::OpenOptions::new().read(true).open(path).unwrap();
        let len = file.metadata().unwrap().len();
        Self { file, len }
    }
}
