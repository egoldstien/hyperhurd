//! Reading file data: a file is the first `DIR_FileSize` bytes of its cluster chain
//! (`fat.read.file`, `docs/sources.md` S14, S20, S31).
//!
//! The size field and the chain can disagree (the text does not say what a reader does, S34).
//! Policy (D-F4): reads are clamped to what both allow, and [`Volume::file_report`] says how
//! they differ.

use crate::chain::{Chain, chain_len};
use crate::dir::Entry;
use crate::dirent::ShortClass;
use crate::volume::Volume;
use crate::{ByteSource, Error};

/// How a file's size field compares with its cluster chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SizeReport {
    /// `DIR_FileSize`.
    pub size: u32,
    /// Clusters in the chain (zero when the first cluster is 0).
    pub chain_clusters: u32,
    /// Bytes the chain can hold.
    pub chain_bytes: u64,
    /// The size field claims more bytes than the chain holds: reads are clamped to the chain.
    pub size_exceeds_chain: bool,
    /// The chain has clusters the size does not need (including a zero-size file that has a cluster).
    pub chain_longer_than_size: bool,
}

impl<S: ByteSource> Volume<S> {
    /// Compare a file's size with its chain (`D-F4`).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a directory; the chain errors of [`chain_len`].
    pub fn file_report(&self, e: &Entry) -> Result<SizeReport, Error> {
        if e.class() != ShortClass::File {
            return Err(Error::Invalid("not a file"));
        }
        let geo = self.geometry();
        let clusters = chain_len(&self.src, geo, e.first_cluster)?;
        let chain_bytes = u64::from(clusters) * geo.cluster_bytes();
        let size = e.size();
        let needed = u64::from(size).div_ceil(geo.cluster_bytes());
        Ok(SizeReport {
            size,
            chain_clusters: clusters,
            chain_bytes,
            size_exceeds_chain: u64::from(size) > chain_bytes,
            chain_longer_than_size: u64::from(clusters) > needed,
        })
    }

    /// Read up to `buf.len()` bytes of the file starting at `offset`; returns how many bytes were read.
    /// Zero means the end of the file (or of the chain, if the size field claims more than the chain holds).
    ///
    /// The work is bounded by the chain length (at most the cluster count) and by `buf.len()`; nothing is
    /// allocated. Each call walks the chain from its start: to read a file in pieces use [`Volume::file_reader`].
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a directory or other non-file; chain errors ([`Error::Corrupt`]) and source errors.
    pub fn read_file(&self, e: &Entry, offset: u64, buf: &mut [u8]) -> Result<usize, Error> {
        let mut reader = self.file_reader(e)?;
        reader.seek(offset);
        reader.read(buf)
    }

    /// A reader of the file that keeps its place in the cluster chain, so that reading the file in order
    /// follows each link once.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a directory or other non-file.
    pub fn file_reader(&self, e: &Entry) -> Result<FileReader<'_, S>, Error> {
        if e.class() != ShortClass::File {
            return Err(Error::Invalid("not a file"));
        }
        Ok(FileReader {
            vol: self,
            first_cluster: e.first_cluster,
            size: u64::from(e.size()),
            position: 0,
            chain: Chain::new(&self.src, self.geometry(), e.first_cluster),
            at: None,
        })
    }
}

/// A position in one file of a volume, made by [`Volume::file_reader`]. It allocates nothing.
#[derive(Debug)]
pub struct FileReader<'a, S: ByteSource> {
    vol: &'a Volume<S>,
    first_cluster: u32,
    size: u64,
    position: u64,
    chain: Chain<'a, S>,
    /// The last cluster the chain yielded, and its index in the file.
    at: Option<(u64, u32)>,
}

impl<S: ByteSource> FileReader<'_, S> {
    /// The offset in the file of the next byte [`FileReader::read`] returns.
    #[must_use]
    pub const fn position(&self) -> u64 {
        self.position
    }

    /// Move to `offset`, which may be past the end. Nothing is read until the next [`FileReader::read`];
    /// moving back to an earlier cluster makes that read walk the chain from its start again.
    pub const fn seek(&mut self, offset: u64) {
        self.position = offset;
    }

    /// Read from the position and advance it by the count returned, as [`Volume::read_file`] does at an
    /// offset. Zero means the end of the file or of its chain. On an error the position does not move.
    ///
    /// # Errors
    ///
    /// Chain errors ([`Error::Corrupt`]) and source errors.
    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, Error> {
        if self.position >= self.size || buf.is_empty() || self.first_cluster == 0 {
            return Ok(0);
        }
        let want =
            usize::try_from((self.size - self.position).min(buf.len() as u64)).unwrap_or(buf.len());
        let geo = self.vol.geometry();
        let cb = geo.cluster_bytes();
        let mut done = 0usize;
        while done < want {
            let offset = self.position + done as u64;
            let Some(cluster) = self.cluster(offset / cb)? else {
                break;
            };
            let within = offset % cb;
            let room = usize::try_from(cb - within).unwrap_or(usize::MAX);
            let n = room.min(want - done);
            let at = geo
                .cluster_offset(cluster)?
                .checked_add(within)
                .ok_or(Error::Invalid("cluster offset"))?;
            self.vol.src.read_at(at, &mut buf[done..done + n])?;
            done += n;
        }
        self.position += done as u64;
        Ok(done)
    }

    fn restart(&mut self) {
        self.chain = Chain::new(&self.vol.src, self.vol.geometry(), self.first_cluster);
        self.at = None;
    }

    /// The cluster at `index` of the chain, `None` when the chain ends before it.
    fn cluster(&mut self, index: u64) -> Result<Option<u32>, Error> {
        if self.at.is_some_and(|(held, _)| held > index) {
            self.restart();
        }
        loop {
            if let Some((held, cluster)) = self.at {
                if held == index {
                    return Ok(Some(cluster));
                }
            }
            match self.chain.next() {
                None => return Ok(None),
                // A walk ends at its first error; start over so that asking again reports it again.
                Some(Err(err)) => {
                    self.restart();
                    return Err(err);
                }
                Some(Ok(cluster)) => {
                    self.at = Some((self.at.map_or(0, |(held, _)| held + 1), cluster));
                }
            }
        }
    }
}
