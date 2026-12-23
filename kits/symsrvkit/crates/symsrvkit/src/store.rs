//! The cache store and the local indexes: path building, atomic writes, verification, quarantine, negative entries,
//! eviction and fsck (`docs/architecture.md` sections 3 to 6).
//!
//! The layout is one-tier, `<root>/<file lower-cased>/<ID>/<file as first stored>`; a change of layout is a change of
//! `Store::entry_dir` (decision `own.ghidra-layout`). This module reads no PDB structure: the binding key comes from a
//! [`BindingKeyReader`].

use core::fmt;
use cryptokit::hash::Hash as _;
use cryptokit::sha2::Sha256;
use std::collections::HashMap;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::resolver::{Cache, Check, Content, Found, Index};
use pdbkit::key::{FileName, SymbolId, SymbolKey};

const MSF_MAGIC: &[u8; 32] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";
const TMP: &str = ".tmp";
const REJECTED: &str = ".rejected";
const META: &str = ".meta";
const NEGATIVE: &str = ".negative";
/// Reserved by the symbol-store layout; refused as a file name.
const ADMIN: &str = "000admin";
const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_SCAN_DEPTH: usize = 16;
const MAX_SCAN_FILES: usize = 1_000_000;
/// Refusals remembered at once.
const MAX_REFUSED: usize = 1024;

/// A readable, seekable byte source.
pub trait ReadSeek: Read + Seek {}

impl<T: Read + Seek + ?Sized> ReadSeek for T {}

/// Why a file's binding key could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unreadable;

/// Reads the id a symbol file is bound to (for a PDB, the GUID then the age) from an open file.
pub trait BindingKeyReader: Send + Sync {
    /// The id of `file`, which is positioned at its start.
    ///
    /// # Errors
    ///
    /// [`Unreadable`] when no binding key can be read.
    fn binding_id(&self, file: &mut dyn ReadSeek) -> Result<SymbolId, Unreadable>;
}

/// The time source, injected so that expiry and eviction are testable without sleeping.
pub trait Clock: Send + Sync {
    /// The current time.
    fn now(&self) -> SystemTime;
}

impl<T: Clock + ?Sized> Clock for Arc<T> {
    fn now(&self) -> SystemTime {
        (**self).now()
    }
}

/// The operating system's clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
}

/// Limits and lifetimes; the defaults are those of `docs/architecture.md` section 6.
#[derive(Debug, Clone, Copy)]
pub struct Config {
    /// The largest file accepted.
    pub max_file_bytes: u64,
    /// The negative TTL.
    pub negative_ttl: Duration,
    /// The negative TTL after [`Config::repeat_misses`] consecutive misses.
    pub negative_ttl_repeated: Duration,
    /// How many consecutive misses select the longer TTL.
    pub repeat_misses: u32,
    /// How long a quarantined file is kept.
    pub rejected_ttl: Duration,
    /// The size cap of the quarantine.
    pub rejected_max_bytes: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_file_bytes: 2 << 30,
            negative_ttl: Duration::from_secs(60 * 60),
            negative_ttl_repeated: DAY,
            repeat_misses: 3,
            rejected_ttl: DAY * 7,
            rejected_max_bytes: 4 << 30,
        }
    }
}

/// Why a file failed verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// A `.pdb` without the MSF 7.00 magic.
    NotMsf,
    /// No binding key could be read.
    Unreadable,
    /// The binding key is not the requested id.
    KeyMismatch,
    /// The same GUID with a greater age than requested (`own.age-policy`: rejected).
    AgeNewer,
}

impl Reason {
    /// The suffix of the quarantined file.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotMsf => "not-msf",
            Self::Unreadable => "unreadable",
            Self::KeyMismatch => "key-mismatch",
            Self::AgeNewer => "age-newer",
        }
    }
}

/// Why a store operation failed. No variant carries an absolute path.
#[derive(Debug)]
pub enum StoreError {
    /// The key's path is reserved, crosses a link or reparse point, or leaves the root.
    Path,
    /// The content is larger than the cap.
    TooLarge,
    /// The content failed verification and was quarantined.
    Rejected(Reason),
    /// An I/O error.
    Io(io::Error),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Path => f.write_str("path refused"),
            Self::TooLarge => f.write_str("file is larger than the size cap"),
            Self::Rejected(reason) => write!(f, "file rejected: {}", reason.as_str()),
            Self::Io(error) => write!(f, "i/o error: {}", error.kind()),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<io::Error> for StoreError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// What is recorded about a cached file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    /// The upstream name, or `fsck` for a rebuilt record.
    pub source: String,
    /// When it was stored, in seconds since the Unix epoch.
    pub fetched_at: u64,
    /// Lower-case hex.
    pub sha256: String,
    /// Bytes.
    pub size: u64,
    /// Seconds since the Unix epoch.
    pub last_access: u64,
}

impl Meta {
    fn to_json(&self) -> String {
        format!(
            "{{\"source\":\"{}\",\"fetched_at\":{},\"sha256\":\"{}\",\"size\":{},\"last_access\":{}}}\n",
            self.source, self.fetched_at, self.sha256, self.size, self.last_access
        )
    }

    /// Reads back only what [`Meta::to_json`] writes; anything else is `None` and is rebuilt by fsck.
    fn from_json(text: &str) -> Option<Self> {
        let field = |name: &str| {
            let rest = text.split_once(&format!("\"{name}\":"))?.1;
            Some(rest.split([',', '}']).next()?.trim_matches('"'))
        };
        let meta = Self {
            source: clean_source(field("source")?),
            fetched_at: field("fetched_at")?.parse().ok()?,
            sha256: field("sha256")?.to_owned(),
            size: field("size")?.parse().ok()?,
            last_access: field("last_access")?.parse().ok()?,
        };
        (meta.sha256.len() == 64 && meta.sha256.bytes().all(|b| b.is_ascii_hexdigit()))
            .then_some(meta)
    }
}

fn clean_source(source: &str) -> String {
    source
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "._-".contains(*c))
        .take(64)
        .collect()
}

/// What to evict.
#[derive(Debug, Clone, Copy, Default)]
pub struct EvictRequest {
    /// When the cache is larger than this, evict least recently used down to 90 percent of it.
    pub max_bytes: Option<u64>,
    /// Evict entries not accessed for longer than this.
    pub older_than: Option<Duration>,
    /// Report without deleting.
    pub dry_run: bool,
}

/// What an eviction did, or would do.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvictReport {
    /// Store-relative paths.
    pub evicted: Vec<String>,
    /// Their total size.
    pub bytes: u64,
    /// Entries kept because a reader holds them.
    pub busy: usize,
}

/// What fsck found and did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FsckReport {
    /// Files seen in the tree.
    pub entries: usize,
    /// Metadata records written again.
    pub rebuilt: usize,
    /// Metadata records with no file, removed.
    pub orphans: usize,
    /// Files that failed verification and were quarantined.
    pub rejected: usize,
    /// Links and reparse points left alone.
    pub links: usize,
    /// Stale temporary directories removed.
    pub temporaries: usize,
}

/// What the cache holds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Cached files.
    pub entries: usize,
    /// Their total size.
    pub bytes: u64,
    /// Negative entries, live or expired.
    pub negative_entries: usize,
    /// Quarantined files.
    pub rejected: usize,
    /// The earliest modification time of a cached file.
    pub oldest: Option<SystemTime>,
}

type Pins = Arc<Mutex<HashMap<PathBuf, usize>>>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Keeps an entry from being evicted while it lives.
#[derive(Debug)]
pub struct Pin {
    pins: Pins,
    dir: PathBuf,
}

impl Drop for Pin {
    fn drop(&mut self) {
        let mut pins = lock(&self.pins);
        if let Some(count) = pins.get_mut(&self.dir) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                pins.remove(&self.dir);
            }
        }
    }
}

/// A temporary directory holding one file, removed on drop unless it was renamed into place.
struct Temp(PathBuf);

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The cache under one root directory.
pub struct Store {
    root: PathBuf,
    config: Config,
    clock: Box<dyn Clock>,
    reader: Arc<dyn BindingKeyReader>,
    sync: fn(&File) -> io::Result<()>,
    pins: Pins,
    sequence: AtomicU64,
    refused: Mutex<HashMap<PathBuf, SystemTime>>,
}

impl Store {
    /// Opens the cache at `root`, creating it.
    ///
    /// # Errors
    ///
    /// [`StoreError::Io`] when the directory cannot be created or resolved.
    pub fn open(
        root: &Path,
        config: Config,
        clock: Box<dyn Clock>,
        reader: Arc<dyn BindingKeyReader>,
    ) -> Result<Self, StoreError> {
        fs::create_dir_all(root)?;
        Ok(Self {
            root: fs::canonicalize(root)?,
            config,
            clock,
            reader,
            sync: File::sync_all,
            pins: Pins::default(),
            sequence: AtomicU64::new(0),
            refused: Mutex::default(),
        })
    }

    /// Replaces the call that makes a temporary file durable, for tests of the write order.
    #[must_use]
    pub fn with_sync(mut self, sync: fn(&File) -> io::Result<()>) -> Self {
        self.sync = sync;
        self
    }

    /// The one place a key becomes a path, relative to the root: `<file lower-cased>/<ID>`.
    fn entry_dir(key: &SymbolKey) -> Result<PathBuf, StoreError> {
        let file = key.file.folded();
        if file == ADMIN {
            return Err(StoreError::Path);
        }
        Ok(Path::new(&file).join(key.id.as_str()))
    }

    /// The absolute path of `relative`, refused if any existing part of it is a link or resolves outside the root.
    fn inside(&self, relative: &Path) -> Result<PathBuf, StoreError> {
        resolve_inside(&self.root, relative)
    }

    fn unix_now(&self) -> u64 {
        seconds(self.clock.now())
    }

    fn temp_dir(&self) -> Result<Temp, StoreError> {
        let base = self.inside(Path::new(TMP))?;
        fs::create_dir_all(&base)?;
        loop {
            let n = self.sequence.fetch_add(1, Ordering::Relaxed);
            let dir = base.join(format!("{}-{n}", std::process::id()));
            match fs::create_dir(&dir) {
                Ok(()) => return Ok(Temp(dir)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Writes a small file under the root through a temporary and a rename.
    fn write_small(&self, relative: &Path, text: &str) -> Result<(), StoreError> {
        let path = self.inside(relative)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let temp = self.temp_dir()?;
        let staged = temp.0.join("record");
        fs::write(&staged, text)?;
        fs::rename(&staged, &path)?;
        Ok(())
    }

    fn meta_path(entry: &Path) -> PathBuf {
        let mut path = Path::new(META).join(entry).into_os_string();
        path.push(".json");
        path.into()
    }

    fn read_meta(&self, entry: &Path) -> Option<Meta> {
        let path = self.inside(&Self::meta_path(entry)).ok()?;
        Meta::from_json(&read_small(&path)?)
    }

    fn check(&self, key: &SymbolKey, file: &mut File) -> Result<(), Reason> {
        verify(&*self.reader, key, file)
    }

    /// Stores `content` under `key`: temporary file, sync, verification, then a rename into place. The first verified
    /// writer wins; a later one is discarded.
    ///
    /// # Errors
    ///
    /// [`StoreError::Rejected`] after quarantining content that fails verification, [`StoreError::TooLarge`],
    /// [`StoreError::Path`] or [`StoreError::Io`].
    pub fn put(
        &self,
        key: &SymbolKey,
        content: &mut dyn Read,
        source: &str,
    ) -> Result<Meta, StoreError> {
        let entry = Self::entry_dir(key)?;
        let dir = self.inside(&entry)?;
        let temp = self.temp_dir()?;
        let staged = temp.0.join(key.file.as_str());
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&staged)?;
        let mut hash = Sha256::new();
        let mut size = 0_u64;
        let mut buffer = vec![0; 64 * 1024];
        loop {
            let n = match content.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            let chunk = buffer.get(..n).ok_or(StoreError::TooLarge)?;
            size = size.saturating_add(n as u64);
            if size > self.config.max_file_bytes {
                return Err(StoreError::TooLarge);
            }
            hash.update(chunk);
            file.write_all(chunk)?;
        }
        file.flush()?;
        (self.sync)(&file)?;
        let sha256 = hex(hash.finalize().as_bytes());
        let verdict = self.check(key, &mut file);
        drop(file);
        if let Err(reason) = verdict {
            self.quarantine(&staged, &sha256, reason)?;
            return Err(StoreError::Rejected(reason));
        }
        let now = self.unix_now();
        let meta = Meta {
            source: clean_source(source),
            fetched_at: now,
            sha256,
            size,
            last_access: now,
        };
        if !self.publish(key, &temp, &dir)? {
            return Ok(self.read_meta(&entry).unwrap_or(meta));
        }
        self.write_small(&Self::meta_path(&entry), &meta.to_json())?;
        self.clear_negative(key)?;
        Ok(meta)
    }

    /// Renames the temporary directory to the entry directory. A rename onto a directory that holds a file fails, which
    /// makes the first writer win without a window. `false` when a verified file was already there.
    fn publish(&self, key: &SymbolKey, temp: &Temp, dir: &Path) -> Result<bool, StoreError> {
        if let Some(parent) = dir.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut attempts = 0_u64;
        loop {
            let error = match fs::rename(&temp.0, dir) {
                Ok(()) => return Ok(true),
                Err(e) => e,
            };
            if let Some(existing) = entry_file(dir, &key.file) {
                let mut file = open_no_follow(&existing)?;
                match self.check(key, &mut file) {
                    Ok(()) => return Ok(false),
                    Err(reason) => {
                        let sha256 = hash_of(&mut file)?;
                        drop(file);
                        self.quarantine(&existing, &sha256, reason)?;
                    }
                }
            }
            // Only succeeds on an empty directory, so it cannot remove another writer's file.
            let _ = fs::remove_dir(dir);
            attempts += 1;
            if attempts > 5 {
                return Err(error.into());
            }
            std::thread::sleep(Duration::from_millis(attempts));
        }
    }

    fn quarantine(&self, path: &Path, sha256: &str, reason: Reason) -> Result<(), StoreError> {
        let rejected = self.inside(Path::new(REJECTED))?;
        fs::create_dir_all(&rejected)?;
        // The lifetime runs from now, not from when the file was written.
        OpenOptions::new()
            .write(true)
            .open(path)?
            .set_modified(self.clock.now())?;
        fs::rename(path, rejected.join(format!("{sha256}.{}", reason.as_str())))?;
        self.sweep_rejected()
    }

    /// Removes quarantined files past their lifetime, then the oldest while the quarantine is over its cap.
    fn sweep_rejected(&self) -> Result<(), StoreError> {
        let dir = self.inside(Path::new(REJECTED))?;
        let mut files = Vec::new();
        for path in children(&dir) {
            if let Ok(m) = fs::symlink_metadata(&path) {
                if m.is_file() && !is_link(&m) {
                    files.push((m.modified().unwrap_or(UNIX_EPOCH), m.len(), path));
                }
            }
        }
        files.sort();
        let mut total: u64 = files.iter().map(|f| f.1).sum();
        let now = self.clock.now();
        for (modified, size, path) in files {
            let expired = now
                .duration_since(modified)
                .is_ok_and(|age| age > self.config.rejected_ttl);
            if expired || total > self.config.rejected_max_bytes {
                fs::remove_file(path)?;
                total = total.saturating_sub(size);
            }
        }
        Ok(())
    }

    /// The cached file for `key`, pinned against eviction while the result lives. Records the access.
    ///
    /// # Errors
    ///
    /// [`StoreError::Path`] or [`StoreError::Io`].
    pub fn get(&self, key: &SymbolKey) -> Result<Option<Found>, StoreError> {
        self.open_entry(key, true)
    }

    /// As [`Store::get`], but writes nothing: the access time is left as it was.
    ///
    /// # Errors
    ///
    /// [`StoreError::Path`] or [`StoreError::Io`].
    pub fn peek(&self, key: &SymbolKey) -> Result<Option<Found>, StoreError> {
        self.open_entry(key, false)
    }

    fn open_entry(&self, key: &SymbolKey, touch: bool) -> Result<Option<Found>, StoreError> {
        let entry = Self::entry_dir(key)?;
        let dir = self.inside(&entry)?;
        let (file, path, pin) = {
            let mut pins = lock(&self.pins);
            let Some(path) = entry_file(&dir, &key.file) else {
                return Ok(None);
            };
            let file = open_no_follow(&path)?;
            *pins.entry(dir.clone()).or_insert(0) += 1;
            let pin = Pin {
                pins: Arc::clone(&self.pins),
                dir,
            };
            (file, path, pin)
        };
        let size = file.metadata()?.len();
        // Nothing is served, or said to match, on the strength of where it lies: the key is read from the open file
        // every time. A file that fails is a miss, and `put` or `fsck` quarantines it.
        let mut file = file;
        if size > self.config.max_file_bytes || self.check(key, &mut file).is_err() {
            return Ok(None);
        }
        file.seek(SeekFrom::Start(0))?;
        // A record of another size describes another file.
        let mut meta = self.read_meta(&entry).filter(|m| m.size == size);
        if let Some(meta) = meta.as_mut().filter(|_| touch) {
            meta.last_access = self.unix_now();
            // A lost access time only affects eviction order.
            let _ = self.write_small(&Self::meta_path(&entry), &meta.to_json());
        }
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
        Ok(Some(Found {
            relpath: name.map(|n| relpath(&entry.join(n))),
            size,
            sha256: meta.as_ref().map(|m| m.sha256.clone()),
            checks: checks_for(&key.file),
            fetched_at: meta
                .as_ref()
                .and_then(|m| UNIX_EPOCH.checked_add(Duration::from_secs(m.fetched_at))),
            upstream: meta.map(|m| m.source),
            content: Some(Content {
                file,
                pin: Some(pin),
            }),
        }))
    }

    fn negative_path(key: &SymbolKey) -> Result<PathBuf, StoreError> {
        Ok(Path::new(NEGATIVE).join(Self::entry_dir(key)?))
    }

    /// The expiry and consecutive miss count of the negative entry, live or not.
    fn negative(&self, key: &SymbolKey) -> Option<(SystemTime, u32)> {
        let path = self.inside(&Self::negative_path(key).ok()?).ok()?;
        let text = read_small(&path)?;
        let (expiry, count) = text.trim().split_once(' ')?;
        Some((
            UNIX_EPOCH.checked_add(Duration::from_secs(expiry.parse().ok()?))?,
            count.parse().ok()?,
        ))
    }

    /// Until when `key` is known to be absent, if that is still in the future.
    #[must_use]
    pub fn negative_until(&self, key: &SymbolKey) -> Option<SystemTime> {
        let (expiry, _) = self.negative(key)?;
        (expiry > self.clock.now()).then_some(expiry)
    }

    /// Records that every upstream answered "not found" (never call this for an error or a timeout). Returns the expiry.
    ///
    /// # Errors
    ///
    /// [`StoreError::Path`] or [`StoreError::Io`].
    pub fn record_miss(&self, key: &SymbolKey) -> Result<SystemTime, StoreError> {
        let count = self.negative(key).map_or(0, |n| n.1).saturating_add(1);
        let ttl = if count >= self.config.repeat_misses {
            self.config.negative_ttl_repeated
        } else {
            self.config.negative_ttl
        };
        let expiry = self.unix_now().saturating_add(ttl.as_secs());
        self.write_small(&Self::negative_path(key)?, &format!("{expiry} {count}\n"))?;
        UNIX_EPOCH
            .checked_add(Duration::from_secs(expiry))
            .ok_or(StoreError::Path)
    }

    /// Whether content offered for `key` failed verification less than [`Config::negative_ttl`] ago, so that the
    /// same download is not made for every request. Held in memory: a restart forgets it.
    #[must_use]
    pub fn refused(&self, key: &SymbolKey) -> bool {
        let Ok(entry) = Self::entry_dir(key) else {
            return false;
        };
        let now = self.clock.now();
        lock(&self.refused)
            .get(&entry)
            .is_some_and(|until| *until > now)
    }

    /// Records that content offered for `key` failed verification.
    pub fn record_rejected(&self, key: &SymbolKey) {
        let now = self.clock.now();
        let (Ok(entry), Some(until)) = (
            Self::entry_dir(key),
            now.checked_add(self.config.negative_ttl),
        ) else {
            return;
        };
        let mut refused = lock(&self.refused);
        refused.retain(|_, until| *until > now);
        if refused.len() >= MAX_REFUSED {
            refused.clear();
        }
        refused.insert(entry, until);
    }

    /// Forgets the negative entry of `key`, its miss count and any refusal.
    ///
    /// # Errors
    ///
    /// [`StoreError::Path`] or [`StoreError::Io`].
    pub fn clear_negative(&self, key: &SymbolKey) -> Result<(), StoreError> {
        lock(&self.refused).remove(&Self::entry_dir(key)?);
        match fs::remove_file(self.inside(&Self::negative_path(key)?)?) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    /// Every `(entry directory relative to the root, file)` in the tree, and the number of links passed over.
    fn entries(&self) -> (Vec<(PathBuf, PathBuf)>, usize) {
        let (mut found, mut links) = (Vec::new(), 0);
        let mut plain = |path: &Path, directory: bool| match fs::symlink_metadata(path) {
            Ok(m) if is_link(&m) => {
                links += 1;
                false
            }
            Ok(m) => m.is_dir() == directory,
            Err(_) => false,
        };
        for name_dir in children(&self.root) {
            let Some(name) = name_dir.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Ok(file_name) = FileName::new(name) else {
                continue;
            };
            if file_name.folded() == ADMIN || !plain(&name_dir, true) {
                continue;
            }
            for id_dir in children(&name_dir) {
                let id = id_dir.file_name().and_then(|n| n.to_str());
                if id.is_none_or(|id| SymbolId::new(id).is_err()) || !plain(&id_dir, true) {
                    continue;
                }
                for file in children(&id_dir) {
                    if plain(&file, false) {
                        if let Ok(entry) = id_dir.strip_prefix(&self.root) {
                            found.push((entry.to_path_buf(), file));
                        }
                    }
                }
            }
        }
        (found, links)
    }

    /// Counts what the cache holds. Links are not followed.
    ///
    /// # Errors
    ///
    /// [`StoreError::Path`] when a cache directory is a link.
    pub fn stats(&self) -> Result<Stats, StoreError> {
        let mut stats = Stats::default();
        for (_, file) in self.entries().0 {
            let Ok(m) = fs::symlink_metadata(&file) else {
                continue;
            };
            stats.entries += 1;
            stats.bytes = stats.bytes.saturating_add(m.len());
            if let Ok(at) = m.modified() {
                stats.oldest = Some(stats.oldest.map_or(at, |oldest| oldest.min(at)));
            }
        }
        stats.negative_entries = self.negative_files()?.len();
        stats.rejected = plain_files(&self.inside(Path::new(REJECTED))?).len();
        Ok(stats)
    }

    fn negative_files(&self) -> Result<Vec<PathBuf>, StoreError> {
        Ok(children(&self.inside(Path::new(NEGATIVE))?)
            .iter()
            .filter(|d| fs::symlink_metadata(d).is_ok_and(|m| m.is_dir() && !is_link(&m)))
            .flat_map(|d| plain_files(d))
            .collect())
    }

    /// Forgets every negative entry and returns how many there were.
    ///
    /// # Errors
    ///
    /// [`StoreError::Path`] or [`StoreError::Io`].
    pub fn clear_all_negative(&self, dry_run: bool) -> Result<usize, StoreError> {
        let files = self.negative_files()?;
        if !dry_run {
            lock(&self.refused).clear();
            for file in &files {
                fs::remove_file(file)?;
            }
        }
        Ok(files.len())
    }

    /// Deletes every quarantined file and returns their number and total size.
    ///
    /// # Errors
    ///
    /// [`StoreError::Path`] or [`StoreError::Io`].
    pub fn clear_rejected(&self, dry_run: bool) -> Result<(usize, u64), StoreError> {
        let (mut count, mut bytes) = (0, 0_u64);
        for file in plain_files(&self.inside(Path::new(REJECTED))?) {
            let size = fs::symlink_metadata(&file)?.len();
            if !dry_run {
                fs::remove_file(&file)?;
            }
            count += 1;
            bytes = bytes.saturating_add(size);
        }
        Ok((count, bytes))
    }

    /// Evicts by age, then by least recent access down to 90 percent of the cap. Entries with a reader are kept.
    /// Only the cache root is walked and links are not followed, so a local index is never touched.
    ///
    /// # Errors
    ///
    /// [`StoreError::Io`].
    pub fn evict(&self, request: EvictRequest) -> Result<EvictReport, StoreError> {
        let mut entries = Vec::new();
        let mut total = 0_u64;
        for (entry, file) in self.entries().0 {
            let m = fs::symlink_metadata(&file)?;
            let accessed = self.read_meta(&entry).map_or_else(
                || seconds(m.modified().unwrap_or(UNIX_EPOCH)),
                |meta| meta.last_access,
            );
            total = total.saturating_add(m.len());
            entries.push((accessed, entry, file, m.len()));
        }
        entries.sort();
        let target = request
            .max_bytes
            .filter(|cap| total > *cap)
            .map(|cap| cap / 10 * 9 + cap % 10 * 9 / 10);
        let now = self.unix_now();
        let mut report = EvictReport::default();
        for (accessed, entry, file, size) in entries {
            let old = request
                .older_than
                .is_some_and(|age| now.saturating_sub(accessed) > age.as_secs());
            if !old && target.is_none_or(|target| total <= target) {
                continue;
            }
            let dir = self.inside(&entry)?;
            let pins = lock(&self.pins);
            if pins.contains_key(&dir) {
                report.busy += 1;
                continue;
            }
            if !request.dry_run {
                fs::remove_file(&file)?;
                let _ = fs::remove_dir(&dir);
                if let Some(parent) = dir.parent() {
                    let _ = fs::remove_dir(parent);
                }
                let _ = fs::remove_file(self.inside(&Self::meta_path(&entry))?);
            }
            drop(pins);
            total = total.saturating_sub(size);
            report.bytes = report.bytes.saturating_add(size);
            if let Some(name) = file.file_name() {
                report.evicted.push(relpath(&entry.join(name)));
            }
        }
        if !request.dry_run {
            self.sweep_rejected()?;
        }
        Ok(report)
    }

    /// Rebuilds the metadata from the tree: verifies and hashes every file, quarantines what fails, writes missing or
    /// wrong records, removes records without a file and temporary directories older than a day.
    ///
    /// # Errors
    ///
    /// [`StoreError::Io`].
    pub fn fsck(&self) -> Result<FsckReport, StoreError> {
        let (entries, links) = self.entries();
        let mut report = FsckReport {
            links,
            ..FsckReport::default()
        };
        for (entry, path) in entries {
            report.entries += 1;
            let Some(key) = key_of(&entry, &path) else {
                continue;
            };
            let mut file = open_no_follow(&path)?;
            let verdict = self.check(&key, &mut file);
            let sha256 = hash_of(&mut file)?;
            let m = file.metadata()?;
            drop(file);
            if let Err(reason) = verdict {
                self.quarantine(&path, &sha256, reason)?;
                if let Ok(dir) = self.inside(&entry) {
                    let _ = fs::remove_dir(dir);
                }
                report.rejected += 1;
                continue;
            }
            let good = self
                .read_meta(&entry)
                .is_some_and(|meta| meta.sha256 == sha256 && meta.size == m.len());
            if !good {
                let modified = seconds(m.modified().unwrap_or(UNIX_EPOCH));
                let meta = Meta {
                    source: "fsck".to_owned(),
                    fetched_at: modified,
                    sha256,
                    size: m.len(),
                    last_access: modified,
                };
                self.write_small(&Self::meta_path(&entry), &meta.to_json())?;
                report.rebuilt += 1;
            }
        }
        self.remove_orphans(&mut report)?;
        for temp in children(&self.inside(Path::new(TMP))?) {
            let stale = fs::symlink_metadata(&temp).is_ok_and(|m| {
                !is_link(&m)
                    && m.modified()
                        .is_ok_and(|at| self.clock.now().duration_since(at).is_ok_and(|a| a > DAY))
            });
            if stale {
                fs::remove_dir_all(temp)?;
                report.temporaries += 1;
            }
        }
        Ok(report)
    }

    fn remove_orphans(&self, report: &mut FsckReport) -> Result<(), StoreError> {
        for name_dir in children(&self.inside(Path::new(META))?) {
            if !fs::symlink_metadata(&name_dir).is_ok_and(|m| m.is_dir() && !is_link(&m)) {
                continue;
            }
            for record in children(&name_dir) {
                let entry = name_dir
                    .file_name()
                    .zip(record.file_stem())
                    .map(|(name, id)| Path::new(name).join(id));
                let has_file = entry
                    .and_then(|e| self.inside(&e).ok())
                    .is_some_and(|dir| !children(&dir).is_empty());
                if !has_file {
                    fs::remove_file(&record)?;
                    report.orphans += 1;
                }
            }
            let _ = fs::remove_dir(name_dir);
        }
        Ok(())
    }
}

impl Cache for Store {
    fn find(&self, key: &SymbolKey) -> Option<Found> {
        self.get(key).ok().flatten()
    }

    fn store(
        &self,
        key: &SymbolKey,
        content: &mut dyn Read,
        upstream: &str,
    ) -> Result<Found, StoreError> {
        self.put(key, content, upstream)?;
        self.get(key)?.ok_or(StoreError::Path)
    }

    fn negative_until(&self, key: &SymbolKey) -> Option<SystemTime> {
        Store::negative_until(self, key)
    }

    fn record_miss(&self, key: &SymbolKey) -> Option<SystemTime> {
        Store::record_miss(self, key).ok()
    }

    fn clear_negative(&self, key: &SymbolKey) {
        // A negative entry that cannot be removed only expires later.
        let _ = Store::clear_negative(self, key);
    }

    fn refused(&self, key: &SymbolKey) -> bool {
        Store::refused(self, key)
    }

    fn record_rejected(&self, key: &SymbolKey) {
        Store::record_rejected(self, key);
    }
}

#[derive(Debug, Clone)]
struct Indexed {
    relative: PathBuf,
    folded: Option<String>,
}

/// Bounds of a [`LocalIndex`] scan.
#[derive(Debug, Clone, Copy)]
pub struct ScanOptions {
    /// Larger files are skipped.
    pub max_file_bytes: u64,
    /// Files looked at before the scan stops.
    pub max_files: usize,
    /// Whether subdirectories are entered.
    pub recursive: bool,
    /// Error records kept.
    pub max_errors: usize,
}

/// What a scan did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanReport {
    /// Files looked at.
    pub scanned: usize,
    /// Files indexed.
    pub indexed: usize,
    /// Files looked at and not indexed.
    pub skipped: usize,
    /// Root-relative paths of PDBs whose binding key could not be read. These names are untrusted text.
    pub errors: Vec<String>,
}

/// A read-only directory of PDBs, keyed by each file's binding key and never by its name.
pub struct LocalIndex {
    name: String,
    root: PathBuf,
    max_file_bytes: u64,
    reader: Arc<dyn BindingKeyReader>,
    entries: Mutex<HashMap<SymbolId, Vec<Indexed>>>,
}

impl LocalIndex {
    /// Scans `root`, reading the binding key of every file with the MSF magic. Links and reparse points below the root
    /// are not followed.
    ///
    /// # Errors
    ///
    /// [`StoreError::Io`] when the root cannot be resolved.
    pub fn scan(
        name: &str,
        root: &Path,
        max_file_bytes: u64,
        reader: Arc<dyn BindingKeyReader>,
    ) -> Result<Self, StoreError> {
        let options = ScanOptions {
            max_file_bytes,
            max_files: MAX_SCAN_FILES,
            recursive: true,
            max_errors: 0,
        };
        Ok(Self::scan_with(name, root, options, reader)?.0)
    }

    /// As [`LocalIndex::scan`], with bounds and a report. `max_files` is held to this crate's own ceiling.
    ///
    /// # Errors
    ///
    /// [`StoreError::Io`] when the root cannot be resolved.
    pub fn scan_with(
        name: &str,
        root: &Path,
        options: ScanOptions,
        reader: Arc<dyn BindingKeyReader>,
    ) -> Result<(Self, ScanReport), StoreError> {
        let max_file_bytes = options.max_file_bytes;
        let max_files = options.max_files.min(MAX_SCAN_FILES);
        let mut report = ScanReport::default();
        let root = fs::canonicalize(root)?;
        let mut entries: HashMap<SymbolId, Vec<Indexed>> = HashMap::new();
        let mut pending = vec![(root.clone(), 0_usize)];
        while let Some((dir, depth)) = pending.pop() {
            let mut paths = children(&dir);
            paths.sort();
            for path in paths {
                let Ok(m) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if is_link(&m) {
                    continue;
                }
                if m.is_dir() {
                    if options.recursive && depth < MAX_SCAN_DEPTH {
                        pending.push((path, depth + 1));
                    }
                    continue;
                }
                if report.scanned >= max_files {
                    pending.clear();
                    break;
                }
                report.scanned += 1;
                if !m.is_file() || m.len() > max_file_bytes {
                    continue;
                }
                let Ok(mut file) = open_no_follow(&path) else {
                    continue;
                };
                if !has_msf_magic(&mut file) || file.seek(SeekFrom::Start(0)).is_err() {
                    continue;
                }
                let Ok(relative) = path.strip_prefix(&root) else {
                    continue;
                };
                let Ok(id) = reader.binding_id(&mut file) else {
                    if report.errors.len() < options.max_errors {
                        report.errors.push(relpath(relative));
                    }
                    continue;
                };
                report.indexed += 1;
                entries.entry(id).or_default().push(Indexed {
                    relative: relative.to_path_buf(),
                    folded: path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(str::to_ascii_lowercase),
                });
            }
        }
        report.skipped = report.scanned - report.indexed;
        let index = Self {
            name: name.to_owned(),
            root,
            max_file_bytes,
            reader,
            entries: Mutex::new(entries),
        };
        Ok((index, report))
    }

    /// The number of indexed files.
    #[must_use]
    pub fn len(&self) -> usize {
        lock(&self.entries).values().map(Vec::len).sum()
    }

    /// Whether nothing is indexed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Opens an entry and reads its binding key again from the open handle; size and time are never trusted.
    fn reopen(&self, key: &SymbolKey, indexed: &Indexed) -> Option<Found> {
        let path = resolve_inside(&self.root, &indexed.relative).ok()?;
        let mut file = open_no_follow(&path).ok()?;
        let size = file.metadata().ok()?.len();
        if size > self.max_file_bytes || !has_msf_magic(&mut file) {
            return None;
        }
        file.seek(SeekFrom::Start(0)).ok()?;
        if self.reader.binding_id(&mut file).ok()? != key.id {
            return None;
        }
        file.seek(SeekFrom::Start(0)).ok()?;
        Some(Found {
            relpath: Some(relpath(&indexed.relative)),
            size,
            sha256: None,
            checks: vec![Check::MsfMagic, Check::BindingKeyMatch, Check::SizeCap],
            fetched_at: None,
            upstream: None,
            content: Some(Content { file, pin: None }),
        })
    }
}

impl Index for LocalIndex {
    fn name(&self) -> &str {
        &self.name
    }

    fn find(&self, key: &SymbolKey) -> Option<Found> {
        let mut candidates = lock(&self.entries).get(&key.id)?.clone();
        let folded = key.file.folded();
        candidates.sort_by_key(|c| c.folded.as_deref() != Some(&folded));
        for candidate in candidates {
            if let Some(found) = self.reopen(key, &candidate) {
                return Some(found);
            }
            if let Some(list) = lock(&self.entries).get_mut(&key.id) {
                list.retain(|c| c.relative != candidate.relative);
            }
        }
        None
    }
}

fn checks_for(file: &FileName) -> Vec<Check> {
    let mut checks = vec![Check::BindingKeyMatch, Check::SizeCap];
    if is_pdb(file) {
        checks.insert(0, Check::MsfMagic);
    }
    checks
}

fn is_pdb(file: &FileName) -> bool {
    Path::new(&file.folded())
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("pdb"))
}

fn has_msf_magic(file: &mut File) -> bool {
    let mut magic = [0; 32];
    file.seek(SeekFrom::Start(0)).is_ok()
        && file.read_exact(&mut magic).is_ok()
        && magic == *MSF_MAGIC
}

fn verify(reader: &dyn BindingKeyReader, key: &SymbolKey, file: &mut File) -> Result<(), Reason> {
    if is_pdb(&key.file) && !has_msf_magic(file) {
        return Err(Reason::NotMsf);
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|_| Reason::Unreadable)?;
    let actual = reader.binding_id(file).map_err(|_| Reason::Unreadable)?;
    if actual == key.id {
        return Ok(());
    }
    // A PDB id is 32 GUID digits then the age.
    let split = |id: &SymbolId| {
        let (guid, age) = id.as_str().split_at_checked(32)?;
        Some((guid.to_owned(), u64::from_str_radix(age, 16).ok()?))
    };
    match (split(&actual), split(&key.id)) {
        (Some((a, newer)), Some((b, wanted))) if is_pdb(&key.file) && a == b && newer > wanted => {
            Err(Reason::AgeNewer)
        }
        _ => Err(Reason::KeyMismatch),
    }
}

fn key_of(entry: &Path, file: &Path) -> Option<SymbolKey> {
    let name = FileName::new(file.file_name()?.to_str()?).ok()?;
    let id = SymbolId::new(entry.file_name()?.to_str()?).ok()?;
    (entry.parent()?.to_str()? == name.folded()).then_some(SymbolKey { file: name, id })
}

fn seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn relpath(path: &Path) -> String {
    let parts: Vec<_> = path
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect();
    parts.join("/")
}

#[cfg(windows)]
fn is_link(m: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    m.file_type().is_symlink() || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_link(m: &Metadata) -> bool {
    m.file_type().is_symlink()
}

/// Joins `relative` to the canonical `root`, refusing anything but plain components, any existing link or reparse point
/// below the root, and any existing part that resolves outside it.
fn resolve_inside(root: &Path, relative: &Path) -> Result<PathBuf, StoreError> {
    let mut path = root.to_path_buf();
    for part in relative.components() {
        let Component::Normal(part) = part else {
            return Err(StoreError::Path);
        };
        path.push(part);
        match fs::symlink_metadata(&path) {
            Ok(m) if is_link(&m) => return Err(StoreError::Path),
            Ok(_) => {
                if !fs::canonicalize(&path)?.starts_with(root) {
                    return Err(StoreError::Path);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(path)
}

/// Opens a regular file for reading without following a link in the last component.
fn open_no_follow(path: &Path) -> Result<File, StoreError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    // Without a platform flag in std, the check precedes the open.
    #[cfg(not(windows))]
    if is_link(&fs::symlink_metadata(path)?) {
        return Err(StoreError::Path);
    }
    let file = options.open(path)?;
    let m = file.metadata()?;
    if is_link(&m) || !m.is_file() {
        return Err(StoreError::Path);
    }
    Ok(file)
}

fn children(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .map(|entries| entries.filter_map(|e| e.ok().map(|e| e.path())).collect())
        .unwrap_or_default()
}

/// The regular files directly in `dir`, links left out.
fn plain_files(dir: &Path) -> Vec<PathBuf> {
    children(dir)
        .into_iter()
        .filter(|p| fs::symlink_metadata(p).is_ok_and(|m| m.is_file() && !is_link(&m)))
        .collect()
}

/// The file of an entry directory whose name is `name` in any case.
fn entry_file(dir: &Path, name: &FileName) -> Option<PathBuf> {
    let folded = name.folded();
    children(dir).into_iter().find(|path| {
        path.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.to_ascii_lowercase() == folded)
            && fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && !is_link(&m))
    })
}

fn read_small(path: &Path) -> Option<String> {
    let mut text = String::new();
    open_no_follow(path)
        .ok()?
        .take(4096)
        .read_to_string(&mut text)
        .ok()?;
    Some(text)
}

fn hex(digest: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    digest
        .iter()
        .flat_map(|&b| [b >> 4, b & 15])
        .map(|n| char::from(HEX.get(usize::from(n)).copied().unwrap_or(b'0')))
        .collect()
}

/// The SHA-256 of the whole of `file`, in lower-case hex.
///
/// # Errors
///
/// Any error of reading or seeking.
pub fn sha256_hex(file: &mut File) -> io::Result<String> {
    hash_of(file)
}

fn hash_of(file: &mut File) -> io::Result<String> {
    file.seek(SeekFrom::Start(0))?;
    let mut hash = Sha256::new();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        match file.read(&mut buffer)? {
            0 => return Ok(hex(hash.finalize().as_bytes())),
            n => hash.update(buffer.get(..n).unwrap_or_default()),
        }
    }
}
