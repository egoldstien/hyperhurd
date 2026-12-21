//! GRUB's text artifacts: a scan of `grub.cfg` ([`scan`]) and the environment block, `grubenv`
//! ([`parse_env`]).
//!
//! # `grub.cfg`
//!
//! The scan reports menu entries, their commands and top-level `set` commands.
//!
//! Source: GRUB manual 6.4 (words, quoting, comments, simple commands), 17.1.1 (`menuentry title
//! [--class=class] [--users=users] [--unrestricted] [--hotkey=key] [--id=id] [arg ...] { command;
//! ... }`) and 17.1.2 (`submenu`), read raw. **Nothing is evaluated or run**: no variable
//! expansion, no `if`/`for`/function, no `source`. The manual has no formal grammar, so this is a
//! deliberate partial scan (`ROADMAP.md` D4):
//!
//! - space, tab and `{ } | & ; < >` outside quotes separate words; `;` and newline end a command;
//! - `{` and `}` open and close blocks only when unquoted; `| & < >` are kept as words of one
//!   character, so a quoted `'>'` reads the same as a bare one;
//! - `$name` and `${name}` stay in the word as written, although the manual lists `$` among the
//!   metacharacters;
//! - backslash, single quotes and double quotes are removed; a backslash-newline joins two lines,
//!   outside quotes and inside double quotes;
//! - **quotes do not otherwise span lines**: an unclosed quote ends at the newline;
//! - reserved words are not interpreted: `then linux /k` is the command `then`, and a quoted
//!   `'menuentry'` still opens an entry.
//!
//! # The environment block
//!
//! Source: GRUB manual 15.2 (a preallocated 1024-byte file) and, for the layout the manual does
//! not state, the behaviour of GRUB 2.14 `grub-core/lib/envblk.c` and `util/editenv.c`
//! (`docs/sources.md`; GRUB is GPL, so it was read for behaviour and no code is taken from it):
//!
//! - the block starts with [`ENV_SIGNATURE`] and has at least one byte after it;
//! - at the start of a line, `#`, a line feed or a carriage return makes it a line to skip;
//! - any other byte starts a variable: the name is every byte up to the next `=`, **line feeds
//!   included**, so a line with no `=` becomes the start of the next name;
//! - the value ends at the first line feed with no backslash before it. A backslash keeps the next
//!   byte, whatever it is, and is removed; this is how a value holds a line feed or a backslash.
//!   Skipped lines end the same way, so a `#` line ending in a backslash takes the next line too;
//! - a name with no `=`, or a value with no line feed, ends the reading
//!   ([`EnvBlock::stopped_at`]);
//! - `grub-editenv` fills the unused rest with `#`, without a last line feed
//!   ([`EnvBlock::padding`]).
//!
//! GRUB does not require the 1024 bytes when it reads a block, and neither does [`parse_env`]. GRUB
//! holds names and values as C strings, so for it they end at a NUL byte; here every byte is
//! kept. A block may name a second one outside the file in the variable `env_block`
//! (`grub-editenv` uses this on Btrfs): it is reported as written and **not followed**.

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;
use core::iter::Peekable;
use core::str::Chars;

/// Why the text was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrubError {
    /// The text is not valid UTF-8.
    NotUtf8,
}

/// `menuentry` or `submenu`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    /// A `menuentry` block.
    Menuentry,
    /// A `submenu` block.
    Submenu,
}

/// One simple command inside an entry: its words with quotes removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    /// The command word.
    pub name: String,
    /// The remaining words.
    pub args: Vec<String>,
}

/// A `menuentry` or `submenu`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuEntry {
    /// Which keyword opened it.
    pub kind: EntryKind,
    /// The title, the first word that is not an option.
    pub title: String,
    /// The `--id` value, when given as `--id=x` or `--id x`.
    pub id: Option<String>,
    /// Every `--class` value.
    pub classes: Vec<String>,
    /// How many `submenu` blocks enclose it.
    pub submenu_depth: usize,
    /// The commands of its block, in order (for a `submenu`, only those directly in it).
    pub commands: Vec<Command>,
}

/// A top-level `set name=value` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    /// The variable name.
    pub name: String,
    /// The value with quotes removed, unexpanded.
    pub value: String,
}

/// The result of a scan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Config {
    /// Entries in file order.
    pub entries: Vec<MenuEntry>,
    /// Top-level `set` commands.
    pub settings: Vec<Setting>,
}

/// What each open `{` belongs to.
#[derive(Clone, Copy)]
enum Block {
    Entry(usize),
    Submenu(usize),
    Other,
}

fn start_entry(kind: EntryKind, ws: &[String], depth: usize) -> MenuEntry {
    let mut title = None;
    let mut id = None;
    let mut classes = Vec::new();
    let mut i = 1;
    while i < ws.len() {
        let w = ws[i].as_str();
        if let Some(v) = w.strip_prefix("--id=") {
            id = Some(String::from(v));
        } else if w == "--id" {
            i += 1;
            if let Some(v) = ws.get(i) {
                id = Some(v.clone());
            }
        } else if let Some(v) = w.strip_prefix("--class=") {
            classes.push(String::from(v));
        } else if w == "--class" {
            i += 1;
            if let Some(v) = ws.get(i) {
                classes.push(v.clone());
            }
        } else if w == "--users" {
            i += 1; // the manual also writes its value as the next word
        } else if !w.starts_with("--") && title.is_none() {
            title = Some(String::from(w));
        }
        i += 1;
    }
    MenuEntry {
        kind,
        title: title.unwrap_or_default(),
        id,
        classes,
        submenu_depth: depth,
        commands: Vec::new(),
    }
}

/// The state between words: the command being collected and the blocks that are open.
#[derive(Default)]
struct Scanner {
    cfg: Config,
    stack: Vec<Block>,
    /// The block of an entry whose `{` has not been seen.
    pending: Option<Block>,
    /// How many of `stack` are submenus, kept here so that nothing walks the whole stack: the depth
    /// is chosen by the input.
    submenus: usize,
    /// The finished words of the current command.
    words: Vec<String>,
    /// The word being read; `Some("")` after an empty pair of quotes.
    word: Option<String>,
}

impl Scanner {
    fn push_char(&mut self, c: char) {
        self.word.get_or_insert_default().push(c);
    }

    fn end_word(&mut self) {
        self.words.extend(self.word.take());
    }

    /// Record the collected command. Returns the block it asks for when it is `menuentry` or
    /// `submenu`.
    fn end_command(&mut self) -> Option<Block> {
        self.end_word();
        let kind = match self.words.first()?.as_str() {
            "menuentry" => Some(EntryKind::Menuentry),
            "submenu" => Some(EntryKind::Submenu),
            _ => None,
        };
        // A `{` after another command is that command's own, not a waiting entry's.
        self.pending = None;
        let mut block = None;
        if let Some(kind) = kind {
            let idx = self.cfg.entries.len();
            self.cfg
                .entries
                .push(start_entry(kind, &self.words, self.submenus));
            block = Some(if kind == EntryKind::Submenu {
                Block::Submenu(idx)
            } else {
                Block::Entry(idx)
            });
        } else if self.words[0] == "set" && self.stack.is_empty() {
            if let Some((n, v)) = self.words.get(1).and_then(|w| w.split_once('=')) {
                self.cfg.settings.push(Setting {
                    name: String::from(n),
                    value: String::from(v),
                });
            }
        } else if let Some(&(Block::Entry(i) | Block::Submenu(i))) = self.stack.last() {
            // Attach to the entry or submenu block directly around it.
            let mut it = self.words.drain(..);
            if let Some(name) = it.next() {
                self.cfg.entries[i].commands.push(Command {
                    name,
                    args: it.collect(),
                });
            }
        }
        self.words.clear();
        block
    }

    /// `;` or newline.
    fn terminate(&mut self) {
        if let Some(b) = self.end_command() {
            self.pending = Some(b); // the `{` is on a later line
        }
    }

    /// An unquoted `{`: it belongs to the entry command before it, or to one still waiting.
    fn open(&mut self) {
        let block = self
            .end_command()
            .or_else(|| self.pending.take())
            .unwrap_or(Block::Other);
        self.submenus += usize::from(matches!(block, Block::Submenu(_)));
        self.stack.push(block);
    }

    /// An unquoted `}`.
    fn close(&mut self) {
        self.terminate();
        if matches!(self.stack.pop(), Some(Block::Submenu(_))) {
            self.submenus -= 1;
        }
    }
}

/// Take a newline (LF or CR LF) if one is next: what follows a backslash in a line continuation.
fn continuation(chars: &mut Peekable<Chars<'_>>) -> bool {
    let mut look = chars.clone();
    let found = match look.next() {
        Some('\n') => true,
        Some('\r') => look.next() == Some('\n'),
        _ => false,
    };
    if found {
        *chars = look;
    }
    found
}

/// After a `$`: the length of a `{name}` that follows, or 0. The name stops at anything that would
/// end a word or start a quote or another reference, which also keeps the scan linear.
fn braced_len(mut rest: Peekable<Chars<'_>>) -> usize {
    if rest.next() != Some('{') {
        return 0;
    }
    let mut len = 1;
    for c in rest {
        len += 1;
        match c {
            '}' => return len,
            ' ' | '\t' | '\r' | '\n' | '{' | '|' | '&' | '$' | ';' | '<' | '>' | '\'' | '"'
            | '\\' => {
                break;
            }
            _ => {}
        }
    }
    0
}

/// Scan `grub.cfg` text.
///
/// # Errors
///
/// [`GrubError::NotUtf8`] when `data` is not UTF-8.
pub fn scan(data: &[u8]) -> Result<Config, GrubError> {
    let text = core::str::from_utf8(data).map_err(|_| GrubError::NotUtf8)?;
    let mut s = Scanner::default();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' | '\r' => s.end_word(),
            '\n' | ';' => s.terminate(),
            '{' => s.open(),
            '}' => s.close(),
            '|' | '&' | '<' | '>' => {
                s.end_word();
                s.words.push(String::from(c));
            }
            '#' if s.word.is_none() => while chars.next_if(|&c| c != '\n').is_some() {},
            '$' => {
                s.push_char(c);
                for _ in 0..braced_len(chars.clone()) {
                    if let Some(n) = chars.next() {
                        s.push_char(n);
                    }
                }
            }
            '\\' => {
                if !continuation(&mut chars) {
                    // A backslash that ends the text quotes nothing and starts no word.
                    if let Some(n) = chars.next() {
                        s.push_char(n);
                    }
                }
            }
            '\'' => {
                let word = s.word.get_or_insert_default();
                while let Some(q) = chars.next_if(|&c| c != '\n') {
                    if q == '\'' {
                        break;
                    }
                    word.push(q);
                }
            }
            '"' => {
                let word = s.word.get_or_insert_default();
                while let Some(q) = chars.next_if(|&c| c != '\n') {
                    match q {
                        '"' => break,
                        '\\' if continuation(&mut chars) => {}
                        '\\' => word.push(
                            chars
                                .next_if(|&n| matches!(n, '$' | '"' | '\\'))
                                .unwrap_or(q),
                        ),
                        _ => word.push(q),
                    }
                }
            }
            _ => s.push_char(c),
        }
    }
    s.terminate();
    Ok(s.cfg)
}

/// The bytes an environment block starts with.
pub const ENV_SIGNATURE: &[u8] = b"# GRUB Environment Block\n";

/// Why bytes were rejected as an environment block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvError {
    /// The bytes do not start with [`ENV_SIGNATURE`], or nothing follows it (GRUB rejects a file
    /// that is the signature alone).
    NotEnvBlock,
}

/// One `name=value` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvVar<'a> {
    /// The bytes before the first `=`, as stored; nothing in a name is unescaped.
    pub name: &'a [u8],
    /// The value with its escaping backslashes removed; borrowed when it had none.
    pub value: Cow<'a, [u8]>,
}

/// What an environment block holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvBlock<'a> {
    /// The variables in file order; a repeated name appears each time.
    pub variables: Vec<EnvVar<'a>>,
    /// The number of `#` bytes at the end, which `grub-editenv` counts as free space. `None` when
    /// the byte before them is not a line feed: GRUB does not write to such a block.
    pub padding: Option<usize>,
    /// The offset of the variable that could not be read, when the reading stopped before the end.
    pub stopped_at: Option<usize>,
}

impl EnvBlock<'_> {
    /// The value `load_env` leaves in a variable: that of the last record with this name.
    #[must_use]
    pub fn get(&self, name: &[u8]) -> Option<&[u8]> {
        self.variables
            .iter()
            .rev()
            .find(|v| v.name == name)
            .map(|v| v.value.as_ref())
    }
}

/// Read an environment block (`grubenv`), in time linear in its length.
///
/// # Errors
///
/// [`EnvError::NotEnvBlock`] when the signature is missing or nothing follows it. A damaged record
/// is not an error: the records before it are returned and [`EnvBlock::stopped_at`] says where.
pub fn parse_env(data: &[u8]) -> Result<EnvBlock<'_>, EnvError> {
    if data.len() <= ENV_SIGNATURE.len() || !data.starts_with(ENV_SIGNATURE) {
        return Err(EnvError::NotEnvBlock);
    }
    let mut variables = Vec::new();
    let mut stopped_at = None;
    let mut at = ENV_SIGNATURE.len();
    while at < data.len() {
        if matches!(data[at], b'#' | b'\n' | b'\r') {
            at = line_end(data, at).map_or(data.len(), |end| end + 1);
            continue;
        }
        let record = data[at..].iter().position(|&b| b == b'=').and_then(|n| {
            let equals = at + n;
            line_end(data, equals + 1).map(|end| (equals, end))
        });
        let Some((equals, end)) = record else {
            stopped_at = Some(at);
            break;
        };
        variables.push(EnvVar {
            name: &data[at..equals],
            value: unescape(&data[equals + 1..end]),
        });
        at = end + 1;
    }
    // The signature ends in a line feed, so there is always a byte that is not `#`.
    let padding = data
        .iter()
        .rposition(|&b| b != b'#')
        .filter(|&last| data[last] == b'\n')
        .map(|last| data.len() - 1 - last);
    Ok(EnvBlock {
        variables,
        padding,
        stopped_at,
    })
}

/// The offset of the first line feed at or after `from` that no backslash takes.
fn line_end(data: &[u8], from: usize) -> Option<usize> {
    let mut at = from;
    while at < data.len() {
        match data[at] {
            b'\\' => at += 2,
            b'\n' => return Some(at),
            _ => at += 1,
        }
    }
    None
}

/// Remove each escaping backslash and keep the byte after it.
fn unescape(raw: &[u8]) -> Cow<'_, [u8]> {
    if !raw.contains(&b'\\') {
        return Cow::Borrowed(raw);
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut escaped = false;
    for &b in raw {
        if !escaped && b == b'\\' {
            escaped = true;
        } else {
            out.push(b);
            escaped = false;
        }
    }
    Cow::Owned(out)
}
