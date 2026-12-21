//! Options and limits.

/// Hard limits, each checked before the allocation it guards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Longest input accepted, in bytes.
    pub max_input_bytes: usize,
    /// Deepest nesting of arrays and objects.
    pub max_depth: usize,
    /// Longest decoded string or name, in bytes.
    pub max_string_bytes: usize,
    /// Most elements in one array.
    pub max_array_len: usize,
    /// Most members in one object.
    pub max_object_len: usize,
    /// Most values in the whole document.
    pub max_nodes: usize,
    /// Longest number lexeme, in bytes.
    pub max_number_len: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_input_bytes: 1 << 20,
            max_depth: 64,
            max_string_bytes: 1 << 20,
            max_array_len: 65_536,
            max_object_len: 65_536,
            max_nodes: 1 << 20,
            max_number_len: 64,
        }
    }
}

/// What to do with a repeated member name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DuplicateKeys {
    /// Error `DuplicateKey` (default).
    #[default]
    Reject,
    /// Keep the first member.
    FirstWins,
    /// Keep the last member, in the position of the first.
    LastWins,
}

/// What to do with an integer beyond `i64`/`u64`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BigIntegers {
    /// Error `IntegerRange` (default).
    #[default]
    Reject,
    /// Approximate as `F64`, explicitly lossy.
    LossyF64,
}

/// Parser options. `Options::default()` is the strict set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Limits.
    pub limits: Limits,
    /// Duplicate-name policy.
    pub duplicate_keys: DuplicateKeys,
    /// Big-integer policy.
    pub big_integers: BigIntegers,
}

/// Encoder options.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncodeOptions {
    /// Order members by name, code point order.
    pub sort_keys: bool,
    /// Indent with this many spaces per level; `None` is compact.
    pub indent: Option<usize>,
    /// Deepest nesting the encoder will write.
    pub max_depth: usize,
}

impl Default for EncodeOptions {
    fn default() -> Self {
        Self {
            sort_keys: false,
            indent: None,
            max_depth: 64,
        }
    }
}
