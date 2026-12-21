use super::{Endian, ErrorKind, OPT_END_OF_OPTIONS, array, padded};

/// The option list of one block (3.5), already checked: every option in it lies inside the block
/// and there are no more than the cap. Unknown codes are kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options<'a> {
    list: &'a [u8],
    trailing: &'a [u8],
    endian: Endian,
    terminated: bool,
}

/// One option: a code and its value without padding (3.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawOption<'a> {
    /// The Option Type.
    pub code: u16,
    /// The Option Value, exactly Option Length octets. Numbers in it are in the section's order.
    pub value: &'a [u8],
}

/// Iterator over the options of a block, in file order, without `opt_endofopt`.
#[derive(Clone, Debug)]
pub struct OptionIter<'a> {
    rest: &'a [u8],
    endian: Endian,
}

/// Splits one option off the front of `rest`.
fn split(rest: &[u8], endian: Endian) -> Option<Result<(RawOption<'_>, &[u8]), ErrorKind>> {
    let code = endian.u16(array(rest, 0)?);
    let length = endian.u16(array(rest, 2)?);
    let overrun = ErrorKind::OptionOverrun { code, length };
    let value = rest.get(4..4 + usize::from(length));
    let next = padded(usize::from(length)).and_then(|n| rest.get(4 + n..));
    Some(match (value, next) {
        (Some(value), Some(next)) => Ok((RawOption { code, value }, next)),
        _ => Err(overrun),
    })
}

impl<'a> Options<'a> {
    /// An absent list, for blocks whose options are not interpreted.
    pub(super) fn empty(endian: Endian) -> Self {
        Self {
            list: &[],
            trailing: &[],
            endian,
            terminated: false,
        }
    }

    /// Walks `bytes`, the rest of a block body, once. Each step advances at least four octets.
    pub(super) fn parse(bytes: &'a [u8], endian: Endian, cap: usize) -> Result<Self, ErrorKind> {
        let mut rest = bytes;
        let mut count = 0usize;
        while let Some(step) = split(rest, endian) {
            let (option, next) = step?;
            if option.code == OPT_END_OF_OPTIONS {
                if !option.value.is_empty() {
                    return Err(ErrorKind::BadOption {
                        code: OPT_END_OF_OPTIONS,
                        length: u16::try_from(option.value.len()).unwrap_or(u16::MAX),
                    });
                }
                return Ok(Self {
                    list: &bytes[..bytes.len() - rest.len()],
                    trailing: next,
                    endian,
                    terminated: true,
                });
            }
            count += 1;
            if count > cap {
                return Err(ErrorKind::TooManyOptions { cap });
            }
            rest = next;
        }
        Ok(Self {
            list: &bytes[..bytes.len() - rest.len()],
            trailing: rest,
            endian,
            terminated: false,
        })
    }

    /// The options in file order.
    #[must_use]
    pub fn iter(&self) -> OptionIter<'a> {
        OptionIter {
            rest: self.list,
            endian: self.endian,
        }
    }

    /// The value of the first option with this code.
    #[must_use]
    pub fn get(&self, code: u16) -> Option<&'a [u8]> {
        self.iter().find(|o| o.code == code).map(|o| o.value)
    }

    /// Whether the list ended with `opt_endofopt`. A list without one is read as if it had one
    /// (3.5); this is the flag that says so. It is false for a block with no options at all.
    #[must_use]
    pub fn terminated(&self) -> bool {
        self.terminated
    }

    /// Octets of the block after `opt_endofopt`, or too few to be an option header. Kept, not read.
    #[must_use]
    pub fn trailing(&self) -> &'a [u8] {
        self.trailing
    }

    /// Whether the list holds no option.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// The byte order of numbers inside the values.
    #[must_use]
    pub fn endian(&self) -> Endian {
        self.endian
    }
}

impl<'a> Iterator for OptionIter<'a> {
    type Item = RawOption<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let (option, rest) = split(self.rest, self.endian)?.ok()?;
        self.rest = rest;
        Some(option)
    }
}

impl<'a> IntoIterator for &Options<'a> {
    type Item = RawOption<'a>;
    type IntoIter = OptionIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}
