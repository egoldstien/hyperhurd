//! Walking an encoding without recursion, and the checks that depend on the universal type.

use berkit::strings::StringType;
use berkit::tag::Class;
use berkit::tlv::{Children, Limits, Tlv};
use berkit::typed::{self, Context, Prim, Schema};
use berkit::{Error, ErrorClass, Mode};

/// Why a walk or a dump stopped before the end.
#[derive(Debug)]
pub enum Stop {
    /// The encoding is invalid: the first violation in stream order.
    Invalid(Error),
    /// A limit of the tool was reached (elements, output).
    Limit(String),
    /// Writing the output failed.
    Io(std::io::Error),
}

/// `e` with `base` added to its offset.
pub fn shift(e: Error, base: usize) -> Error {
    Error::new(e.class, base + e.offset)
}

/// What the visitor of [`walk`] receives: the element, its depth (0 at the top) and the offset of the
/// top-level value it sits in.
pub type Visit<'v, 'a> = dyn FnMut(&Tlv<'a>, usize, usize) -> Result<(), Stop> + 'v;

/// Visit every element depth first, in stream order. With `multi` the input may hold several top-level values
/// one after the other; otherwise octets after the first are `trailing_data`. The nesting is followed with a
/// stack of at most `limits.max_depth` (never above berkit's hard bound) children iterators.
pub fn walk<'a>(
    input: &'a [u8],
    mode: Mode,
    limits: &Limits,
    multi: bool,
    visit: &mut Visit<'_, 'a>,
) -> Result<(), Stop> {
    let mut base = 0usize;
    let mut rest = input;
    loop {
        let (t, after) =
            Tlv::parse(rest, mode, limits).map_err(|e| Stop::Invalid(shift(e, base)))?;
        visit(&t, 0, base)?;
        let mut stack: Vec<Children<'a>> = Vec::new();
        if t.is_constructed() {
            stack.push(t.children());
        }
        while let Some(top) = stack.last_mut() {
            match top.next() {
                None => {
                    stack.pop();
                }
                Some(Err(e)) => return Err(Stop::Invalid(shift(e, base))),
                Some(Ok(c)) => {
                    visit(&c, stack.len(), base)?;
                    if c.is_constructed() {
                        stack.push(c.children());
                    }
                }
            }
        }
        base += t.encoding().len();
        rest = after;
        if rest.is_empty() {
            return Ok(());
        }
        if !multi {
            return Err(Stop::Invalid(Error::new(ErrorClass::TrailingData, base)));
        }
    }
}

/// The schema of a UNIVERSAL tag number whose form and contents berkit checks without help from a module.
fn universal_schema(n: u64) -> Option<Schema<'static>> {
    use StringType as S;
    Some(match n {
        1 => Schema::Prim(Prim::Boolean),
        2 => Schema::Prim(Prim::Integer),
        3 => Schema::Prim(Prim::BitString { named: false }),
        4 => Schema::Prim(Prim::OctetString),
        5 => Schema::Prim(Prim::Null),
        6 => Schema::Prim(Prim::Oid),
        9 => Schema::Prim(Prim::Real),
        10 => Schema::Prim(Prim::Enumerated),
        12 => Schema::Prim(Prim::Str(S::Utf8)),
        13 => Schema::Prim(Prim::RelOid),
        14 => Schema::Prim(Prim::Time),
        16 => Schema::Sequence(None),
        17 => Schema::Set(None),
        18 => Schema::Prim(Prim::Str(S::Numeric)),
        19 => Schema::Prim(Prim::Str(S::Printable)),
        20 => Schema::Prim(Prim::Str(S::Teletex)),
        21 => Schema::Prim(Prim::Str(S::Videotex)),
        22 => Schema::Prim(Prim::Str(S::Ia5)),
        23 => Schema::Prim(Prim::Utc),
        24 => Schema::Prim(Prim::Generalized),
        25 => Schema::Prim(Prim::Str(S::Graphic)),
        26 => Schema::Prim(Prim::Str(S::Visible)),
        27 => Schema::Prim(Prim::Str(S::General)),
        28 => Schema::Prim(Prim::Str(S::Universal)),
        30 => Schema::Prim(Prim::Str(S::Bmp)),
        31 => Schema::Prim(Prim::Date),
        32 => Schema::Prim(Prim::TimeOfDay),
        33 => Schema::Prim(Prim::DateTime),
        34 => Schema::Prim(Prim::Duration),
        35 => Schema::Prim(Prim::OidIri),
        36 => Schema::Prim(Prim::RelOidIri),
        _ => return None,
    })
}

fn to_error(e: typed::TypedError, at: usize, content_at: usize) -> Error {
    match e {
        typed::TypedError::Class(e)
            if matches!(
                e.class,
                ErrorClass::WrongForm | ErrorClass::ConstructedString
            ) =>
        {
            Error::new(e.class, at)
        }
        typed::TypedError::Class(e) => Error::new(e.class, content_at + e.offset),
        typed::TypedError::Mismatch(typed::Mismatch::Capacity) => {
            Error::new(ErrorClass::LimitExceeded, content_at)
        }
        typed::TypedError::Mismatch(_) => Error::new(ErrorClass::BadContents, content_at),
    }
}

/// The first problem in the form or contents of a UNIVERSAL element, judged by the type its tag names; `None`
/// for other classes and for universal types berkit has no content rule for. Offsets are relative to the slice
/// the element was read from. What is not checked: content inside an OCTET STRING or BIT STRING, DER SET and
/// SET OF order and DEFAULT values (they need a schema).
pub fn node_problem(t: &Tlv<'_>, mode: Mode) -> Option<Error> {
    let tag = t.tag();
    if tag.class != Class::Universal {
        return None;
    }
    let schema = universal_schema(tag.number)?;
    let at = t.offset();
    let content_at = at + t.header().len();
    if let Err(e) = typed::check_identifier(&tag, &schema, mode) {
        return Some(to_error(e, at, content_at));
    }
    if let Schema::Prim(p) = schema {
        if let Err(e) = typed::check_prim(t, p, Context::new(mode)) {
            return Some(to_error(e, at, content_at));
        }
    }
    None
}
