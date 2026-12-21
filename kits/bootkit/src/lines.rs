//! The line and field splitting `bls` and `loader` share. It follows systemd-boot's
//! `line_get_key_value` (behaviour only, `docs/sources.md`) where neither document says anything.
//! Trimming and unquoting a value differ between the two formats and are the caller's.

/// White space between and around the two fields: space and tab, nothing else.
pub(crate) const BLANK: [char; 2] = [' ', '\t'];

/// The lines of `text` up to its first NUL byte, ended by LF or CR, leading [`BLANK`] removed;
/// empty lines and lines that then start with `#` are left out.
pub(crate) fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.split_once('\0')
        .map_or(text, |(before, _)| before)
        .split(['\n', '\r'])
        .map(|line| line.trim_start_matches(BLANK))
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

/// The first field of a line and the rest after the [`BLANK`] run that follows it; the rest is
/// empty when there is none.
pub(crate) fn fields(line: &str) -> (&str, &str) {
    line.split_once(BLANK).map_or((line, ""), |(first, rest)| {
        (first, rest.trim_start_matches(BLANK))
    })
}
