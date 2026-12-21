//! JSON building, the sanitising of outside text, base64, percent-decoding and times.

use std::time::{SystemTime, UNIX_EPOCH};

use jsoncore::{Number, Value};

pub(crate) fn obj<const N: usize>(members: [(&str, Value); N]) -> Value {
    Value::Object(members.map(|(k, v)| (k.to_owned(), v)).into())
}

/// Adds a member to an object; anything else is left alone.
pub(crate) fn push(value: &mut Value, name: &str, member: Value) {
    if let Value::Object(members) = value {
        members.push((name.to_owned(), member));
    }
}

pub(crate) fn s(text: impl Into<String>) -> Value {
    Value::String(text.into())
}

pub(crate) fn int(n: u64) -> Value {
    Value::Number(i64::try_from(n).map_or(Number::U64(n), Number::I64))
}

pub(crate) fn count(n: usize) -> Value {
    int(n as u64)
}

/// Control characters, line separators and the Unicode bidirectional controls.
pub(crate) fn is_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{2028}' | '\u{2029}'
        )
        || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Text from outside the server, stripped and cut to `max` characters, as a JSON string.
pub(crate) fn outside(text: &str, max: usize) -> Value {
    s(text
        .chars()
        .filter(|c| !is_unsafe_char(*c))
        .take(max)
        .collect::<String>())
}

/// Canonical base64 only: the standard alphabet, padded, no whitespace, unused bits zero.
pub(crate) fn base64(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() % 4 != 0 {
        return None;
    }
    let padding = bytes.iter().rev().take_while(|&&b| b == b'=').count();
    if padding > 2 {
        return None;
    }
    let body = bytes.get(..bytes.len() - padding)?;
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let (mut bits, mut held) = (0_u32, 0_u32);
    for &b in body {
        let value = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        bits = (bits << 6 | u32::from(value)) & 0x00ff_ffff;
        held += 6;
        if held >= 8 {
            held -= 8;
            out.push(u8::try_from(bits >> held & 0xff).ok()?);
        }
    }
    (bits & ((1 << held) - 1) == 0).then_some(out)
}

/// One pass of percent-decoding; `None` for a bad escape or a result that is not UTF-8.
pub(crate) fn percent_decode(text: &str) -> Option<String> {
    let mut bytes = text.bytes();
    let mut out = Vec::with_capacity(text.len());
    let hex = |b: Option<u8>| char::from(b?).to_digit(16);
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let value = hex(bytes.next())? * 16 + hex(bytes.next())?;
            out.push(u8::try_from(value).ok()?);
        } else {
            out.push(b);
        }
    }
    String::from_utf8(out).ok()
}

/// `YYYY-MM-DDTHH:MM:SSZ`; times before 1970 read as 1970 and after 9999 as the end of 9999.
pub(crate) fn date_time(time: SystemTime) -> Value {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
        .min(253_402_300_799);
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    // Days since 0000-03-01, in 400-year eras.
    let z = days + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    s(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    ))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::{base64, date_time, percent_decode};

    #[test]
    fn base64_is_canonical_only() {
        assert_eq!(base64("TWE=").as_deref(), Some(&b"Ma"[..]));
        assert_eq!(base64("TQ==").as_deref(), Some(&b"M"[..]));
        assert_eq!(base64("TWFu").as_deref(), Some(&b"Man"[..]));
        for bad in ["TWF", "TR==", "TWE =", "TW=u", "====", "TWFu\n"] {
            assert!(base64(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn dates_and_escapes() {
        let at = UNIX_EPOCH + Duration::from_secs(951_782_400 + 3661);
        assert_eq!(date_time(at).as_str(), Some("2000-02-29T01:01:01Z"));
        assert_eq!(percent_decode("a%2Fb").as_deref(), Some("a/b"));
        assert_eq!(percent_decode("%252F").as_deref(), Some("%2F"));
        assert!(percent_decode("%2").is_none() && percent_decode("%zz").is_none());
    }
}
