//! Percent-encoding (RFC 3986 section 2.1): every byte outside the
//! unreserved set written as `%XX`, and the escapes read back.
//!
//! Written with RFC 3986's unreserved set and nothing more, which is what
//! S3's canonical form and a form body alike accept: `a b` is `a%20b`, never
//! `a+b`, and a `/` is kept only where the caller says it separates the
//! segments of a path. Read in two ways, over one walk: [`decode`] leaves a
//! `%` that two hex digits do not follow as it is, as the WHATWG URL
//! parser does, for a far end that takes what it is sent; [`decode_strict`]
//! refuses it, for a secret or a form Xmip must not guess at. A `+` is
//! a `+` in a URI and a space in `application/x-www-form-urlencoded`
//! (WHATWG URL, section 5.1): [`decode_pairs`] reads a URI's query,
//! [`decode_form_pairs`] and [`decode_form_strict`] a form body, on the same
//! walk, so the one form decoder is here.
//!
//! An encoding primitive, so it is here, below everything that writes or
//! reads one, and a contract that percent-decodes a `$ref` compiles no
//! network library to do it (ADR-0045, amendment 2026-10-22).
//!
//! One copy. Until 2026-09-24 the http transport, the API-key identifier,
//! the form shape and the OAuth 2.0 introspection client each carried their
//! own, and the three readers took `%+f` as the byte `0x0f`, because
//! `u8::from_str_radix` takes a sign.

use std::fmt;

/// A `%` that two hex digits do not follow, at byte `at` of the text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BrokenEscape {
    /// Where the `%` is, counted in bytes from the start.
    pub at: usize,
}

impl fmt::Display for BrokenEscape {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a % without two hex digits at byte {}", self.at)
    }
}

impl std::error::Error for BrokenEscape {}

/// `text` with every byte outside the unreserved set as `%XX`, and `/` kept
/// where it separates the segments of a path.
#[must_use]
pub fn encode(text: &str, keep_slash: bool) -> String {
    encode_keeping(text, |byte| unreserved(byte, keep_slash))
}

/// Whether a segment of `path` is `.` or `..`, which a reader removes with
/// the segment before it (RFC 3986 section 5.2.4), so the path names another
/// resource than it says. [`encode`] keeps both: a `.` is unreserved, and
/// written `%2E` it is still read as one (section 6.2.2.2).
#[must_use]
pub fn climbs(path: &str) -> bool {
    path.split('/').any(|segment| matches!(segment, "." | ".."))
}

/// Whether `byte` is in RFC 3986's unreserved set, or a `/` kept.
const fn unreserved(byte: u8, keep_slash: bool) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(byte, b'-' | b'_' | b'.' | b'~')
        || (keep_slash && byte == b'/')
}

/// `text` with every byte `plain` does not keep as `%XX`: the one writer,
/// for a standard whose set is not RFC 3986's — an event's wire attributes
/// in HTTP headers escape only space, `"`, `%` and what is not printable
/// ASCII.
#[must_use]
pub fn encode_keeping(text: &str, plain: impl Fn(u8) -> bool) -> String {
    let mut out = String::with_capacity(text.len());
    encode_into(&mut out, text, plain);
    out
}

/// `text` written after what `out` holds, as [`encode_keeping`] writes it.
fn encode_into(out: &mut String, text: &str, plain: impl Fn(u8) -> bool) {
    for byte in text.bytes() {
        if plain(byte) {
            out.push(char::from(byte));
        } else {
            out.push('%');
            for nibble in [byte >> 4, byte] {
                out.push(crate::hex::digit(crate::hex::UPPER, nibble));
            }
        }
    }
}

/// `%XX` back to bytes, lossily where they are not UTF-8; a `%` that two
/// hex digits do not follow is left as it is.
#[must_use]
pub fn decode(text: &str) -> String {
    lenient(text, Plus::Kept)
}

/// `%XX` back to bytes, refusing a `%` that two hex digits do not follow.
///
/// # Errors
///
/// At the first such `%`, saying where it is.
pub fn decode_strict(text: &[u8]) -> Result<Vec<u8>, BrokenEscape> {
    walk(text, true, Plus::Kept)
}

/// A form's name or value back to bytes: `+` as a space, `%XX` as its
/// byte, a `%` that two hex digits do not follow refused. An escaped `%2B`
/// is a `+`, never a space.
///
/// # Errors
///
/// At the first broken `%`, saying where it is.
pub fn decode_form_strict(text: &[u8]) -> Result<Vec<u8>, BrokenEscape> {
    walk(text, true, Plus::Space)
}

/// `name=value` pairs joined by `&` in a URI's query, each name and value
/// [`decode`]d, a `+` kept; a pair without `=` has an empty value, and an
/// empty pair is skipped.
#[must_use]
pub fn decode_pairs(text: &str) -> Vec<(String, String)> {
    split_pairs(text, Plus::Kept)
}

/// `name=value` pairs joined by `&` in a form body, as [`decode_pairs`]
/// but with a `+` read as a space.
#[must_use]
pub fn decode_form_pairs(text: &str) -> Vec<(String, String)> {
    split_pairs(text, Plus::Space)
}

/// What a `+` is: itself in a URI, a space in a form.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Plus {
    Kept,
    Space,
}

fn lenient(text: &str, plus: Plus) -> String {
    let decoded = walk(text.as_bytes(), false, plus).unwrap_or_else(|_| text.as_bytes().to_vec());
    String::from_utf8_lossy_owned(decoded)
}

fn split_pairs(text: &str, plus: Plus) -> Vec<(String, String)> {
    text.split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (lenient(name, plus), lenient(value, plus))
        })
        .collect()
}

/// `pairs` as `name=value&…`, each name and value [`encode`]d: the query
/// or form body [`decode_pairs`] reads back.
#[must_use]
pub fn encode_pairs<N: AsRef<str>, V: AsRef<str>>(pairs: &[(N, V)]) -> String {
    let mut out = String::new();
    for (name, value) in pairs {
        if !out.is_empty() {
            out.push('&');
        }
        encode_into(&mut out, name.as_ref(), |byte| unreserved(byte, false));
        out.push('=');
        encode_into(&mut out, value.as_ref(), |byte| unreserved(byte, false));
    }
    out
}

/// The one walk: each escape decoded, and a broken one refused where
/// `strict` says so and kept as written where it does not; a `+` as `plus`
/// reads it.
fn walk(text: &[u8], strict: bool, plus: Plus) -> Result<Vec<u8>, BrokenEscape> {
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text;
    while let Some((&byte, after)) = rest.split_first() {
        let escape = match after {
            [high, low, then @ ..] if byte == b'%' => crate::hex::value(*high)
                .zip(crate::hex::value(*low))
                .map(|(high, low)| ((high << 4) | low, then)),
            _ => None,
        };
        rest = match escape {
            Some((decoded, then)) => {
                out.push(decoded);
                then
            }
            None if strict && byte == b'%' => {
                // `rest` is what is left of `text`: the `%` is where it starts.
                return Err(BrokenEscape {
                    at: text.len().abs_diff(rest.len()),
                });
            }
            None if plus == Plus::Space && byte == b'+' => {
                out.push(b' ');
                after
            }
            None => {
                out.push(byte);
                after
            }
        };
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_keeps_the_unreserved_and_the_path_slash() {
        assert_eq!(encode("in/a b+c.edi", true), "in/a%20b%2Bc.edi");
        assert_eq!(encode("in/", false), "in%2F");
        assert_eq!(encode("a+b/c=d.e-f", false), "a%2Bb%2Fc%3Dd.e-f");
        assert_eq!(encode("räksmörgås", false), "r%C3%A4ksm%C3%B6rg%C3%A5s");
    }

    #[test]
    fn encoding_keeps_what_the_caller_keeps() {
        let printable = |byte: u8| (0x21..=0x7e).contains(&byte) && !matches!(byte, b'"' | b'%');
        assert_eq!(
            encode_keeping("https://example.com/a b\"%ä", printable),
            "https://example.com/a%20b%22%25%C3%A4"
        );
    }

    #[test]
    fn decoding_leaves_a_broken_escape_as_written() {
        assert_eq!(decode("in%2Fa%20b"), "in/a b");
        assert_eq!(decode("r%C3%A4k"), "räk");
        assert_eq!(decode("%zz%4"), "%zz%4");
        assert_eq!(decode("%+f"), "%+f", "a sign is not a hex digit");
        assert_eq!(decode("a+b"), "a+b", "a plus is the form's, not the URI's");
    }

    #[test]
    fn a_dot_segment_climbs_and_a_name_with_dots_does_not() {
        for path in ["..", ".", "a/../b", "/a/.", "../a"] {
            assert!(climbs(path), "{path}");
        }
        for path in ["", "a..b/c.edi", "...", "a//b", ".hidden"] {
            assert!(!climbs(path), "{path}");
        }
    }

    #[test]
    fn pairs_are_decoded_and_encoded_as_one_query() {
        assert_eq!(
            decode_pairs("prefix=in%2F&&flag&a%20b=c+d"),
            [
                ("prefix".to_string(), "in/".to_string()),
                ("flag".to_string(), String::new()),
                ("a b".to_string(), "c+d".to_string()),
            ]
        );
        let written = encode_pairs(&[("Action", "Send Message"), ("to", "a&b=c")]);
        assert_eq!(written, "Action=Send%20Message&to=a%26b%3Dc");
        assert_eq!(
            decode_pairs(&written).get(1),
            Some(&("to".to_string(), "a&b=c".to_string()))
        );
        assert_eq!(decode_pairs(""), [] as [(String, String); 0]);
    }

    #[test]
    fn a_form_reads_a_plus_as_a_space_and_an_escaped_plus_as_a_plus() {
        assert_eq!(
            decode_form_pairs("Message=a+b%2Bc&k+1=%zz+"),
            [
                ("Message".to_string(), "a b+c".to_string()),
                ("k 1".to_string(), "%zz ".to_string()),
            ],
            "lenient: a broken escape is kept as written"
        );
        let escaped = decode_form_strict(b"a+b%2B").expect("whole escapes should decode");
        assert_eq!(escaped, b"a b+");
        assert_eq!(decode_form_strict(b"a+%2"), Err(BrokenEscape { at: 2 }));
    }

    #[test]
    fn strict_decoding_refuses_a_broken_escape_where_it_is() {
        let escaped = decode_strict(b"k-1%2Bz").expect("whole escapes should decode");
        assert_eq!(escaped, b"k-1+z");
        assert_eq!(decode_strict(b"x%zz"), Err(BrokenEscape { at: 1 }));
        assert_eq!(decode_strict(b"ab%4"), Err(BrokenEscape { at: 2 }));
        assert_eq!(decode_strict(b"%+f"), Err(BrokenEscape { at: 0 }));
        assert_eq!(
            BrokenEscape { at: 7 }.to_string(),
            "a % without two hex digits at byte 7"
        );
    }
}
