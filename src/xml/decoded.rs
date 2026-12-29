//! XML in whatever encoding it is written in, read as the text every reader
//! of the estate reads: the encoding a byte order mark says, or the one the
//! XML declaration names, or UTF-8 where neither says (XML 1.0 appendix F).
//!
//! Integration traffic carries XML declared as ISO-8859-1, Windows-1252 or
//! UTF-16, and what Xmip replaces reads it. The bytes are decoded here, once,
//! at the reader's edge, by the one translation every Stream takes
//! (`codec::encoding`), strictly: bytes that are wrong for the encoding are
//! refused, never replaced. UTF-8 is borrowed as it is, its byte order mark
//! kept for the reader to set aside, so a position in it is a byte of the
//! input; in any other encoding a position counts in the text decoded, whose
//! declaration names UTF-8, as it then is.

use std::borrow::Cow;
use std::io;
use std::path::Path;

use super::malformed::Malformed;
use crate::encoding::{Encoding, declared, marked, translated};

/// `bytes` as text, decoded from the encoding they say they are in.
///
/// # Errors
/// The encoding the declaration names is one this reader does not know, or
/// the bytes are wrong for their encoding.
pub fn decoded(bytes: &[u8]) -> Result<Cow<'_, str>, Malformed> {
    let encoding = match marked(bytes) {
        Some((marked, _)) => marked,
        None => declared(bytes)
            .map_err(|_unknown| Malformed::new("an encoding this reader does not know", 0))?
            .unwrap_or(Encoding::UTF_8),
    };
    if encoding == Encoding::UTF_8 {
        return str::from_utf8(bytes)
            .map(Cow::Borrowed)
            .map_err(|wrong| Malformed::new("not UTF-8", wrong.valid_up_to()));
    }
    let text = translated(bytes, encoding, Encoding::UTF_8)
        .ok()
        .and_then(|text| String::from_utf8(text).ok());
    text.map(Cow::Owned)
        .ok_or_else(|| Malformed::new("bytes that are not the encoding the document says", 0))
}
/// The XML file at `path` as text, decoded as [`decoded`] reads bytes and
/// without a byte order mark: a schema, a stylesheet or rules someone wrote
/// with a tool of their own, as often in UTF-16 as in UTF-8.
///
/// # Errors
/// The file cannot be read, or [`decoded`] refuses its bytes.
pub fn file(path: &Path) -> io::Result<String> {
    let bytes = std::fs::read(path)?;
    let text =
        decoded(&bytes).map_err(|refused| io::Error::new(io::ErrorKind::InvalidData, refused))?;
    Ok(text.trim_prefix('\u{feff}').to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DECODED: &str = "bytes in their declared encoding should decode";

    fn utf16(text: &str, big: bool, mark: bool) -> Vec<u8> {
        let mut bytes = Vec::new();
        if mark {
            bytes.extend_from_slice(if big { &[0xFE, 0xFF] } else { &[0xFF, 0xFE] });
        }
        for unit in text.encode_utf16() {
            let pair = if big {
                unit.to_be_bytes()
            } else {
                unit.to_le_bytes()
            };
            bytes.extend_from_slice(&pair);
        }
        bytes
    }

    #[test]
    fn the_declared_encoding_or_the_mark_is_what_the_bytes_are_read_as() {
        let latin = b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a>caf\xe9</a>";
        assert_eq!(
            decoded(latin).expect(DECODED),
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><a>caf\u{e9}</a>"
        );
        let text = "<?xml version=\"1.0\" encoding=\"UTF-16\"?><a>\u{e9}</a>";
        let read = text.replace("UTF-16", "UTF-8");
        for (big, mark) in [(false, true), (true, true), (false, false), (true, false)] {
            assert_eq!(decoded(&utf16(text, big, mark)).expect(DECODED), read);
        }
        let plain = "\u{feff}<a>\u{e9}</a>";
        assert!(matches!(decoded(plain.as_bytes()), Ok(Cow::Borrowed(read)) if read == plain));
    }

    #[test]
    fn bytes_wrong_for_their_encoding_are_refused_never_replaced() {
        assert_eq!(
            decoded(b"<a>\xff</a>").expect_err("a byte not UTF-8 should be refused"),
            Malformed::new("not UTF-8", 3)
        );
        let mut broken = utf16("<a>", false, true);
        broken.extend_from_slice(&[0x00, 0xD8]);
        assert!(decoded(&broken).is_err());
        let unknown = decoded(b"<?xml version=\"1.0\" encoding=\"x-klingon\"?><a/>");
        assert_eq!(
            unknown
                .expect_err("an unknown encoding should be refused")
                .reason,
            "an encoding this reader does not know"
        );
    }
}
