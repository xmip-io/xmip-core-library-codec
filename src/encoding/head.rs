//! What the head of a text says it is written in: its byte order mark, or
//! the encoding its XML declaration names (XML 1.0, appendix F).

use core::ops::Range;

use super::Encoding;
use crate::{CodecError, Result};

/// How much of a text its XML declaration is looked for in: none a system
/// writes is longer, and what is longer is read as no declaration.
pub(super) const DECLARATION: usize = 256;

/// The encoding the byte order mark `head` opens with says, and how many
/// bytes the mark is; nothing where it opens with none.
#[must_use]
pub const fn marked(head: &[u8]) -> Option<(Encoding, usize)> {
    match head {
        [0xEF, 0xBB, 0xBF, ..] => Some((Encoding::UTF_8, 3)),
        [0xFF, 0xFE, 0, 0, ..] => Some((Encoding::UTF_32LE, 4)),
        [0, 0, 0xFE, 0xFF, ..] => Some((Encoding::UTF_32BE, 4)),
        [0xFF, 0xFE, ..] => Some((Encoding::UTF_16LE, 2)),
        [0xFE, 0xFF, ..] => Some((Encoding::UTF_16BE, 2)),
        _ => None,
    }
}

/// The encoding the XML declaration `head` opens with names, or the one its
/// first characters are written in where they are UTF-16 without a mark;
/// nothing where `head` opens with no declaration, or with one that names
/// no encoding.
///
/// # Errors
/// The declaration names an encoding Xmip does not read, or UTF-16 or
/// UTF-32, which it would not itself be read in.
pub fn declared(head: &[u8]) -> Result<Option<Encoding>> {
    match head {
        [0x3C, 0, 0x3F, 0, ..] => return Ok(Some(Encoding::UTF_16LE)),
        [0, 0x3C, 0, 0x3F, ..] => return Ok(Some(Encoding::UTF_16BE)),
        _ => {}
    }
    let Some(named) = declaration(head).and_then(|(_, named)| head.get(named?)) else {
        return Ok(None);
    };
    // Bytes that are not text name nothing, and are refused as such.
    let found = Encoding::named(&String::from_utf8_lossy(named))?;
    if found.is_marked() {
        let name = found.declared_name();
        return Err(CodecError::new(format!(
            "the XML declaration says {name} and is not written in it"
        )));
    }
    Ok(Some(found))
}

/// The XML declaration `head` opens with: where it ends, before its `?>`,
/// and where the name of its encoding is, where it names one. Nothing where
/// `head` opens with none, or none that ends within [`DECLARATION`].
pub(super) fn declaration(head: &[u8]) -> Option<(usize, Option<Range<usize>>)> {
    let rest = head.strip_prefix(b"<?xml")?;
    if !rest.first()?.is_ascii_whitespace() {
        return None;
    }
    let head = head.get(..DECLARATION).unwrap_or(head);
    let end = head.windows(2).position(|pair| pair == b"?>")?;
    Some((end, name(head.get(..end)?)))
}

/// Where in `declaration` the value of its `encoding` is.
fn name(declaration: &[u8]) -> Option<Range<usize>> {
    const WORD: &[u8] = b"encoding";
    let at = declaration
        .windows(WORD.len())
        .position(|word| word == WORD)?;
    let after = declaration
        .get(at..)?
        .strip_prefix(WORD)?
        .trim_ascii_start()
        .strip_prefix(b"=")?
        .trim_ascii_start();
    let (quote, value) = after.split_first()?;
    if !matches!(quote, b'"' | b'\'') {
        return None;
    }
    let length = value.iter().position(|byte| byte == quote)?;
    let begin = declaration.len().checked_sub(value.len())?;
    Some(begin..begin.checked_add(length)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mark_says_its_encoding_and_its_length() {
        for (head, says) in [
            (&b"\xEF\xBB\xBF<a/>"[..], Some((Encoding::UTF_8, 3))),
            (b"\xFF\xFEa\0", Some((Encoding::UTF_16LE, 2))),
            (b"\xFE\xFF\0a", Some((Encoding::UTF_16BE, 2))),
            (b"\xFF\xFE\0\0a\0\0\0", Some((Encoding::UTF_32LE, 4))),
            (b"\0\0\xFE\xFF\0\0\0a", Some((Encoding::UTF_32BE, 4))),
            (b"plain", None),
            (b"", None),
        ] {
            assert_eq!(marked(head), says, "{head:?}");
        }
    }

    #[test]
    fn a_declaration_names_its_encoding_or_nothing_does() {
        let latin = Encoding::named("ISO-8859-1").expect("ISO-8859-1 should be a label");
        for (head, says) in [
            (
                &b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a/>"[..],
                Some(latin),
            ),
            (
                b"<?xml version='1.0' encoding = 'ISO-8859-1' ?><a/>",
                Some(latin),
            ),
            (b"<?xml version=\"1.0\"?><a encoding=\"latin1\"/>", None),
            (b"<?xml-stylesheet encoding=\"latin1\"?><a/>", None),
            (b"<a/>", None),
            (b"<\0?\0x\0", Some(Encoding::UTF_16LE)),
            (b"\0<\0?\0x", Some(Encoding::UTF_16BE)),
        ] {
            assert_eq!(declared(head), Ok(says), "{head:?}");
        }
        let unknown = declared(b"<?xml version=\"1.0\" encoding=\"x-klingon\"?><a/>");
        let refused = unknown.expect_err("an unknown encoding should be refused");
        assert!(refused.message.contains("x-klingon"), "{refused}");
        let contradicts = declared(b"<?xml version=\"1.0\" encoding=\"UTF-16\"?><a/>");
        assert!(contradicts.is_err(), "{contradicts:?}");
    }
}
