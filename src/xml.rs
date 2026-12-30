//! XML: the estate's one reader, and its character data written and read.
//!
//! **One reader.** Every XML the estate reads goes through here (the
//! owner, 2026-11-13: *Do we have all code in the modules, repos that we
//! should*; until that day five readers did it five ways). The pieces are
//! cut by `quick-xml`, the one XML backend linked, and given back in the
//! estate's terms ([`event`]); [`decoded`] reads bytes in the encoding they
//! declare; [`reader`] reads text in memory a piece at a time, or a start
//! tag at a time, and holds a document to its order, [`streamed`] does the
//! same over bytes as they arrive, [`tree`] reads a document into a tree
//! with its namespaces resolved and where each node lies, [`well_formed()`]
//! holds bytes as they arrive to what the tree refuses, never holding them
//! whole, and the flat scan ([`elements`], [`content`], [`text`],
//! [`texts`], [`attribute`]) answers a protocol's one question of its flat
//! document: an element by its local name, whatever its prefix. A Shape
//! walking a Stream, a contract holding a document to a schema, a SAML
//! gate, a BPMN design, a transport reading an answer and a conversion
//! streaming a Stream all read here.
//!
//! **Character data.** Escaping what a writer puts between tags and in
//! attribute values, and reading back what a reader takes out. Reading is
//! strict: the five predefined entities and decimal and hexadecimal
//! character references are read; anything else is refused rather than
//! passed through, because text read one way by one reader and another way
//! by the next is how two gates came to disagree about one name.
//! Canonicalization (C14N) escapes by rules of its own and is not this.

pub mod canonical;
mod decoded;
pub mod event;
mod malformed;
#[cfg(feature = "model")]
pub mod model;
mod namespaces;
pub mod reader;
mod scan;
pub mod streamed;
pub mod tree;
mod well_formed;

use std::borrow::Cow;

use crate::{CodecError, Result};

pub use decoded::{decoded, file};
pub use event::{Event, Malformed, Piece, Span, Tag};
pub use reader::Reader;
pub use scan::{Element, Elements, attribute, content, elements, text, texts};
pub use well_formed::well_formed;

/// Text as element content, written straight into whatever formats it:
/// `&`, `<` and `>` escaped, and `"` too, so the same text is safe inside a
/// quoted attribute. A writer says `write!(out, "<a>{}</a>", Escaped(text))`
/// and no String is made for the field.
#[derive(Clone, Copy, Debug)]
pub struct Escaped<'a>(pub &'a str);

impl core::fmt::Display for Escaped<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        escaped(self.0).try_for_each(|piece| f.write_str(piece))
    }
}

/// `text` as element content, as [`Escaped`] writes it, where a String is
/// what the caller keeps.
#[must_use]
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    out.extend(escaped(text));
    out
}

/// `text`, held to what XML 1.0 can carry (section 2.2, `Char`): it has no
/// way to write any other character, escaped or not, so a writer handed text
/// from a format that can asks this first.
///
/// # Errors
///
/// The first character XML has no way to write, by its number and its byte.
pub fn expressible(text: &str) -> Result<&str> {
    let carried = |character: char| match character {
        '\t' | '\n' | '\r' => true,
        '\u{fffe}' | '\u{ffff}' => false,
        // What is no character at all, a surrogate, no `char` is.
        other => other >= ' ',
    };
    match text.char_indices().find(|(_, one)| !carried(*one)) {
        None => Ok(text),
        Some((at, one)) => Err(CodecError::new(format!(
            "the character U+{:04X} at byte {at}, which XML cannot carry",
            u32::from(one)
        ))),
    }
}

/// The pieces escaped `text` is written in: each run of plain text, and the
/// entity the character that ends it is written as.
fn escaped(text: &str) -> impl Iterator<Item = &str> {
    text.split_inclusive(['&', '<', '>', '"']).flat_map(|run| {
        let mut characters = run.chars();
        let entity = match characters.next_back() {
            Some('&') => "&amp;",
            Some('<') => "&lt;",
            Some('>') => "&gt;",
            Some('"') => "&quot;",
            _ => return [run, ""],
        };
        [characters.as_str(), entity]
    })
}

/// Character data as text: the five predefined entities and every
/// character reference replaced by what it stands for.
///
/// # Errors
///
/// An `&` with no `;` after it, an entity XML does not predefine, or a
/// character reference that names no character.
pub fn unescape(text: &str) -> Result<String> {
    if !text.contains('&') {
        return Ok(text.to_string());
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((plain, after)) = rest.split_once('&') {
        out.push_str(plain);
        let (character, then) = referenced(after)?;
        out.push(character);
        rest = then;
    }
    out.push_str(rest);
    Ok(out)
}

/// The entity or character reference `after` an `&` opens with, read, and
/// what follows its `;`.
fn referenced(after: &str) -> Result<(char, &str)> {
    let (name, then) = after
        .split_once(';')
        .ok_or_else(|| CodecError::new("an XML entity is not terminated"))?;
    Ok((entity(name)?, then))
}

/// What one entity or character reference, without its `&` and `;`,
/// stands for.
///
/// # Errors
///
/// An entity XML does not predefine, or a character reference that names
/// no character.
pub fn entity(name: &str) -> Result<char> {
    let reference = |digits: &str, radix: u32| {
        u32::from_str_radix(digits, radix)
            .ok()
            .and_then(char::from_u32)
            .ok_or_else(|| {
                CodecError::new(format!(
                    "the XML character reference '&{name};' names no character"
                ))
            })
    };
    match name {
        "lt" => Ok('<'),
        "gt" => Ok('>'),
        "amp" => Ok('&'),
        "quot" => Ok('"'),
        "apos" => Ok('\''),
        _ => {
            if let Some(hex) = name.strip_prefix("#x").or_else(|| name.strip_prefix("#X")) {
                reference(hex, 16)
            } else if let Some(decimal) = name.strip_prefix('#') {
                reference(decimal, 10)
            } else {
                Err(CodecError::new(format!(
                    "the XML holds the entity '&{name};', which XML does not predefine"
                )))
            }
        }
    }
}

/// Text as XML 1.0 reads it: every line end — a carriage return and line
/// feed, or a carriage return alone — one line feed (XML 1.0 section 2.11).
#[must_use]
pub fn line_ends(text: &str) -> Cow<'_, str> {
    if !text.contains('\r') {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((line, after)) = rest.split_once('\r') {
        out.push_str(line);
        out.push('\n');
        rest = after.trim_prefix('\n');
    }
    out.push_str(rest);
    Cow::Owned(out)
}

/// An attribute's value as XML 1.0 reads it: line ends made one, then each
/// tab, carriage return and line feed written in it a space, and its
/// entities and character references read — a character a reference names
/// is kept as it is (XML 1.0 section 3.3.3).
///
/// # Errors
///
/// The value holds an entity XML does not define.
pub fn attribute_value(written: &str) -> Result<Cow<'_, str>> {
    let special = |byte: &u8| matches!(byte, b'&' | b'\t' | b'\r' | b'\n');
    if !written.as_bytes().iter().any(special) {
        return Ok(Cow::Borrowed(written));
    }
    let lined = line_ends(written);
    let mut out = String::with_capacity(lined.len());
    let mut rest: &str = &lined;
    while let Some(at) = rest.find(['&', '\t', '\n']) {
        let (plain, special) = rest.split_at(at);
        out.push_str(plain);
        rest = if let Some(after) = special.strip_prefix('&') {
            let (character, then) = referenced(after)?;
            out.push(character);
            then
        } else {
            // A tab or a line feed, one byte, read as a space.
            out.push(' ');
            special.get(1..).unwrap_or_default()
        };
    }
    out.push_str(rest);
    Ok(Cow::Owned(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaped_text_reads_back_whole() {
        let text = r#"in/<a> & "b" 'c'"#;
        let escaped = format!("<a>{}</a>", Escaped(text));
        assert_eq!(escaped, "<a>in/&lt;a&gt; &amp; &quot;b&quot; 'c'</a>");
        assert_eq!(format!("<a>{}</a>", escape(text)), escaped);
        assert_eq!(unescape(&escape(text)).expect(READ), text);
        assert_eq!(escape("&"), "&amp;");
        assert_eq!(Escaped("").to_string(), "");
    }

    const READ: &str = "predefined entities and references should read";

    #[test]
    fn a_character_xml_has_no_way_to_write_is_refused_by_its_number() {
        let held = "a\t\r\n \u{7f}\u{85}\u{fffd}\u{10ffff}";
        assert_eq!(expressible(held), Ok(held));
        for (text, said) in [
            ("ab\u{1}", "U+0001 at byte 2"),
            ("\0", "U+0000 at byte 0"),
            ("é\u{1f}", "U+001F at byte 2"),
            ("\u{ffff}", "U+FFFF at byte 0"),
        ] {
            let refused = expressible(text).expect_err("the character should be refused");
            assert!(refused.message.contains(said), "{refused}");
        }
    }

    #[test]
    fn character_references_are_read_in_both_radixes() {
        assert_eq!(unescape("jane&#64;corp").expect(READ), "jane@corp");
        assert_eq!(unescape("jane&#x40;corp").expect(READ), "jane@corp");
        assert_eq!(unescape("&apos;&#X41;&amp;").expect(READ), "'A&");
        assert_eq!(unescape("plain").expect(READ), "plain");
    }

    #[test]
    fn what_is_not_an_entity_is_refused_saying_which() {
        let refused = |text: &str| {
            let Err(error) = unescape(text) else {
                panic!("{text:?} should be refused");
            };
            error.message
        };
        assert!(refused("a &nbsp; b").contains("&nbsp;"));
        assert!(refused("a & b").contains("not terminated"));
        assert!(refused("&#xD800;").contains("names no character"));
        assert!(refused("&#;").contains("names no character"));
    }

    #[test]
    fn line_ends_and_an_attributes_white_space_are_read_as_xml_reads_them() {
        assert_eq!(line_ends("a\r\nb\rc\n"), "a\nb\nc\n");
        assert!(matches!(line_ends("plain"), Cow::Borrowed("plain")));
        assert_eq!(line_ends("\r\r\n\n\r"), "\n\n\n\n");
        assert_eq!(
            attribute_value("a\r\n\tb&#10;c&amp;").expect(READ),
            "a  b\nc&"
        );
        assert!(matches!(
            attribute_value("plain").expect(READ),
            Cow::Borrowed("plain")
        ));
        assert!(attribute_value("&nbsp;").is_err());
    }
}
