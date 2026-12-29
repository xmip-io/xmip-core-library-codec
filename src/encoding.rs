//! What encoding text is written in: named, found in the bytes themselves,
//! and translated into another, a piece at a time.
//!
//! A Party's text comes in the encoding its system writes — ISO-8859-1,
//! Windows-1252, UTF-16 — and leaves in the one the far end reads
//! (ADR-0038, amendment 2026-12-29). [`Encoding`] is one of them, whether
//! the WHATWG standard's ([`charset`](crate::charset)) or a Unicode form
//! ([`unicode`](crate::unicode)); [`marked`] and [`declared`] find it in the
//! head of a text, by its byte order mark or its XML declaration; and
//! [`Translator`] reads text in one and writes it in another, strictly both
//! ways: bytes that are not the encoding, and a character it cannot write,
//! are refused, never replaced, because a replacement character is a payload
//! silently changed.
//!
//! **ISO-8859-1 is written as ISO-8859-1.** The standard reads the label as
//! Windows-1252, as every browser does, because so much text named the one
//! is the other. It is read so here, and written as named: a character
//! Windows-1252 has and ISO-8859-1 has not, the euro sign for one, is
//! refused, since a far end told ISO-8859-1 would read a control character.

mod head;
mod translator;

pub use head::{declared, marked};
pub use translator::{Translated, Translator, translated};

use crate::charset::Charset;
use crate::unicode::Form;
use crate::{CodecError, Result};

/// One encoding text is written in, read and written by its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Encoding {
    written: Written,
    name: &'static str,
}

/// How an encoding's characters become bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Written {
    /// As the WHATWG standard writes them, but for those `only` refuses.
    Standard(Charset, Only),
    /// In a Unicode form the standard does not write: UTF-16 and UTF-32.
    Form(Form),
}

/// Which bytes an encoding read as a wider one of the standard's writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Only {
    /// Every one: the encoding is the standard's own.
    Every,
    /// None the wider one gave a character where this one has a control.
    Iso,
    /// Those below 0x80.
    Ascii,
}

/// The names the standard reads as a wider encoding, and what the wider one
/// adds to each: the labels are the standard's.
const NARROWER: [(&str, Only, &[&str]); 4] = [
    (
        "ISO-8859-1",
        Only::Iso,
        &[
            "iso-8859-1",
            "iso8859-1",
            "iso88591",
            "iso_8859-1",
            "iso_8859-1:1987",
            "iso-ir-100",
            "csisolatin1",
            "latin1",
            "l1",
            "cp819",
            "ibm819",
        ],
    ),
    (
        "US-ASCII",
        Only::Ascii,
        &["us-ascii", "ascii", "ansi_x3.4-1968"],
    ),
    (
        "ISO-8859-9",
        Only::Iso,
        &[
            "iso-8859-9",
            "iso8859-9",
            "iso88599",
            "iso_8859-9",
            "iso_8859-9:1989",
            "iso-ir-148",
            "csisolatin5",
            "latin5",
            "l5",
        ],
    ),
    (
        "ISO-8859-11",
        Only::Iso,
        &["iso-8859-11", "iso8859-11", "iso885911", "tis-620"],
    ),
];

impl Encoding {
    /// UTF-8, what Xmip writes text in where nothing says another.
    pub const UTF_8: Self = Self {
        written: Written::Standard(Charset::UTF_8, Only::Every),
        name: "UTF-8",
    };
    /// UTF-16, low byte first.
    pub const UTF_16LE: Self = Self::form(Form::Utf16Le, "UTF-16LE");
    /// UTF-16, high byte first.
    pub const UTF_16BE: Self = Self::form(Form::Utf16Be, "UTF-16BE");
    /// UTF-32, low byte first.
    pub const UTF_32LE: Self = Self::form(Form::Utf32Le, "UTF-32LE");
    /// UTF-32, high byte first.
    pub const UTF_32BE: Self = Self::form(Form::Utf32Be, "UTF-32BE");

    const fn form(form: Form, name: &'static str) -> Self {
        Self {
            written: Written::Form(form),
            name,
        }
    }

    /// The encoding `label` names, by any of the WHATWG standard's labels or
    /// a Unicode form's word, case and surrounding white space aside. What
    /// [`Encoding::name`] gives names the same encoding.
    ///
    /// # Errors
    /// A label that names no encoding Xmip reads.
    pub fn named(label: &str) -> Result<Self> {
        let label = label.trim_ascii();
        let is = |other: &&str| other.eq_ignore_ascii_case(label);
        for form in [
            Self::UTF_16LE,
            Self::UTF_16BE,
            Self::UTF_32LE,
            Self::UTF_32BE,
        ] {
            if is(&form.name) {
                return Ok(form);
            }
        }
        let standard = Charset::named(label)
            .ok_or_else(|| CodecError::new(format!("'{label}' names no encoding")))?;
        if standard == Charset::UTF_16LE {
            return Ok(Self::UTF_16LE);
        }
        if standard == Charset::UTF_16BE {
            return Ok(Self::UTF_16BE);
        }
        let (name, only) = NARROWER
            .iter()
            .find(|(_, _, labels)| labels.iter().any(is))
            .map_or_else(
                || (standard.name(), Only::Every),
                |(name, only, _)| (*name, *only),
            );
        Ok(Self {
            written: Written::Standard(standard, only),
            name,
        })
    }

    /// Its name, as a declaration and a header write it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.name
    }

    /// Whether every character is written in it: UTF-8, UTF-16 and UTF-32.
    #[must_use]
    pub fn is_unicode(self) -> bool {
        self == Self::UTF_8 || matches!(self.written, Written::Form(_))
    }

    /// `found`, the encoding a byte order mark says, where it only says
    /// which byte comes first of the UTF-16 or UTF-32 this one names; this
    /// one where the two are not the same but for that.
    #[must_use]
    pub fn ordered_by(self, found: Option<Self>) -> Self {
        found
            .filter(|found| {
                let family = |one: Self| one.name.get(..6);
                matches!(self.written, Written::Form(_)) && family(self) == family(*found)
            })
            .unwrap_or(self)
    }

    /// What an XML declaration calls it: `UTF-16` for either order, since
    /// the byte order mark written with it says which (XML 1.0, section
    /// 4.3.3).
    const fn declared_name(self) -> &'static str {
        match self.written {
            Written::Form(Form::Utf16Le | Form::Utf16Be) => "UTF-16",
            Written::Form(Form::Utf32Le | Form::Utf32Be) => "UTF-32",
            _ => self.name,
        }
    }

    /// Whether a text in it opens with a byte order mark: where the order
    /// of its bytes is a question.
    const fn is_marked(self) -> bool {
        matches!(self.written, Written::Form(_))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_names_its_own_encoding_again() {
        for label in [
            "utf-8",
            "UTF-16",
            "utf-16be",
            "utf-32le",
            "UTF-32BE",
            "latin1",
            "us-ascii",
            "iso-8859-9",
            "iso-8859-15",
            "windows-1252",
            "shift_jis",
        ] {
            let named = Encoding::named(label).expect("the label should name an encoding");
            assert_eq!(Encoding::named(named.name()), Ok(named), "{label}");
        }
        let latin = Encoding::named(" ISO-8859-1 ").expect("ISO-8859-1 should be a label");
        assert_eq!(latin.name(), "ISO-8859-1");
        assert_ne!(Ok(latin), Encoding::named("windows-1252"));
        assert!(Encoding::named("klingon").is_err());
        assert!(!latin.is_unicode() && Encoding::UTF_32BE.is_unicode());
    }

    #[test]
    fn a_mark_says_the_order_of_the_family_named_and_no_other() {
        let big = Some(Encoding::UTF_16BE);
        assert_eq!(Encoding::UTF_16LE.ordered_by(big), Encoding::UTF_16BE);
        assert_eq!(Encoding::UTF_16LE.ordered_by(None), Encoding::UTF_16LE);
        assert_eq!(Encoding::UTF_32LE.ordered_by(big), Encoding::UTF_32LE);
        assert_eq!(Encoding::UTF_8.ordered_by(big), Encoding::UTF_8);
    }
}
