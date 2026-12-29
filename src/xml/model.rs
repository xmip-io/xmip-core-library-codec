//! An XML document parsed into the model that expressions, schemas, rules
//! and stylesheets are evaluated over.
//!
//! Parsing is codec's, reading and writing by a path is the path
//! capability's, validating a document against a schema or rules is
//! contract's and making one document of another is transform's (the owner,
//! 2026-12-29: *Xmip has a difference between parsing, path and
//! transformation. Keep that up*, *And validation against schema is
//! separate*). Each of the three takes the document parsed here and parses
//! none itself.
//!
//! A document someone sent is first held to what the estate's one reader
//! holds every document to ([`well_formed`]), so the model never sees a
//! document type declaration, an entity XML does not predefine or a nesting
//! past the cap. A file of an operator's own, a schema, rules or a
//! stylesheet, may declare what it needs.

use std::path::Path;

use xml_engine::{Document, Error, ParseOptions, uri};

use super::tree::Refused;
use super::well_formed;
use crate::CodecError;

/// The document `text`, as someone sent it.
///
/// # Errors
/// It is not one well-formed document the estate reads, and the byte where.
pub fn sent(text: &str) -> Result<Document, Refused> {
    well_formed(text.as_bytes()).map_err(|unread| Refused::new(unread.to_string(), 0))??;
    Document::parse(text).map_err(|failed| Refused::new(failed.to_string(), offset(text, &failed)))
}

/// The document `text` an operator wrote, read from the file `place` where it
/// has one: what it names is then found relative to that file, and what is
/// wrong in it is said by its line.
///
/// # Errors
/// It is not well-formed, or its place cannot be named.
pub fn own(text: &str, place: Option<&Path>) -> crate::Result<Document> {
    let said = |failed: &dyn std::fmt::Display| CodecError::new(failed.to_string());
    let mut options = ParseOptions::default().line_numbers(true);
    if let Some(place) = place {
        let place = std::path::absolute(place).map_err(|failed| said(&failed))?;
        let place = place
            .to_str()
            .ok_or_else(|| said(&"its path is not Unicode"))?;
        options = options.document_uri(uri::file_path_to_uri(place));
    }
    Document::parse_with(text, &options).map_err(|failed| said(&failed))
}

/// The most steps work over a document of `text`'s length has a claim to,
/// `each` for every byte: far past what any does, so that only work a
/// document makes endless is ended.
#[must_use]
pub fn steps(text: &str, each: u64) -> u64 {
    u64::try_from(text.len())
        .unwrap_or(u64::MAX)
        .saturating_add(1_000)
        .saturating_mul(each)
}

/// The byte of `text` at which `failed` was found.
fn offset(text: &str, failed: &Error) -> usize {
    let Some(at) = failed.location() else {
        return 0;
    };
    let lines = at.line.saturating_sub(1);
    let before: usize = text.split_inclusive('\n').take(lines).map(str::len).sum();
    let line = text.get(before..).unwrap_or_default();
    line.char_indices()
        .nth(at.column.saturating_sub(1))
        .map_or(text.len(), |(within, _)| before.saturating_add(within))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_document_sent_is_held_to_the_one_reader_and_an_operator_s_own_is_not() {
        let declared = "<!DOCTYPE a [<!ENTITY e 'x'>]><a>&e;</a>";
        let refused = sent(declared).map(drop).expect_err("a declaration");
        assert!(refused.message.contains("document type"), "{refused}");
        let read = own(declared, None).expect("an operator's own may declare");
        assert_eq!(read.root().string_value(), "x");
        let read = sent("<a>caf\u{e9}</a>").expect("a document should be read");
        assert_eq!(read.root().string_value(), "caf\u{e9}");
    }

    #[test]
    fn what_the_model_alone_refuses_is_placed_by_its_byte() {
        let refused = sent("<a>\n\u{e9}\u{1}</a>")
            .map(drop)
            .expect_err("a character XML does not hold");
        assert_eq!(refused.at, 6, "{refused}");
    }

    #[test]
    fn a_document_from_a_file_is_named_by_it() {
        let read = own("<a/>", Some(Path::new("maps/order.xsl"))).expect("it should be read");
        let named = read.root().document_uri().unwrap_or_default().to_string();
        assert!(
            named.starts_with("file:///") && named.ends_with("/maps/order.xsl"),
            "{named}"
        );
    }

    #[test]
    fn work_has_steps_by_the_length_of_its_document() {
        assert_eq!(steps("<a/>", 10), 10_040);
    }
}
