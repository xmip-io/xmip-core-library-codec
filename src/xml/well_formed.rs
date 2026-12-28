//! XML held well-formed a piece at a time as its bytes arrive, never held
//! whole: the bare XML contract's check of a Stream of any size.
//!
//! What [`Document::parse`](super::tree::Document::parse) refuses it
//! refuses, in the same words at the same byte, over the order
//! [`Streamed`] keeps a document to: an entity XML does not predefine, a
//! document type declaration, a prefix nothing binds, a prefix declared with
//! no namespace and an attribute given twice (`namespaces`, the one home of
//! those rules), and a document nesting deeper than [`MAX_DEPTH`] elements,
//! the tree's own default. What it holds at a time is the piece being read
//! — a tag, or a run of text up to the next tag or reference — and the
//! namespaces the open elements declare.

use std::io::{self, BufRead};

use super::event::{Event, Tag};
use super::namespaces::{self, Named};
use super::streamed::{Streamed, Unread};
use super::tree::{Refused, XML_NAMESPACE};
use super::{attribute_value, entity};
use crate::depth::MAX_DEPTH;

/// `input` read as one XML document and held to what the tree holds one
/// to, piece by piece.
///
/// # Errors
/// The outer error where reading the input failed; the inner, where its
/// bytes are not one well-formed document, said as the tree says it, with
/// the byte where.
pub fn well_formed<R: BufRead>(input: R) -> io::Result<Result<(), Refused>> {
    let mut streamed = match Streamed::document(input) {
        Ok(streamed) => streamed,
        Err(unread) => return said(unread),
    };
    let mut scope = Scope::default();
    loop {
        let piece = match streamed.read() {
            Ok(Some(piece)) => piece,
            Ok(None) => return Ok(Ok(())),
            Err(unread) => return said(unread),
        };
        if let Err(refused) = scope.take(piece.event, piece.span.start) {
            return Ok(Err(refused));
        }
    }
}

/// Why streamed XML could not be read, as [`well_formed`] answers it.
fn said(unread: Unread) -> io::Result<Result<(), Refused>> {
    match unread {
        Unread::Input(failed) => Err(failed),
        Unread::Malformed(malformed) => Ok(Err(malformed.into())),
    }
}

/// The namespaces in scope, each a prefix and what it names — `None` where
/// a declaration unbinds the default namespace — and, for each open
/// element, how many were in scope when it opened.
#[derive(Default)]
struct Scope {
    bound: Vec<(String, Option<String>)>,
    open: Vec<usize>,
}

impl Scope {
    /// `event`, beginning at `at`, held to what the tree refuses.
    fn take(&mut self, event: Event<'_>, at: usize) -> Result<(), Refused> {
        match event {
            Event::Reference(name) => entity(name)
                .map(drop)
                .map_err(|why| Refused::new(why.message, at)),
            Event::Doctype(_) => Err(Refused::doctype(at)),
            Event::Start(tag) => self.start(tag, at),
            Event::End(_) => {
                if let Some(opened) = self.open.pop() {
                    self.bound.truncate(opened);
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// The namespace `prefix` names at `at` (`namespaces::resolved`), as
    /// the tree resolves it: `None`, no namespace.
    fn resolve(&self, prefix: &str, at: usize) -> Result<Option<&str>, Refused> {
        let bound = self
            .bound
            .iter()
            .rev()
            .find(|(declared, _)| declared == prefix)
            .map(|(_, namespace)| namespace.as_deref());
        namespaces::resolved(prefix, bound, (Some(XML_NAMESPACE), None), at)
    }

    /// A start tag at `at`, in the tree's order: its declarations read,
    /// then its name resolved, then every other attribute resolved, each
    /// held to be given once, then their values read.
    fn start(&mut self, tag: Tag<'_>, at: usize) -> Result<(), Refused> {
        if self.open.len() >= MAX_DEPTH {
            return Err(Refused::too_deep(MAX_DEPTH, at));
        }
        let opened = self.bound.len();
        for written in tag.attributes() {
            let written = written?;
            let Some(prefix) = namespaces::declared(written.name) else {
                continue;
            };
            let value_at = tag.at_of(written.value);
            let uri = attribute_value(written.value)
                .map_err(|why| Refused::new(why.message, value_at))?;
            namespaces::declaration(prefix, &uri, value_at)?;
            let uri = (!uri.is_empty()).then(|| uri.into_owned());
            self.bound.push((prefix.to_string(), uri));
        }
        let (prefix, _) = namespaces::prefixed(tag.name());
        self.resolve(prefix, at)?;
        let mut given: Vec<(Named<'_>, &str)> = Vec::new();
        for written in tag.attributes() {
            let written = written?;
            if namespaces::declared(written.name).is_some() {
                continue;
            }
            let (prefix, local) = namespaces::prefixed(written.name);
            let namespace = if prefix.is_empty() {
                None
            } else {
                self.resolve(prefix, at)?
            };
            let this = Named {
                name: written.name,
                local,
                namespace,
            };
            given.push((this, written.value));
        }
        namespaces::given_once(given.iter().map(|(this, _)| *this), at)?;
        for (_, value) in given {
            attribute_value(value).map_err(|why| Refused::new(why.message, tag.at_of(value)))?;
        }
        if tag.empty() {
            self.bound.truncate(opened);
        } else {
            self.open.push(opened);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::tree::Document;
    use super::*;

    /// How `text` is judged streamed, a few bytes at a time; `None` where
    /// reading it from memory failed.
    fn streamed(text: &str) -> Option<Result<(), Refused>> {
        let input = io::BufReader::with_capacity(3, text.as_bytes());
        well_formed(input).ok()
    }

    #[test]
    fn a_document_is_judged_as_the_tree_judges_it_in_the_same_words_at_the_same_byte() {
        let deep = format!(
            "{}{}",
            "<a>".repeat(MAX_DEPTH + 1),
            "</a>".repeat(MAX_DEPTH + 1)
        );
        let deepest = format!("{}{}", "<a>".repeat(MAX_DEPTH), "</a>".repeat(MAX_DEPTH));
        // Compared with one another, so many would take some 10^10 steps.
        let many: Vec<String> = (0..100_000).map(|at| format!(" a{at}=''")).collect();
        let many = many.concat();
        let wide = format!("<a{many}/>");
        let wide_again = format!("<a{many} a7=''/>");
        let texts = [
            "\u{feff}<?xml version=\"1.0\"?><!-- c --><o:a xmlns:o='urn:o' k=\"v\">t &amp; u\
             <![CDATA[<x>]]><?pi go?><b xmlns=''/></o:a>\n",
            "<a xmlns:p='urn:p' xmlns:q='urn:p' p:x='1' q:y='2'><p:b/></a>",
            "<a><b></a>",
            "<a>&nbsp;</a>",
            "<!DOCTYPE a><a/>",
            "<p:a/>",
            "<a p:x='1'/>",
            "<a xmlns:p=''/>",
            "<a x='1' x='2'/>",
            "<a xmlns:p='urn:n' xmlns:q='urn:n' p:x='1' q:x='2'/>",
            "<a x='&bad;'/>",
            "<a x='&bad;' y='1' y='2'/>",
            "<a x='1' x='2' p:y='1'/>",
            wide.as_str(),
            wide_again.as_str(),
            "<a xmlns:p='&bad;'/>",
            "<a xml:lang='en'/>",
            "<a><p:b xmlns:p='urn:p'/><p:c/></a>",
            "<a/><b/>",
            "",
            deep.as_str(),
            deepest.as_str(),
        ];
        for text in texts {
            let tree = Document::parse(text).map(drop);
            assert_eq!(streamed(text), Some(tree), "{text}");
        }
    }

    #[test]
    fn a_document_far_larger_than_its_pieces_is_judged_holding_one_piece() {
        use std::fmt::Write as _;
        let mut text = String::from("<orders xmlns='urn:o'>");
        for at in 0..10_000 {
            write!(text, "<order id='{at}'><name>Jane &amp; Co</name></order>")
                .expect("writing to a String should not fail");
        }
        text.push_str("</orders>");
        assert_eq!(streamed(&text), Some(Ok(())));
        let broken = text.replace("</orders>", "</order>");
        assert!(streamed(&broken).is_some_and(|judged| judged.is_err()));
    }
}
