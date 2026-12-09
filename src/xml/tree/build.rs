//! A document's pieces, as the [`Reader`] gives them, read into a tree:
//! namespaces resolved as each element opens, text read and adjacent runs
//! made one, and what [`Options`] or the estate refuses refused where it
//! stands. What a start tag's names may be is `namespaces`', which a
//! document checked as it streams holds too (`xml::well_formed`).

use std::borrow::Cow;

use super::{
    AttributeData, Declaration, Document, ElementData, Kind, Namespace, NodeData, Options, Refused,
    Value,
};
use crate::xml::event::{Event, Span, Tag, offset};
use crate::xml::namespaces::{self, Named};
use crate::xml::reader::Reader;
use crate::xml::{attribute_value, entity, line_ends};

/// What the tree is made of, gathered as the pieces come.
#[derive(Default)]
struct Parts {
    nodes: Vec<NodeData>,
    elements: Vec<ElementData>,
    attributes: Vec<AttributeData>,
    declarations: Vec<Declaration>,
    read: Vec<String>,
}

/// A node open to more children.
struct Open {
    node: usize,
    last: Option<usize>,
    /// How many bindings were in scope when it opened.
    scope: usize,
    /// Whether its last child is text, which more text joins.
    text: bool,
}

struct Builder<'s> {
    source: &'s str,
    options: Options,
    parts: Parts,
    open: Vec<Open>,
    /// The bindings in scope: a prefix, empty for the default namespace,
    /// and what it is bound to.
    scope: Vec<(Span, Namespace)>,
    /// A start tag's attributes, held until its namespaces are known.
    pending: Vec<(Span, Span)>,
}

pub(super) fn build<'a>(source: Cow<'a, str>, options: &Options) -> Result<Document<'a>, Refused> {
    let parts = {
        let text: &str = &source;
        let mut builder = Builder::new(text, *options);
        let mut reader = Reader::document(text);
        while let Some(piece) = reader.read()? {
            builder.take(piece.event, piece.span)?;
        }
        let mut parts = builder.parts;
        let count = parts.nodes.len();
        if let Some(root) = parts.nodes.first_mut() {
            root.end = count;
            root.span = Span::new(0, text.len());
        }
        parts
    };
    Ok(Document {
        source,
        nodes: parts.nodes,
        elements: parts.elements,
        attributes: parts.attributes,
        declarations: parts.declarations,
        read: parts.read,
    })
}

impl<'s> Builder<'s> {
    fn new(source: &'s str, options: Options) -> Self {
        let mut parts = Parts::default();
        // Sized once from the text, so a large document is never copied.
        parts.nodes.reserve(source.len() / 16);
        parts.elements.reserve(source.len() / 40);
        parts.attributes.reserve(source.len() / 30);
        parts.nodes.push(NodeData {
            kind: Kind::Root,
            parent: 0,
            next: 0,
            end: 1,
            span: Span::default(),
        });
        Self {
            source,
            options,
            parts,
            open: vec![Open {
                node: 0,
                last: None,
                scope: 0,
                text: false,
            }],
            scope: Vec::new(),
            pending: Vec::new(),
        }
    }

    fn span(&self, part: &str) -> Span {
        let start = offset(self.source, part);
        Span::new(start, start.saturating_add(part.len()))
    }

    /// What the source holds at `span`, a span of its own.
    fn source_at(&self, span: Span) -> &'s str {
        self.source.get(span.range()).unwrap_or_default()
    }

    fn take(&mut self, event: Event<'s>, whole: Span) -> Result<(), Refused> {
        match event {
            Event::Text(text) if self.open.len() > 1 => {
                let written = self.span(text);
                self.text(whole, line_ends(text), Some(written));
            }
            Event::Reference(name) => {
                let character =
                    entity(name).map_err(|why| Refused::new(why.message, whole.start))?;
                let mut bytes = [0; 4];
                let read = character.encode_utf8(&mut bytes);
                self.text(whole, Cow::Borrowed(read), None);
            }
            Event::CData(_) if !self.options.cdata => {
                return Err(Refused::new(
                    "the XML holds a CDATA section, which this reader refuses",
                    whole.start,
                ));
            }
            Event::CData(data) => {
                let written = self.span(data);
                self.text(whole, line_ends(data), Some(written));
            }
            Event::Comment(text) => {
                let comment = Kind::Comment(self.span(text));
                self.attach(comment, whole, false);
            }
            // White space around the root, and the XML declaration.
            Event::Text(_) | Event::Instruction { target: "xml", .. } => {}
            Event::Instruction { .. } if !self.options.instructions => {
                return Err(Refused::new(
                    "the XML holds a processing instruction, which this reader refuses",
                    whole.start,
                ));
            }
            Event::Instruction { target, data } => {
                let instruction = Kind::Instruction {
                    target: self.span(target),
                    data: self.span(data),
                };
                self.attach(instruction, whole, false);
            }
            Event::Doctype(_) => return Err(Refused::doctype(whole.start)),
            Event::Start(tag) => self.start(tag, whole)?,
            Event::End(_) => self.end(whole),
        }
        Ok(())
    }

    /// `node` added as the last child of the node open last.
    fn attach(&mut self, kind: Kind, span: Span, text: bool) -> usize {
        let index = self.parts.nodes.len();
        let Some(top) = self.open.last_mut() else {
            return index;
        };
        if let Some(before) = top.last.and_then(|last| self.parts.nodes.get_mut(last)) {
            before.next = index;
        }
        top.last = Some(index);
        top.text = text;
        let parent = top.node;
        self.parts.nodes.push(NodeData {
            kind,
            parent,
            next: 0,
            end: index.saturating_add(1),
            span,
        });
        index
    }

    /// Text read as `read`, written at `written` where it reads as written,
    /// joined to the text before it where there is some.
    fn text(&mut self, whole: Span, read: Cow<'_, str>, written: Option<Span>) {
        let joined = self
            .open
            .last()
            .filter(|top| top.text)
            .and_then(|top| top.last);
        let Some(last) = joined else {
            let value = self.value(read, written);
            self.attach(Kind::Text(value), whole, true);
            return;
        };
        let Some(Kind::Text(before)) = self.parts.nodes.get(last).map(|node| node.kind) else {
            return;
        };
        let value = match (before, written, &read) {
            (Value::Written(was), Some(now), Cow::Borrowed(_)) if was.end == now.start => {
                Value::Written(Span::new(was.start, now.end))
            }
            (Value::Written(was), _, _) => {
                let joined = [self.source_at(was), &read].concat();
                self.value(Cow::Owned(joined), None)
            }
            (Value::Read(index), _, _) => {
                if let Some(text) = self.parts.read.get_mut(index) {
                    text.push_str(&read);
                }
                Value::Read(index)
            }
        };
        if let Some(node) = self.parts.nodes.get_mut(last) {
            node.kind = Kind::Text(value);
            node.span.end = whole.end;
        }
    }

    fn value(&mut self, read: Cow<'_, str>, written: Option<Span>) -> Value {
        match (read, written) {
            (Cow::Borrowed(_), Some(span)) => Value::Written(span),
            (read, _) => {
                let index = self.parts.read.len();
                self.parts.read.push(read.into_owned());
                Value::Read(index)
            }
        }
    }

    /// The namespace `prefix` names at `at` (`namespaces::resolved`); the
    /// empty prefix is the default namespace's, which only an element's
    /// name is in.
    fn resolve(&self, prefix: &str, at: usize) -> Result<Namespace, Refused> {
        let bound = self
            .scope
            .iter()
            .rev()
            .find(|(declared, _)| self.source_at(*declared) == prefix)
            .map(|(_, namespace)| *namespace);
        namespaces::resolved(prefix, bound, (Namespace::Xml, Namespace::None), at)
    }

    fn start(&mut self, tag: Tag<'s>, whole: Span) -> Result<(), Refused> {
        if self.open.len() > self.options.depth {
            return Err(Refused::too_deep(self.options.depth, whole.start));
        }
        let scope = self.scope.len();
        let declared = self.parts.declarations.len();
        self.pending.clear();
        for written in tag.attributes() {
            let written = written?;
            let value = self.span(written.value);
            match namespaces::declared(written.name) {
                Some("") => self.declare(Span::new(0, 0), written.value, value)?,
                Some(prefix) => {
                    let prefix = self.span(prefix);
                    self.declare(prefix, written.value, value)?;
                }
                None => {
                    let name = self.span(written.name);
                    self.pending.push((name, value));
                }
            }
        }
        let name = tag.name();
        let (prefix, local) = namespaces::prefixed(name);
        let namespace = self.resolve(prefix, whole.start)?;
        let index = self.parts.nodes.len();
        let attributes = self.attributes(index, whole)?;
        let element = self.parts.elements.len();
        self.parts.elements.push(ElementData {
            name: self.span(name),
            local,
            namespace,
            attributes,
            declarations: (declared, self.parts.declarations.len()),
            open_end: whole.end,
            close_start: whole.end,
        });
        self.attach(Kind::Element(element), whole, false);
        if tag.empty() {
            self.scope.truncate(scope);
        } else {
            self.open.push(Open {
                node: index,
                last: None,
                scope,
                text: false,
            });
        }
        Ok(())
    }

    fn declare(&mut self, prefix: Span, written: &str, value: Span) -> Result<(), Refused> {
        let uri = attribute_value(written).map_err(|why| Refused::new(why.message, value.start))?;
        namespaces::declaration(self.source_at(prefix), &uri, value.start)?;
        let unbinds = uri.is_empty();
        let uri = self.value(uri, Some(value));
        let index = self.parts.declarations.len();
        self.parts.declarations.push(Declaration { prefix, uri });
        let namespace = if unbinds {
            Namespace::None
        } else {
            Namespace::Declared(index)
        };
        self.scope.push((prefix, namespace));
        Ok(())
    }

    /// The pending attributes of the element at `owner`, their namespaces
    /// resolved and their values read; where they lie among all.
    fn attributes(&mut self, owner: usize, whole: Span) -> Result<(usize, usize), Refused> {
        let first = self.parts.attributes.len();
        for index in 0..self.pending.len() {
            let Some(&(name, written)) = self.pending.get(index) else {
                break;
            };
            let text = self.source_at(name);
            let (prefix, local) = namespaces::prefixed(text);
            let namespace = if prefix.is_empty() {
                Namespace::None
            } else {
                self.resolve(prefix, whole.start)?
            };
            // The same name twice, or two prefixes for one namespace.
            let given = self.parts.attributes.get(first..).unwrap_or_default();
            let before = given.iter().map(|other| Named {
                name: self.source_at(other.name),
                local: other.local,
                namespace: self.uri(other.namespace),
            });
            let this = Named {
                name: text,
                local,
                namespace: self.uri(namespace),
            };
            namespaces::given_once(before, this, whole.start)?;
            let read = attribute_value(self.source_at(written))
                .map_err(|why| Refused::new(why.message, written.start))?;
            let value = self.value(read, Some(written));
            // The byte before the value, the quote that opens it.
            let quote = written
                .start
                .checked_sub(1)
                .and_then(|at| self.source.as_bytes().get(at).copied())
                .unwrap_or(b'"');
            self.parts.attributes.push(AttributeData {
                name,
                local,
                namespace,
                value,
                written,
                quote,
                owner,
            });
        }
        Ok((first, self.parts.attributes.len()))
    }

    /// What `namespace` names, `None` for no namespace.
    fn uri(&self, namespace: Namespace) -> Option<&str> {
        match namespace {
            Namespace::None => None,
            Namespace::Xml => Some(super::XML_NAMESPACE),
            Namespace::Declared(index) => {
                self.parts
                    .declarations
                    .get(index)
                    .map(|declaration| match declaration.uri {
                        Value::Written(span) => self.source_at(span),
                        Value::Read(read) => self.parts.read.get(read).map_or("", String::as_str),
                    })
            }
        }
    }

    fn end(&mut self, whole: Span) {
        let Some(open) = self.open.pop() else {
            return;
        };
        let end = self.parts.nodes.len();
        if let Some(node) = self.parts.nodes.get_mut(open.node) {
            node.span.end = whole.end;
            node.end = end;
            if let Kind::Element(index) = node.kind
                && let Some(element) = self.parts.elements.get_mut(index)
            {
                element.close_start = whole.start;
            }
        }
        self.scope.truncate(open.scope);
    }
}
