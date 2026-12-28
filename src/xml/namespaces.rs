//! Namespaces in XML as the estate reads them, held alike by the tree
//! ([`tree`](super::tree)) and by a document checked as it streams
//! (`xml::well_formed`), each over its own record of what is in scope:
//! which attribute declares a namespace, a name's prefix, what a prefix
//! names, a prefix declared with no namespace and an attribute given twice
//! — each refused in the same words wherever it is met.

use super::tree::Refused;
use crate::repeat::repeated;

/// The prefix an attribute named `name` declares a namespace for, a slice
/// of `name` — empty for the default namespace — or `None` where it
/// declares none.
#[must_use]
pub(crate) fn declared(name: &str) -> Option<&str> {
    let rest = name.strip_prefix("xmlns")?;
    if rest.is_empty() {
        Some(rest)
    } else {
        rest.strip_prefix(':')
    }
}

/// A name's prefix, empty where it has none, and where its local part
/// begins in it.
#[must_use]
pub(crate) fn prefixed(name: &str) -> (&str, usize) {
    // The prefix and its colon lie within the name, so the sum fits.
    name.split_once(':').map_or(("", 0), |(prefix, _)| {
        (prefix, prefix.len().saturating_add(1))
    })
}

/// What `prefix` names: `xml`, the XML namespace in every document, whatever
/// is in scope; a prefix bound in scope, `bound`, what binds it; the empty
/// prefix bound by nothing, no namespace. `xml` and `none` are those two as
/// the caller records namespaces.
///
/// # Errors
/// Any other prefix bound by nothing: refused at `at`.
pub(crate) fn resolved<N>(
    prefix: &str,
    bound: Option<N>,
    (xml, none): (N, N),
    at: usize,
) -> Result<N, Refused> {
    if prefix == "xml" {
        return Ok(xml);
    }
    match bound {
        Some(namespace) => Ok(namespace),
        None if prefix.is_empty() => Ok(none),
        None => Err(Refused::new(
            format!("the prefix '{prefix}' is bound to no namespace"),
            at,
        )),
    }
}

/// A declaration of `prefix` as `uri`, read.
///
/// # Errors
/// A prefix declared with no namespace, refused at `at`: only the default
/// namespace may be undeclared so.
pub(crate) fn declaration(prefix: &str, uri: &str, at: usize) -> Result<(), Refused> {
    if uri.is_empty() && !prefix.is_empty() {
        return Err(Refused::new(
            format!("the prefix '{prefix}' is declared with no namespace"),
            at,
        ));
    }
    Ok(())
}

/// An attribute as the rule that one is given once reads it: its name as
/// written, where its local part begins, and the namespace it is in.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Named<'a> {
    pub(crate) name: &'a str,
    pub(crate) local: usize,
    pub(crate) namespace: Option<&'a str>,
}

/// One start tag's attributes, `given` in order, each held to be given once.
///
/// # Errors
/// One is the same attribute as one before it — the same name, or, in a
/// namespace, the same local name in the same namespace by another prefix:
/// refused at `at`.
pub(crate) fn given_once<'a>(
    given: impl ExactSizeIterator<Item = Named<'a>> + Clone,
    at: usize,
) -> Result<(), Refused> {
    // A name in a namespace is that and its local name, and one in none is
    // itself: one name written twice is in one namespace, both times.
    let same = given.clone().map(|this| match this.namespace {
        Some(_) => (this.namespace, this.name.get(this.local..)),
        None => (None, Some(this.name)),
    });
    let Some(again) = repeated(same) else {
        return Ok(());
    };
    let name = given.map(|this| this.name).nth(again).unwrap_or_default();
    Err(Refused::new(
        format!("the attribute '{name}' is given twice"),
        at,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_declaration_s_prefix_is_a_slice_of_its_name_and_the_default_is_empty() {
        let name = "xmlns:o";
        let prefix = declared(name).expect("xmlns:o should declare a prefix");
        assert_eq!(prefix, "o");
        assert!(
            name.get(6..)
                .is_some_and(|rest| std::ptr::eq(prefix.as_ptr(), rest.as_ptr()))
        );
        assert_eq!(declared("xmlns"), Some(""));
        assert_eq!(declared("xmlnsy"), None);
        assert_eq!(declared("id"), None);
        assert_eq!(prefixed("o:order"), ("o", 2));
        assert_eq!(prefixed("order"), ("", 0));
    }

    #[test]
    fn a_prefix_is_bound_by_its_scope_xml_everywhere_and_none_otherwise_refused() {
        let pair = ("xml", "none");
        assert_eq!(resolved("xml", Some("bound"), pair, 0), Ok("xml"));
        assert_eq!(resolved("o", Some("urn:o"), pair, 0), Ok("urn:o"));
        assert_eq!(resolved("", None, pair, 0), Ok("none"));
        let refused =
            resolved("p", None, pair, 7).expect_err("an unbound prefix should be refused");
        assert_eq!(
            (refused.message.as_str(), refused.at),
            ("the prefix 'p' is bound to no namespace", 7)
        );
        assert!(declaration("", "", 3).is_ok(), "the default undeclared");
        assert!(declaration("p", "", 3).is_err());
    }

    #[test]
    fn an_attribute_is_given_once_by_its_name_or_its_namespace_and_local_name() {
        let named = |name, local, namespace| Named {
            name,
            local,
            namespace,
        };
        let once = |pair: [Named<'_>; 2]| given_once(pair.into_iter(), 0).is_ok();
        let a = named("a:x", 2, Some("urn:n"));
        assert!(!once([a, named("b:x", 2, Some("urn:n"))]));
        assert!(once([a, named("b:x", 2, Some("urn:m"))]));
        let x = named("x", 0, None);
        assert!(!once([x, x]));
        assert!(once([x, named("y:x", 2, Some("urn:n"))]));
    }
}
