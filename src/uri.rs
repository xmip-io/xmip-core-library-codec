//! A URI reference read into its parts, resolved against a base and checked
//! for form (RFC 3986), and an IRI's (RFC 3987): what names a document or a
//! schema inside one. Nothing here reaches a network, or asks what machine
//! a host is; an address to dial is `xmip-core-library-net`'s.

use std::net::Ipv6Addr;

/// A reference's components (RFC 3986 appendix B): each as it is written,
/// without the character that marks it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Parts<'a> {
    pub scheme: Option<&'a str>,
    pub authority: Option<&'a str>,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub fragment: Option<&'a str>,
}

impl<'a> Parts<'a> {
    /// The parts of `text`, whatever it holds.
    #[must_use]
    pub fn of(text: &'a str) -> Self {
        let cut = |text: &'a str, at: char| {
            text.split_once(at)
                .map_or((text, None), |(before, after)| (before, Some(after)))
        };
        let (rest, fragment) = cut(text, '#');
        let (rest, query) = cut(rest, '?');
        let (scheme, rest) = match rest.split_once(':') {
            Some((scheme, after)) if names_a_scheme(scheme) => (Some(scheme), after),
            _ => (None, rest),
        };
        let (authority, path) = rest.strip_prefix("//").map_or((None, rest), |after| {
            let end = after.find('/').unwrap_or(after.len());
            let (authority, path) = after.split_at(end);
            (Some(authority), path)
        });
        Self {
            scheme,
            authority,
            path,
            query,
            fragment,
        }
    }

    /// These parts as one text (RFC 3986 section 5.3).
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = String::new();
        if let Some(scheme) = self.scheme {
            text.push_str(scheme);
            text.push(':');
        }
        if let Some(authority) = self.authority {
            text.push_str("//");
            text.push_str(authority);
        }
        text.push_str(self.path);
        for (mark, part) in [('?', self.query), ('#', self.fragment)] {
            if let Some(part) = part {
                text.push(mark);
                text.push_str(part);
            }
        }
        text
    }
}

/// Whether `text` is a scheme's name (RFC 3986 section 3.1).
#[must_use]
pub fn names_a_scheme(text: &str) -> bool {
    text.starts_with(|first: char| first.is_ascii_alphabetic())
        && text
            .chars()
            .all(|next| next.is_ascii_alphanumeric() || "+-.".contains(next))
}

/// A rooted path with its `.` and `..` segments taken (RFC 3986 section
/// 5.2.4); one with nothing in it is the root.
#[must_use]
pub fn resolved(path: &str) -> String {
    let mut kept: Vec<&str> = Vec::new();
    let mut segments = path.strip_prefix('/').unwrap_or(path).split('/').peekable();
    while let Some(segment) = segments.next() {
        let last = segments.peek().is_none();
        match segment {
            "." | "%2e" | "%2E" => {}
            ".." => {
                kept.pop();
            }
            segment => {
                kept.push(segment);
                continue;
            }
        }
        // A path that ends in one of them ends in the folder it is.
        if last {
            kept.push("");
        }
    }
    format!("/{}", kept.join("/"))
}

/// What `reference` names from `base` (RFC 3986 section 5.2.2). The base may
/// itself be relative, or empty: a document that says no address of its own.
#[must_use]
pub fn joined(base: &str, reference: &str) -> String {
    let asked = Parts::of(reference);
    if asked.scheme.is_some() {
        return asked.text();
    }
    let base = Parts::of(base);
    if asked.authority.is_some() {
        return Parts {
            scheme: base.scheme,
            ..asked
        }
        .text();
    }
    let (path, query) = if asked.path.is_empty() {
        (base.path.to_string(), asked.query.or(base.query))
    } else if asked.path.starts_with('/') {
        (resolved(asked.path), asked.query)
    } else {
        let folder = match base.path.rfind('/') {
            Some(at) => base.path.split_at(at).0,
            None => "",
        };
        let rooted = base.path.starts_with('/') || base.authority.is_some();
        let path = resolved(&format!("{folder}/{}", asked.path));
        let path = if rooted {
            path
        } else {
            path.trim_start_matches('/').to_string()
        };
        (path, asked.query)
    };
    Parts {
        scheme: base.scheme,
        authority: base.authority,
        path: &path,
        query,
        fragment: asked.fragment,
    }
    .text()
}

/// Whether `text` is a URI reference (RFC 3986 section 4.1), or, with
/// `international`, an IRI reference (RFC 3987): every character one the
/// part it stands in may hold.
#[must_use]
pub fn is_reference(text: &str, international: bool) -> bool {
    let parts = Parts::of(text);
    let held = |part: &str, more: &str| holds(part, more, international);
    // A first segment holding a colon would read as a scheme (section 4.2).
    let first = parts.path.split('/').next().unwrap_or_default();
    if parts.scheme.is_none() && parts.authority.is_none() && first.contains(':') {
        return false;
    }
    parts
        .authority
        .is_none_or(|authority| is_authority(authority, international))
        && held(parts.path, ":@/")
        && parts.query.is_none_or(|query| {
            // A query alone may hold characters of private use (RFC 3987).
            let private = |next: char| international && is_private(next);
            held(&query.replace(private, ""), ":@/?")
        })
        && parts.fragment.is_none_or(|fragment| held(fragment, ":@/?"))
}

/// Whether `text` is a URI, a reference that names its scheme (RFC 3986
/// section 3), or, with `international`, an IRI.
#[must_use]
pub fn is_uri(text: &str, international: bool) -> bool {
    Parts::of(text).scheme.is_some() && is_reference(text, international)
}

/// Whether `text` is an authority: user information, a host, a port.
fn is_authority(text: &str, international: bool) -> bool {
    let (user, rest) = text
        .rsplit_once('@')
        .map_or((None, text), |(user, rest)| (Some(user), rest));
    if user.is_some_and(|user| !holds(user, ":", international)) {
        return false;
    }
    let is_port = |port: &str| port.bytes().all(|digit| digit.is_ascii_digit());
    if let Some(literal) = rest.strip_prefix('[') {
        return literal.split_once(']').is_some_and(|(address, after)| {
            (address.parse::<Ipv6Addr>().is_ok() || is_future(address))
                && (after.is_empty() || after.strip_prefix(':').is_some_and(is_port))
        });
    }
    let (host, port) = rest.split_once(':').unwrap_or((rest, ""));
    is_port(port) && holds(host, "", international)
}

/// Whether `text` is an address of a later version, `v1.name` (RFC 3986
/// section 3.2.2).
fn is_future(text: &str) -> bool {
    text.strip_prefix(['v', 'V'])
        .and_then(|rest| rest.split_once('.'))
        .is_some_and(|(version, address)| {
            !version.is_empty()
                && version.bytes().all(|digit| digit.is_ascii_hexdigit())
                && !address.is_empty()
                && !address.contains('%')
                && holds(address, ":", false)
        })
}

/// RFC 3987's `ucschar`: every plane without its last two, the private ones,
/// the noncharacters and the specials.
fn is_international(next: char) -> bool {
    let code = u32::from(next);
    code & 0xFFFF < 0xFFFE
        && matches!(code, 0xA0..=0xD7FF | 0xF900..=0xFDCF | 0xFDF0..=0xFFEF
            | 0x1_0000..=0xD_FFFF | 0xE_1000..=0xE_FFFF)
}

/// RFC 3987's `iprivate`.
fn is_private(next: char) -> bool {
    let code = u32::from(next);
    code & 0xFFFF < 0xFFFE && matches!(code, 0xE000..=0xF8FF | 0xF_0000..=0x10_FFFF)
}

/// Whether every character of `part` is unreserved, a sub-delimiter, one of
/// `more` or a percent-encoded byte.
fn holds(part: &str, more: &str, international: bool) -> bool {
    let mut left = part.chars();
    while let Some(next) = left.next() {
        let held = if next == '%' {
            [left.next(), left.next()]
                .iter()
                .all(|digit| digit.is_some_and(|digit| digit.is_ascii_hexdigit()))
        } else {
            next.is_ascii_alphanumeric()
                || "-._~!$&'()*+,;=".contains(next)
                || more.contains(next)
                || (international && is_international(next))
        };
        if !held {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reference_is_resolved_as_rfc_3986_shows() {
        let base = "http://a/b/c/d;p?q";
        for (reference, whole) in [
            ("g:h", "g:h"),
            ("g", "http://a/b/c/g"),
            ("g/", "http://a/b/c/g/"),
            ("/g", "http://a/g"),
            ("//g", "http://g"),
            ("?y", "http://a/b/c/d;p?y"),
            ("g?y#s", "http://a/b/c/g?y#s"),
            ("#s", "http://a/b/c/d;p?q#s"),
            ("", "http://a/b/c/d;p?q"),
            ("..", "http://a/b/"),
            ("../../../g", "http://a/g"),
            ("./g/.", "http://a/b/c/g/"),
        ] {
            assert_eq!(joined(base, reference), whole, "{reference}");
        }
    }

    #[test]
    fn a_base_with_no_address_or_no_path_still_resolves() {
        assert_eq!(joined("", "item.json#/a"), "item.json#/a");
        assert_eq!(joined("folder/a.json", "b.json"), "folder/b.json");
        assert_eq!(joined("urn:example:root", "#here"), "urn:example:root#here");
        assert_eq!(joined("http://a", "b"), "http://a/b");
    }

    #[test]
    fn a_uri_holds_only_what_its_parts_may() {
        for uri in [
            "http://foo.bar/?baz=qux#quux",
            "ldap://[2001:db8::7]/c=GB?objectClass?one",
            "urn:oasis:names:specification:docbook:dtd:xml:4.1.2",
            "xmip:///",
        ] {
            assert!(is_uri(uri, false), "{uri}");
        }
        for none in [
            "//foo.bar/?baz",
            "/abc",
            "\\\\WINDOWS\\file",
            "http:// shouldfail.com",
            "bar,baz:foo",
            "http://a/%zz",
            "https://[@example.org/test.txt",
            "http://example.com:80a/",
        ] {
            assert!(!is_uri(none, false), "{none}");
        }
        assert!(is_reference("/abc", false));
        assert!(!is_reference("http://ƒøø.ßår", false));
        assert!(is_uri("http://ƒøø.ßår/?∂éœ=πîx", true));
    }
}
