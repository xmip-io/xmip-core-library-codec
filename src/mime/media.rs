//! A media type as a header writes it (RFC 2045 section 5.1): the type
//! itself, its parameters, and the charset one names.

/// The media type of a header value without its parameters, lower-case:
/// `multipart/related` of `Multipart/Related; boundary=b1`.
#[must_use]
pub fn media_type(value: &str) -> String {
    bare_type(value).to_ascii_lowercase()
}

/// The media type of a header value without its parameters, as written.
pub(super) fn bare_type(value: &str) -> &str {
    value.split_once(';').map_or(value, |(bare, _)| bare).trim()
}

/// The `name` parameter of a media type or a header value — `charset` of
/// `text/csv; charset=utf-8`, `boundary` of a multipart type, `name` of a
/// Content-Disposition — matched without regard to case, its quotes taken
/// off. A value whose quote never closes is kept as it came.
#[must_use]
pub fn parameter<'a>(value: &'a str, name: &str) -> Option<&'a str> {
    value.split(';').skip(1).find_map(|parameter| {
        let (key, value) = parameter.split_once('=')?;
        if !key.trim().eq_ignore_ascii_case(name) {
            return None;
        }
        let value = value.trim();
        Some(value.strip_circumfix('"', '"').unwrap_or(value))
    })
}

/// Whether a media type names XML: `application/xml`, `text/xml`, or a type
/// with the `+xml` suffix.
#[must_use]
pub fn is_xml(value: &str) -> bool {
    let bare = bare_type(value);
    bare.eq_ignore_ascii_case("application/xml")
        || bare.eq_ignore_ascii_case("text/xml")
        || bare.ends_with("+xml")
}

/// `value`, a media type, made to name `charset` where it names one: the
/// rest of it as written, and all of it where it names none.
pub fn set_charset(value: &mut String, charset: &str) {
    let Some(named) = parameter(value, "charset") else {
        return;
    };
    if named.eq_ignore_ascii_case(charset) {
        return;
    }
    let mut written = String::with_capacity(value.len().saturating_add(charset.len()));
    for (at, part) in value.split(';').enumerate() {
        if at > 0 {
            written.push(';');
        }
        match part.split_once('=') {
            Some((key, _)) if at > 0 && key.trim().eq_ignore_ascii_case("charset") => {
                written.push_str(key);
                written.push('=');
                written.push_str(charset);
            }
            _ => written.push_str(part),
        }
    }
    *value = written;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_charset_is_renamed_where_one_is_named_and_the_rest_is_kept() {
        for (value, renamed) in [
            (
                "text/xml; charset=\"ISO-8859-1\"; a=b",
                "text/xml; charset=UTF-8; a=b",
            ),
            ("text/xml;Charset=latin1", "text/xml;Charset=UTF-8"),
            ("text/xml; charset=utf-8", "text/xml; charset=utf-8"),
            ("text/xml", "text/xml"),
        ] {
            let mut written = value.to_string();
            set_charset(&mut written, "UTF-8");
            assert_eq!(written, renamed);
        }
        assert!(is_xml("TEXT/XML") && is_xml("application/soap+xml; charset=utf-8"));
        assert!(!is_xml("text/csv"));
    }
}
