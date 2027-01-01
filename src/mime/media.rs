//! A media type as a header writes it (RFC 2045 section 5.1): the type
//! itself, its parameters, and the charset one names.

// The types more than one module names, each written out here and nowhere
// else (closed problem 739): test/PropertyName.Test.ps1 refuses a second one.
// A type one module alone knows is that module's own.

macro_rules! named {
    ($($(#[$said:meta])* $name:ident = $text:literal;)*) => {
        $($(#[$said])* pub const $name: &str = $text;)*

        /// Every type named here.
        static NAMED: &[&str] = &[$($name),*];
    };
}

named! {
    /// JSON (RFC 8259).
    JSON = "application/json";
    /// XML (RFC 7303).
    XML = "application/xml";
    /// XML as text (RFC 7303): the same as [`XML`], which is preferred.
    TEXT_XML = "text/xml";
    /// Text and nothing said of what is in it (RFC 2046).
    PLAIN_TEXT = "text/plain";
    /// Bytes and nothing said of what they are (RFC 2046).
    OCTET_STREAM = "application/octet-stream";
    /// Comma-separated values (RFC 4180).
    CSV = "text/csv";
    /// HTML (RFC 2854).
    HTML = "text/html";
    /// A PNG picture.
    PNG = "image/png";
    /// Apache Avro.
    AVRO = "application/avro";
    /// Protocol Buffers.
    PROTOBUF = "application/protobuf";
    /// Protocol Buffers, as it was named before it was registered.
    X_PROTOBUF = "application/x-protobuf";
    /// Protocol Buffers, as Google names it.
    GOOGLE_PROTOBUF = "application/vnd.google.protobuf";
    /// UN/EDIFACT (RFC 1767), in the lower case a type is compared in.
    EDIFACT = "application/edifact";
    /// ASC X12 (RFC 1767), in the lower case a type is compared in.
    EDI_X12 = "application/edi-x12";
    /// HL7 FHIR in JSON.
    FHIR_JSON = "application/fhir+json";
    /// An `AsyncAPI` document in JSON.
    ASYNCAPI_JSON = "application/vnd.aai.asyncapi+json";
    /// An `OpenAPI` document in JSON.
    OPENAPI_JSON = "application/vnd.oai.openapi+json";
    /// YAML (RFC 9512).
    YAML = "application/yaml";
    /// TOML.
    TOML = "application/toml";
    /// Token-Oriented Object Notation.
    TOON = "application/toon";
    /// SQL (RFC 6922).
    SQL = "application/sql";
    /// `GraphQL`.
    GRAPHQL = "application/graphql";
    /// A form's names and values.
    FORM = "application/x-www-form-urlencoded";
    /// SOAP 1.2 (RFC 3902).
    SOAP = "application/soap+xml";
    /// A WSDL 2.0 description.
    WSDL = "application/wsdl+xml";
    /// XML with its binary parts beside it (XOP).
    XOP = "application/xop+xml";
    /// What went wrong with an HTTP request (RFC 9457).
    PROBLEM_JSON = "application/problem+json";
    /// Parts that make one whole (RFC 2387).
    RELATED = "multipart/related";
    /// A report on a message (RFC 6522).
    REPORT = "multipart/report";
}

/// `text` as the program holds it, where it is a media type named here: what
/// reads one from a record or off the wire refers to that and copies nothing.
#[must_use]
pub fn known(text: &str) -> Option<&'static str> {
    NAMED.iter().copied().find(|named| *named == text)
}

/// The media type of a header value without its parameters, lower-case:
/// `multipart/related` of `Multipart/Related; boundary=b1`.
#[must_use]
pub fn media_type(value: &str) -> String {
    essence(value).to_ascii_lowercase()
}

/// A media type's essence, `type/subtype`: what a header value holds before
/// its first parameter, without the space around it, as written; compared
/// without regard to case by whoever reads it (RFC 9110 section 8.3.1).
#[must_use]
pub fn essence(value: &str) -> &str {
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
    let essence = essence(value);
    essence.eq_ignore_ascii_case(XML)
        || essence.eq_ignore_ascii_case(TEXT_XML)
        || suffixed(essence, "+xml")
}

/// Whether a media type names JSON: `application/json`, or a type with the
/// `+json` suffix.
#[must_use]
pub fn is_json(value: &str) -> bool {
    let essence = essence(value);
    essence.eq_ignore_ascii_case(JSON) || suffixed(essence, "+json")
}

/// Whether `essence` ends in the structured syntax `suffix`, without regard
/// to case (RFC 6838 section 4.2.8).
fn suffixed(essence: &str, suffix: &str) -> bool {
    let at = essence.len().checked_sub(suffix.len());
    at.and_then(|at| essence.as_bytes().get(at..))
        .is_some_and(|end| end.eq_ignore_ascii_case(suffix.as_bytes()))
}

/// `value`, a media type, naming `charset` in place of the one it names, the
/// rest of it as written; nothing where it names none, or that one.
#[must_use]
pub fn with_charset(value: &str, charset: &str) -> Option<String> {
    if parameter(value, "charset")?.eq_ignore_ascii_case(charset) {
        return None;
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
    Some(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_charset_is_renamed_where_one_is_named_and_the_rest_is_kept() {
        for (value, renamed) in [
            (
                "text/xml; charset=\"ISO-8859-1\"; a=b",
                Some("text/xml; charset=UTF-8; a=b"),
            ),
            ("text/xml;Charset=latin1", Some("text/xml;Charset=UTF-8")),
            ("text/xml; charset=utf-8", None),
            ("text/xml", None),
        ] {
            assert_eq!(with_charset(value, "UTF-8").as_deref(), renamed);
        }
        assert!(is_xml("TEXT/XML") && is_xml("application/soap+xml; charset=utf-8"));
        assert!(!is_xml("text/csv") && is_xml("image/SVG+XML"));
        assert!(is_json("Application/JSON; charset=utf-8") && is_json("application/LD+JSON"));
        assert!(!is_json(XML) && !is_json(""));
    }

    #[test]
    fn a_named_type_is_the_programs_own_text() {
        for named in NAMED {
            let read = String::from(*named);
            assert_eq!(known(&read).map(str::as_ptr), Some(named.as_ptr()));
        }
        assert_eq!(known("text/xml; charset=utf-8"), None);
    }
}
