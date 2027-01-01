//! The header fields more than one module names, as MIME (RFC 2045) and HTTP
//! (RFC 9110) spell them: each written out here and nowhere else (closed
//! problem 739; `test/PropertyName.Test.ps1`).
//!
//! A field's name is the same in any case, and what reads one compares it so.
//! Kafka, AMQP and STOMP have names of their own spelled in lower case, and a
//! signature covers a name in lower case: those stay where they are known.

/// What the content is, a media type.
pub const CONTENT_TYPE: &str = "Content-Type";
/// How many bytes the content is.
pub const CONTENT_LENGTH: &str = "Content-Length";
/// What another part names a part by (RFC 2045).
pub const CONTENT_ID: &str = "Content-ID";
/// The host, and port, a request is for.
pub const HOST: &str = "Host";
/// What a request proves who it is by.
pub const AUTHORIZATION: &str = "Authorization";
/// The media types an answer may be in.
pub const ACCEPT: &str = "Accept";
/// What is asked of the connection, `close` or `keep-alive`.
pub const CONNECTION: &str = "Connection";
/// Which version of a resource it is.
pub const ETAG: &str = "ETag";
/// Where what was made, or moved, is.
pub const LOCATION: &str = "Location";
/// When to ask again.
pub const RETRY_AFTER: &str = "Retry-After";
/// What a SOAP 1.1 request asks for.
pub const SOAP_ACTION: &str = "SOAPAction";

/// The first value of the field `name` among `headers`, however the peer
/// capitalized it.
#[must_use]
pub fn find<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}
