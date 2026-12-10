//! MIME as every layer writes and reads it: a header's media type and its
//! parameters (RFC 2045 section 5.1), and a multipart body (RFC 2046
//! section 5.1) — parts, each its headers and its bytes, between the
//! delimiters of a boundary.
//!
//! A delimiter is `--boundary` at the start of a line, followed by
//! transport padding and the line's end, or by the `--` that closes the
//! body; a part's bytes are exactly what lies between its blank line and
//! the next delimiter, less the line break that belongs to the delimiter.
//! The preamble and the epilogue are dropped. Every part is written
//! `binary`: its bytes as they are, between a boundary [`boundary`] draws
//! at random.
//!
//! Until 2026-09-24 AS2's receipt, AS4's SOAP with attachments and MSMQ's
//! SRMP each wrote and read a multipart body of their own, and the message
//! capability a fourth: MSMQ took a boundary in the middle of a line as a
//! delimiter, AS2 split the body wherever the boundary's text appeared, and
//! AS2 read a boundary parameter only in lower case with nothing around
//! its `=`. Until 2026-09-28 AS2 and MSMQ each checked the type a boundary
//! was declared under themselves ([`boundary_of`]).

use crate::{CodecError, hex, random};

/// The longest boundary RFC 2046 allows.
const BOUNDARY_MAX: usize = 70;

/// The media type of a header value without its parameters, lower-case:
/// `multipart/related` of `Multipart/Related; boundary=b1`.
#[must_use]
pub fn media_type(value: &str) -> String {
    bare_type(value).to_ascii_lowercase()
}

/// The media type of a header value without its parameters, as written.
fn bare_type(value: &str) -> &str {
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

/// One part of a multipart body: its headers, in order, and its bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Part {
    /// Each header's name and value, in the order they came.
    pub headers: Vec<(String, String)>,
    /// The part's bytes, as they are.
    pub body: Vec<u8>,
}

impl Part {
    /// A part carrying `body`, no headers yet.
    #[must_use]
    pub fn new(body: impl Into<Vec<u8>>) -> Self {
        Self {
            headers: Vec::new(),
            body: body.into(),
        }
    }

    /// With one more header.
    #[must_use]
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }

    /// One header's value, however its name was capitalized.
    #[must_use]
    pub fn header_value(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// The part's `Content-Type`.
    #[must_use]
    pub fn content_type(&self) -> Option<&str> {
        self.header_value("Content-Type")
    }

    /// The part's `Content-ID`, its angle brackets off.
    #[must_use]
    pub fn content_id(&self) -> Option<&str> {
        self.header_value("Content-ID")
            .map(|value| value.strip_circumfix('<', '>').unwrap_or(value))
    }
}

/// Why a body is not the multipart its boundary says, and where.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// What was wrong, in words.
    pub reason: &'static str,
    /// The byte the reason was found at.
    pub offset: usize,
}

impl core::fmt::Display for Refusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} at byte {}", self.reason, self.offset)
    }
}

impl core::error::Error for Refusal {}

/// A boundary no other body is written around: 128 random bits, so neither
/// another message nor a part's own bytes carries it but by a chance of one
/// in 2^128.
#[must_use]
pub fn boundary() -> String {
    format!("=_xmip_{}", hex::encode(&random::array::<16>()))
}

/// `parts` as one multipart body under `boundary`.
#[must_use]
pub fn write(boundary: &str, parts: &[Part]) -> Vec<u8> {
    let Some(last) = parts.last() else {
        let mut out = Vec::with_capacity(boundary.len().saturating_add(6));
        delimit(&mut out, boundary, b"--\r\n");
        return out;
    };
    let room = leading_length(boundary, parts)
        .saturating_add(last.body.len())
        .saturating_add(closing_length(boundary));
    let mut out = Vec::with_capacity(room);
    lead(&mut out, boundary, parts);
    out.extend_from_slice(&last.body);
    close(&mut out, boundary);
    out
}

/// What [`write`] writes of `parts` before the last part's body: every part
/// before it whole, and the last part's delimiter and headers, its own body
/// left out — so a last part too large to hold, a Message, is written
/// between this and [`closing`] as it is read, never gathered (open problem
/// 38, 2026-12-02).
#[must_use]
pub fn leading(boundary: &str, parts: &[Part]) -> Vec<u8> {
    let mut out = Vec::with_capacity(leading_length(boundary, parts));
    lead(&mut out, boundary, parts);
    out
}

/// What [`leading`] writes, after what `out` holds.
fn lead(out: &mut Vec<u8>, boundary: &str, parts: &[Part]) {
    let before_last = parts.len().saturating_sub(1);
    for (at, part) in parts.iter().enumerate() {
        delimit(out, boundary, b"\r\n");
        for (name, value) in &part.headers {
            for piece in [name.as_bytes(), b": ", value.as_bytes(), b"\r\n"] {
                out.extend_from_slice(piece);
            }
        }
        out.extend_from_slice(b"\r\n");
        if at < before_last {
            out.extend_from_slice(&part.body);
            out.extend_from_slice(b"\r\n");
        }
    }
}

/// How many bytes [`leading`] writes of `parts`: each delimiter line,
/// header and blank line, and every body but the last with its line break.
/// A room set aside, not a length read: it stops at its ceiling.
fn leading_length(boundary: &str, parts: &[Part]) -> usize {
    let bodies = parts.iter().rev().skip(1).fold(0, |room: usize, part| {
        room.saturating_add(part.body.len()).saturating_add(2)
    });
    let heads =
        parts
            .iter()
            .flat_map(|part| &part.headers)
            .fold(0, |room: usize, (name, value)| {
                room.saturating_add(name.len())
                    .saturating_add(value.len())
                    .saturating_add(4)
            });
    let lines = parts.len().saturating_mul(boundary.len().saturating_add(6));
    bodies.saturating_add(heads).saturating_add(lines)
}

/// How many bytes [`closing`] writes, at its ceiling where it would not fit.
fn closing_length(boundary: &str) -> usize {
    boundary.len().saturating_add(8)
}

/// `--boundary` and `then`, after what `out` holds.
fn delimit(out: &mut Vec<u8>, boundary: &str, then: &[u8]) {
    out.extend_from_slice(b"--");
    out.extend_from_slice(boundary.as_bytes());
    out.extend_from_slice(then);
}

/// What [`write`] writes after the last part's body: the line break its
/// delimiter owns, and the closing delimiter.
#[must_use]
pub fn closing(boundary: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(closing_length(boundary));
    close(&mut out, boundary);
    out
}

/// What [`closing`] writes, after what `out` holds.
fn close(out: &mut Vec<u8>, boundary: &str) {
    out.extend_from_slice(b"\r\n");
    delimit(out, boundary, b"--\r\n");
}

/// The boundary a body declares by opening with `--boundary` on its first
/// line, where no media type declared one.
#[must_use]
pub fn opening_boundary(bytes: &[u8]) -> Option<&str> {
    let rest = bytes.strip_prefix(b"--")?;
    let end = rest.iter().position(|b| *b == b'\r' || *b == b'\n')?;
    let boundary = rest.get(..end)?.trim_ascii_end();
    // A first line with a space in it is prose sooner than a boundary.
    (sound(boundary) && !boundary.contains(&b' '))
        .then(|| str::from_utf8(boundary).ok())
        .flatten()
}

/// The boundary `content_type` declares, where its media type is
/// `multipart` — `multipart/report`, `multipart/related` — compared
/// without regard to case.
///
/// # Errors
/// Where the media type is another, or its boundary is missing or is not
/// one RFC 2046 allows: 1 to 70 of its characters, the last not a space.
pub fn boundary_of<'a>(content_type: &'a str, multipart: &str) -> Result<&'a str, CodecError> {
    if !bare_type(content_type).eq_ignore_ascii_case(multipart) {
        return Err(CodecError::new(format!(
            "a {multipart} body was due, and the type is {content_type:?}"
        )));
    }
    parameter(content_type, "boundary")
        .filter(|boundary| sound(boundary.as_bytes()))
        .ok_or_else(|| CodecError::new(format!("a {multipart} type naming no sound boundary")))
}

/// Whether `boundary` is one RFC 2046 section 5.1.1 allows: 1 to 70 of
/// its characters, the last not a space.
fn sound(boundary: &[u8]) -> bool {
    !boundary.is_empty()
        && boundary.len() <= BOUNDARY_MAX
        && boundary.last() != Some(&b' ')
        && boundary
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(b))
}

/// The parts between the delimiters of `boundary`.
///
/// # Errors
/// No opening delimiter, no closing delimiter, or a part whose headers
/// never end.
pub fn read(bytes: &[u8], boundary: &str) -> Result<Vec<Part>, Refusal> {
    let delimiter = [b"--", boundary.as_bytes()].concat();
    let (_, mut at) = delimiter_at(bytes, &delimiter, 0).ok_or(Refusal {
        reason: "no opening boundary",
        offset: 0,
    })?;
    let mut parts = Vec::new();
    loop {
        if bytes.get(at..).unwrap_or_default().starts_with(b"--") {
            return Ok(parts);
        }
        let start = past_line(bytes, at);
        let Some((next, end)) = delimiter_at(bytes, &delimiter, start) else {
            return Err(Refusal {
                reason: "no closing boundary",
                offset: bytes.len(),
            });
        };
        parts.push(part(bytes.get(start..next).unwrap_or_default(), start)?);
        at = end;
    }
}

/// The next `delimiter` at the start of a line, at or after `from`: where
/// it starts and where it ends.
fn delimiter_at(bytes: &[u8], delimiter: &[u8], from: usize) -> Option<(usize, usize)> {
    let mut at = from;
    loop {
        let ahead = bytes.get(at..)?;
        let found = at.checked_add(
            ahead
                .windows(delimiter.len())
                .position(|w| w == delimiter)?,
        )?;
        let end = found.checked_add(delimiter.len())?;
        let on_a_line = found == 0 || bytes.get(found.checked_sub(1)?) == Some(&b'\n');
        if on_a_line && closes_the_line(bytes.get(end..)?) {
            return Some((found, end));
        }
        at = found.checked_add(1)?;
    }
}

/// Whether what follows a delimiter is a line's end — transport padding,
/// then a line break or the end of the body — or the `--` that closes.
fn closes_the_line(after: &[u8]) -> bool {
    let padding = after
        .iter()
        .take_while(|b| matches!(b, b' ' | b'\t'))
        .count();
    matches!(
        after.get(padding..).unwrap_or_default(),
        [] | [b'\r' | b'\n', ..] | [b'-', b'-', ..]
    )
}

/// The byte after the line break that ends the line at `at`; the end of
/// the bytes where no line break follows.
fn past_line(bytes: &[u8], at: usize) -> usize {
    bytes
        .get(at..)
        .and_then(|rest| rest.iter().position(|b| *b == b'\n'))
        .and_then(|n| at.checked_add(n)?.checked_add(1))
        .unwrap_or(bytes.len())
}

/// One part from its headers and body, the body's trailing line break
/// (which belongs to the delimiter after it) removed.
fn part(section: &[u8], offset: usize) -> Result<Part, Refusal> {
    let (head, body) = split_headers(section).ok_or(Refusal {
        reason: "no blank line after the part headers",
        offset,
    })?;
    let body = body
        .strip_suffix(b"\r\n")
        .unwrap_or_else(|| body.trim_suffix(b"\n"));
    Ok(Part {
        headers: headers(&String::from_utf8_lossy(head)),
        body: body.to_vec(),
    })
}

/// The headers and the body, cut at the first blank line.
fn split_headers(section: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut at: usize = 0;
    for line in section.split_inclusive(|&byte| byte == b'\n') {
        let ended = line.strip_suffix(b"\n")?;
        if ended.trim_suffix(b"\r").is_empty() {
            let (head, blank_and_body) = section.split_at_checked(at)?;
            return Some((head, blank_and_body.get(line.len()..)?));
        }
        at = at.checked_add(line.len())?;
    }
    None
}

/// Each header, a line that opens with a space or a tab continuing the one
/// before it (RFC 5322 section 2.2.3).
fn headers(head: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in head.lines() {
        if line.starts_with([' ', '\t']) {
            if let Some((_, value)) = out.last_mut() {
                value.push(' ');
                value.push_str(line.trim());
            }
        } else if let Some((name, value)) = line.split_once(':') {
            out.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    out
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "a test reads the parts it wrote itself; a part missing fails the test"
)]
mod tests {
    use super::*;

    #[test]
    fn a_last_part_written_between_its_leading_and_its_closing_is_the_body_written_whole() {
        // Open problem 38, 2026-12-02: a last part as large as a Message
        // is written on as it is read, between what goes before and after.
        let parts = [
            Part::new(b"<envelope/>".to_vec()).header("Content-Type", "text/xml"),
            Part::new(b"\x00UNA\r\n--b\xff".to_vec()).header("Content-Id", "<body>"),
        ];
        let whole = write("b1", &parts);
        let apart = [leading("b1", &parts), parts[1].body.clone(), closing("b1")].concat();
        assert_eq!(apart, whole);
        let back = read(&whole, "b1").expect("a written body should read back");
        assert_eq!(back[1].body, parts[1].body);
        assert_eq!(write("b1", &[]), b"--b1--\r\n");
    }

    #[test]
    fn a_boundary_is_read_from_its_multipart_type_and_nothing_else() {
        let related = "Multipart/Related; type=text/xml; boundary=\"q r\"";
        let declared = boundary_of(related, "multipart/related")
            .expect("a multipart/related type should declare its boundary");
        assert_eq!(declared, "q r");
        assert!(
            boundary_of(related, "multipart/report").is_err(),
            "another type"
        );
        assert!(boundary_of("multipart/related", "multipart/related").is_err());
        assert!(boundary_of("multipart/related; boundary=", "multipart/related").is_err());
        let long = format!("multipart/related; boundary={}", "b".repeat(71));
        assert!(boundary_of(&long, "multipart/related").is_err(), "over 70");
        let spaced = "multipart/related; boundary=\"b \"";
        assert!(
            boundary_of(spaced, "multipart/related").is_err(),
            "ends in a space"
        );
    }

    #[test]
    fn a_parameter_is_found_by_name_regardless_of_case_and_unquoted() {
        assert_eq!(parameter("a/b; x=\"1\"; Y=2", "y"), Some("2"));
        assert_eq!(parameter("a/b; x=\"1\"; Y=2", "x"), Some("1"));
        assert_eq!(
            parameter("multipart/report; Boundary = \"q r\"", "boundary"),
            Some("q r"),
            "AS2 read only boundary= until 2026-09-24"
        );
        assert_eq!(parameter("a/b; x=\"1", "x"), Some("\"1"));
        assert_eq!(parameter("a/b; x", "x"), None);
        assert_eq!(parameter("x=1", "x"), None);
        assert_eq!(
            media_type(" Multipart/Related ; type=x"),
            "multipart/related"
        );
    }

    #[test]
    fn a_written_body_reads_back_with_every_byte_of_every_part() {
        let every: Vec<u8> = (0..=255).collect();
        let parts = vec![
            Part::new(b"<Envelope/>".to_vec())
                .header("Content-Type", "application/soap+xml")
                .header("Content-ID", "<root@xmip>"),
            Part::new(every).header("Content-Type", "application/octet-stream"),
            Part::new(Vec::new()).header("Content-ID", "empty"),
            Part::new(b"\r\n--x\r\n".to_vec()),
        ];
        let boundary = boundary();
        assert_ne!(boundary, super::boundary(), "unique");
        let body = write(&boundary, &parts);
        let back = read(&body, &boundary).expect("a written body should read back");
        assert_eq!(back, parts);
        assert_eq!(back[0].content_id(), Some("root@xmip"));
        assert_eq!(back[2].content_id(), Some("empty"));
        assert_eq!(back[1].content_type(), Some("application/octet-stream"));
    }

    #[test]
    fn a_delimiter_counts_only_at_the_start_of_a_line() {
        // MSMQ took the boundary in the middle of a line until 2026-09-24.
        let bytes = b"x--b\r\n--b\r\n\r\npayload --b inside\r\n--bx\r\n--b--";
        assert_eq!(delimiter_at(bytes, b"--b", 0), Some((6, 9)));
        let parts = read(bytes, "b").expect("a body with a closing boundary should be read");
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].body, b"payload --b inside\r\n--bx");
    }

    #[test]
    fn headers_fold_and_a_body_may_be_empty_or_hollow() {
        let bytes = b"preamble\n--b \ncontent-type: A/B;\n\tcharset=x\nCONTENT-ID: <c>\n\n--b--\n";
        let parts = read(bytes, "b").expect("a body with a closing boundary should be read");
        assert_eq!(parts[0].body, b"");
        assert_eq!(parts[0].content_type(), Some("A/B; charset=x"));
        assert_eq!(parts[0].content_id(), Some("c"));
        assert_eq!(opening_boundary(b"--=_Part_1\r\n"), Some("=_Part_1"));
        assert_eq!(opening_boundary(b"--a b\r\n"), None);
        let refused = read(b"no boundary", "b").expect_err("a body without one should be refused");
        assert_eq!(refused.reason, "no opening boundary");
        assert!(read(b"--b\r\nContent-Type: x\r\n\r\nnever closes", "b").is_err());
        assert!(read(b"--b\r\nno blank line\r\n--b--", "b").is_err());
    }
}
