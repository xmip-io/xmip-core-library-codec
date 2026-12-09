//! Where a byte is, as a person counts: its line and its column in
//! characters, both from 1 — what a finding names a place by. One counter
//! for every reader that places what it refuses, held whole or read again
//! a piece at a time: an XML document and a CSV Stream alike (open problem
//! 50, 2026-12-02).

use std::io::{self, BufReader, Read};

/// How many line breaks `bytes` holds: how many lines a reader placing
/// what follows moves on over them.
#[must_use]
pub fn line_breaks(bytes: &[u8]) -> usize {
    bytes.iter().map(|byte| usize::from(*byte == b'\n')).sum()
}

/// Where byte `at` of `text` is: its line and its column in characters.
#[must_use]
pub fn line_and_column(text: &str, at: usize) -> (usize, usize) {
    line_and_column_read(text.as_bytes(), at).unwrap_or((1, 1))
}

/// [`line_and_column`] of byte `at` of what `input` reads, read a piece at
/// a time, never held: what a finding over a Stream held whole by nothing
/// names its place by. A byte inside a character is placed at that
/// character; one past the end, after the last.
///
/// # Errors
/// Reading the input failed.
pub fn line_and_column_read(input: impl Read, at: usize) -> io::Result<(usize, usize)> {
    let (mut line, mut column) = (1_usize, 1_usize);
    let read = BufReader::new(input).bytes().take(at.saturating_add(1));
    for (place, byte) in read.enumerate() {
        let byte = byte?;
        // A byte that continues a character: its first was counted.
        let continues = byte & 0xC0 == 0x80;
        if place == at {
            return Ok((line, column.saturating_sub(usize::from(continues)).max(1)));
        }
        // A line or a column is a count shown to a person: it stops at its
        // ceiling.
        if byte == b'\n' {
            (line, column) = (line.saturating_add(1), 1);
        } else if !continues {
            column = column.saturating_add(1);
        }
    }
    Ok((line, column))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_byte_is_placed_by_line_and_column() {
        assert_eq!(line_and_column("<a>\n  <b>", 6), (2, 3));
        assert_eq!(line_and_column("<a>", 0), (1, 1));
        assert_eq!(line_and_column("é<", 2), (1, 2));
        assert_eq!(line_and_column("ab", 99), (1, 3));
        // Read a piece at a time, as over a Stream: the same places.
        let text = "<a>\n  <é/>\n<b/>";
        for at in 0..=text.len() + 1 {
            let read = line_and_column_read(text.as_bytes(), at)
                .expect("reading bytes held should not fail");
            let before = text.floor_char_boundary(at);
            let line = text[..before].matches('\n').count() + 1;
            let start = text[..before].rfind('\n').map_or(0, |newline| newline + 1);
            let column = text[start..before].chars().count() + 1;
            assert_eq!(read, (line, column), "byte {at}");
        }
    }

    #[test]
    fn line_breaks_are_counted_and_a_line_break_moves_the_place_on_a_line() {
        assert_eq!(line_breaks(b""), 0);
        assert_eq!(line_breaks(b"a,b"), 0);
        assert_eq!(line_breaks(b"a\r\nb\nc\n"), 3);
        let text = "a\r\n\"b\nc\",d\n";
        assert_eq!(
            line_and_column(text, text.len()).0,
            line_breaks(text.as_bytes()) + 1
        );
    }
}
