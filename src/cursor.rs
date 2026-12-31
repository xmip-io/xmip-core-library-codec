//! Reading a message's bytes in order: the one byte cursor.
//!
//! Every binary protocol reads the same way — take the next so many bytes,
//! never past the end, and know where it has got to. Until 2026-09-24
//! fourteen crates each carried that cursor: the transport capability's,
//! three technologies wrapping it, eight technologies with their own, the
//! SSH key reader and the Matter TLV reader, each with its own off-by-one
//! waiting to happen. What differs between protocols is what a field means
//! — XDR's padding, AMQP's short string, `MariaDB`'s length-encoded integer —
//! and that stays with each protocol, written over this cursor in its own
//! words. A text grammar walks the same cursor: JSON, XML and an Avro
//! schema peek, step over whitespace and take what they walked.

use crate::{CodecError, Result, varint};

/// Where reading has got to in a message.
#[derive(Clone, Debug)]
pub struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    /// A cursor at the start of `bytes`.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    /// How many bytes have been read.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.at
    }

    /// True when nothing remains.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.at >= self.bytes.len()
    }

    /// What remains, not taken.
    #[must_use]
    pub fn remaining(&self) -> &'a [u8] {
        self.bytes.get(self.at..).unwrap_or_default()
    }

    /// The next byte, not taken.
    #[must_use]
    pub fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    /// What was read from `start` up to where the cursor is: a name or a
    /// token a grammar walked over byte by byte. Empty when `start` is not
    /// behind the cursor.
    #[must_use]
    pub fn since(&self, start: usize) -> &'a [u8] {
        self.bytes.get(start..self.at).unwrap_or(&[])
    }

    /// Past the next `count` bytes, or to the end where fewer remain: the
    /// step a text grammar takes over what it has already peeked at.
    pub fn advance(&mut self, count: usize) {
        self.at = self.at.saturating_add(count).min(self.bytes.len());
    }

    /// Past any run of space, tab, carriage return and line feed: the
    /// whitespace JSON and XML both name.
    pub fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.advance(1);
        }
    }

    /// The next `count` bytes. On a refusal the cursor does not move.
    ///
    /// # Errors
    /// Fewer than `count` bytes remain.
    pub fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let (taken, _) = self
            .remaining()
            .split_at_checked(count)
            .ok_or_else(|| self.past_the_end(count))?;
        self.advance(count);
        Ok(taken)
    }

    /// The refusal of a field of `count` bytes where fewer remain.
    fn past_the_end(&self, count: usize) -> CodecError {
        CodecError::new(format!(
            "a field of {count} bytes runs past the end, {} remain",
            self.remaining().len()
        ))
    }

    /// Everything that remains, taken.
    pub fn take_rest(&mut self) -> &'a [u8] {
        let rest = self.remaining();
        self.at = self.bytes.len();
        rest
    }

    /// The bytes up to `delimiter`, taken with the delimiter, which is not
    /// returned: a NUL-terminated string when `delimiter` is zero.
    ///
    /// # Errors
    /// No `delimiter` remains.
    pub fn take_until(&mut self, delimiter: u8) -> Result<&'a [u8]> {
        let rest = self.remaining();
        let length = rest
            .iter()
            .position(|byte| *byte == delimiter)
            .ok_or_else(|| CodecError::new(format!("a field that no {delimiter:#04x} ends")))?;
        let field = rest.get(..length).unwrap_or_default();
        // Past the field and the delimiter after it, which lies within the bytes.
        self.advance(length.saturating_add(1));
        Ok(field)
    }

    /// Past the next `count` bytes.
    ///
    /// # Errors
    /// Fewer than `count` bytes remain.
    pub fn skip(&mut self, count: usize) -> Result<()> {
        self.take(count).map(|_| ())
    }

    /// The next `N` bytes as an array.
    ///
    /// # Errors
    /// Fewer than `N` bytes remain.
    pub fn take_array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (array, _) = self
            .remaining()
            .split_first_chunk::<N>()
            .ok_or_else(|| self.past_the_end(N))?;
        self.advance(N);
        Ok(*array)
    }

    /// How many of something follow, as [`crate::writer::ByteWriter::how_many`]
    /// wrote it.
    ///
    /// # Errors
    /// Fewer than four bytes remain, or the count was too large to say.
    pub fn how_many(&mut self) -> Result<u32> {
        match self.u32_be()? {
            crate::writer::UNSAID => Err(CodecError::new(
                "a count too large for four bytes, which nothing written says",
            )),
            count => Ok(count),
        }
    }

    /// The next byte.
    ///
    /// # Errors
    /// Nothing remains.
    pub fn byte(&mut self) -> Result<u8> {
        let [byte] = self.take_array()?;
        Ok(byte)
    }

    /// The next byte as a two's-complement integer.
    ///
    /// # Errors
    /// Nothing remains.
    pub fn i8(&mut self) -> Result<i8> {
        Ok(self.byte()?.cast_signed())
    }

    /// The next varint ([`varint`]).
    ///
    /// # Errors
    /// The bytes end inside the varint, or it runs past ten bytes.
    pub fn varint(&mut self) -> Result<u64> {
        let (value, length) = varint::decode(self.remaining())?;
        self.advance(length);
        Ok(value)
    }
}

/// A fixed-width number read in each byte order, one pair of methods a type.
macro_rules! numbers {
    ($($number:ty: $big:ident, $little:ident;)*) => {
        impl Cursor<'_> {$(
            #[doc = concat!("The next `", stringify!($number), "`, big-endian.")]
            ///
            /// # Errors
            /// Fewer bytes remain than the number is wide.
            pub fn $big(&mut self) -> Result<$number> {
                Ok(<$number>::from_be_bytes(self.take_array()?))
            }

            #[doc = concat!("The next `", stringify!($number), "`, little-endian.")]
            ///
            /// # Errors
            /// Fewer bytes remain than the number is wide.
            pub fn $little(&mut self) -> Result<$number> {
                Ok(<$number>::from_le_bytes(self.take_array()?))
            }
        )*}
    };
}

numbers! {
    u16: u16_be, u16_le;
    u32: u32_be, u32_le;
    u64: u64_be, u64_le;
    u128: u128_be, u128_le;
    i16: i16_be, i16_le;
    i32: i32_be, i32_le;
    i64: i64_be, i64_le;
    i128: i128_be, i128_le;
    f32: f32_be, f32_le;
    f64: f64_be, f64_le;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_are_read_in_order_and_what_remains_is_what_was_not_read() {
        let fits = "the field should fit in what remains";
        let mut cursor = Cursor::new(&[1, 0, 2, 3, 4, 5]);
        assert_eq!(cursor.byte().expect(fits), 1);
        assert_eq!(cursor.u16_be().expect(fits), 2);
        cursor.skip(1).expect(fits);
        assert_eq!(cursor.position(), 4);
        assert_eq!(cursor.peek(), Some(4));
        assert_eq!(cursor.remaining(), &[4, 5]);
        assert_eq!(cursor.take(2).expect(fits), &[4, 5]);
        assert!(cursor.is_empty());
        assert_eq!(cursor.peek(), None);
    }

    #[test]
    fn a_count_reads_back_and_one_too_large_to_say_is_refused() {
        use crate::writer::ByteWriter as _;
        let largest = u32::MAX as usize - 1;
        for length in [0, 7, largest] {
            let mut out = Vec::new();
            out.how_many(length);
            let read = Cursor::new(&out).how_many().expect("a count said");
            assert_eq!(usize::try_from(read), Ok(length));
        }
        for length in [largest + 1, largest + 2, usize::MAX] {
            let mut out = Vec::new();
            out.how_many(length);
            assert!(Cursor::new(&out).how_many().is_err(), "{length}");
        }
    }

    #[test]
    fn a_number_reads_in_the_byte_order_asked_for() {
        let wide = "the number should fit in the bytes";
        let bytes = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        assert_eq!(Cursor::new(&bytes).u32_be().expect(wide), 0x0102_0304);
        assert_eq!(Cursor::new(&bytes).u32_le().expect(wide), 0x0403_0201);
        assert_eq!(
            Cursor::new(&bytes).u64_be().expect(wide),
            0x0102_0304_0506_0708
        );
        assert_eq!(Cursor::new(&bytes).u16_le().expect(wide), 0x0201);
        assert_eq!(Cursor::new(&[0xff, 0xfe]).i16_be().expect(wide), -2);
        assert_eq!(
            Cursor::new(&[0xfe, 0xff, 0xff, 0xff]).i32_le().expect(wide),
            -2
        );
        assert_eq!(Cursor::new(&[0x80]).i8().expect(wide), i8::MIN);
        let half = 0.5f64.to_le_bytes();
        assert!((Cursor::new(&half).f64_le().expect(wide) - 0.5).abs() < f64::EPSILON);
        let mut short = Cursor::new(&bytes[..3]);
        assert!(short.u32_be().is_err());
        assert_eq!(short.position(), 0, "a refused read moves nothing");
    }

    #[test]
    fn a_field_past_the_end_is_refused_and_moves_nothing() {
        let mut cursor = Cursor::new(&[1, 2]);
        let error = cursor.take(3).expect_err("three bytes should run past two");
        assert!(error.message.contains("runs past"), "{}", error.message);
        assert!(error.message.contains("2 remain"), "{}", error.message);
        assert_eq!(cursor.remaining(), &[1, 2]);
        assert!(cursor.take(usize::MAX).is_err());
        assert_eq!(cursor.take_rest(), &[1, 2]);
        assert!(cursor.is_empty());
        assert!(cursor.byte().is_err());
    }

    #[test]
    fn a_delimited_field_is_taken_with_its_delimiter() {
        let mut cursor = Cursor::new(b"user\0db\0rest");
        let ended = "a NUL should end the field";
        assert_eq!(cursor.take_until(0).expect(ended), b"user");
        assert_eq!(cursor.take_until(0).expect(ended), b"db");
        assert!(cursor.take_until(0).is_err(), "no NUL ends it");
        assert_eq!(cursor.remaining(), b"rest");
    }

    #[test]
    fn a_text_grammar_steps_over_what_it_peeked_and_takes_what_it_walked() {
        let mut cursor = Cursor::new(b" \t\r\nname x");
        cursor.skip_whitespace();
        assert_eq!(cursor.position(), 4);
        let start = cursor.position();
        while cursor.peek().is_some_and(|byte| byte.is_ascii_alphabetic()) {
            cursor.advance(1);
        }
        assert_eq!(cursor.since(start), b"name");
        assert_eq!(cursor.since(99), b"");
        cursor.advance(99);
        assert!(cursor.is_empty(), "advancing stops at the end");
    }

    #[test]
    fn a_varint_is_read_where_the_cursor_is() {
        let mut cursor = Cursor::new(&[7, 0xac, 0x02, 0x80]);
        cursor.skip(1).expect("a byte should remain to skip");
        assert_eq!(cursor.varint().expect("0xac 0x02 should be a varint"), 300);
        let error = cursor
            .varint()
            .expect_err("a lone 0x80 should be a varint cut off");
        assert_eq!(error.message, "the bytes end inside a varint");
        assert_eq!(cursor.position(), 3);
    }
}
