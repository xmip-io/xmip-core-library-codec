//! Writing a binary message's fields in order: the one byte writer, the
//! counterpart of [`crate::cursor::Cursor`].
//!
//! A message is built in a `Vec<u8>`, and [`ByteWriter`] is what writing a
//! field into one means: a byte, bytes, a number in either byte order, a
//! varint. Until 2026-09-24 Kafka, AMQP, `RabbitMQ`, XDR, OPC UA, SFTP and
//! `MariaDB` each carried their own `put_u32` or writer type around
//! `extend_from_slice(&value.to_be_bytes())`. What a field means — a
//! counted string, padding to four — stays with each protocol, written
//! over this in its own words.

use crate::varint;

/// What stands where a count is too large for four bytes: no count a reader
/// takes ([`ByteWriter::how_many`]).
pub const UNSAID: u32 = u32::MAX;

/// Appending a message's fields to the bytes written so far.
pub trait ByteWriter {
    /// One byte.
    fn byte(&mut self, value: u8) -> &mut Self;

    /// One byte, two's complement.
    fn i8(&mut self, value: i8) -> &mut Self {
        self.byte(value.cast_unsigned())
    }

    /// `bytes` as they are.
    fn bytes(&mut self, bytes: &[u8]) -> &mut Self;

    /// `value` as a varint ([`varint`]), written from the stack
    /// ([`varint::encoded`]).
    fn varint(&mut self, value: u64) -> &mut Self {
        let (bytes, length) = varint::encoded(value);
        self.bytes(bytes.get(..length).unwrap_or_default())
    }

    /// `value`, big-endian.
    fn u16_be(&mut self, value: u16) -> &mut Self {
        self.bytes(&value.to_be_bytes())
    }

    /// `value`, little-endian.
    fn u16_le(&mut self, value: u16) -> &mut Self {
        self.bytes(&value.to_le_bytes())
    }

    /// `value`, big-endian.
    fn u32_be(&mut self, value: u32) -> &mut Self {
        self.bytes(&value.to_be_bytes())
    }

    /// How many of something follow, `length`, four bytes big-endian: the
    /// one writer of such a count, read back by
    /// [`crate::cursor::Cursor::how_many`]. One of `u32::MAX` or more cannot be
    /// said, so [`UNSAID`] is written, which that reader refuses: a count
    /// that was capped is never read back as true (open problem 534).
    fn how_many(&mut self, length: usize) -> &mut Self {
        self.u32_be(u32::try_from(length).unwrap_or(UNSAID))
    }

    /// `value`, little-endian.
    fn u32_le(&mut self, value: u32) -> &mut Self {
        self.bytes(&value.to_le_bytes())
    }

    /// `value`, big-endian.
    fn u64_be(&mut self, value: u64) -> &mut Self {
        self.bytes(&value.to_be_bytes())
    }

    /// `value`, little-endian.
    fn u64_le(&mut self, value: u64) -> &mut Self {
        self.bytes(&value.to_le_bytes())
    }

    /// `value`, big-endian: an identifier, a `UUIDv7` among them.
    fn u128_be(&mut self, value: u128) -> &mut Self {
        self.bytes(&value.to_be_bytes())
    }

    /// `value`, little-endian.
    fn u128_le(&mut self, value: u128) -> &mut Self {
        self.bytes(&value.to_le_bytes())
    }

    /// `value`, big-endian.
    fn i16_be(&mut self, value: i16) -> &mut Self {
        self.bytes(&value.to_be_bytes())
    }

    /// `value`, little-endian.
    fn i16_le(&mut self, value: i16) -> &mut Self {
        self.bytes(&value.to_le_bytes())
    }

    /// `value`, big-endian.
    fn i32_be(&mut self, value: i32) -> &mut Self {
        self.bytes(&value.to_be_bytes())
    }

    /// `value`, little-endian.
    fn i32_le(&mut self, value: i32) -> &mut Self {
        self.bytes(&value.to_le_bytes())
    }

    /// `value`, big-endian.
    fn i64_be(&mut self, value: i64) -> &mut Self {
        self.bytes(&value.to_be_bytes())
    }

    /// `value`, little-endian.
    fn i64_le(&mut self, value: i64) -> &mut Self {
        self.bytes(&value.to_le_bytes())
    }

    /// `value`, big-endian: a time in nanoseconds, the unit of
    /// `xcore::Clock`, among them.
    fn i128_be(&mut self, value: i128) -> &mut Self {
        self.bytes(&value.to_be_bytes())
    }

    /// `value`, little-endian.
    fn i128_le(&mut self, value: i128) -> &mut Self {
        self.bytes(&value.to_le_bytes())
    }

    /// `value`, big-endian.
    fn f32_be(&mut self, value: f32) -> &mut Self {
        self.bytes(&value.to_be_bytes())
    }

    /// `value`, little-endian.
    fn f32_le(&mut self, value: f32) -> &mut Self {
        self.bytes(&value.to_le_bytes())
    }

    /// `value`, big-endian.
    fn f64_be(&mut self, value: f64) -> &mut Self {
        self.bytes(&value.to_be_bytes())
    }

    /// `value`, little-endian.
    fn f64_le(&mut self, value: f64) -> &mut Self {
        self.bytes(&value.to_le_bytes())
    }
}

impl ByteWriter for Vec<u8> {
    fn byte(&mut self, value: u8) -> &mut Self {
        self.push(value);
        self
    }

    fn bytes(&mut self, bytes: &[u8]) -> &mut Self {
        self.extend_from_slice(bytes);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cursor::Cursor;

    #[test]
    fn what_is_written_reads_back_off_the_cursor_in_order() {
        let mut out = Vec::new();
        out.byte(1)
            .i8(-1)
            .u16_be(0x0102)
            .u16_le(0x0102)
            .u32_be(7)
            .u32_le(7)
            .u64_be(1 << 40)
            .u64_le(1 << 40)
            .i16_be(-2)
            .i16_le(-2)
            .i32_be(-70_000)
            .i32_le(-70_000)
            .i64_be(i64::MIN)
            .i64_le(i64::MIN)
            .u128_be(u128::MAX - 1)
            .u128_le(7)
            .i128_be(-5)
            .i128_le(i128::MIN)
            .f32_be(1.5)
            .f32_le(1.5)
            .f64_be(-0.25)
            .f64_le(-0.25)
            .varint(300)
            .bytes(b"end");
        assert_eq!(out.get(2..6), Some([1, 2, 2, 1].as_slice()));
        let back = "each field written should read back in order";
        let mut cursor = Cursor::new(&out);
        assert_eq!(cursor.byte().expect(back), 1);
        assert_eq!(cursor.i8().expect(back), -1);
        assert_eq!(cursor.u16_be().expect(back), 0x0102);
        assert_eq!(cursor.u16_le().expect(back), 0x0102);
        assert_eq!(cursor.u32_be().expect(back), 7);
        assert_eq!(cursor.u32_le().expect(back), 7);
        assert_eq!(cursor.u64_be().expect(back), 1 << 40);
        assert_eq!(cursor.u64_le().expect(back), 1 << 40);
        assert_eq!(cursor.i16_be().expect(back), -2);
        assert_eq!(cursor.i16_le().expect(back), -2);
        assert_eq!(cursor.i32_be().expect(back), -70_000);
        assert_eq!(cursor.i32_le().expect(back), -70_000);
        assert_eq!(cursor.i64_be().expect(back), i64::MIN);
        assert_eq!(cursor.i64_le().expect(back), i64::MIN);
        assert_eq!(cursor.u128_be().expect(back), u128::MAX - 1);
        assert_eq!(cursor.u128_le().expect(back), 7);
        assert_eq!(cursor.i128_be().expect(back), -5);
        assert_eq!(cursor.i128_le().expect(back), i128::MIN);
        assert!((cursor.f32_be().expect(back) - 1.5).abs() < f32::EPSILON);
        assert!((cursor.f32_le().expect(back) - 1.5).abs() < f32::EPSILON);
        assert!((cursor.f64_be().expect(back) + 0.25).abs() < f64::EPSILON);
        assert!((cursor.f64_le().expect(back) + 0.25).abs() < f64::EPSILON);
        assert_eq!(cursor.varint().expect(back), 300);
        assert_eq!(cursor.take_rest(), b"end");
    }
}
