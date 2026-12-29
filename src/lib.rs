#![forbid(unsafe_code)]
// A Party's bytes and text are read here: every offset, length and index is
// checked and refused when it does not fit, never wrapped or a panic.
#![warn(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

//! Encoding primitives every layer shares: how a format's characters and
//! bytes are written and read back, never what they mean.
//!
//! One copy of each, because copies drift: until 2026-09-22 the two SAML
//! gates unescaped one assertion two ways, so a `NameID` of `jane&#64;corp`
//! was one principal to the first gate and another to the second; until
//! 2026-09-24 two path lexers stepped over whitespace a byte at a time and
//! panicked inside U+00A0, and two TOML writers quoted a string two ways.
//!
//! Characters: [`char_reader`] is the character reader every lexer walks
//! its text with; [`toml`] quotes and reads TOML basic strings; [`xml`] is
//! the estate's one XML reader — in memory, streamed, as a tree and as a
//! protocol's flat scan — and escapes its character data; [`percent`]
//! writes and reads RFC 3986's percent-encoding; [`uri`] reads a URI reference
//! into its parts, resolves and checks it; [`mime`] reads a header's
//! media type and parameters, names the media types and writes and reads a
//! multipart body; [`header`] names the header fields;
//! [`place`] is where a byte of text is, by line and column, whether the
//! text is held or read again a piece at a time.
//!
//! Bytes: [`cursor`] reads a binary message's fields in order and
//! [`writer`] writes them; [`field`] is a compact record's counted bytes
//! and text, absent values and runs; [`form`] is a value's one binary form,
//! written and read over them; [`varint`] is the base-128 varint and its
//! zig-zag; [`hex`] and [`base64`] spell bytes as text; [`unicode`] is
//! text in the encoding form a setting declares, strictly both ways, and
//! [`charset`] text in the WHATWG standard's encodings; [`encoding`] finds
//! which of either a text is in and translates it into another;
//! [`utf16`] is text as the Windows protocols write it; [`wide`] is text
//! as the Windows API takes it, ended by a NUL; [`version`] is what a
//! Windows executable says it is, and [`resource`] the resource file a
//! linker takes that and its icon in; [`crc`] is the one parameterized CRC
//! with each protocol's as a named constant; [`digest`] is SHA-256 and
//! SHA-512, their HMAC and PBKDF2, and [`cmac`] AES-128-CMAC, the estate's
//! one of each; [`sha1`] is the digest a few protocols still name; [`pem`]
//! is RFC 7468's armor, read and written; [`constant_time`] compares a secret without saying where it
//! differs.
//!
//! Structure: [`depth`] is the one cap on how deep a recursive reader goes
//! before the bytes it is given are refused as hostile. [`repeat`] finds
//! what is given twice, however many are given.
//!
//! Randomness: [`random`] fills bytes from the operating system's random
//! source, the one place a key, salt, nonce, challenge or id is drawn.
//!
//! Time: [`civil`] turns seconds since the epoch into a UTC date and time
//! of day and back, and reads RFC 3339 dates, times and offsets;
//! [`filetime`] is Windows' count of ticks since 1601, to and from it.

pub mod base64;
pub mod ceiling;
pub mod char_reader;
pub mod charset;
pub mod civil;
pub mod cmac;
pub mod constant_time;
pub mod crc;
pub mod cursor;
pub mod depth;
pub mod digest;
pub mod encoding;
pub mod field;
pub mod filetime;
pub mod form;
pub mod header;
pub mod hex;
pub mod mime;
pub mod pem;
pub mod percent;
pub mod place;
pub mod random;
pub mod repeat;
pub mod resource;
pub mod sha1;
pub mod toml;
pub mod unicode;
pub mod uri;
pub mod utf16;
pub mod varint;
pub mod version;
pub mod wide;
pub mod writer;
pub mod xml;

/// Why text or bytes are not the encoding they claim to be.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CodecError {
    /// What was wrong, in words.
    pub message: String,
}

impl CodecError {
    /// A failure saying `message`.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl core::fmt::Display for CodecError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.message)
    }
}

impl core::error::Error for CodecError {}

/// The result of decoding.
pub type Result<T> = core::result::Result<T, CodecError>;
