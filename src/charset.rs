//! Text in the encodings the WHATWG Encoding Standard names — a legacy
//! Party's `windows-1252`, `iso-8859-1`, `shift_jis`, and UTF-16 — read
//! into UTF-8 and written from it, a piece at a time.
//!
//! Strict both ways (ADR-0038, amendment 2026-09-26): bytes that are not the
//! encoding, and a character the encoding cannot write, are refused, never
//! replaced, because a replacement character is a payload silently changed.
//! A byte order mark is never read here: what reads one says which encoding
//! it means. The standard's labels name an encoding, and its "replacement"
//! encoding, which reads anything as one refusal, is named by none. The one
//! place `encoding_rs` is used, and [`encoding`](crate::encoding) reads and
//! writes text through it, with the Unicode forms the standard does not
//! write — UTF-16 out, UTF-32 both ways — from [`unicode`](crate::unicode).

use encoding_rs::{DecoderResult, EncoderResult, Encoding};

/// One of the standard's encodings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Charset(&'static Encoding);

impl Charset {
    /// UTF-8.
    pub const UTF_8: Self = Self(encoding_rs::UTF_8);
    /// UTF-16, little-endian.
    pub const UTF_16LE: Self = Self(encoding_rs::UTF_16LE);
    /// UTF-16, big-endian.
    pub const UTF_16BE: Self = Self(encoding_rs::UTF_16BE);

    /// The encoding `label` names, by any of the standard's labels, case
    /// and surrounding white space aside.
    #[must_use]
    pub fn named(label: &str) -> Option<Self> {
        Encoding::for_label_no_replacement(label.as_bytes()).map(Self)
    }

    /// Its name as the standard writes it.
    #[must_use]
    pub fn name(self) -> &'static str {
        self.0.name()
    }

    /// A reading a piece at a time.
    #[must_use]
    pub fn decoder(self) -> Decoder {
        Decoder(self.0.new_decoder_without_bom_handling())
    }

    /// A writing a piece at a time.
    #[must_use]
    pub fn encoder(self) -> Encoder {
        Encoder(self.0.new_encoder())
    }
}

/// Bytes that are not the encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed {
    /// How many of the piece's bytes were read when they were met.
    pub read: usize,
    /// How many bytes back they begin.
    pub length: u8,
}

/// The standard's encoding read into UTF-8 a piece at a time.
pub struct Decoder(encoding_rs::Decoder);

/// The encoding it reads; `encoding_rs` gives its state no `Debug`.
impl core::fmt::Debug for Decoder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("Decoder")
            .field(&self.0.encoding().name())
            .finish()
    }
}

impl Decoder {
    /// The whole of `bytes` read onto the end of `text`, `last` where no
    /// piece follows; a character cut at its end waits for the next piece.
    ///
    /// # Errors
    /// Bytes that are not the encoding.
    pub fn decode(&mut self, bytes: &[u8], text: &mut String, last: bool) -> Result<(), Malformed> {
        let mut at = 0_usize;
        loop {
            let rest = bytes.get(at..).unwrap_or_default();
            text.reserve(rest.len().saturating_add(ROOM));
            let (result, read) = self
                .0
                .decode_to_string_without_replacement(rest, text, last);
            at = at.saturating_add(read);
            match result {
                DecoderResult::InputEmpty => return Ok(()),
                DecoderResult::OutputFull => {}
                DecoderResult::Malformed(length, after) => {
                    return Err(Malformed {
                        read: at,
                        length: length.saturating_add(after),
                    });
                }
            }
        }
    }
}

/// Room for a character more than a piece has bytes, whatever the encoding,
/// so every turn gets on.
const ROOM: usize = 16;

/// UTF-8 written in the standard's encoding a piece at a time.
pub struct Encoder(encoding_rs::Encoder);

/// The encoding it writes; `encoding_rs` gives its state no `Debug`.
impl core::fmt::Debug for Encoder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("Encoder")
            .field(&self.0.encoding().name())
            .finish()
    }
}

impl Encoder {
    /// The whole of `text` written onto the end of `bytes`, `last` where no
    /// piece follows.
    ///
    /// # Errors
    /// The first character the encoding cannot write.
    pub fn encode(&mut self, text: &str, bytes: &mut Vec<u8>, last: bool) -> Result<(), char> {
        let mut rest = text;
        loop {
            bytes.reserve(rest.len().saturating_add(ROOM));
            let (result, read) = self
                .0
                .encode_from_utf8_to_vec_without_replacement(rest, bytes, last);
            rest = rest.get(read..).unwrap_or_default();
            match result {
                EncoderResult::InputEmpty => return Ok(()),
                EncoderResult::OutputFull => {}
                EncoderResult::Unmappable(character) => return Err(character),
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_label_names_an_encoding_and_the_replacement_encoding_is_named_by_none() {
        let latin = Charset::named(" ISO-8859-1 ").expect("ISO-8859-1 should be a label");
        assert_eq!(latin.name(), "windows-1252");
        assert_eq!(Charset::named("iso-2022-kr"), None);
        assert_eq!(Charset::named("klingon"), None);
    }

    #[test]
    fn text_is_read_and_written_strictly_in_pieces() {
        let latin = Charset::named("windows-1252").expect("windows-1252 should be a label");
        let mut text = String::new();
        let read = latin.decoder().decode(b"caf\xE9 \x80", &mut text, true);
        assert_eq!((read, text.as_str()), (Ok(()), "café €"));
        let mut bytes = Vec::new();
        let written = latin.encoder().encode(&text, &mut bytes, true);
        assert_eq!((written, &bytes[..]), (Ok(()), &b"caf\xE9 \x80"[..]));
        assert_eq!(latin.encoder().encode("日", &mut bytes, true), Err('日'));

        let mut text = String::new();
        let mut decoder = Charset::UTF_8.decoder();
        assert_eq!(decoder.decode(b"a\xC3", &mut text, false), Ok(()));
        assert_eq!(decoder.decode(b"\xA9", &mut text, true), Ok(()));
        assert_eq!(text, "aé", "a character cut between two pieces");
        let refused = Charset::UTF_8.decoder().decode(b"ok\xFF", &mut text, true);
        assert_eq!(refused, Err(Malformed { read: 3, length: 1 }));
    }
}
