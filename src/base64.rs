//! Base 64 (RFC 4648 section 4), the standard alphabet, and base64url
//! (section 5), the alphabet a URL and a JOSE token take: bytes as text, and
//! the text back to bytes.
//!
//! An AS2 receipt carries its message integrity check in it, a WebSocket
//! handshake its accept key, and an SSH fingerprint its digest, unpadded.
//! Until 2026-09-24 each of the three wrote its own encoder, and AS2 a
//! decoder that took a `=` anywhere in the text; and the identity gates read
//! every Basic secret, Kerberos and NTLM token, SAML assertion and JWT
//! through a crate of their own. The two alphabets differ in two characters
//! and nothing else, so one encoder and one decoder serve both.

use crate::{CodecError, Result};

const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_SAFE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Not a digit of the alphabet a [`values`] table was built from.
const NOT_A_DIGIT: u8 = 0xff;

/// Each byte's value in `alphabet`, or [`NOT_A_DIGIT`]: a lookup per
/// character, where a search of the alphabet was too slow for a payload at
/// a transport's ceiling (google-pub-sub's brim timed out, 2026-09-24).
#[expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "built at compile time from the two alphabets: an index past the table \
              fails the build, and no Party's byte reaches it"
)]
const fn values(alphabet: &[u8; 64]) -> [u8; 256] {
    let mut table = [NOT_A_DIGIT; 256];
    let mut value: u8 = 0;
    while value < 64 {
        table[alphabet[value as usize] as usize] = value;
        value += 1;
    }
    table
}

const STANDARD_VALUES: [u8; 256] = values(STANDARD);
const URL_SAFE_VALUES: [u8; 256] = values(URL_SAFE);

/// `bytes` in base 64, padded with `=` to a multiple of four characters.
#[must_use]
pub fn encode(bytes: &[u8]) -> String {
    padded(encoding(bytes, STANDARD))
}

/// `bytes` in base 64 without the padding, as SSH writes a fingerprint.
#[must_use]
pub fn encode_unpadded(bytes: &[u8]) -> String {
    encoding(bytes, STANDARD)
}

/// The bytes `text` spells in base 64, padded or not.
///
/// Strict, as RFC 4648 section 3.3 asks of a decoder: nothing outside the
/// alphabet — no line break, no space — padding only at the end and only as
/// much as the length needs, and no bits set past the last byte.
///
/// # Errors
/// A character outside the alphabet, padding in the wrong place, a length
/// no encoding has, or bits set past the last byte.
pub fn decode(text: &str) -> Result<Vec<u8>> {
    decoding(text, &STANDARD_VALUES, "base 64")
}

/// `bytes` in base64url without the padding, as a JWS writes each part
/// (RFC 7515 section 2).
#[must_use]
pub fn encode_url_unpadded(bytes: &[u8]) -> String {
    encoding(bytes, URL_SAFE)
}

/// The bytes `text` spells in base64url, padded or not, as strictly as
/// [`decode`] reads base 64.
///
/// # Errors
/// As [`decode`].
pub fn decode_url(text: &str) -> Result<Vec<u8>> {
    decoding(text, &URL_SAFE_VALUES, "base64url")
}

fn padded(mut out: String) -> String {
    while !out.len().is_multiple_of(4) {
        out.push('=');
    }
    out
}

/// Three bytes to four digits at a time into a byte buffer, the short tail
/// last: a character pushed at a time was slow enough in a debug build that
/// a near end encoding a payload at google-pub-sub's ceiling reached its far
/// end after the far end had stopped waiting (2026-09-24).
///
/// # Panics
///
/// Never: every digit is from an ASCII alphabet, so the bytes are UTF-8.
#[expect(
    clippy::expect_used,
    reason = "every digit is from an ASCII alphabet, so the bytes are UTF-8"
)]
fn encoding(bytes: &[u8], alphabet: &[u8; 64]) -> String {
    let digit = |word: u32, shift: u32| {
        // Six bits are under 64, so `get` always finds the digit.
        alphabet
            .get(((word >> shift) & 0x3f) as usize)
            .copied()
            .unwrap_or(b'=')
    };
    let (whole, tail) = bytes.as_chunks::<3>();
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "a slice holds at most isize::MAX bytes, so four digits for every three fit"
    )]
    let length = whole.len() * 4;
    let mut out = vec![0u8; length];
    for (at, [first, second, third]) in out.as_chunks_mut::<4>().0.iter_mut().zip(whole) {
        let word = u32::from(*first) << 16 | u32::from(*second) << 8 | u32::from(*third);
        *at = [
            digit(word, 18),
            digit(word, 12),
            digit(word, 6),
            digit(word, 0),
        ];
    }
    // One byte left is two digits, two bytes three.
    let (word, digits) = match *tail {
        [first] => (u32::from(first) << 16, 2),
        [first, second] => (u32::from(first) << 16 | u32::from(second) << 8, 3),
        _ => (0, 0),
    };
    out.extend(
        [18, 12, 6]
            .into_iter()
            .take(digits)
            .map(|shift| digit(word, shift)),
    );
    String::from_utf8(out).expect("every digit should be from an ASCII alphabet")
}

fn decoding(text: &str, values: &[u8; 256], name: &str) -> Result<Vec<u8>> {
    // The text is quoted only while short: a refused payload of megabytes is
    // named by its length, not copied into the message.
    let refused = |why: &str| {
        let shown = if text.len() <= 80 {
            format!("{text:?}")
        } else {
            format!("{} characters", text.len())
        };
        CodecError::new(format!("not {name} ({why}): {shown}"))
    };
    let digits = text.trim_end_matches('=');
    // The `=` trimmed away: `digits` is the text less them.
    let padding = text.len().abs_diff(digits.len());
    if padding > 2 || (padding > 0 && !text.len().is_multiple_of(4)) {
        return Err(refused("the padding does not fit the length"));
    }
    if digits.len() % 4 == 1 {
        return Err(refused("a length no encoding has"));
    }
    let value = |digit: u8| {
        values
            .get(usize::from(digit))
            .copied()
            .unwrap_or(NOT_A_DIGIT)
    };
    // Four digits to three bytes at a time, one check for all four: a value
    // is under 64 and NOT_A_DIGIT is not, so a digit outside the alphabet
    // sets a bit no digit has. Written into a buffer sized once; the short
    // tail goes the long way below. A byte at a time was slow enough in a
    // debug build that a far end decoding a payload at google-pub-sub's
    // ceiling answered after its near end stopped waiting (2026-09-24).
    let (whole, tail) = digits.as_bytes().as_chunks::<4>();
    let Some(length) = whole.len().checked_mul(3) else {
        return Err(refused("a length no encoding has"));
    };
    let mut out = vec![0u8; length];
    for (at, [a, b, c, d]) in out.as_chunks_mut::<3>().0.iter_mut().zip(whole) {
        let (a, b, c, d) = (value(*a), value(*b), value(*c), value(*d));
        if (a | b | c | d) & 0xc0 != 0 {
            return Err(refused("a character outside the alphabet"));
        }
        let word = u32::from(a) << 18 | u32::from(b) << 12 | u32::from(c) << 6 | u32::from(d);
        let [_, first, second, third] = word.to_be_bytes();
        *at = [first, second, third];
    }
    if !tail.is_empty() {
        let mut word = 0u32;
        for (digit, shift) in tail.iter().zip([18, 12, 6]) {
            let read = value(*digit);
            if read == NOT_A_DIGIT {
                return Err(refused("a character outside the alphabet"));
            }
            word |= u32::from(read) << shift;
        }
        // Two digits carry one byte and three two; the bits past them are zero.
        let [_, first, second, third] = word.to_be_bytes();
        let past = if tail.len() == 2 {
            out.push(first);
            second | third
        } else {
            out.extend_from_slice(&[first, second]);
            third
        };
        if past != 0 {
            return Err(refused("bits set past the last byte"));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4648 section 10.
    const VECTORS: [(&str, &str); 7] = [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ];

    #[test]
    fn the_rfc_4648_vectors_encode_and_decode_padded_or_not() {
        for (text, encoded) in VECTORS {
            let bare = encoded.trim_end_matches('=');
            assert_eq!(encode(text.as_bytes()), encoded, "{text}");
            assert_eq!(encode_unpadded(text.as_bytes()), bare, "{text}");
            let padded = decode(encoded).expect("a padded vector should decode");
            assert_eq!(padded, text.as_bytes(), "{text}");
            let unpadded = decode(bare).expect("an unpadded vector should decode");
            assert_eq!(unpadded, text.as_bytes(), "{text}");
            // The alphabets differ only past `9`, which none of these reach.
            assert_eq!(encode_url_unpadded(text.as_bytes()), bare, "{text}");
            let url = decode_url(bare).expect("a vector should decode as base64url");
            assert_eq!(url, text.as_bytes(), "{text}");
        }
    }

    #[test]
    fn the_url_alphabet_spells_62_and_63_as_minus_and_underscore() {
        // RFC 4648 section 5: 0xfb 0xff is `-_8` where section 4 has `+/8`.
        assert_eq!(encode(&[0xfb, 0xff]), "+/8=");
        assert_eq!(encode_url_unpadded(&[0xfb, 0xff]), "-_8");
        assert_eq!(
            decode_url("-_8").expect("`-_8` should be base64url"),
            [0xfb, 0xff]
        );
        assert!(
            decode_url("+/8=").is_err(),
            "the standard alphabet is not url"
        );
        assert!(decode("-_8=").is_err(), "the url alphabet is not standard");
    }

    #[test]
    fn every_byte_comes_back() {
        let every: Vec<u8> = (0..=255).collect();
        let round = "what was encoded should decode";
        assert_eq!(decode(&encode(&every)).expect(round), every);
        assert_eq!(
            decode_url(&encode_url_unpadded(&every)).expect(round),
            every
        );
        assert!(encode(&every).contains('+') && encode(&every).contains('/'));
    }

    #[test]
    fn what_is_not_base_64_is_refused_by_reason() {
        for (bad, why) in [
            ("not base64!", "alphabet"),
            ("Zm9v\r\nYmFy", "alphabet"),
            ("Zm=9", "alphabet"),
            ("Zg===", "padding"),
            ("Zm8==", "padding"),
            ("Zm9vY", "length"),
            ("Zh==", "bits"),
            ("Zm9=", "bits"),
        ] {
            for decoded in [decode(bad), decode_url(bad)] {
                let Err(error) = decoded else {
                    panic!("{bad} should be refused");
                };
                assert!(error.message.contains(why), "{bad}: {}", error.message);
            }
        }
    }
}
