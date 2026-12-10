//! SHA-1 (FIPS 180-4 section 6.1), where a protocol still names it: the
//! WebSocket accept key (RFC 6455) and `MariaDB`'s native password.
//!
//! Broken for what a hash is meant for, and never chosen by Xmip where it
//! has the choice; the estate's archives and signatures use SHA-256. Until
//! 2026-09-24 the two protocols each carried the eighty rounds.

/// A SHA-1 digest is twenty bytes.
pub const DIGEST_LENGTH: usize = 20;

/// The SHA-1 digest of `message`.
///
/// Each whole block is read where the message is; only its last bytes and
/// the padding are copied, into at most two blocks on the stack.
#[must_use]
pub fn digest(message: &[u8]) -> [u8; DIGEST_LENGTH] {
    let mut state: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let bits = u64::try_from(message.len())
        .unwrap_or(u64::MAX)
        .wrapping_mul(8);
    let (blocks, rest) = message.as_chunks::<64>();
    for block in blocks {
        compress(&mut state, block);
    }
    // The last bytes, the one bit after them, and the length in the last
    // eight bytes: one block, or two where the length does not fit after.
    // `rest` is under a block, so each piece below is within the tail.
    let mut tail = [0u8; 128];
    if let Some((kept, after)) = tail.split_at_mut_checked(rest.len()) {
        kept.copy_from_slice(rest);
        if let Some(bit) = after.first_mut() {
            *bit = 0x80;
        }
    }
    let end = if rest.len() < 56 { 64 } else { 128 };
    let padded = tail.get_mut(..end).unwrap_or_default();
    if let Some((_, length)) = padded.split_last_chunk_mut::<8>() {
        *length = bits.to_be_bytes();
    }
    for block in padded.as_chunks::<64>().0 {
        compress(&mut state, block);
    }

    let mut out = [0u8; DIGEST_LENGTH];
    for (bytes, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *bytes = word.to_be_bytes();
    }
    out
}

/// `block` compressed into `state`: the eighty rounds, as four runs of
/// twenty, each with its own function and constant, so no round asks
/// which it is (until 2026-11-01 every round did, and a Publication's
/// digest over two kilobytes took some twenty microseconds; open problem
/// 33).
///
/// The round index keeps the standard's single-letter name.
fn compress(state: &mut [u32; 5], block: &[u8; 64]) {
    let mut w = [0u32; 80];
    for (word, bytes) in w.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*bytes);
    }
    // Each word past the sixteenth from `W[t-16]`, `W[t-14]`, `W[t-8]` and
    // `W[t-3]`, read from the sixteen before it.
    for t in 16..80 {
        let Some((before, after)) = w.split_at_mut_checked(t) else {
            break;
        };
        if let (Some(&[w16, _, w14, _, _, _, _, _, w8, _, _, _, _, w3, _, _]), Some(word)) =
            (before.last_chunk::<16>(), after.first_mut())
        {
            *word = (w3 ^ w8 ^ w14 ^ w16).rotate_left(1);
        }
    }
    let mut working = *state;
    rounds(&mut working, &w[..20], 0x5a82_7999, |b, c, d| {
        (b & c) | (!b & d)
    });
    rounds(&mut working, &w[20..40], 0x6ed9_eba1, |b, c, d| b ^ c ^ d);
    rounds(&mut working, &w[40..60], 0x8f1b_bcdc, |b, c, d| {
        (b & c) | (b & d) | (c & d)
    });
    rounds(&mut working, &w[60..], 0xca62_c1d6, |b, c, d| b ^ c ^ d);
    for (slot, value) in state.iter_mut().zip(working) {
        *slot = slot.wrapping_add(value);
    }
}

/// One run of rounds over `words` into the working variables a to e, under
/// the constant `k` and the round function `f` of b, c and d.
#[expect(
    clippy::many_single_char_names,
    reason = "the working variables a to e, k and f keep FIPS 180-4's names"
)]
#[inline]
fn rounds(working: &mut [u32; 5], words: &[u32], k: u32, f: impl Fn(u32, u32, u32) -> u32) {
    for word in words {
        let [a, b, c, d, e] = *working;
        let next = a
            .rotate_left(5)
            .wrapping_add(f(b, c, d))
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(*word);
        *working = [next, a, b.rotate_left(30), c, d];
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    #[test]
    fn the_fips_180_examples_digest_to_their_published_values() {
        let cases: [(&[u8], &str); 3] = [
            (b"", "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
            (b"abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
            ),
        ];
        for (message, expected) in cases {
            assert_eq!(hex::encode(&digest(message)), expected);
        }
    }

    #[test]
    fn a_million_times_a_spans_many_blocks_and_digests_as_published() {
        let million = vec![b'a'; 1_000_000];
        assert_eq!(
            hex::encode(&digest(&million)),
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
        );
    }

    #[test]
    fn a_message_at_every_padding_boundary_digests_to_twenty_bytes() {
        for length in [55, 56, 63, 64, 65] {
            assert_eq!(digest(&vec![0; length]).len(), DIGEST_LENGTH);
        }
        assert_ne!(digest(&[0; 55]), digest(&[0; 56]));
    }
}
