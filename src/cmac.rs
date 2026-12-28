//! AES-128-CMAC (RFC 4493): the tag a `LoRaWAN` frame carries four bytes of
//! as its MIC, and the one SMB 3 signs a message with.
//!
//! One implementation from one backend: `RustCrypto`'s `cmac` over its
//! `aes`, constant-time on every target, on the processor's AES
//! instructions where it has them.

use ::cmac::Mac as _;
use aes::Aes128;
use aes::cipher::{Array, KeyInit};

/// A key, and a tag, is sixteen bytes.
pub const LENGTH: usize = 16;

/// A tag taken in parts, so a header and a body are never joined for it.
#[derive(Clone)]
pub struct Cmac(::cmac::Cmac<Aes128>);

impl core::fmt::Debug for Cmac {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Cmac").finish_non_exhaustive()
    }
}

impl Cmac {
    /// Keyed by `key`, over nothing yet.
    #[must_use]
    pub fn new(key: &[u8; LENGTH]) -> Self {
        Self(KeyInit::new(&Array::from(*key)))
    }

    /// Over `bytes` too.
    pub fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    /// The tag.
    #[must_use]
    pub fn finish(self) -> [u8; LENGTH] {
        self.0.finalize().into_bytes().into()
    }
}

/// The tag of `message` under `key`.
#[must_use]
pub fn cmac(key: &[u8; LENGTH], message: &[u8]) -> [u8; LENGTH] {
    let mut mac = Cmac::new(key);
    mac.update(message);
    mac.finish()
}

/// Whether `tag` is the leading bytes of `message`'s tag under `key`,
/// compared in constant time; an empty one is none.
#[must_use]
pub fn verifies(key: &[u8; LENGTH], message: &[u8], tag: &[u8]) -> bool {
    let made = cmac(key, message);
    !tag.is_empty()
        && made
            .get(..tag.len())
            .is_some_and(|lead| crate::constant_time::equal(lead, tag))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; LENGTH] = [
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f,
        0x3c,
    ];

    #[test]
    fn the_rfc_4493_vectors_mac_as_the_rfc_says_whole_or_in_parts() {
        let message = crate::hex::decode(concat!(
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51",
            "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710"
        ))
        .expect("the message should be hex");
        for (length, tag) in [
            (0, "bb1d6929e95937287fa37d129b756746"),
            (16, "070a16b46b4d4144f79bdd9dd04a287c"),
            (40, "dfa66747de9ae63030ca32611497c827"),
            (64, "51f0bebf7e3b9d92fc49741779363cfe"),
        ] {
            let covered = message.get(..length).expect("within the message");
            assert_eq!(crate::hex::encode(&cmac(&KEY, covered)), tag, "{length}");
            let mut parts = Cmac::new(&KEY);
            for part in covered.chunks(7) {
                parts.update(part);
            }
            assert_eq!(
                crate::hex::encode(&parts.finish()),
                tag,
                "{length} in parts"
            );
        }
    }

    #[test]
    fn a_truncated_tag_verifies_only_where_it_is_the_macs_lead() {
        let message = b"a frame";
        let full = cmac(&KEY, message);
        assert!(verifies(&KEY, message, &full[..4]));
        assert!(verifies(&KEY, message, &full));
        let mut wrong = full;
        wrong[3] ^= 1;
        assert!(!verifies(&KEY, message, &wrong[..4]));
        assert!(!verifies(&KEY, b"another frame", &full[..4]));
        assert!(!verifies(&KEY, message, b""), "none");
        assert!(!verifies(&KEY, message, &[0; 17]), "longer than a tag");
    }
}
