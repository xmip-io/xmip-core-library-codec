//! SHA-256 (FIPS 180-4), HMAC (RFC 2104) and PBKDF2 (RFC 8018): the
//! estate's digest, a signed request's and a token's tag, a secret's
//! verifier, an SSH packet's integrity, a certificate's fingerprint and
//! key identifier.
//!
//! One implementation from one backend: SHA-256 from `sha2`, pure Rust, on
//! the processor's SHA extensions where it has them, and its HMAC by RFC
//! 2104's construction over it. A key's pads are wiped once hashed, and
//! `sha2` wipes what it holds as it is dropped, so an HMAC leaves nothing
//! of its key in memory. Until 2026-11-13 twelve crates took `sha2`
//! themselves, seven `hmac`, the secret store derived PBKDF2 by hand and
//! provisioning and the TLS library hashed through aws-lc-rs.
//!
//! SHA-1 is [`crate::sha1`], the estate's own; its HMAC and PBKDF2 are
//! here for the one protocol that still names them, Kerberos's
//! `aes256-cts-hmac-sha1-96` (RFC 3962), built on it by the same
//! construction ([`hmac_by`]), which `NTLMv2`'s HMAC-MD5 takes too.
//!
//! SHA-512, its HMAC and PBKDF2 are here for SCRAM-SHA-512, which Kafka
//! brokers offer beside SCRAM-SHA-256 (`xmip-core-authenticate-scram`),
//! from the same backend (2026-12-03). [`Sha`] picks one of the three where
//! a protocol names the hash at run time, as a SCRAM mechanism's name and a
//! secret store's verifier do (2026-12-04).

use sha2::Digest;
use zeroize::Zeroizing;

/// A SHA-256 digest, and an HMAC-SHA256 tag, is thirty-two bytes.
pub const SHA256_LENGTH: usize = 32;

/// A SHA-512 digest, and an HMAC-SHA512 tag, is sixty-four bytes.
pub const SHA512_LENGTH: usize = 64;

/// The block HMAC pads its key to for SHA-1 and SHA-256 alike.
const BLOCK: usize = 64;

/// The block HMAC pads its key to for SHA-512.
const BLOCK_512: usize = 128;

/// What HMAC's inner and outer pads are made of (RFC 2104 section 2).
const INNER: u8 = 0x36;
const OUTER: u8 = 0x5c;

/// The SHA-256 digest of `message`.
#[must_use]
pub fn sha256(message: &[u8]) -> [u8; SHA256_LENGTH] {
    sha2::Sha256::digest(message).into()
}

/// A SHA-256 digest taken in parts: what is written in pieces — a key
/// derivation's inputs, a chain's fields — without joining them first.
#[derive(Clone, Default)]
pub struct Sha256(sha2::Sha256);

impl core::fmt::Debug for Sha256 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Sha256")
    }
}

impl Sha256 {
    /// A digest of nothing yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `bytes` taken in after what came before.
    pub fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    /// The digest of everything taken in.
    #[must_use]
    pub fn finish(self) -> [u8; SHA256_LENGTH] {
        self.0.finalize().into()
    }
}

/// What is written is taken in, as [`Sha256::update`] takes it: a body read
/// a piece at a time — a Message a send signs the hash of, read once to
/// hash it and again to send it — is digested as it is written on, never
/// held (open problem 38, 2026-12-02).
impl std::io::Write for Sha256 {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// HMAC-SHA256 of `message` under `key`.
#[must_use]
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; SHA256_LENGTH] {
    let mut mac = HmacSha256::new(key);
    mac.update(message);
    mac.finish()
}

/// An HMAC-SHA256 taken in parts — a sequence number then a packet, a
/// string to sign built up — then finished as a tag or checked against
/// one in constant time.
#[derive(Clone)]
pub struct HmacSha256(Keyed<sha2::Sha256>);

impl HmacSha256 {
    /// Keyed by `key`, of any length, over nothing yet.
    #[must_use]
    pub fn new(key: &[u8]) -> Self {
        Self(if key.len() > BLOCK {
            Keyed::new::<BLOCK>(Zeroizing::new(sha256(key)).as_slice())
        } else {
            Keyed::new::<BLOCK>(key)
        })
    }

    /// `bytes` taken in after what came before.
    pub fn update(&mut self, bytes: &[u8]) {
        self.0.inner.update(bytes);
    }

    /// The tag over everything taken in.
    #[must_use]
    pub fn finish(self) -> [u8; SHA256_LENGTH] {
        self.0.finish().into()
    }

    /// Whether `tag` is the tag over everything taken in, compared in time
    /// that never depends on where the two differ.
    #[must_use]
    pub fn verify(self, tag: &[u8]) -> bool {
        crate::constant_time::equal(&self.finish(), tag)
    }
}

/// An HMAC over the digest `D`: `D` begun with the key's inner pad, which
/// the message is taken into, and `D` begun with its outer one, which the
/// inner digest is.
#[derive(Clone)]
struct Keyed<D> {
    inner: D,
    outer: D,
}

impl<D: Digest> Keyed<D> {
    /// Keyed by `key`, no longer than `N`, the block of `D`.
    fn new<const N: usize>(key: &[u8]) -> Self {
        Self {
            inner: D::new_with_prefix(pad::<N>(key, INNER).as_slice()),
            outer: D::new_with_prefix(pad::<N>(key, OUTER).as_slice()),
        }
    }

    /// The tag over everything taken in.
    fn finish(self) -> sha2::digest::Output<D> {
        self.outer.chain_update(self.inner.finalize()).finalize()
    }
}

/// `key` zero-padded to a block, each byte with `with`: wiped as it is
/// dropped, since the key is read back out of it.
fn pad<const N: usize>(key: &[u8], with: u8) -> Zeroizing<[u8; N]> {
    let mut block = Zeroizing::new([with; N]);
    for (at, byte) in block.iter_mut().zip(key) {
        *at ^= *byte;
    }
    block
}

impl core::fmt::Debug for HmacSha256 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HmacSha256").finish_non_exhaustive()
    }
}

/// HMAC-SHA1 of `message` under `key`, over the estate's SHA-1.
#[must_use]
pub fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; crate::sha1::DIGEST_LENGTH] {
    hmac_by(crate::sha1::digest, key, message)
}

/// The HMAC of `message` under `key` by RFC 2104's construction over
/// `hash`, any digest of a 64-byte block given whole: SHA-1 here, and
/// MD5, which `NTLMv2` (MS-NLMP) still names, where its gate holds it.
#[must_use]
pub fn hmac_by<const N: usize>(
    hash: impl Fn(&[u8]) -> [u8; N],
    key: &[u8],
    message: &[u8],
) -> [u8; N] {
    // A key longer than the block is its digest; either is zero-padded.
    let hashed;
    let key = if key.len() > BLOCK {
        hashed = Zeroizing::new(hash(key));
        hashed.as_slice()
    } else {
        key
    };
    let keyed = |with: u8, then: &[u8]| {
        let block = pad::<BLOCK>(key, with);
        hash(&Zeroizing::new([block.as_slice(), then].concat()))
    };
    keyed(OUTER, &keyed(INNER, message))
}

/// PBKDF2-HMAC-SHA256 of `password` with `salt`, `iterations` rounds,
/// filling `out`. Zero iterations are taken as one.
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    let keyed = HmacSha256::new(password);
    pbkdf2(
        |data| {
            let mut mac = keyed.clone();
            mac.update(data);
            mac.finish()
        },
        salt,
        iterations,
        out,
    );
}

/// PBKDF2-HMAC-SHA1 of `password` with `salt`, `iterations` rounds,
/// filling `out`. Zero iterations are taken as one.
pub fn pbkdf2_hmac_sha1(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    pbkdf2(|data| hmac_sha1(password, data), salt, iterations, out);
}

/// The SHA-512 digest of `message`.
#[must_use]
pub fn sha512(message: &[u8]) -> [u8; SHA512_LENGTH] {
    sha2::Sha512::digest(message).into()
}

/// HMAC-SHA512 of `message` under `key`.
#[must_use]
pub fn hmac_sha512(key: &[u8], message: &[u8]) -> [u8; SHA512_LENGTH] {
    let mut mac = keyed_sha512(key);
    mac.inner.update(message);
    mac.finish().into()
}

/// PBKDF2-HMAC-SHA512 of `password` with `salt`, `iterations` rounds,
/// filling `out`. Zero iterations are taken as one.
pub fn pbkdf2_hmac_sha512(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    let keyed = keyed_sha512(password);
    pbkdf2(
        |data| {
            let mut mac = keyed.clone();
            mac.inner.update(data);
            mac.finish().into()
        },
        salt,
        iterations,
        out,
    );
}

/// An HMAC-SHA512 keyed by `key`, over nothing yet.
fn keyed_sha512(key: &[u8]) -> Keyed<sha2::Sha512> {
    if key.len() > BLOCK_512 {
        Keyed::new::<BLOCK_512>(Zeroizing::new(sha512(key)).as_slice())
    } else {
        Keyed::new::<BLOCK_512>(key)
    }
}

/// One of the SHA family, picked where a protocol names the hash at run
/// time: a SCRAM mechanism's name, a stored verifier's. Each is the
/// function above of its name, so the choice adds no computation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Sha {
    /// SHA-1 ([`crate::sha1`]), for the protocols that still name it.
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-512.
    Sha512,
}

impl Sha {
    /// Every one, the strongest last.
    pub const ALL: [Self; 3] = [Self::Sha1, Self::Sha256, Self::Sha512];

    /// Its name as FIPS 180-4 and the protocols that name it write it:
    /// `SHA-256`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA-1",
            Self::Sha256 => "SHA-256",
            Self::Sha512 => "SHA-512",
        }
    }

    /// The one [`Sha::name`] writes as `name`, exactly.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|sha| sha.name() == name)
    }

    /// How many bytes a digest and an HMAC tag are.
    #[must_use]
    pub const fn length(self) -> usize {
        match self {
            Self::Sha1 => crate::sha1::DIGEST_LENGTH,
            Self::Sha256 => SHA256_LENGTH,
            Self::Sha512 => SHA512_LENGTH,
        }
    }

    /// The digest of `message`.
    #[must_use]
    pub fn digest(self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => crate::sha1::digest(message).to_vec(),
            Self::Sha256 => sha256(message).to_vec(),
            Self::Sha512 => sha512(message).to_vec(),
        }
    }

    /// The HMAC of `message` under `key`.
    #[must_use]
    pub fn hmac(self, key: &[u8], message: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => hmac_sha1(key, message).to_vec(),
            Self::Sha256 => hmac_sha256(key, message).to_vec(),
            Self::Sha512 => hmac_sha512(key, message).to_vec(),
        }
    }

    /// PBKDF2 under its HMAC of `password` with `salt`, `iterations`
    /// rounds, filling `out`. Zero iterations are taken as one.
    pub fn pbkdf2(self, password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
        let derive = match self {
            Self::Sha1 => pbkdf2_hmac_sha1,
            Self::Sha256 => pbkdf2_hmac_sha256,
            Self::Sha512 => pbkdf2_hmac_sha512,
        };
        derive(password, salt, iterations, out);
    }
}

/// RFC 8018 section 5.2 over the keyed `prf`: each block of `out` the
/// exclusive or of `iterations` chained applications to the salt and the
/// block's index.
fn pbkdf2<const N: usize>(
    prf: impl Fn(&[u8]) -> [u8; N],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8],
) {
    // The salt and four bytes the block's index is written over each time.
    let mut salted = [salt, &[0; 4]].concat();
    for (index, chunk) in (1u32..).zip(out.chunks_mut(N)) {
        if let Some((_, counted)) = salted.split_last_chunk_mut::<4>() {
            *counted = index.to_be_bytes();
        }
        let mut block = prf(&salted);
        let mut derived = block;
        for _ in 1..iterations.max(1) {
            block = prf(&block);
            for (kept, next) in derived.iter_mut().zip(block) {
                *kept ^= next;
            }
        }
        for (byte, kept) in chunk.iter_mut().zip(derived) {
            *byte = kept;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    #[test]
    fn the_fips_180_examples_digest_to_their_published_values() {
        assert_eq!(
            hex::encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let two = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(
            hex::encode(&sha256(two)),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        let mut parts = Sha256::new();
        let (head, tail) = two.split_at(20);
        parts.update(head);
        parts.update(tail);
        assert_eq!(parts.finish(), sha256(two));
        let mut written = Sha256::new();
        std::io::copy(&mut two.as_slice(), &mut written).expect("a digest should take every write");
        assert_eq!(
            written.finish(),
            sha256(two),
            "written as a reader gives it"
        );
    }

    /// RFC 4231 test cases 1, 2 and 6 (a key longer than the block), and
    /// RFC 2202's 1, 2 and 6 for SHA-1.
    #[test]
    fn the_published_test_cases_sign_to_their_tags() {
        let jefe = b"what do ya want for nothing?";
        let long = b"Test Using Larger Than Block-Size Key - Hash Key First";
        assert_eq!(
            hex::encode(&hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex::encode(&hmac_sha256(b"Jefe", jefe)),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex::encode(&hmac_sha256(&[0xaa; 131], long)),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        assert_eq!(
            hex::encode(&hmac_sha1(&[0x0b; 20], b"Hi There")),
            "b617318655057264e28bc0b6fb378c8ef146be00"
        );
        assert_eq!(
            hex::encode(&hmac_sha1(b"Jefe", jefe)),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
        assert_eq!(
            hex::encode(&hmac_sha1(&[0xaa; 80], long)),
            "aa4ae5e15272d00e95705637ce8a3b55ed402112"
        );
    }

    /// Holds where what a value of `T` kept is wiped as it is dropped.
    const fn wiped<T: zeroize::ZeroizeOnDrop>(_: &T) {}

    #[test]
    fn an_hmac_s_pads_and_what_it_holds_of_its_key_are_wiped() {
        let block = pad::<BLOCK>(b"Jefe", INNER);
        wiped(&block);
        let unpadded: Vec<u8> = block.iter().map(|byte| byte ^ INNER).collect();
        assert_eq!(unpadded.split_at(4), (&b"Jefe"[..], &[0; BLOCK - 4][..]));
        let mac = HmacSha256::new(b"Jefe");
        wiped(&mac.0.inner);
        wiped(&mac.0.outer);
        wiped(&keyed_sha512(b"Jefe").inner);
    }

    #[test]
    fn a_key_of_a_block_is_taken_as_it_is_and_a_longer_one_is_its_digest() {
        for length in [BLOCK, BLOCK + 1] {
            let key = vec![0xaa; length];
            let by_one_hash = hmac_by(sha256, &key, b"message");
            assert_eq!(hmac_sha256(&key, b"message"), by_one_hash, "{length}");
        }
        let long = [0xaa; BLOCK_512 + 1];
        let digested = hmac_sha512(&sha512(&long), b"message");
        assert_eq!(hmac_sha512(&long, b"message"), digested);
    }

    #[test]
    fn a_tag_taken_in_parts_is_the_whole_ones_and_checks_only_against_it() {
        let mut parts = HmacSha256::new(b"Jefe");
        parts.update(b"what do ya want ");
        parts.update(b"for nothing?");
        let whole = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(parts.clone().finish(), whole);
        assert!(parts.clone().verify(&whole));
        let mut altered = whole;
        altered[31] ^= 1;
        assert!(!parts.clone().verify(&altered));
        assert!(!parts.verify(whole.split_at(16).0));
    }

    /// RFC 6070's vectors for HMAC-SHA1 (one block, and two of 25 bytes),
    /// and RFC 7914 section 11's for HMAC-SHA256.
    #[test]
    fn the_published_vectors_derive_to_their_keys() {
        let mut out = [0u8; 20];
        pbkdf2_hmac_sha1(b"password", b"salt", 1, &mut out);
        assert_eq!(
            hex::encode(&out),
            "0c60c80f961f0e71f3a9b524af6012062fe037a6"
        );
        pbkdf2_hmac_sha1(b"password", b"salt", 4096, &mut out);
        assert_eq!(
            hex::encode(&out),
            "4b007901b765489abead49d926f721d065a429c1"
        );
        let mut longer = [0u8; 25];
        let (password, salt) = (
            b"passwordPASSWORDpassword",
            b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
        );
        pbkdf2_hmac_sha1(password, salt, 4096, &mut longer);
        assert_eq!(
            hex::encode(&longer),
            "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038"
        );

        let mut long = [0u8; 64];
        pbkdf2_hmac_sha256(b"passwd", b"salt", 1, &mut long);
        assert_eq!(
            hex::encode(&long),
            "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc\
             49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
        );
        let (mut zero, mut one) = ([0u8; 32], [0u8; 32]);
        pbkdf2_hmac_sha256(b"p", b"s", 0, &mut zero);
        pbkdf2_hmac_sha256(b"p", b"s", 1, &mut one);
        assert_eq!(zero, one);
    }

    /// FIPS 180-4's "abc", RFC 4231's test cases 1, 2 and 6 for
    /// HMAC-SHA512, and PBKDF2-HMAC-SHA512 of ("password", "salt") at one
    /// and 4096 rounds, as .NET's `Rfc2898DeriveBytes.Pbkdf2` derives them.
    #[test]
    fn sha512_its_hmac_and_pbkdf2_give_the_published_values() {
        assert_eq!(
            hex::encode(&sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        let long = b"Test Using Larger Than Block-Size Key - Hash Key First";
        assert_eq!(
            hex::encode(&hmac_sha512(&[0x0b; 20], b"Hi There")),
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde\
             daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
        );
        assert_eq!(
            hex::encode(&hmac_sha512(b"Jefe", b"what do ya want for nothing?")),
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554\
             9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
        );
        assert_eq!(
            hex::encode(&hmac_sha512(&[0xaa; 131], long)),
            "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352\
             6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598"
        );
        let mut derived = [0u8; SHA512_LENGTH];
        pbkdf2_hmac_sha512(b"password", b"salt", 1, &mut derived);
        assert_eq!(
            hex::encode(&derived),
            "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252\
             c02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce"
        );
        pbkdf2_hmac_sha512(b"password", b"salt", 4096, &mut derived);
        assert_eq!(
            hex::encode(&derived),
            "d197b1b33db0143e018b12f3d1d1479e6cdebdcc97c5c0f87f6902e072f457b5\
             143f30602641b3d55cd335988cb36b84376060ecd532e039b742a239434af2d5"
        );
    }

    #[test]
    fn each_sha_picked_is_the_function_of_its_name() {
        let jefe = b"what do ya want for nothing?";
        for sha in Sha::ALL {
            assert_eq!(Sha::named(sha.name()), Some(sha));
            assert_eq!(sha.digest(b"abc").len(), sha.length());
            let mut derived = vec![0; sha.length()];
            sha.pbkdf2(b"password", b"salt", 2, &mut derived);
            let (digest, tag, mut expected) = match sha {
                Sha::Sha1 => (
                    crate::sha1::digest(b"abc").to_vec(),
                    hmac_sha1(b"Jefe", jefe).to_vec(),
                    vec![0; 20],
                ),
                Sha::Sha256 => (
                    sha256(b"abc").to_vec(),
                    hmac_sha256(b"Jefe", jefe).to_vec(),
                    vec![0; 32],
                ),
                Sha::Sha512 => (
                    sha512(b"abc").to_vec(),
                    hmac_sha512(b"Jefe", jefe).to_vec(),
                    vec![0; 64],
                ),
            };
            match sha {
                Sha::Sha1 => pbkdf2_hmac_sha1(b"password", b"salt", 2, &mut expected),
                Sha::Sha256 => pbkdf2_hmac_sha256(b"password", b"salt", 2, &mut expected),
                Sha::Sha512 => pbkdf2_hmac_sha512(b"password", b"salt", 2, &mut expected),
            }
            assert_eq!(sha.digest(b"abc"), digest, "{}", sha.name());
            assert_eq!(sha.hmac(b"Jefe", jefe), tag, "{}", sha.name());
            assert_eq!(derived, expected, "{}", sha.name());
        }
        assert_eq!(Sha::named("SHA-384"), None);
        assert_eq!(Sha::named("sha-256"), None, "exactly as written");
    }
}
