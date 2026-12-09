//! A Windows version resource: the `VS_VERSIONINFO` block an executable
//! carries, where Windows reads what a program says it is — its
//! description, product, company and version, what Task Manager, Explorer
//! and `Get-Process` show of a process. Laid out as Microsoft documents
//! `VS_VERSIONINFO`, `StringFileInfo` and `VarFileInfo`, so no resource
//! compiler runs and no crate is taken for it, filed as a resource
//! ([`Version::resource`], [`crate::resource`]), and read back strictly
//! ([`strings`], [`numbers`]).
//!
//! What each executable says is `xmip-core-node`'s (`executable`); this is
//! only its bytes. The owner, 2026-12-06: *The processes that Xmip starts
//! needs a name and a relevant description. Now I see names like .NET, what
//! is that?* (ADR-0053, amendment 2026-12-06).

use crate::cursor::Cursor;
use crate::resource::Resource;
use crate::utf16;
use crate::writer::ByteWriter;
use crate::{CodecError, Result};

/// The resource type a version resource is filed under, `RT_VERSION`.
pub const KIND: u16 = 16;

/// Its name, `VS_VERSION_INFO`: the one version resource a file has.
pub const NAME: u16 = 1;

/// The language it is filed and its strings declared in, U.S. English; an
/// update replaces the resource of this language.
pub const LANGUAGE: u16 = 0x0409;

/// The code page its strings are declared in: UTF-16, 1200.
const CODE_PAGE: u16 = 1200;

/// The fixed part's signature, `VS_FFI_SIGNATURE`, and its structure's
/// version, 1.0.
const SIGNATURE: u32 = 0xFEEF_04BD;
const STRUCTURE: u32 = 0x0001_0000;

/// Which file flags mean anything, `VS_FFI_FILEFLAGSMASK`; the system a
/// file is for, `VOS_NT_WINDOWS32`; and its kind, an application.
const FLAGS_MASK: u32 = 0x3F;
const SYSTEM: u32 = 0x0004_0004;
const APPLICATION: u32 = 1;

/// The fixed part's size, `sizeof(VS_FIXEDFILEINFO)`.
const FIXED: u16 = 52;

/// A node's value is text, counted in UTF-16 code units, or bytes.
const TEXT: u16 = 1;
const BINARY: u16 = 0;

/// What a program says it is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[expect(
    clippy::struct_field_names,
    reason = "the struct is the whole version resource and `version` the number cargo writes; \
              a field renamed is every caller's signature changed"
)]
pub struct Version<'a> {
    /// What it is, which Task Manager shows as the process: `FileDescription`.
    pub description: &'a str,
    /// The product it is part of: `ProductName`.
    pub product: &'a str,
    /// Who makes it: `CompanyName`.
    pub company: &'a str,
    /// Its version as cargo writes one, `major.minor.patch` and what may
    /// follow a `-` or a `+`: `FileVersion` and `ProductVersion`, and the
    /// fixed part's numbers.
    pub version: &'a str,
    /// The executable it was built as, without an extension:
    /// `InternalName`, and with `.exe`, `OriginalFilename`.
    pub executable: &'a str,
}

impl Version<'_> {
    /// The `VS_VERSIONINFO` block: what an executable's version resource
    /// holds.
    ///
    /// # Errors
    /// A version whose first three parts are not numbers of 0 to 65,535, a
    /// text holding a NUL, which Windows would read as its end, or a block
    /// longer than its length can count.
    pub fn block(&self) -> Result<Vec<u8>> {
        let original = format!("{}.exe", self.executable);
        let said = [
            ("CompanyName", self.company),
            ("FileDescription", self.description),
            ("FileVersion", self.version),
            ("InternalName", self.executable),
            ("OriginalFilename", original.as_str()),
            ("ProductName", self.product),
            ("ProductVersion", self.version),
        ];
        let strings = said
            .iter()
            .map(|(key, text)| text_node(key, text))
            .collect::<Result<Vec<_>>>()?;
        let declared = format!("{LANGUAGE:04X}{CODE_PAGE:04X}");
        let table = node(&declared, TEXT, (&[], 0), &strings)?;
        let string_info = node("StringFileInfo", TEXT, (&[], 0), &[table])?;
        let translation = [LANGUAGE.to_le_bytes(), CODE_PAGE.to_le_bytes()];
        let var = node("Translation", BINARY, (translation.as_flattened(), 4), &[])?;
        let var_info = node("VarFileInfo", TEXT, (&[], 0), &[var])?;
        let fixed = fixed(numbered(self.version)?);
        node(
            "VS_VERSION_INFO",
            BINARY,
            (&fixed, FIXED),
            &[string_info, var_info],
        )
    }

    /// The block filed as an executable's version resource: [`KIND`],
    /// [`NAME`], in [`LANGUAGE`]. An image copied for an instance is given
    /// its description by replacing it.
    ///
    /// # Errors
    /// As [`Version::block`].
    pub fn resource(&self) -> Result<Resource> {
        Ok(Resource {
            kind: KIND,
            name: NAME,
            language: LANGUAGE,
            data: self.block()?,
        })
    }
}

/// The strings a `VS_VERSIONINFO` block declares, key and text, in the
/// order they are written.
///
/// # Errors
/// Bytes that are no version block: a length past the bytes, a key not
/// ended, text that is not UTF-16.
pub fn strings(block: &[u8]) -> Result<Vec<(String, String)>> {
    let (root, _) = read(block)?;
    let mut said = Vec::new();
    for info in children(root.children)? {
        if info.key != "StringFileInfo" {
            continue;
        }
        for table in children(info.children)? {
            for string in children(table.children)? {
                let mut text = utf16::decode(string.value)?;
                text.truncate(text.trim_end_matches('\0').len());
                said.push((string.key, text));
            }
        }
    }
    Ok(said)
}

/// The fixed part's four numbers, major, minor, patch and build.
///
/// # Errors
/// Bytes that are no version block, or a fixed part without its signature.
pub fn numbers(block: &[u8]) -> Result<[u16; 4]> {
    let (root, _) = read(block)?;
    let mut cursor = Cursor::new(root.value);
    if root.key != "VS_VERSION_INFO" || cursor.u32_le()? != SIGNATURE {
        return Err(refused("a fixed part without its signature"));
    }
    let _structure = cursor.u32_le()?;
    let (most, least) = (cursor.u32_le()?, cursor.u32_le()?);
    let [major, minor] = halves(most);
    let [patch, build] = halves(least);
    Ok([major, minor, patch, build])
}

/// The two 16-bit halves of `value`, the high first.
fn halves(value: u32) -> [u16; 2] {
    let [a, b, c, d] = value.to_be_bytes();
    [u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d])]
}

/// The four numbers of `version`: the first three parts, cut before any
/// `-` or `+`, and a build of 0.
#[expect(
    clippy::map_err_ignore,
    reason = "a ParseIntError says the part is no number in range, which the refusal says"
)]
fn numbered(version: &str) -> Result<[u16; 4]> {
    let release = version.split(['-', '+']).next().unwrap_or_default();
    let mut numbers = [0_u16; 4];
    let mut parts = release.split('.');
    for number in numbers.iter_mut().take(3) {
        let part = parts.next().unwrap_or("0");
        *number = part.parse().map_err(|_| {
            CodecError::new(format!(
                "a version's parts are numbers of 0 to 65,535: not {part:?} in {version:?}"
            ))
        })?;
    }
    Ok(numbers)
}

/// The fixed part, `VS_FIXEDFILEINFO`, of an application at `numbers`, its
/// file and its product at the same version.
fn fixed([major, minor, patch, build]: [u16; 4]) -> Vec<u8> {
    let most = u32::from(major) << 16 | u32::from(minor);
    let least = u32::from(patch) << 16 | u32::from(build);
    let mut bytes = Vec::with_capacity(usize::from(FIXED));
    bytes.u32_le(SIGNATURE).u32_le(STRUCTURE);
    bytes.u32_le(most).u32_le(least).u32_le(most).u32_le(least);
    bytes
        .u32_le(FLAGS_MASK)
        .u32_le(0)
        .u32_le(SYSTEM)
        .u32_le(APPLICATION);
    bytes.u32_le(0).u32_le(0).u32_le(0);
    bytes
}

/// A string of the string table: `key` and `text`, the text counted in
/// code units, its ending NUL among them.
#[expect(
    clippy::map_err_ignore,
    reason = "a TryFromIntError says only that the count does not fit, which the refusal says"
)]
fn text_node(key: &str, text: &str) -> Result<Vec<u8>> {
    if text.contains('\0') {
        return Err(CodecError::new(format!(
            "a version resource's {key} holds a NUL, which Windows reads as its end"
        )));
    }
    let mut value = utf16::encode(text);
    value.u16_le(0);
    let units = u16::try_from(value.len() / 2).map_err(|_| refused("a text that long"))?;
    node(key, TEXT, (&value, units), &[])
}

/// One node: its length, its value's length, its type, its key ended by a
/// NUL and padded to four bytes, its value, and each child begun on four.
/// Every node begins on four bytes, so four here is four in the block.
#[expect(
    clippy::map_err_ignore,
    reason = "a TryFromIntError says only that the length does not fit, which the refusal says"
)]
fn node(
    key: &str,
    kind: u16,
    (value, counted): (&[u8], u16),
    children: &[Vec<u8>],
) -> Result<Vec<u8>> {
    // The header, the key and its NUL, then the value and each child, each
    // padded by at most three: a room set aside, which stops at its ceiling.
    let room = key
        .len()
        .saturating_mul(2)
        .saturating_add(11)
        .saturating_add(value.len());
    let room = children.iter().fold(room, |room, child| {
        room.saturating_add(child.len()).saturating_add(3)
    });
    let mut bytes = Vec::with_capacity(room);
    bytes.resize(6, 0);
    for unit in key.encode_utf16() {
        bytes.u16_le(unit);
    }
    bytes.u16_le(0);
    padded(&mut bytes);
    bytes.bytes(value);
    for child in children {
        padded(&mut bytes);
        bytes.bytes(child);
    }
    let length = u16::try_from(bytes.len()).map_err(|_| refused("a node that long"))?;
    let header = [length, counted, kind].map(u16::to_le_bytes);
    for (slot, byte) in bytes.iter_mut().zip(header.as_flattened()) {
        *slot = *byte;
    }
    Ok(bytes)
}

/// `bytes` padded with zeros to a multiple of four.
fn padded(bytes: &mut Vec<u8>) {
    bytes.resize(bytes.len().next_multiple_of(4), 0);
}

/// One node read: its key, its value, and what holds its children.
struct Read<'a> {
    key: String,
    value: &'a [u8],
    children: &'a [u8],
}

/// The node `bytes` begin with, and its length.
#[expect(
    clippy::map_err_ignore,
    reason = "a FromUtf16Error says only that the key is not UTF-16, which the refusal says"
)]
fn read(bytes: &[u8]) -> Result<(Read<'_>, usize)> {
    let mut cursor = Cursor::new(bytes);
    let length = usize::from(cursor.u16_le()?);
    let counted = usize::from(cursor.u16_le()?);
    let kind = cursor.u16_le()?;
    let node = bytes
        .get(..length)
        .filter(|_| length >= 6)
        .ok_or_else(|| refused("a node longer than its bytes"))?;
    let (units, _) = node.get(6..).unwrap_or_default().as_chunks::<2>();
    let ended = units
        .iter()
        .position(|unit| *unit == [0, 0])
        .ok_or_else(|| refused("a key not ended"))?;
    let key = String::from_utf16le(units.get(..ended).unwrap_or_default().as_flattened())
        .map_err(|_| refused("a key that is not UTF-16"))?;
    // The value after the header and the key with its NUL, on four bytes.
    let beyond = || refused("a value longer than its node");
    let start = ended
        .checked_add(1)
        .and_then(|units| units.checked_mul(2))
        .and_then(|key| key.checked_add(6))
        .and_then(|end| end.checked_next_multiple_of(4))
        .ok_or_else(beyond)?
        .min(length);
    let size = if kind == TEXT {
        counted.checked_mul(2).ok_or_else(beyond)?
    } else {
        counted
    };
    let end = start.checked_add(size).ok_or_else(beyond)?;
    let value = node.get(start..end).ok_or_else(beyond)?;
    let after = end.checked_next_multiple_of(4).ok_or_else(beyond)?;
    let children = node.get(after.min(length)..).unwrap_or_default();
    Ok((
        Read {
            key,
            value,
            children,
        },
        length,
    ))
}

/// Every node in `bytes`, each begun on four bytes.
fn children(bytes: &[u8]) -> Result<Vec<Read<'_>>> {
    let mut nodes = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let (node, length) = read(bytes.get(at..).unwrap_or_default())?;
        nodes.push(node);
        at = at
            .checked_add(length)
            .and_then(|end| end.checked_next_multiple_of(4))
            .ok_or_else(|| refused("a node longer than its bytes"))?;
    }
    Ok(nodes)
}

/// The refusal of bytes that are no version block, saying what was found.
fn refused(what: &str) -> CodecError {
    CodecError::new(format!("not a version resource: {what}"))
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "a test reads the block it wrote itself; a byte missing fails the test"
)]
mod tests {
    use super::*;

    const BLOCK: &str = "a sound version should make a block";
    const BACK: &str = "a written block should read back";

    const NODE: Version<'static> = Version {
        description: "Xmip node",
        product: "Xmip",
        company: "Xmip",
        version: "0.1.1",
        executable: "xmip-service",
    };

    #[test]
    fn a_block_says_what_the_program_is_and_reads_back_whole() {
        let block = NODE.block().expect(BLOCK);
        let said = strings(&block).expect(BACK);
        let find = |key: &str| {
            said.iter()
                .find(|(named, _)| named == key)
                .map(|(_, text)| text.as_str())
        };
        assert_eq!(find("FileDescription"), Some("Xmip node"));
        assert_eq!(find("ProductName"), Some("Xmip"));
        assert_eq!(find("CompanyName"), Some("Xmip"));
        assert_eq!(find("FileVersion"), Some("0.1.1"));
        assert_eq!(find("ProductVersion"), Some("0.1.1"));
        assert_eq!(find("InternalName"), Some("xmip-service"));
        assert_eq!(find("OriginalFilename"), Some("xmip-service.exe"));
        assert_eq!(numbers(&block).expect(BACK), [0, 1, 1, 0]);
    }

    /// Microsoft's layout: the block's length is its own, its value the
    /// fixed part's 52 bytes, and the fixed part begins on four bytes
    /// after the key `VS_VERSION_INFO` (40 bytes from the start: six of
    /// header, 32 of key, two of padding).
    #[test]
    fn the_block_is_laid_out_as_windows_reads_it() {
        let block = NODE.block().expect(BLOCK);
        assert_eq!(
            usize::from(u16::from_le_bytes([block[0], block[1]])),
            block.len()
        );
        assert_eq!(u16::from_le_bytes([block[2], block[3]]), FIXED);
        assert_eq!(u16::from_le_bytes([block[4], block[5]]), BINARY);
        assert_eq!(&block[40..44], &SIGNATURE.to_le_bytes());
        assert_eq!(block.len() % 4, 0);
    }

    #[test]
    fn a_version_with_a_prerelease_keeps_its_text_and_numbers_its_release() {
        let version = Version {
            version: "2.10.300-rc.1+build",
            ..NODE
        };
        let block = version.block().expect(BLOCK);
        assert_eq!(numbers(&block).expect(BACK), [2, 10, 300, 0]);
        assert!(
            strings(&block)
                .expect(BACK)
                .contains(&("FileVersion".into(), "2.10.300-rc.1+build".into()))
        );
    }

    #[test]
    fn what_windows_cannot_read_is_refused_rather_than_cut() {
        for version in ["1.x.0", "70000.0.0", ""] {
            let refused = Version { version, ..NODE }.block();
            assert!(refused.is_err(), "{version:?}");
        }
        let nul = Version {
            description: "Xmip\0node",
            ..NODE
        };
        assert!(nul.block().is_err_and(|why| why.message.contains("NUL")));
    }

    #[test]
    fn the_block_is_filed_as_the_one_version_resource_beside_an_icon() {
        let filed = NODE.resource().expect(BLOCK);
        assert_eq!(
            (filed.kind, filed.name, filed.language),
            (KIND, NAME, LANGUAGE)
        );
        let file = crate::resource::file(&[filed]).expect("one resource should make a file");
        assert_eq!(
            crate::resource::resources(&file).expect(BACK),
            vec![(KIND, NAME)]
        );
    }
}
