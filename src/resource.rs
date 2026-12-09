//! A Windows resource file, `.res`: what a linker takes beside an
//! executable's objects, written and read here ([`file`], [`resources`]),
//! and an icon read from its `.ico` and filed as its images and the group
//! that names them ([`Icon`]). Laid out as Microsoft documents a resource
//! file's header, an icon file and `GRPICONDIR`, so no resource compiler
//! runs.
//!
//! One writer: until 2026-12-06 `Write-XmipBrand` wrote the mark's icon as a
//! resource file in PowerShell, which each crate linked as it was. It makes
//! the icons now, one for each purpose, and every executable's one resource
//! file — its icon and its version ([`crate::version`]) — is written here
//! (ADR-0053, amendment 2026-12-06).

use crate::cursor::Cursor;
use crate::writer::ByteWriter;
use crate::{CodecError, Result};

/// The type an icon's image is filed under, `RT_ICON`.
pub const ICON: u16 = 3;

/// The type the group naming an icon's images is filed under,
/// `RT_GROUP_ICON`; the shell shows an executable's first group.
pub const ICON_GROUP: u16 = 14;

/// The group's name: the one icon an executable has.
pub const GROUP_NAME: u16 = 1;

/// The language an icon is filed in: none, as the resource compiler files
/// one.
pub const NEUTRAL: u16 = 0;

/// What a resource file's header takes when the type and the name are
/// numbers.
const HEADER: u32 = 32;

/// One resource: its type and its name, each a number, its language and
/// its bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Resource {
    /// Its type: [`ICON`], [`ICON_GROUP`] or [`crate::version::KIND`].
    pub kind: u16,
    /// Its name, a number.
    pub name: u16,
    /// Its language.
    pub language: u16,
    /// Its bytes.
    pub data: Vec<u8>,
}

/// A resource file holding `resources` in order, after the empty entry
/// every one begins with.
///
/// # Errors
/// A resource over four gigabytes, or two of one type and name, which a
/// linker refuses.
pub fn file(resources: &[Resource]) -> Result<Vec<u8>> {
    // The empty entry's header, then each entry's of 32 bytes ([`HEADER`])
    // and its data padded.
    let room = resources
        .iter()
        .try_fold(32_usize, |room, one| {
            let padded = one.data.len().checked_next_multiple_of(4)?;
            room.checked_add(padded)?.checked_add(32)
        })
        .ok_or_else(|| refused("a resource that large"))?;
    let mut written = Vec::with_capacity(room);
    entry(&mut written, (0, 0, 0), &[])?;
    for (at, resource) in resources.iter().enumerate() {
        let same = |other: &Resource| (other.kind, other.name) == (resource.kind, resource.name);
        if resources.iter().take(at).any(same) {
            return Err(CodecError::new(format!(
                "a resource file holds one resource of type {} named {}, not two",
                resource.kind, resource.name
            )));
        }
        entry(
            &mut written,
            (resource.kind, resource.name, resource.language),
            &resource.data,
        )?;
    }
    Ok(written)
}

/// The type and the name of every resource a resource file holds, in
/// order, the empty entry it begins with left out.
///
/// # Errors
/// Bytes that are no resource file: one not begun by the empty entry, a
/// header cut short or longer than what is left, or a type or a name given
/// as text, which no resource Xmip files has.
#[expect(
    clippy::map_err_ignore,
    reason = "a TryFromIntError says only that the value does not fit, which the refusal says"
)]
pub fn resources(file: &[u8]) -> Result<Vec<(u16, u16)>> {
    let mut found = Vec::new();
    let mut at = 0;
    while at < file.len() {
        let mut cursor = Cursor::new(file.get(at..).unwrap_or_default());
        let size = usize::try_from(cursor.u32_le()?).map_err(|_| refused("a size"))?;
        let header = usize::try_from(cursor.u32_le()?).map_err(|_| refused("a header"))?;
        let (type_mark, kind) = (cursor.u16_le()?, cursor.u16_le()?);
        let (name_mark, name) = (cursor.u16_le()?, cursor.u16_le()?);
        if type_mark != 0xFFFF || name_mark != 0xFFFF || header < 16 {
            return Err(refused("a type or a name given as text"));
        }
        if at == 0 && (size != 0 || kind != 0) {
            return Err(refused("a first entry that is not the empty one"));
        }
        let end = at
            .checked_add(header)
            .and_then(|end| end.checked_add(size))
            .filter(|&end| end <= file.len())
            .ok_or_else(|| refused("an entry longer than what is left"))?;
        if at > 0 {
            found.push((kind, name));
        }
        at = end
            .checked_next_multiple_of(4)
            .ok_or_else(|| refused("an entry longer than what is left"))?;
    }
    Ok(found)
}

/// An icon: each of its images, the twelve bytes an icon file's directory
/// says of it and its bytes, a PNG or a bitmap as the file holds it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Icon {
    images: Vec<([u8; 12], Vec<u8>)>,
}

impl Icon {
    /// The icon an `.ico` file holds.
    ///
    /// # Errors
    /// Bytes that are no icon file: a header that is not one, no image, or
    /// an image past the end.
    pub fn read(ico: &[u8]) -> Result<Self> {
        let mut cursor = Cursor::new(ico);
        let (reserved, kind, count) = (cursor.u16_le()?, cursor.u16_le()?, cursor.u16_le()?);
        if reserved != 0 || kind != 1 || count == 0 {
            return Err(CodecError::new("not an icon file: its header says no icon"));
        }
        let mut images = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            // Size, colors, planes and bits, then the image's length: what
            // a group says of an image too. Its offset is the file's alone.
            let mut said = [0_u8; 12];
            said[..8].copy_from_slice(cursor.take(8)?);
            let length = cursor.u32_le()?;
            said[8..].copy_from_slice(&length.to_le_bytes());
            let offset = cursor.u32_le()?;
            let image = usize::try_from(offset)
                .ok()
                .zip(usize::try_from(length).ok())
                .and_then(|(start, length)| ico.get(start..start.checked_add(length)?))
                .ok_or_else(|| CodecError::new("not an icon file: an image past its end"))?;
            images.push((said, image.to_vec()));
        }
        Ok(Self { images })
    }

    /// The icon filed as an executable holds it: each image an [`ICON`]
    /// numbered from 1, then the [`ICON_GROUP`] [`GROUP_NAME`] naming them
    /// in order, every one language neutral.
    ///
    /// # Errors
    /// More images than a group can number.
    #[expect(
        clippy::map_err_ignore,
        reason = "a TryFromIntError says only that the count does not fit, which the refusal says"
    )]
    pub fn resources(&self) -> Result<Vec<Resource>> {
        let count = u16::try_from(self.images.len())
            .map_err(|_| CodecError::new("an icon of more images than a group numbers"))?;
        // Its header, then fourteen bytes naming each image: at most a
        // u16's count of them, so the room fits.
        let mut group = Vec::with_capacity(usize::from(count).saturating_mul(14).saturating_add(6));
        group.u16_le(0).u16_le(1).u16_le(count);
        let mut filed = Vec::with_capacity(usize::from(count).saturating_add(1));
        for (name, (said, image)) in (1..=count).zip(&self.images) {
            group.bytes(said).u16_le(name);
            filed.push(Resource {
                kind: ICON,
                name,
                language: NEUTRAL,
                data: image.clone(),
            });
        }
        filed.push(Resource {
            kind: ICON_GROUP,
            name: GROUP_NAME,
            language: NEUTRAL,
            data: group,
        });
        Ok(filed)
    }
}

/// The memory flags a resource of `kind` is filed with, as the resource
/// compiler files each: an icon's image moveable and discardable, its group
/// and a version moveable and pure.
const fn memory(kind: u16) -> u16 {
    match kind {
        ICON => 0x1010,
        ICON_GROUP => 0x1030,
        _ => 0x0030,
    }
}

/// One entry of a resource file: `data` under its type, name and language,
/// padded to four bytes.
#[expect(
    clippy::map_err_ignore,
    reason = "a TryFromIntError says only that the size does not fit, which the refusal says"
)]
fn entry(
    written: &mut Vec<u8>,
    (kind, name, language): (u16, u16, u16),
    data: &[u8],
) -> Result<()> {
    let size = u32::try_from(data.len()).map_err(|_| refused("a resource that large"))?;
    let flags = if kind == 0 { 0 } else { memory(kind) };
    written.u32_le(size).u32_le(HEADER);
    written
        .u16_le(0xFFFF)
        .u16_le(kind)
        .u16_le(0xFFFF)
        .u16_le(name);
    written
        .u32_le(0)
        .u16_le(flags)
        .u16_le(language)
        .u32_le(0)
        .u32_le(0);
    written.bytes(data);
    let padded = written
        .len()
        .checked_next_multiple_of(4)
        .ok_or_else(|| refused("a resource that large"))?;
    written.resize(padded, 0);
    Ok(())
}

/// The refusal of bytes that are no resource file, saying what was found.
fn refused(what: &str) -> CodecError {
    CodecError::new(format!("not a resource file: {what}"))
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "a test reads and counts the bytes it filed itself; a miss fails the test"
)]
mod tests {
    use super::*;

    /// An icon file of two images, as `Write-XmipBrand` packs one: its
    /// header, a directory entry each, then each image whole.
    fn ico() -> Vec<u8> {
        let images: [&[u8]; 2] = [&[1, 2, 3], &[4, 5, 6, 7, 8]];
        let mut bytes = Vec::new();
        bytes.u16_le(0).u16_le(1).u16_le(2);
        let mut offset = 6 + 16 * 2;
        for (side, image) in [16_u8, 32].into_iter().zip(images) {
            let length = u32::try_from(image.len()).expect("a test image should fit a u32");
            bytes
                .byte(side)
                .byte(side)
                .byte(0)
                .byte(0)
                .u16_le(1)
                .u16_le(32)
                .u32_le(length);
            bytes.u32_le(offset);
            offset += length;
        }
        for image in images {
            bytes.bytes(image);
        }
        bytes
    }

    #[test]
    fn an_icon_is_filed_as_its_images_and_the_group_naming_them() {
        let filed = Icon::read(&ico())
            .expect("an icon file should read")
            .resources()
            .expect("two images should be filed");
        let named: Vec<(u16, u16)> = filed.iter().map(|one| (one.kind, one.name)).collect();
        assert_eq!(named, vec![(ICON, 1), (ICON, 2), (ICON_GROUP, GROUP_NAME)]);
        assert_eq!(filed[1].data, vec![4, 5, 6, 7, 8]);
        let group = &filed[2].data;
        assert_eq!(&group[..6], &[0, 0, 1, 0, 2, 0]);
        // Each entry: the icon file's twelve bytes, then the image's name.
        assert_eq!(group[6], 16);
        assert_eq!(&group[18..20], &[1, 0]);
        assert_eq!(group[20], 32);
        assert_eq!(&group[32..34], &[2, 0]);
        assert_eq!(group.len(), 6 + 14 * 2);
    }

    #[test]
    fn a_resource_file_begins_empty_and_holds_each_resource_once() {
        let mut filed = Icon::read(&ico())
            .expect("an icon file should read")
            .resources()
            .expect("two images should be filed");
        let file = file(&filed).expect("resources each once should make a file");
        assert_eq!(&file[..8], &[0, 0, 0, 0, 32, 0, 0, 0]);
        assert_eq!(file.len() % 4, 0);
        assert_eq!(file.capacity(), file.len(), "written in the room it takes");
        assert_eq!(
            resources(&file).expect("a written file should read back"),
            vec![(ICON, 1), (ICON, 2), (ICON_GROUP, GROUP_NAME)]
        );
        filed.push(filed[0].clone());
        assert!(super::file(&filed).is_err());
    }

    #[test]
    fn what_is_no_icon_or_no_resource_file_is_refused() {
        assert!(Icon::read(&[0, 0, 2, 0, 1, 0]).is_err());
        let mut cut = ico();
        cut.truncate(40);
        assert!(Icon::read(&cut).is_err());
        assert!(resources(&[1, 0, 0, 0, 32, 0, 0, 0]).is_err());
    }
}
