//! Text read in one encoding and written in another, a piece at a time.

use std::io::{self, Read, Write};

use super::head::{DECLARATION, declaration};
use super::{Encoding, Only, Written};
use crate::CodecError;
use crate::charset::{Charset, Decoder, Encoder};
use crate::unicode::Form;

/// How many bytes are read at a time.
const PIECE: usize = 16 * 1024;

/// The byte order mark, as a character.
const MARK: char = '\u{FEFF}';

/// Text read in one encoding and written in another, holding a piece of it
/// at a time. It works in the room it has: made once, it translates one text
/// after another.
///
/// The text's byte order mark is not text and is set aside, and one is
/// written where the encoding written has an order of bytes to say; and an
/// XML declaration that names an encoding is written naming the new one, so
/// what reads the translation reads it as it is.
#[derive(Debug)]
pub struct Translator {
    from: Encoding,
    to: Encoding,
    carried: bool,
    declares: bool,
    decoder: Source,
    encoder: Option<Encoder>,
    read: Box<[u8]>,
    /// How much of `read` waits: the part of a character a piece ended on.
    held: usize,
    text: String,
    bytes: Vec<u8>,
    /// How many bytes were read before those waiting: only ever said in a
    /// refusal, so held at the top.
    offset: u64,
    place: Place,
}

/// What reads the text.
#[derive(Debug)]
enum Source {
    Standard(Decoder),
    /// UTF-32, whose code unit is four bytes and stands alone.
    Form(Form),
}

/// Where in the text the translation is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    /// Before its mark and its declaration are settled.
    Head,
    Body,
    End,
}

impl Translator {
    /// Text in `from` written in `to`.
    #[must_use]
    pub fn new(from: Encoding, to: Encoding) -> Self {
        Self {
            from,
            to,
            carried: false,
            declares: false,
            decoder: Source::of(from),
            encoder: encoder(to),
            read: vec![0; PIECE].into(),
            held: 0,
            text: String::new(),
            bytes: Vec::new(),
            offset: 0,
            place: Place::Head,
        }
    }

    /// The same, the byte order mark carried over as the character it is,
    /// and none written that was not there.
    #[must_use]
    pub const fn carrying_mark(mut self) -> Self {
        self.carried = true;
        self
    }

    /// The same, of text that is XML: one with no declaration is given one
    /// where it is written in an encoding XML reads only when named, any but
    /// UTF-8 and UTF-16.
    #[must_use]
    pub const fn declaring(mut self) -> Self {
        self.declares = true;
        self
    }

    /// All of `input` translated into `output`.
    ///
    /// # Errors
    /// `input` could not be read or `output` written, as it said; or the
    /// text is not its encoding or cannot be written in the other, a
    /// [`CodecError`] within [`io::ErrorKind::InvalidData`].
    pub fn translate(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> io::Result<()> {
        self.begin();
        while self.piece(input)? {
            output.write_all(&self.bytes)?;
        }
        output.flush()
    }

    fn begin(&mut self) {
        self.decoder = Source::of(self.from);
        self.encoder = encoder(self.to);
        self.held = 0;
        self.offset = 0;
        self.place = Place::Head;
        self.text.clear();
        self.bytes.clear();
    }

    /// The next piece of the translation, left in `bytes`: false where there
    /// is no more.
    fn piece(&mut self, input: &mut dyn Read) -> io::Result<bool> {
        self.bytes.clear();
        while self.bytes.is_empty() && self.place != Place::End {
            let room = self.read.get_mut(self.held..).ok_or_else(overfilled)?;
            let read = match input.read(room) {
                Err(failed) if failed.kind() == io::ErrorKind::Interrupted => continue,
                read => read?,
            };
            let last = read == 0;
            self.decode(read, last)?;
            if self.place == Place::Head {
                if !last && !settled(&self.text) {
                    continue;
                }
                self.head();
                self.place = Place::Body;
            }
            self.encode(last)?;
            self.text.clear();
            if last {
                self.place = Place::End;
            }
        }
        Ok(!self.bytes.is_empty())
    }

    /// What was held and the `read` bytes after it, as text.
    fn decode(&mut self, read: usize, last: bool) -> io::Result<()> {
        let held = self.held.checked_add(read).ok_or_else(overfilled)?;
        let waiting = self.read.get(..held).ok_or_else(overfilled)?;
        let refused = |at: u64| {
            refusal(format!(
                "the bytes are not {} near byte {at}",
                self.from.name()
            ))
        };
        let taken = match &mut self.decoder {
            Source::Standard(decoder) => {
                if let Err(back) = decoder.decode(waiting, &mut self.text, last) {
                    let read = self.offset.saturating_add(back.read as u64);
                    return Err(refused(read.saturating_sub(back.length.into())));
                }
                held
            }
            Source::Form(form) => {
                let whole = if last {
                    held
                } else {
                    waiting.as_chunks::<4>().0.as_flattened().len()
                };
                let units = waiting.get(..whole).ok_or_else(overfilled)?;
                let text = form
                    .decode(units)
                    .map_err(|_private| refused(self.offset))?;
                self.text.push_str(&text);
                whole
            }
        };
        self.offset = self.offset.saturating_add(taken as u64);
        self.read.copy_within(taken..held, 0);
        self.held = held.saturating_sub(taken);
        Ok(())
    }

    /// The head of the text as the translation writes it.
    fn head(&mut self) {
        if self.carried {
            return self.redeclare(self.text.starts_with(MARK));
        }
        if self.text.starts_with(MARK) {
            self.text.remove(0);
        }
        self.redeclare(false);
        if self.to.is_marked() {
            self.text.insert(0, MARK);
        }
    }

    /// The XML declaration made to name the encoding written, past the mark
    /// where the text is `marked`.
    fn redeclare(&mut self, marked: bool) {
        let begin = if marked { MARK.len_utf8() } else { 0 };
        let name = self.to.declared_name();
        // UTF-8 and UTF-16 are read without a name (XML 1.0, section 4.3.3).
        let unnamed = matches!(name, "UTF-8" | "UTF-16");
        let head = self.text.get(begin..).unwrap_or_default();
        match declaration(head.as_bytes()) {
            Some((_, Some(at))) => {
                // Both ends lie in `head`, which begins `begin` in.
                let from = begin.saturating_add(at.start);
                let to = begin.saturating_add(at.end);
                self.text.replace_range(from..to, name);
            }
            Some((end, None)) if !unnamed => {
                // `encoding` stands before `standalone`.
                let within = head.get(..end).unwrap_or_default();
                let at = within
                    .find("standalone")
                    .unwrap_or_else(|| within.trim_ascii_end().len());
                let named = if at == within.trim_ascii_end().len() {
                    format!(" encoding=\"{name}\"")
                } else {
                    format!("encoding=\"{name}\" ")
                };
                self.text.insert_str(begin.saturating_add(at), &named);
            }
            None if self.declares && !unnamed => {
                let said = format!("<?xml version=\"1.0\" encoding=\"{name}\"?>");
                self.text.insert_str(begin, &said);
            }
            _ => {}
        }
    }

    /// The text held, as the bytes of the encoding written.
    fn encode(&mut self, last: bool) -> io::Result<()> {
        let cannot = |character: char| {
            refusal(format!(
                "{} cannot write U+{:04X}",
                self.to.name(),
                u32::from(character)
            ))
        };
        let (Some(encoder), Written::Standard(_, only)) = (&mut self.encoder, self.to.written)
        else {
            match self.to.written {
                Written::Form(form) => self.bytes = form.encode(&self.text),
                Written::Standard(..) => self.bytes.extend_from_slice(self.text.as_bytes()),
            }
            return Ok(());
        };
        encoder
            .encode(&self.text, &mut self.bytes, last)
            .map_err(cannot)?;
        // One byte a character, so the two are walked side by side.
        let wider = |byte: u8, character: char| match only {
            Only::Every => false,
            Only::Iso => (0x80..0xA0).contains(&byte) && u32::from(character) != byte.into(),
            Only::Ascii => !byte.is_ascii(),
        };
        if only != Only::Every
            && let Some((_, character)) = self
                .bytes
                .iter()
                .zip(self.text.chars())
                .find(|(byte, character)| wider(**byte, *character))
        {
            return Err(cannot(character));
        }
        Ok(())
    }
}

impl Source {
    fn of(from: Encoding) -> Self {
        let standard = match from.written {
            Written::Standard(standard, _) => standard,
            Written::Form(Form::Utf16Le) => Charset::UTF_16LE,
            Written::Form(Form::Utf16Be) => Charset::UTF_16BE,
            Written::Form(form) => return Self::Form(form),
        };
        Self::Standard(standard.decoder())
    }
}

/// What writes `to`: nothing where its bytes are the text's own or a form's.
fn encoder(to: Encoding) -> Option<Encoder> {
    match to.written {
        Written::Standard(standard, _) if to != Encoding::UTF_8 => Some(standard.encoder()),
        _ => None,
    }
}

/// Whether enough of a text is read to know its declaration, or that it
/// opens with none.
fn settled(text: &str) -> bool {
    const OPENS: &str = "<?xml";
    let head = text.trim_prefix(MARK);
    if head.len() < OPENS.len() {
        return !text.is_empty() && !OPENS.starts_with(head);
    }
    !head.starts_with(OPENS) || head.contains("?>") || head.len() >= DECLARATION
}

fn refusal(why: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, CodecError::new(why))
}

fn overfilled() -> io::Error {
    io::Error::other("a reader said it filled more than it was given")
}

/// `text`, in `from`, whole in `to`.
///
/// # Errors
/// As [`Translator::translate`] refuses.
pub fn translated(text: &[u8], from: Encoding, to: Encoding) -> crate::Result<Vec<u8>> {
    let mut written = Vec::with_capacity(text.len());
    Translator::new(from, to)
        .translate(&mut &text[..], &mut written)
        .map_err(|refused| CodecError::new(refused.to_string()))?;
    Ok(written)
}

/// The translation of what `R` gives, read a piece at a time as it is asked
/// for.
#[derive(Debug)]
pub struct Translated<R> {
    input: R,
    translator: Translator,
    /// How much of the translator's piece was given out.
    given: usize,
}

impl<R: Read> Translated<R> {
    /// `input` as `translator` writes it.
    pub fn new(input: R, mut translator: Translator) -> Self {
        translator.begin();
        Self {
            input,
            translator,
            given: 0,
        }
    }
}

impl<R: Read> Read for Translated<R> {
    fn read(&mut self, room: &mut [u8]) -> io::Result<usize> {
        if room.is_empty() {
            return Ok(0);
        }
        if self.given >= self.translator.bytes.len() {
            self.given = 0;
            if !self.translator.piece(&mut self.input)? {
                return Ok(0);
            }
        }
        let mut left = self
            .translator
            .bytes
            .get(self.given..)
            .ok_or_else(overfilled)?;
        let read = left.read(room)?;
        self.given = self.given.saturating_add(read);
        Ok(read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(label: &str) -> Encoding {
        Encoding::named(label).expect("the label should name an encoding")
    }

    fn to_utf8(text: &[u8], from: &str) -> String {
        let written = translated(text, named(from), Encoding::UTF_8);
        String::from_utf8(written.expect("the text should be its encoding"))
            .expect("the translation should be UTF-8")
    }

    fn from_utf8(text: &str, to: &str) -> crate::Result<Vec<u8>> {
        translated(text.as_bytes(), Encoding::UTF_8, named(to))
    }

    #[test]
    fn text_goes_into_every_encoding_and_back() {
        for label in [
            "utf-8",
            "utf-16le",
            "utf-16be",
            "utf-32le",
            "utf-32be",
            "windows-1252",
            "iso-8859-1",
        ] {
            let written = from_utf8("caf\u{e9}", label).expect("the text should be written");
            assert_eq!(to_utf8(&written, label), "caf\u{e9}", "{label}");
        }
        let japanese = from_utf8("\u{65e5}\u{672c}", "shift_jis").expect("shift_jis should write");
        assert_eq!(to_utf8(&japanese, "shift_jis"), "\u{65e5}\u{672c}");
    }

    #[test]
    fn a_declaration_names_what_is_written_and_a_mark_is_written_where_order_matters() {
        let latin = b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a>caf\xe9</a>";
        let utf8 = to_utf8(latin, "iso-8859-1");
        assert_eq!(
            utf8,
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><a>caf\u{e9}</a>"
        );
        assert_eq!(
            from_utf8(&utf8, "iso-8859-1").expect("latin should be written"),
            latin
        );
        let wide = from_utf8(&utf8, "utf-16be").expect("UTF-16 should be written");
        assert!(wide.starts_with(&[0xFE, 0xFF, 0, 0x3C]));
        assert_eq!(to_utf8(&wide, "utf-16be"), utf8, "the mark is set aside");
        for (text, written) in [
            (
                "<?xml version='1.0'?><a/>",
                "<?xml version='1.0' encoding=\"ISO-8859-1\"?><a/>",
            ),
            (
                "<?xml version='1.0' standalone='yes'?><a/>",
                "<?xml version='1.0' encoding=\"ISO-8859-1\" standalone='yes'?><a/>",
            ),
            ("<a/>", "<a/>"),
        ] {
            let latin = from_utf8(text, "iso-8859-1").expect("latin should be written");
            assert_eq!(latin, written.as_bytes());
        }
        let mut declared = Vec::new();
        Translator::new(Encoding::UTF_8, named("iso-8859-1"))
            .declaring()
            .translate(&mut &b"<a/>"[..], &mut declared)
            .expect("latin should be written");
        assert_eq!(
            declared,
            b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a/>"
        );
    }

    #[test]
    fn a_mark_carried_is_neither_set_aside_nor_added() {
        let carried = |text: &str| {
            let mut written = Vec::new();
            Translator::new(Encoding::UTF_8, Encoding::UTF_16LE)
                .carrying_mark()
                .translate(&mut text.as_bytes(), &mut written)
                .expect("UTF-16 should be written");
            written
        };
        assert_eq!(carried("a"), [b'a', 0]);
        assert_eq!(carried("\u{feff}a"), [0xFF, 0xFE, b'a', 0]);
    }

    #[test]
    fn what_is_not_the_encoding_or_cannot_be_written_is_refused_never_replaced() {
        let refused = translated(b"ok\xFF", Encoding::UTF_8, Encoding::UTF_16LE)
            .expect_err("a byte not UTF-8 should be refused");
        assert_eq!(refused.message, "the bytes are not UTF-8 near byte 2");
        for (text, from) in [
            (&b"a"[..], "utf-16le"),
            (b"a\0\0", "utf-32le"),
            (b"\xC3", "utf-8"),
        ] {
            assert!(
                translated(text, named(from), Encoding::UTF_8).is_err(),
                "{from}"
            );
        }
        for (text, to) in [
            ("\u{65e5}", "iso-8859-1"),
            ("\u{20ac}", "iso-8859-1"),
            ("\u{e9}", "us-ascii"),
        ] {
            let refused = from_utf8(text, to).expect_err("the character should be refused");
            assert!(refused.message.contains("cannot write U+"), "{refused}");
        }
        assert_eq!(from_utf8("\u{20ac}", "windows-1252"), Ok(vec![0x80]));
        assert_eq!(from_utf8("\u{81}", "iso-8859-1"), Ok(vec![0x81]));
    }

    /// Gives one byte at a time, so every character and the declaration are
    /// cut between two reads.
    struct Dripping<'a>(&'a [u8]);

    impl Read for Dripping<'_> {
        fn read(&mut self, room: &mut [u8]) -> io::Result<usize> {
            let one = room.len().min(1);
            self.0.read(room.get_mut(..one).unwrap_or_default())
        }
    }

    #[test]
    fn a_text_cut_anywhere_is_read_whole() {
        let text = "\u{feff}<?xml version=\"1.0\" encoding=\"UTF-16\"?><a>\u{20ac}\u{1f600}</a>";
        for form in ["utf-8", "utf-16le", "utf-16be", "utf-32be"] {
            let written = from_utf8(text, form).expect("the form should be written");
            let translator = Translator::new(named(form), Encoding::UTF_8);
            let mut read = String::new();
            Translated::new(Dripping(&written), translator)
                .read_to_string(&mut read)
                .expect("the form should be read");
            assert_eq!(
                read, "<?xml version=\"1.0\" encoding=\"UTF-8\"?><a>\u{20ac}\u{1f600}</a>",
                "{form}"
            );
        }
        let long = "\u{e9}".repeat(PIECE);
        let latin = from_utf8(&long, "iso-8859-1").expect("latin should be written");
        assert_eq!(latin.len(), PIECE);
        assert_eq!(to_utf8(&latin, "iso-8859-1"), long);
        assert_eq!(to_utf8(b"", "iso-8859-1"), "");
    }
}
