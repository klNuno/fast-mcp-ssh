//! What a command printed, made fit to read.
//!
//! [`Cleaner`] turns the raw bytes into plain text while they arrive: no
//! colours, one line per progress bar, UTF-8 whatever a Windows program spoke.
//! [`Kept`] holds the start and the end of that text and forgets the middle.

use std::borrow::Cow;
use std::collections::VecDeque;

use crate::remote::Os;

/// A line longer than this is not a progress bar: it goes out as it comes.
const MAX_LINE: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Stdout,
    Stderr,
}

/// Where the text stands in an escape sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Escape {
    #[default]
    None,
    /// After ESC.
    Start,
    /// `ESC [`, up to a letter: colours, cursor moves.
    Csi,
    /// `ESC ]` and the like, up to BEL or `ESC \`: titles, links.
    Text,
    TextEnd,
    /// `ESC (` and the like: one more character.
    One,
}

pub struct Cleaner {
    os: Os,
    stdout: Decoder,
    stderr: Decoder,
    /// The line being written. It leaves only once it is complete, so that a
    /// progress bar counts for one line and not for a hundred.
    line: String,
    /// A `\r` was read: what comes next replaces the line.
    rewind: bool,
    escape: Escape,
    chars: u64,
    junk: u64,
}

impl Cleaner {
    pub fn new(os: Os) -> Self {
        Self {
            os,
            stdout: Decoder::default(),
            stderr: Decoder::default(),
            line: String::new(),
            rewind: false,
            escape: Escape::None,
            chars: 0,
            junk: 0,
        }
    }

    /// Adds the lines that `bytes` completes to `out`.
    pub fn push(&mut self, source: Source, bytes: &[u8], out: &mut String) {
        let decoder = match source {
            Source::Stdout => &mut self.stdout,
            Source::Stderr => &mut self.stderr,
        };
        let text = decoder.decode(bytes, self.os, &mut self.junk);
        self.chars += text.len() as u64;
        self.write(&text, out);
    }

    fn write(&mut self, text: &str, out: &mut String) {
        let plain = self.escape == Escape::None
            && !self.rewind
            && text
                .bytes()
                .all(|b| b >= b' ' && b != 0x7f || b == b'\n' || b == b'\t');
        if plain {
            match text.rfind('\n') {
                Some(end) => {
                    out.push_str(&self.line);
                    out.push_str(&text[..=end]);
                    self.line.clear();
                    self.line.push_str(&text[end + 1..]);
                }
                None => self.line.push_str(text),
            }
        } else {
            for c in text.chars() {
                self.write_char(c, out);
            }
        }
        if self.line.len() > MAX_LINE {
            out.push_str(&self.line);
            self.line.clear();
        }
    }

    fn write_char(&mut self, c: char, out: &mut String) {
        if c == '\n' {
            // No sequence has two lines: this one was never closed.
            self.escape = Escape::None;
        }
        self.escape = match (self.escape, c) {
            (Escape::None, _) => {
                self.write_plain(c, out);
                return;
            }
            (Escape::Start | Escape::TextEnd, '[') => Escape::Csi,
            (Escape::Start | Escape::TextEnd, ']' | 'P' | 'X' | '^' | '_') => Escape::Text,
            (Escape::Start, '(' | ')' | '*' | '+' | '#' | '%' | ' ') => Escape::One,
            (Escape::Csi, '@'..='~') => {
                // Erase line, from where the `\r` left the cursor.
                if c == 'K' && self.rewind {
                    self.line.clear();
                }
                Escape::None
            }
            (Escape::Csi, _) => Escape::Csi,
            (Escape::Text, '\x07') => Escape::None,
            (Escape::Text, '\x1b') => Escape::TextEnd,
            (Escape::Text, _) => Escape::Text,
            (Escape::Start | Escape::TextEnd | Escape::One, _) => Escape::None,
        };
    }

    fn write_plain(&mut self, c: char, out: &mut String) {
        match c {
            '\x1b' => self.escape = Escape::Start,
            '\n' => {
                self.rewind = false;
                out.push_str(&self.line);
                out.push('\n');
                self.line.clear();
            }
            '\r' => self.rewind = true,
            '\x08' => drop(self.line.pop()),
            // `find -print0` and the like: a NUL ends a name.
            '\0' if self.os == Os::Posix && !self.line.is_empty() => {
                self.junk += 1;
                self.write_plain('\n', out);
            }
            c if c.is_control() && c != '\t' => self.junk += 1,
            c => {
                if self.rewind {
                    self.rewind = false;
                    self.line.clear();
                }
                self.line.push(c);
            }
        }
    }

    /// The line not finished yet: a prompt, or a progress bar.
    pub fn pending(&self) -> &str {
        &self.line
    }

    pub fn finish(&mut self, out: &mut String) {
        out.push_str(&self.line);
        self.line.clear();
    }

    /// Whether this was a file rather than text.
    pub fn is_binary(&self) -> bool {
        self.junk > 32 && self.junk * 8 > self.chars
    }
}

/// Bytes of one stream to text. stdout and stderr each have their own, since
/// a character of one can be cut in two by a piece of the other.
#[derive(Default)]
struct Decoder {
    /// The start of a character whose end has not arrived.
    rest: Vec<u8>,
    /// Set by the first bytes, on Windows only: `wsl.exe` and a few others
    /// write UTF-16.
    utf16: Option<bool>,
}

impl Decoder {
    fn decode<'a>(&mut self, bytes: &'a [u8], os: Os, junk: &mut u64) -> Cow<'a, str> {
        if self.rest.is_empty()
            && self.utf16 != Some(true)
            && (os == Os::Posix || self.utf16.is_some())
            && let Ok(text) = std::str::from_utf8(bytes)
        {
            return Cow::Borrowed(text);
        }
        let mut all = std::mem::take(&mut self.rest);
        all.extend_from_slice(bytes);
        let utf16 = os == Os::Windows && *self.utf16.get_or_insert_with(|| looks_utf16(&all));
        Cow::Owned(if utf16 {
            self.utf16(all)
        } else {
            self.utf8(&all, os, junk)
        })
    }

    fn utf16(&mut self, mut all: Vec<u8>) -> String {
        if all.len() % 2 == 1 {
            self.rest.extend(all.pop());
        }
        let units = all.as_chunks().0.iter().map(|p| u16::from_le_bytes(*p));
        char::decode_utf16(units)
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .filter(|c| *c != '\u{feff}')
            .collect()
    }

    fn utf8(&mut self, mut bytes: &[u8], os: Os, junk: &mut u64) -> String {
        let mut text = String::with_capacity(bytes.len());
        loop {
            let (valid, bad) = match std::str::from_utf8(bytes) {
                Ok(all) => {
                    text.push_str(all);
                    return text;
                }
                Err(e) => (e.valid_up_to(), e.error_len()),
            };
            text.push_str(std::str::from_utf8(&bytes[..valid]).unwrap_or_default());
            bytes = &bytes[valid..];
            let Some(bad) = bad else {
                self.rest = bytes.to_vec();
                return text;
            };
            if os == Os::Windows {
                text.push(oem(bytes[0]));
                bytes = &bytes[1..];
            } else {
                *junk += 1;
                text.push(char::REPLACEMENT_CHARACTER);
                bytes = &bytes[bad..];
            }
        }
    }
}

fn looks_utf16(bytes: &[u8]) -> bool {
    if bytes.starts_with(&[0xff, 0xfe]) {
        return true;
    }
    let pairs = bytes.as_chunks::<2>().0;
    let ascii = pairs.iter().filter(|p| p[1] == 0 && p[0] != 0).count();
    ascii * 10 > pairs.len() * 7
}

/// Code page 850, what the console programs of a western Windows write.
fn oem(byte: u8) -> char {
    const CP850: &str = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜø£Ø×ƒáíóúñÑªº¿®¬½¼¡«»\
        ░▒▓│┤ÁÂÀ©╣║╗╝¢¥┐└┴┬├─┼ãÃ╚╔╩╦╠═╬¤ðÐÊËÈıÍÎÏ┘┌█▄¦Ì▀ÓßÔÒõÕµþÞÚÛÙýÝ¯´\u{ad}±‗¾¶§÷¸°¨·¹³²■\u{a0}";
    CP850
        .chars()
        .nth(usize::from(byte.wrapping_sub(0x80)))
        .unwrap_or(char::REPLACEMENT_CHARACTER)
}

/// A piece of a [`Kept`] text.
#[derive(Debug, PartialEq, Eq)]
pub struct Piece {
    /// How many bytes are gone between the asked position and this piece.
    pub skipped: u64,
    pub bytes: Vec<u8>,
}

/// The start and the end of a text that may be far too long to keep.
#[derive(Debug)]
pub struct Kept {
    head: Vec<u8>,
    tail: VecDeque<u8>,
    head_max: usize,
    tail_max: usize,
    /// Length of the whole text so far.
    total: u64,
}

impl Kept {
    /// Keeps a text whole up to `limit` bytes, and past that a quarter of it
    /// for the start: errors and results are mostly at the end.
    pub fn new(limit: usize) -> Self {
        let head_max = limit / 4;
        Self {
            head: Vec::new(),
            tail: VecDeque::new(),
            head_max,
            tail_max: limit - head_max,
            total: 0,
        }
    }

    /// Keeps the first `limit` bytes and counts the others.
    pub fn first(limit: usize) -> Self {
        Self {
            head_max: limit,
            tail_max: 0,
            ..Self::new(0)
        }
    }

    pub fn total(&self) -> u64 {
        self.total
    }

    pub fn is_cut(&self) -> bool {
        self.missing() > 0
    }

    /// Bytes held in memory.
    pub fn held(&self) -> usize {
        self.head.len() + self.tail.len()
    }

    pub fn push(&mut self, bytes: &[u8]) {
        self.total += bytes.len() as u64;
        let room = self
            .head_max
            .saturating_sub(self.head.len())
            .min(bytes.len());
        self.head.extend_from_slice(&bytes[..room]);
        let bytes = &bytes[room..];
        let bytes = &bytes[bytes.len().saturating_sub(self.tail_max)..];
        let excess = (self.tail.len() + bytes.len()).saturating_sub(self.tail_max);
        self.tail.drain(..excess);
        self.tail.extend(bytes);
    }

    /// Accounts for bytes that were lost before they got here.
    pub fn skip(&mut self, bytes: u64) {
        self.head_max = self.head.len();
        self.tail.clear();
        self.total += bytes;
    }

    fn tail_start(&self) -> u64 {
        self.total - self.tail.len() as u64
    }

    fn missing(&self) -> u64 {
        self.tail_start() - self.head.len() as u64
    }

    /// What follows position `from`, at most `max` bytes of it.
    pub fn read(&self, from: u64, max: usize) -> Piece {
        let head = self.head.len() as u64;
        if from < head {
            let start = from as usize;
            let end = (start + max).min(self.head.len());
            return Piece {
                skipped: 0,
                bytes: self.head[start..end].to_vec(),
            };
        }
        let start = from.clamp(self.tail_start(), self.total);
        let offset = (start - self.tail_start()) as usize;
        let end = offset.saturating_add(max).min(self.tail.len());
        let bytes = self.tail.range(offset..end).copied().collect();
        Piece {
            skipped: start.saturating_sub(from),
            bytes,
        }
    }

    /// The text, with `cut(position, length)` in place of what is missing.
    pub fn text(&self, cut: impl FnOnce(u64, u64) -> String) -> String {
        let mut tail: Vec<u8> = self.tail.iter().copied().collect();
        if self.missing() == 0 {
            let mut whole = self.head.clone();
            whole.append(&mut tail);
            return String::from_utf8_lossy(&whole).into_owned();
        }
        // Whole lines on both sides of the cut, unless they are very long.
        let head = match self.head.iter().rposition(|b| *b == b'\n') {
            Some(at) if at >= self.head.len() / 2 => &self.head[..=at],
            _ => whole_chars_end(&self.head),
        };
        let from = match tail.iter().position(|b| *b == b'\n') {
            Some(at) if at < tail.len() / 2 => at + 1,
            _ => tail.iter().take_while(|b| **b & 0xc0 == 0x80).count(),
        };
        let position = head.len() as u64;
        let length = self.tail_start() + from as u64 - position;
        let mut text = String::from_utf8_lossy(head).into_owned();
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&cut(position, length));
        text.push('\n');
        text.push_str(&String::from_utf8_lossy(&tail[from..]));
        text
    }
}

/// Drops the start of a character whose end is missing.
fn whole_chars_end(bytes: &[u8]) -> &[u8] {
    match std::str::from_utf8(bytes) {
        Err(e) if e.error_len().is_none() => &bytes[..e.valid_up_to()],
        _ => bytes,
    }
}

/// `4.2 MB`, `812 B`.
pub fn size(bytes: u64) -> String {
    let mut value = bytes as f64;
    let mut unit = "B";
    for next in ["KB", "MB", "GB", "TB"] {
        if value < 1000.0 {
            break;
        }
        value /= 1000.0;
        unit = next;
    }
    if unit == "B" || value >= 100.0 {
        format!("{value:.0} {unit}")
    } else {
        format!("{value:.1} {unit}")
    }
}

/// `42 s`, `3 min 5 s`, `2 h 10 min`.
pub fn duration(d: std::time::Duration) -> String {
    let s = d.as_secs();
    match s {
        0..60 => format!("{s} s"),
        60..3600 => format!("{} min {} s", s / 60, s % 60),
        _ => format!("{} h {} min", s / 3600, s % 3600 / 60),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean_on(os: Os, pieces: &[&[u8]]) -> String {
        let mut cleaner = Cleaner::new(os);
        let mut out = String::new();
        for p in pieces {
            cleaner.push(Source::Stdout, p, &mut out);
        }
        cleaner.finish(&mut out);
        out
    }

    fn clean(text: &str) -> String {
        let whole = clean_on(Os::Posix, &[text.as_bytes()]);
        // The network cuts anywhere, and that must not show.
        let bytes: Vec<&[u8]> = text.as_bytes().chunks(1).collect();
        assert_eq!(clean_on(Os::Posix, &bytes), whole);
        whole
    }

    #[test]
    fn plain_text_is_untouched() {
        for text in ["", "a", "a\nb\n", "été\tœuf \u{1f600}\n\n  x"] {
            assert_eq!(clean(text), text);
        }
    }

    #[test]
    fn colours_titles_and_links_disappear() {
        assert_eq!(clean("\x1b[1;32mok\x1b[0m\n"), "ok\n");
        assert_eq!(clean("\x1b]0;title\x07ok"), "ok");
        assert_eq!(clean("\x1b]8;;http://x\x1b\\link\x1b]8;;\x1b\\"), "link");
        assert_eq!(clean("\x1b(Bok\x1b="), "ok");
        // Those that are never closed take their line, and no more.
        assert_eq!(clean("a\x1b]0;title\nb\x1b[3\nc"), "a\nb\nc");
        assert_eq!(clean("\x1b]0;title\x1b[1mok\x1b[0m"), "ok");
    }

    #[test]
    fn a_nul_ends_a_name_and_binary_stays_binary() {
        assert_eq!(clean("./a\0./b c\0"), "./a\n./b c\n");
        let is_binary = |bytes: &[u8]| {
            let mut cleaner = Cleaner::new(Os::Posix);
            cleaner.push(Source::Stdout, bytes, &mut String::new());
            cleaner.is_binary()
        };
        assert!(!is_binary("./some/file\0".repeat(100).as_bytes()));
        let wide: Vec<u8> = "a file in UTF-16, of some length "
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert!(is_binary(&wide.repeat(3)));
    }

    #[test]
    fn a_progress_bar_is_its_last_state() {
        assert_eq!(clean("get\r 10%\r 50%\r100%\ndone\n"), "100%\ndone\n");
        assert_eq!(clean("50%\x1b[K\r100%\x1b[K\r\n"), "100%\n");
        assert_eq!(clean("work\r\x1b[Kdone\n"), "done\n");
        assert_eq!(clean("a\r\nb\r\n"), "a\nb\n");
        assert_eq!(clean("|\x08/\x08-\x08ok"), "ok");
    }

    #[test]
    fn the_unfinished_line_can_be_seen() {
        let mut cleaner = Cleaner::new(Os::Posix);
        let mut out = String::new();
        cleaner.push(Source::Stdout, b"one\nPassword: ", &mut out);
        assert_eq!((out.as_str(), cleaner.pending()), ("one\n", "Password: "));
    }

    #[test]
    fn windows_encodings_become_utf8() {
        assert_eq!(clean_on(Os::Windows, &[b"r\x82sum\x82\r\n"]), "résumé\n");
        assert_eq!(clean_on(Os::Windows, &["déjà".as_bytes()]), "déjà");
        let utf16: Vec<u8> = "Ubuntu été\r\n"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(clean_on(Os::Windows, &[&utf16]), "Ubuntu été\n");
        assert_eq!(
            clean_on(Os::Windows, &[&utf16[..7], &utf16[7..]]),
            "Ubuntu été\n"
        );
        assert_eq!(oem(0x80), 'Ç');
        assert_eq!(oem(0xff), '\u{a0}');
        assert_eq!(oem(0xe1), 'ß');
    }

    #[test]
    fn a_character_cut_by_the_other_stream_survives() {
        let mut cleaner = Cleaner::new(Os::Posix);
        let mut out = String::new();
        cleaner.push(Source::Stdout, &"é".as_bytes()[..1], &mut out);
        cleaner.push(Source::Stderr, b"!", &mut out);
        cleaner.push(Source::Stdout, &"é".as_bytes()[1..], &mut out);
        cleaner.finish(&mut out);
        assert_eq!(out, "!é");
    }

    #[test]
    fn a_file_is_recognised() {
        let mut cleaner = Cleaner::new(Os::Posix);
        let mut out = String::new();
        let noise: Vec<u8> = (0..4096u32).map(|i| ((i * 7919) >> 3) as u8).collect();
        cleaner.push(Source::Stdout, &noise, &mut out);
        assert!(cleaner.is_binary());
        let mut cleaner = Cleaner::new(Os::Posix);
        cleaner.push(
            Source::Stdout,
            "texte accentué\n".repeat(50).as_bytes(),
            &mut out,
        );
        assert!(!cleaner.is_binary());
    }

    fn cut(position: u64, length: u64) -> String {
        format!("<{position}+{length}>")
    }

    #[test]
    fn a_text_within_the_limit_is_whole() {
        let mut kept = Kept::new(40);
        for i in 0..20 {
            kept.push(format!("{}\n", i % 10).as_bytes());
        }
        assert_eq!(kept.total(), 40);
        assert_eq!(kept.text(cut).lines().count(), 20);
    }

    #[test]
    fn a_long_text_keeps_whole_lines_of_both_ends() {
        let mut kept = Kept::new(400);
        let whole: String = (0..1000).map(|i| format!("line {i}\n")).collect();
        for piece in whole.as_bytes().chunks(37) {
            kept.push(piece);
        }
        let text = kept.text(cut);
        assert!(text.starts_with("line 0\nline 1\n"), "{text}");
        assert!(text.ends_with("line 998\nline 999\n"), "{text}");
        assert!(text.len() < 440);
        // The mark tells exactly what to ask for to see the rest.
        let mark = text.lines().find(|l| l.starts_with('<')).unwrap();
        let (position, length) = mark[1..mark.len() - 1].split_once('+').unwrap();
        let (position, length): (usize, usize) =
            (position.parse().unwrap(), length.parse().unwrap());
        let (before, after) = text.split_once(&format!("{mark}\n")).unwrap();
        assert_eq!(before, &whole[..position]);
        assert_eq!(after, &whole[position + length..]);
    }

    #[test]
    fn one_endless_line_is_cut_between_characters() {
        let mut kept = Kept::new(101);
        kept.push("é".repeat(5000).as_bytes());
        let text = kept.text(cut);
        assert!(!text.contains('\u{fffd}'), "{text}");
        assert!(text.contains('<'));
    }

    #[test]
    fn reading_goes_on_where_it_stopped() {
        let mut kept = Kept::new(40);
        kept.push(&[b'a'; 10]);
        kept.push(&[b'b'; 90]);
        assert_eq!(kept.read(0, 4).bytes, b"aaaa");
        assert_eq!(kept.read(8, 100).bytes, b"aa");
        let rest = kept.read(10, 100);
        assert_eq!((rest.skipped, rest.bytes.len()), (60, 30));
        assert_eq!(kept.read(95, 100).bytes, b"bbbbb");
        assert_eq!(kept.read(100, 100).bytes, b"");
        assert_eq!(kept.read(500, 100).bytes, b"");
    }

    #[test]
    fn only_the_first_bytes_can_be_kept() {
        let mut kept = Kept::first(10);
        kept.push(b"one\ntwo\nthree\nfour\n");
        assert_eq!(kept.text(cut), "one\ntwo\n<8+11>\n");
        assert!(kept.is_cut());
        let mut kept = Kept::first(10);
        kept.push(b"one\n");
        assert_eq!(kept.text(cut), "one\n");
    }

    #[test]
    fn lost_bytes_count_as_a_cut() {
        let mut kept = Kept::new(400);
        kept.push(b"start\n");
        kept.skip(1000);
        kept.push(b"end\n");
        assert_eq!(kept.text(cut), "start\n<6+1000>\nend\n");
        assert_eq!(kept.total(), 1010);
    }

    #[test]
    fn sizes_and_durations_read_well() {
        assert_eq!(size(812), "812 B");
        assert_eq!(size(4_213_000), "4.2 MB");
        assert_eq!(size(123_456_789), "123 MB");
        assert_eq!(duration(std::time::Duration::from_secs(185)), "3 min 5 s");
        assert_eq!(duration(std::time::Duration::from_secs(7800)), "2 h 10 min");
    }
}
