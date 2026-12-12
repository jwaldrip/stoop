//! Replay a stored log without exposing runner commands or terminal controls.

use super::{is_runner_space, Body, Stream};
use std::io::{self, Write};

#[derive(Default)]
enum Escape {
    #[default]
    None,
    Start,
    Csi {
        bytes: Vec<u8>,
        sgr: bool,
    },
    Osc {
        esc: bool,
    },
}

struct Filter {
    escape: Escape,
    utf8: Vec<u8>,
    line_start: bool,
    colon: bool,
    hashes: u8,
    last: Option<u8>,
}

impl Default for Filter {
    fn default() -> Self {
        Self {
            escape: Escape::None,
            utf8: Vec::new(),
            line_start: true,
            colon: false,
            hashes: 0,
            last: None,
        }
    }
}

impl Filter {
    // Hold at most two hashes so a legacy command cannot straddle records.
    fn hash(&mut self, byte: u8, result: &mut Vec<u8>) {
        if byte == b'#' {
            if self.hashes == 2 {
                result.push(b'#');
            } else {
                self.hashes += 1;
            }
            return;
        }
        if self.hashes == 2 && byte == b'[' {
            result.extend_from_slice(b"# #[");
        } else {
            result.extend(std::iter::repeat_n(b'#', self.hashes as usize));
            result.push(byte);
        }
        self.hashes = 0;
    }

    fn text(&mut self, bytes: &[u8], whitespace: bool, result: &mut Vec<u8>) {
        if self.colon {
            self.colon = false;
            self.hash(b':', result);
            if bytes == b":" {
                self.hash(b' ', result);
                self.hash(b':', result);
                self.line_start = false;
                return;
            }
            self.line_start = false;
        }
        if self.line_start && bytes == b":" {
            self.colon = true;
            return;
        }
        for &byte in bytes {
            self.hash(byte, result);
        }
        if bytes == b"\n" || bytes == b"\r" {
            self.line_start = true;
        } else if !whitespace {
            self.line_start = false;
        }
    }

    fn utf8_byte(&mut self, byte: u8, result: &mut Vec<u8>) {
        if self.utf8.is_empty() && byte.is_ascii() {
            self.text(&[byte], is_runner_space(byte as char), result);
            return;
        }
        self.utf8.push(byte);
        loop {
            match std::str::from_utf8(&self.utf8) {
                Ok(text) => {
                    let ch = text.chars().next().expect("nonempty UTF-8 buffer");
                    let bytes = std::mem::take(&mut self.utf8);
                    if !('\u{80}'..='\u{9f}').contains(&ch) {
                        self.text(&bytes, is_runner_space(ch), result);
                    }
                    return;
                }
                Err(error) if error.error_len().is_none() => return,
                Err(_) => {
                    let byte = self.utf8.remove(0);
                    self.text(&[byte], false, result);
                    if self.utf8.is_empty() {
                        return;
                    }
                }
            }
        }
    }

    fn byte(&mut self, byte: u8, result: &mut Vec<u8>) {
        match std::mem::take(&mut self.escape) {
            Escape::None => match byte {
                0x1b => self.escape = Escape::Start,
                0x00..=0x08 | 0x0b..=0x0c | 0x0e..=0x1f | 0x7f => {}
                _ => self.utf8_byte(byte, result),
            },
            Escape::Start => match byte {
                b'[' => {
                    self.escape = Escape::Csi {
                        bytes: vec![0x1b, b'['],
                        sgr: true,
                    }
                }
                b']' => self.escape = Escape::Osc { esc: false },
                _ => {}
            },
            Escape::Csi { mut bytes, mut sgr } => {
                if (0x40..=0x7e).contains(&byte) {
                    if byte == b'm' && sgr {
                        bytes.push(byte);
                        for b in bytes {
                            self.utf8_byte(b, result);
                        }
                    }
                } else {
                    sgr &= byte.is_ascii_digit() || byte == b';' || byte == b':';
                    if sgr {
                        bytes.push(byte);
                    }
                    self.escape = Escape::Csi { bytes, sgr };
                }
            }
            Escape::Osc { esc } => {
                if byte != 0x07 && !(esc && byte == b'\\') {
                    self.escape = Escape::Osc { esc: byte == 0x1b };
                }
            }
        }
    }

    fn finish(&mut self, result: &mut Vec<u8>) {
        self.escape = Escape::None;
        for byte in std::mem::take(&mut self.utf8) {
            self.text(&[byte], false, result);
        }
        if self.colon {
            self.colon = false;
            self.hash(b':', result);
            self.line_start = false;
        }
        result.extend(std::iter::repeat_n(b'#', self.hashes as usize));
        self.hashes = 0;
    }

    fn write(&mut self, sink: &mut dyn Write, bytes: &[u8]) -> io::Result<()> {
        sink.write_all(bytes)?;
        if let Some(&last) = bytes.last() {
            self.last = Some(last);
        }
        Ok(())
    }

    fn end_segment(&mut self, sink: &mut dyn Write) -> io::Result<()> {
        let mut bytes = Vec::new();
        self.finish(&mut bytes);
        self.write(sink, &bytes)
    }

    fn at_elision(&mut self, sink: &mut dyn Write) -> io::Result<()> {
        let escape = std::mem::take(&mut self.escape);
        self.end_segment(sink)?;
        self.escape = escape;
        Ok(())
    }

    fn newline_if_partial(&mut self, sink: &mut dyn Write) -> io::Result<()> {
        if self.last.is_some_and(|byte| byte != b'\n') {
            self.write(sink, b"\n")?;
            self.line_start = true;
        }
        Ok(())
    }
}

/// Replays the streams, neutralizing commands and terminal controls from the stored bytes.
pub(crate) fn replay(body: &Body, out: &mut dyn Write, err: &mut dyn Write) -> io::Result<()> {
    let mut stdout = Filter::default();
    let mut stderr = Filter::default();
    for index in 0..=body.records.len() {
        if let Some((_, count)) = body.elided_at.filter(|(at, _)| *at == index) {
            stdout.at_elision(out)?;
            stderr.at_elision(err)?;
            stdout.newline_if_partial(out)?;
            stderr.newline_if_partial(err)?;
            stderr.write(
                err,
                format!("stoop: {count} bytes of the log left out here\n").as_bytes(),
            )?;
            stderr.line_start = true;
        }
        if let Some((stream, data)) = body.records.get(index) {
            let (filter, sink): (&mut Filter, &mut dyn Write) = match stream {
                Stream::Out | Stream::Both => (&mut stdout, &mut *out),
                Stream::Err => (&mut stderr, &mut *err),
            };
            let mut bytes = Vec::with_capacity(data.len());
            for &byte in data {
                filter.byte(byte, &mut bytes);
            }
            filter.write(sink, &bytes)?;
        }
    }
    stdout.end_segment(out)?;
    stderr.end_segment(err)?;
    out.flush()?;
    err.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(records: &[(Stream, &[u8])], elided_at: Option<(usize, u64)>) -> Body {
        Body {
            records: records.iter().map(|(s, b)| (*s, b.to_vec())).collect(),
            elided_at,
        }
    }

    fn run(body: &Body) -> (Vec<u8>, Vec<u8>) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        replay(body, &mut out, &mut err).unwrap();
        (out, err)
    }

    #[test]
    fn routes_records_to_their_streams() {
        let records: &[(Stream, &[u8])] = &[
            (Stream::Out, b"out "),
            (Stream::Err, b"err "),
            (Stream::Both, b"both"),
            (Stream::Err, b"end"),
        ];
        assert_eq!(
            run(&body(records, None)),
            (b"out both".to_vec(), b"err end".to_vec())
        );
        let swapped = body(&[(Stream::Err, b"out "), (Stream::Out, b"err ")], None);
        assert_ne!(run(&swapped), (b"out ".to_vec(), b"err ".to_vec()));
    }

    #[test]
    fn neutralizes_leading_workflow_commands() {
        let input = "::error::x\n  ::group::g\n\t::add-mask::v\r::error::x\n\u{2003}::error::x\na::b\nx ::y\n:x\n:";
        assert!(input.starts_with("::"));
        let b = body(
            &[
                (Stream::Out, input.as_bytes()),
                (Stream::Err, b"separate"),
                (Stream::Both, b":split"),
            ],
            None,
        );
        assert_eq!(
            run(&b),
            (": :error::x\n  : :group::g\n\t: :add-mask::v\r: :error::x\n\u{2003}: :error::x\na::b\nx ::y\n:x\n: :split".as_bytes().to_vec(), b"separate".to_vec())
        );
    }

    #[test]
    fn filtering_cannot_join_a_command_across_controls_or_streams() {
        let b = body(
            &[
                (Stream::Out, b"\xe2"),
                (Stream::Err, b"##"),
                (Stream::Out, b"\x80"),
                (Stream::Err, b"\x07["),
                (Stream::Both, b"\x83:"),
                (Stream::Out, b"\x08:error"),
                (Stream::Err, b"\r:"),
                (Stream::Out, b"\n"),
                (Stream::Err, b":fail"),
            ],
            None,
        );
        assert_eq!(
            run(&b),
            (
                "\u{2003}: :error\n".as_bytes().to_vec(),
                b"# #[\r: :fail".to_vec()
            )
        );
    }

    #[test]
    fn neutralizes_legacy_commands_anywhere_and_across_records() {
        let b = body(
            &[
                (Stream::Out, b"##[error]x ab##[warning] ##"),
                (Stream::Err, b"x"),
                (Stream::Out, b"[split] #[x] ##x ###["),
            ],
            None,
        );
        assert_eq!(
            run(&b),
            (
                b"# #[error]x ab# #[warning] # #[split] #[x] ##x ## #[".to_vec(),
                b"x".to_vec()
            )
        );
    }

    #[test]
    fn keeps_only_sgr_and_printable_controls() {
        let b = body(&[
            (Stream::Out, b"\x1b[31;1mred\x1b[0m\x1b[2J\x1b]0;title\x07\x1b]8;;http://x\x1b\\\x1bc\x07\x08\x00\x7f\xc2\x85\xff"),
            (Stream::Out, b"\x1b[3"),
            (Stream::Err, b"untouched"),
            (Stream::Out, b"2:1mgreen\x1b[0m\x1b[12"),
        ], None);
        assert_eq!(
            run(&b),
            (
                b"\x1b[31;1mred\x1b[0m\xff\x1b[32:1mgreen\x1b[0m".to_vec(),
                b"untouched".to_vec()
            )
        );
    }

    #[test]
    fn writes_elision_after_separating_partial_lines() {
        let b = body(
            &[
                (Stream::Out, b"partial"),
                (Stream::Err, b"error"),
                (Stream::Out, b"tail"),
            ],
            Some((2, 42)),
        );
        assert_eq!(
            run(&b),
            (
                b"partial\ntail".to_vec(),
                b"error\nstoop: 42 bytes of the log left out here\n".to_vec()
            )
        );
        let end = body(&[(Stream::Out, b"abc")], Some((1, 9)));
        assert_eq!(
            run(&end),
            (
                b"abc\n".to_vec(),
                b"stoop: 9 bytes of the log left out here\n".to_vec()
            )
        );
        assert_eq!(
            run(&body(&[], Some((0, 3)))),
            (
                vec![],
                b"stoop: 3 bytes of the log left out here\n".to_vec()
            )
        );
        assert_eq!(
            run(&body(&[(Stream::Out, b"abc")], None)),
            (b"abc".to_vec(), vec![])
        );
        assert_eq!(run(&body(&[], None)), (vec![], vec![]));
    }

    #[test]
    fn escape_can_continue_after_an_elision() {
        let b = body(
            &[(Stream::Out, b"\x1b[31"), (Stream::Out, b"mred")],
            Some((1, 12)),
        );
        assert_eq!(
            run(&b),
            (
                b"\x1b[31mred".to_vec(),
                b"stoop: 12 bytes of the log left out here\n".to_vec()
            )
        );
    }

    fn safe(bytes: &[u8]) -> bool {
        let text = String::from_utf8_lossy(bytes);
        if text
            .split(['\r', '\n'])
            .any(|line| line.trim_start().starts_with("::"))
            || bytes.windows(3).any(|w| w == b"##[")
        {
            return false;
        }
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == 0x1b {
                if bytes.get(i + 1) != Some(&b'[') {
                    return false;
                }
                i += 2;
                while i < bytes.len()
                    && (bytes[i].is_ascii_digit() || bytes[i] == b';' || bytes[i] == b':')
                {
                    i += 1;
                }
                if bytes.get(i) != Some(&b'm') {
                    return false;
                }
            }
            i += 1;
        }
        true
    }

    #[test]
    fn random_interleaved_records_never_emit_runner_commands_or_unsafe_escapes() {
        let alphabet: &[&[u8]] = &[
            b":",
            b"#",
            b"[",
            b"]",
            b" ",
            b"\t",
            b"\r",
            b"\n",
            b"a",
            b"\x1b",
            b"m",
            "\u{2003}".as_bytes(),
            b"\xc2\x85",
            b"\x07",
            b"\xff",
        ];
        let mut seed = 0x9e3779b9_u32;
        let mut random = || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        let mut unsafe_raw = 0;
        for n in 0..500 {
            let mut records = Vec::new();
            let mut raw_out = Vec::new();
            let mut raw_err = Vec::new();
            for index in 0..35 {
                let stream = match random() % 3 {
                    0 => Stream::Out,
                    1 => Stream::Err,
                    _ => Stream::Both,
                };
                let part = if index == 0 && n % 2 == 0 {
                    b"##[".as_slice()
                } else {
                    alphabet[(random() as usize) % alphabet.len()]
                };
                let raw = if stream == Stream::Err {
                    &mut raw_err
                } else {
                    &mut raw_out
                };
                raw.extend_from_slice(part);
                for &byte in part {
                    records.push((stream, vec![byte]));
                }
            }
            if !safe(&raw_out) || !safe(&raw_err) {
                unsafe_raw += 1;
            }
            let (out, err) = run(&Body {
                records,
                elided_at: None,
            });
            assert!(safe(&out), "stdout case {n}: {out:?}");
            assert!(safe(&err), "stderr case {n}: {err:?}");
        }
        assert!(unsafe_raw > 100, "raw violations: {unsafe_raw}");
    }

    #[test]
    fn returns_sink_errors_and_flushes_both() {
        struct Sink {
            fail_write: bool,
            fail_flush: bool,
            flushed: bool,
        }
        impl Write for Sink {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if self.fail_write {
                    Err(io::Error::other("write"))
                } else {
                    Ok(bytes.len())
                }
            }
            fn flush(&mut self) -> io::Result<()> {
                self.flushed = true;
                if self.fail_flush {
                    Err(io::Error::other("flush"))
                } else {
                    Ok(())
                }
            }
        }
        let (mut out, mut err) = (
            Sink {
                fail_write: false,
                fail_flush: false,
                flushed: false,
            },
            Sink {
                fail_write: false,
                fail_flush: false,
                flushed: false,
            },
        );
        replay(&body(&[], None), &mut out, &mut err).unwrap();
        assert!(out.flushed && err.flushed);
        out.fail_write = true;
        assert_eq!(
            replay(&body(&[(Stream::Out, b"x")], None), &mut out, &mut err)
                .unwrap_err()
                .to_string(),
            "write"
        );
    }
}
