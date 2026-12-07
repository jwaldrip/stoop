//! Bounded, strict accounting of DTrace's error stream. Classification alone never makes an
//! error safe: the observer still refuses the run until both tracer streams can be reconciled.

use std::collections::BTreeMap;

const MAX_LINE_BYTES: usize = 4096;
const MAX_SIGNATURES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct Signature {
    pub epid: u32,
    pub action: u32,
    pub offset: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Side {
    Entry,
    Return,
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct Fault {
    pub probe_id: u32,
    pub module: String,
    pub syscall: String,
    pub side: Side,
    pub count: u64,
}

struct ParsedFault<'a> {
    probe_id: u32,
    module: &'a str,
    syscall: &'a str,
    side: Side,
}

/// Every complete line must be an understood fault. Unknown or incomplete bytes are retained as
/// an invalid state, and the input is drained even after a limit is reached.
#[derive(Default)]
pub(super) struct Faults {
    pub faults: BTreeMap<Signature, Fault>,
    pub invalid: bool,
    pending: Vec<u8>,
    overlong: bool,
}

fn decimal(text: &str) -> Option<u32> {
    (!text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

fn identifier(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn parse(line: &[u8]) -> Option<(Signature, ParsedFault<'_>)> {
    let text = std::str::from_utf8(line).ok()?;
    let text = text.strip_prefix("dtrace: error on enabled probe ID ")?;
    let (epid, text) = text.split_once(" (ID ")?;
    let (probe, text) = text.split_once(": ")?;
    let (description, text) = text.split_once("): invalid address (0x")?;
    let (address, text) = text.split_once(") in action #")?;
    let (action, offset) = text.split_once(" at DIF offset ")?;
    if address.is_empty()
        || address.len() > 16
        || !address.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }
    let mut parts = description.split(':');
    if parts.next()? != "syscall" {
        return None;
    }
    let module = parts.next()?;
    let syscall = parts.next()?;
    let side = match parts.next()? {
        "entry" => Side::Entry,
        "return" => Side::Return,
        _ => return None,
    };
    if parts.next().is_some() || (!module.is_empty() && !identifier(module)) || !identifier(syscall)
    {
        return None;
    }
    let epid = decimal(epid)?;
    let probe_id = decimal(probe)?;
    if epid == 0 || probe_id == 0 {
        return None;
    }
    Some((
        Signature {
            epid,
            action: decimal(action)?,
            offset: decimal(offset)?,
        },
        ParsedFault {
            probe_id,
            module,
            syscall,
            side,
        },
    ))
}

impl Faults {
    pub fn push(&mut self, bytes: &[u8]) {
        for part in bytes.split_inclusive(|byte| *byte == b'\n') {
            let terminated = part.last() == Some(&b'\n');
            let line = if terminated {
                &part[..part.len() - 1]
            } else {
                part
            };
            if !self.overlong {
                if self.pending.len() + line.len() > MAX_LINE_BYTES {
                    self.invalid = true;
                    self.overlong = true;
                    self.pending.clear();
                } else {
                    self.pending.extend_from_slice(line);
                }
            }
            if terminated {
                if !self.overlong {
                    self.complete_line();
                }
                self.pending.clear();
                self.overlong = false;
            }
        }
    }

    fn complete_line(&mut self) {
        let Some((signature, fault)) = parse(&self.pending) else {
            self.invalid = true;
            return;
        };
        let start = Signature {
            epid: signature.epid,
            action: 0,
            offset: 0,
        };
        let end = Signature {
            epid: signature.epid,
            action: u32::MAX,
            offset: u32::MAX,
        };
        if self
            .faults
            .range(start..=end)
            .next()
            .is_some_and(|(_, previous)| {
                previous.probe_id != fault.probe_id
                    || previous.module != fault.module
                    || previous.syscall != fault.syscall
                    || previous.side != fault.side
            })
        {
            self.invalid = true;
            return;
        }
        if let Some(previous) = self.faults.get_mut(&signature) {
            if let Some(count) = previous.count.checked_add(1) {
                previous.count = count;
            } else {
                self.invalid = true;
            }
        } else if self.faults.len() == MAX_SIGNATURES {
            self.invalid = true;
        } else {
            self.faults.insert(
                signature,
                Fault {
                    probe_id: fault.probe_id,
                    module: fault.module.to_owned(),
                    syscall: fault.syscall.to_owned(),
                    side: fault.side,
                    count: 1,
                },
            );
        }
    }

    pub fn finish(&mut self) {
        if !self.pending.is_empty() || self.overlong {
            self.invalid = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &str = "dtrace: error on enabled probe ID 114 (ID 969: syscall::open_nocancel:return): invalid address (0x16ae4cac0) in action #1 at DIF offset 12\n";

    #[test]
    fn complete_fault_lines_are_counted_across_read_boundaries() {
        let mut stream = Faults::default();
        let bytes = LINE.as_bytes();
        for chunk in bytes.chunks(7) {
            stream.push(chunk);
        }
        // Apple stores the reported address in shared state; it is not part of the signature.
        stream.push(LINE.replace("0x16ae4cac0", "0x8").as_bytes());
        stream.finish();
        assert!(!stream.invalid);
        let signature = Signature {
            epid: 114,
            action: 1,
            offset: 12,
        };
        let fault = &stream.faults[&signature];
        assert_eq!(fault.count, 2);
        assert_eq!(fault.syscall, "open_nocancel");
        assert_eq!(fault.side, Side::Return);
    }

    #[test]
    fn unknown_partial_and_malformed_lines_are_not_candidates() {
        for line in [
            "dtrace: 12 drops on CPU 0\n",
            "dtrace: error on enabled probe ID 114 (ID 969: syscall::open:return): invalid address (0x8) in action #1 at DIF offset 12",
            "dtrace: error on enabled probe ID 114 (ID 969: proc::open:return): invalid address (0x8) in action #1 at DIF offset 12\n",
            "dtrace: error on enabled probe ID 114 (ID 969: syscall::open:return): invalid address (0x8) in action #1 at DIF offset -1\n",
        ] {
            let mut stream = Faults::default();
            stream.push(line.as_bytes());
            stream.finish();
            assert!(stream.invalid, "{line}");
        }
    }

    #[test]
    fn an_epid_cannot_name_different_probes() {
        let mut stream = Faults::default();
        stream.push(LINE.as_bytes());
        stream.push(LINE.replace("open_nocancel", "openat").as_bytes());
        stream.finish();
        assert!(stream.invalid);
    }

    #[test]
    fn overlong_lines_are_drained_and_refused() {
        let mut stream = Faults::default();
        stream.push(&vec![b'x'; MAX_LINE_BYTES + 1]);
        stream.push(b"\n");
        stream.push(LINE.as_bytes());
        stream.finish();
        assert!(stream.invalid);
        assert_eq!(stream.faults.len(), 1);
    }

    #[test]
    fn too_many_fault_signatures_are_refused_without_eviction() {
        let mut stream = Faults::default();
        for offset in 0..=MAX_SIGNATURES {
            let line = format!(
                "dtrace: error on enabled probe ID 114 (ID 969: syscall::open_nocancel:return): invalid address (0x8) in action #2 at DIF offset {offset}\n"
            );
            stream.push(line.as_bytes());
        }
        stream.finish();
        assert!(stream.invalid);
        assert_eq!(stream.faults.len(), MAX_SIGNATURES);
    }
}
