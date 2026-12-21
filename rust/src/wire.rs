//! MS-FSSHTTPB stream framing (§§2.2.1.1, 2.2.1.5, 2.2.2, 2.2.3).
//!
//! Input is one decoded Cell binary. Inline data is borrowed, including data for
//! unknown object types. A successful decode says nothing about operation status.

use std::{error, fmt};

pub const MAX_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_FRAMES: usize = 100_000;
pub const MAX_DEPTH: usize = 64;
const LONG_LENGTH: usize = 32767;
const REQUEST: u64 = 0x9b06_9439_f329_cf9c;
const RESPONSE: u64 = 0x9b06_9439_f329_cf9d;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
    Request,
    Response,
}

impl MessageKind {
    fn root(self) -> u16 {
        match self {
            Self::Request => 0x40,
            Self::Response => 0x62,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Open,
    Item,
    End,
}

/// Short starts use 16 bits and short ends use 8. Long starts use 32 and ends 16.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Width {
    Short,
    Long,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    pub action: Action,
    pub tag: u16,
    pub width: Width,
    pub payload: &'a [u8],
    /// Source byte position for diagnostics. Encoding recomputes positions.
    pub offset: usize,
    /// Number of enclosing objects. Encoding derives this from open/end pairs.
    pub depth: usize,
}

// Never include document content in diagnostic output.
impl fmt::Debug for Frame<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Frame")
            .field("action", &self.action)
            .field("tag", &self.tag)
            .field("width", &self.width)
            .field("payload_len", &self.payload.len())
            .field("offset", &self.offset)
            .field("depth", &self.depth)
            .finish()
    }
}

impl<'a> Frame<'a> {
    pub fn new(action: Action, tag: u16, width: Width, payload: &'a [u8]) -> Self {
        Self {
            action,
            tag,
            width,
            payload,
            offset: 0,
            depth: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message<'a> {
    pub version: u16,
    pub kind: MessageKind,
    pub frames: Vec<Frame<'a>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    Truncated,
    InvalidVersion,
    InvalidSignature,
    InvalidRoot,
    InvalidHeader,
    MismatchedEnd,
    TrailingData,
    NonCanonical,
    LimitExceeded,
}

/// The first byte of the field that failed validation, relative to the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireError {
    pub offset: usize,
    pub kind: ErrorKind,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} at byte {}", self.kind, self.offset)
    }
}

impl error::Error for WireError {}

use ErrorKind::*;

fn err(kind: ErrorKind, offset: usize) -> WireError {
    WireError { kind, offset }
}

fn compact_size(value: u64) -> usize {
    match value {
        0 => 1,
        n if n >= 1 << 49 => 9,
        n => (64 - n.leading_zeros() as usize).div_ceil(7),
    }
}

/// Append the canonical MS-FSSHTTPB compact integer. Widths 1–7 carry
/// 7 bits per byte. Width 9 begins with 0x80 and stores a full little-endian u64.
pub fn write_compact(value: u64, out: &mut Vec<u8>) {
    match compact_size(value) {
        1 if value == 0 => out.push(0),
        9 => {
            out.push(0x80);
            out.extend_from_slice(&value.to_le_bytes());
        }
        n => {
            let word = (value << n) | (1 << (n - 1));
            out.extend_from_slice(&word.to_le_bytes()[..n]);
        }
    }
}

/// Decode one compact unsigned integer and return its value and consumed bytes.
pub fn read_compact(input: &[u8]) -> Result<(u64, usize), WireError> {
    let first = *input.first().ok_or(err(Truncated, 0))?;
    if first == 0 {
        return Ok((0, 1));
    }
    let n = first.trailing_zeros() as usize + 1;
    let size = if n == 8 { 9 } else { n };
    let bytes = input.get(..size).ok_or(err(Truncated, 0))?;
    let mut word = [0; 8];
    let value = if n == 8 {
        word.copy_from_slice(&bytes[1..]);
        u64::from_le_bytes(word)
    } else {
        word[..n].copy_from_slice(bytes);
        u64::from_le_bytes(word) >> n
    };
    if value == 0 || compact_size(value) != size {
        return Err(err(NonCanonical, 0));
    }
    Ok((value, size))
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        let bytes = self.bytes[self.pos..]
            .get(..n)
            .ok_or(err(Truncated, self.pos))?;
        self.pos += n;
        Ok(bytes)
    }

    fn word(&mut self, n: usize) -> Result<u64, WireError> {
        let mut bytes = [0; 8];
        bytes[..n].copy_from_slice(self.take(n)?);
        Ok(u64::from_le_bytes(bytes))
    }

    fn frame(&mut self, root: u16, shape: &mut Structure) -> Result<Frame<'a>, WireError> {
        let offset = self.pos;
        let kind = self.bytes[offset] & 3;
        let word = self.word([2, 1, 4, 2][kind as usize])? as u32;
        let width = if kind < 2 { Width::Short } else { Width::Long };
        let (mut frame, mut size) = if kind & 1 == 1 {
            (Frame::new(Action::End, (word >> 2) as u16, width, &[]), 0)
        } else {
            let shift = if kind == 0 { 9 } else { 17 };
            let tag = ((word & ((1 << shift) - 1)) >> 3) as u16;
            let action = if word & 4 == 0 {
                Action::Item
            } else {
                Action::Open
            };
            (
                Frame::new(action, tag, width, &[]),
                (word >> shift) as usize,
            )
        };
        frame.offset = offset;
        frame.depth = shape.check(root, &frame, offset)?;
        if size == LONG_LENGTH {
            let (large, consumed) =
                read_compact(&self.bytes[self.pos..]).map_err(|e| err(e.kind, self.pos))?;
            if large < LONG_LENGTH as u64 {
                return Err(err(NonCanonical, self.pos));
            }
            if large > MAX_BYTES as u64 {
                return Err(err(LimitExceeded, self.pos));
            }
            self.pos += consumed;
            size = large as usize;
        }
        frame.payload = self.take(size)?;
        Ok(frame)
    }
}

/// One root, balanced nesting, and no bytes following the matching root end.
#[derive(Default)]
struct Structure {
    stack: Vec<u16>,
    closed: bool,
}

impl Structure {
    fn check(&mut self, root: u16, f: &Frame<'_>, at: usize) -> Result<usize, WireError> {
        if self.closed {
            return Err(err(TrailingData, at));
        }
        if self.stack.is_empty()
            && (f.tag != root || f.action != Action::Open || f.width != Width::Long)
        {
            return Err(err(InvalidRoot, at));
        }
        if f.action == Action::End {
            if self.stack.pop() != Some(f.tag) {
                return Err(err(MismatchedEnd, at));
            }
            self.closed = self.stack.is_empty();
            return Ok(self.stack.len());
        }
        let depth = self.stack.len();
        if depth >= MAX_DEPTH {
            return Err(err(LimitExceeded, at));
        }
        if f.action == Action::Open {
            self.stack.push(f.tag);
        }
        Ok(depth)
    }
}

impl<'a> Message<'a> {
    /// Decode exactly one bounded message and borrow its inline payloads.
    pub fn decode(input: &'a [u8]) -> Result<Self, WireError> {
        if input.len() > MAX_BYTES {
            return Err(err(LimitExceeded, 0));
        }
        let mut reader = Cursor {
            bytes: input,
            pos: 0,
        };
        let version = reader.word(2)? as u16;
        if !(12..=14).contains(&version) {
            return Err(err(InvalidVersion, 0));
        }
        if reader.word(2)? != 11 {
            return Err(err(InvalidVersion, 2));
        }
        let kind = match reader.word(8)? {
            REQUEST => MessageKind::Request,
            RESPONSE => MessageKind::Response,
            _ => return Err(err(InvalidSignature, 4)),
        };
        let mut shape = Structure::default();
        let mut frames = Vec::new();
        while reader.pos < input.len() {
            if shape.closed {
                return Err(err(TrailingData, reader.pos));
            }
            if frames.len() >= MAX_FRAMES {
                return Err(err(LimitExceeded, reader.pos));
            }
            frames.push(reader.frame(kind.root(), &mut shape)?);
        }
        if !shape.closed {
            return Err(err(Truncated, reader.pos));
        }
        Ok(Self {
            version,
            kind,
            frames,
        })
    }

    /// Rebuild headers, extended lengths, and the message prefix from fields.
    /// Retains each original width, even when a smaller header could fit.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        if !(12..=14).contains(&self.version) {
            return Err(err(InvalidVersion, 0));
        }
        if self.frames.len() > MAX_FRAMES {
            return Err(err(LimitExceeded, 0));
        }
        let mut out = Vec::new();
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&11_u16.to_le_bytes());
        let signature = match self.kind {
            MessageKind::Request => REQUEST,
            MessageKind::Response => RESPONSE,
        };
        out.extend_from_slice(&signature.to_le_bytes());
        let mut shape = Structure::default();
        for f in &self.frames {
            let at = out.len();
            shape.check(self.kind.root(), f, at)?;
            let n = f.payload.len();
            let short = f.width == Width::Short;
            if f.tag > 0x3fff || (short && (f.tag > 63 || n > 127)) {
                return Err(err(InvalidHeader, at));
            }
            if f.action == Action::End {
                if n != 0 {
                    return Err(err(InvalidHeader, at));
                }
                if short {
                    out.push((f.tag as u8) << 2 | 1);
                } else {
                    out.extend_from_slice(&(f.tag << 2 | 3).to_le_bytes());
                }
            } else {
                let header = (u32::from(f.tag) << 3) | (u32::from(f.action == Action::Open) << 2);
                if short {
                    out.extend_from_slice(&((header as u16) | (n as u16) << 9).to_le_bytes());
                } else {
                    let word = header | 2 | (n.min(LONG_LENGTH) as u32) << 17;
                    out.extend_from_slice(&word.to_le_bytes());
                    if n >= LONG_LENGTH {
                        write_compact(n as u64, &mut out);
                    }
                }
            }
            if out.len() > MAX_BYTES || n > MAX_BYTES - out.len() {
                return Err(err(LimitExceeded, at));
            }
            out.extend_from_slice(f.payload);
        }
        if !shape.closed {
            return Err(err(Truncated, out.len()));
        }
        Ok(out)
    }
}
