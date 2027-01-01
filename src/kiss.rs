//! KISS (Keep It Simple, Stupid) framing codec with bounded streaming decode.
//!
//! Aligned with ADR 0001 §2 and `dtnpm-core::kiss_hw`:
//! - Enforces [`MAX_KISS_FRAME_LEN`] before buffer growth so malformed or hostile
//!   TNC byte streams can never trigger unbounded memory allocations.
//! - Emits only standard KISS Data frames (`0x00`); zero unsolicited KISS control
//!   frames (`TXDELAY`, `Persistence`, `SlotTime`, `FullDuplex`, `SetHardware`) are sent.

use crate::error::{AprsClaError, Result};

/// KISS Frame End delimiter (`0xC0`).
pub const FEND: u8 = 0xC0;

/// KISS Frame Escape marker (`0xDB`).
pub const FESC: u8 = 0xDB;

/// KISS Transposed Frame End (`0xDC`).
pub const TFEND: u8 = 0xDC;

/// KISS Transposed Frame Escape (`0xDD`).
pub const TFESC: u8 = 0xDD;

/// KISS Data Frame command nibble (`0x00`).
pub const CMD_DATA: u8 = 0x00;

/// Maximum KISS port nibble (`0..=15`).
pub const MAX_KISS_PORT: u8 = 15;

/// Strict maximum unescaped KISS frame payload ceiling (bytes) per ADR 0001 §2.
pub const MAX_KISS_FRAME_LEN: usize = 512;

/// A decoded KISS frame carrying its port nibble, command nibble, and unescaped payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KissFrame {
    /// KISS TNC port (`0..=15`).
    pub port: u8,
    /// KISS command nibble (`0x00` = Data frame).
    pub command: u8,
    /// Unescaped payload bytes following the KISS type byte.
    pub payload: Vec<u8>,
}

impl KissFrame {
    /// Returns `true` when this is a KISS Data frame (`command == 0x00`).
    #[must_use]
    pub const fn is_data(&self) -> bool {
        self.command == CMD_DATA
    }
}

fn push_escaped(out: &mut Vec<u8>, byte: u8) {
    match byte {
        FEND => {
            out.push(FESC);
            out.push(TFEND);
        }
        FESC => {
            out.push(FESC);
            out.push(TFESC);
        }
        other => out.push(other),
    }
}

/// Encodes `payload` into a KISS Data frame (`command = 0x00`) on `port` (`0..=15`).
pub fn encode_data_frame(port: u8, payload: &[u8]) -> Result<Vec<u8>> {
    if port > MAX_KISS_PORT {
        return Err(AprsClaError::Kiss(format!(
            "KISS port {port} exceeds maximum {MAX_KISS_PORT}"
        )));
    }
    if payload.len() > MAX_KISS_FRAME_LEN {
        return Err(AprsClaError::Kiss(format!(
            "KISS payload length {} exceeds maximum {MAX_KISS_FRAME_LEN}",
            payload.len()
        )));
    }

    let type_byte = (port << 4) | CMD_DATA;
    let mut out = Vec::with_capacity(payload.len().saturating_add(4));
    out.push(FEND);
    push_escaped(&mut out, type_byte);
    for &b in payload {
        push_escaped(&mut out, b);
    }
    out.push(FEND);
    Ok(out)
}

/// Bounded streaming KISS frame decoder resilient to arbitrary untrusted byte streams.
#[derive(Debug, Clone)]
pub struct KissStreamDecoder {
    max_frame_len: usize,
    in_frame: bool,
    escaped: bool,
    discard_current: bool,
    buf: Vec<u8>,
}

impl Default for KissStreamDecoder {
    fn default() -> Self {
        Self::new(MAX_KISS_FRAME_LEN)
    }
}

impl KissStreamDecoder {
    /// Creates a new streaming KISS decoder enforcing `max_frame_len` (clamped to `1..=MAX_KISS_FRAME_LEN`).
    #[must_use]
    pub fn new(max_frame_len: usize) -> Self {
        let clamped = max_frame_len.clamp(1, MAX_KISS_FRAME_LEN);
        Self {
            max_frame_len: clamped,
            in_frame: false,
            escaped: false,
            discard_current: false,
            buf: Vec::new(),
        }
    }

    /// Resets internal stream state (e.g., on reconnect).
    pub fn reset(&mut self) {
        self.in_frame = false;
        self.escaped = false;
        self.discard_current = false;
        self.buf.clear();
    }

    /// Returns the number of decoded bytes currently buffered for an in-progress KISS frame.
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    /// Returns the maximum payload length enforced by this decoder (`1..=MAX_KISS_FRAME_LEN`).
    #[must_use]
    pub const fn max_frame_len(&self) -> usize {
        self.max_frame_len
    }

    /// Feeds arbitrary bytes from a KISS stream and returns all valid completed frames.
    ///
    /// Oversized frames or frames with invalid escape sequences are discarded cleanly
    /// without growing the internal buffer beyond `max_frame_len + 1` bytes.
    pub fn push_bytes(&mut self, data: &[u8]) -> Vec<KissFrame> {
        let mut frames = Vec::new();
        // +1 accounts for the KISS port/command type byte preceding the payload.
        let max_buf_len = self.max_frame_len.saturating_add(1);

        for &byte in data {
            if byte == FEND {
                if self.in_frame
                    && !self.discard_current
                    && !self.escaped
                    && let Some((&type_byte, payload)) = self.buf.split_first()
                {
                    frames.push(KissFrame {
                        port: (type_byte >> 4) & 0x0F,
                        command: type_byte & 0x0F,
                        payload: payload.to_vec(),
                    });
                }
                self.buf.clear();
                self.escaped = false;
                self.discard_current = false;
                self.in_frame = true;
                continue;
            }

            if !self.in_frame || self.discard_current {
                continue;
            }

            let decoded = if self.escaped {
                self.escaped = false;
                match byte {
                    TFEND => FEND,
                    TFESC => FESC,
                    _ => {
                        // Malformed KISS escape sequence: discard frame until next FEND.
                        self.discard_current = true;
                        self.buf.clear();
                        continue;
                    }
                }
            } else if byte == FESC {
                self.escaped = true;
                continue;
            } else {
                byte
            };

            if self.buf.len() >= max_buf_len {
                self.discard_current = true;
                self.buf.clear();
                continue;
            }

            self.buf.push(decoded);
        }

        frames
    }
}

/// Convenience helper decoding all complete KISS frames from a byte slice using [`MAX_KISS_FRAME_LEN`].
#[must_use]
pub fn decode_frames(data: &[u8]) -> Vec<KissFrame> {
    let mut decoder = KissStreamDecoder::default();
    decoder.push_bytes(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_kiss_with_escapes_and_port_12() {
        // Port 12 has type_byte = 0xC0 == FEND, verifying type_byte escaping works too.
        let payload = vec![0x01, FEND, 0x02, FESC, TFEND, TFESC, 0xFF];
        let encoded = encode_data_frame(12, &payload).expect("encode port 12");
        let frames = decode_frames(&encoded);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].port, 12);
        assert_eq!(frames[0].command, CMD_DATA);
        assert_eq!(frames[0].payload, payload);
    }

    #[test]
    fn streaming_decoder_handles_chunking_and_back_to_back_fend() {
        let f1 = encode_data_frame(0, b"hello").expect("f1");
        let f2 = encode_data_frame(3, &[FEND, FESC]).expect("f2");
        let mut wire = vec![0x42, 0x43]; // leading noise before first FEND
        wire.extend_from_slice(&f1);
        wire.push(FEND); // extra empty delimiter
        wire.extend_from_slice(&f2);

        let mut dec = KissStreamDecoder::default();
        let mut out = Vec::new();
        for chunk in wire.chunks(3) {
            out.extend(dec.push_bytes(chunk));
        }
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].port, 0);
        assert_eq!(out[0].payload, b"hello");
        assert_eq!(out[1].port, 3);
        assert_eq!(out[1].payload, vec![FEND, FESC]);
    }

    #[test]
    fn decoder_discards_oversized_and_malformed_escape_and_recovers() {
        let mut dec = KissStreamDecoder::new(16);
        let mut wire = vec![FEND, 0x00];
        wire.extend(std::iter::repeat_n(b'A', 100));
        wire.push(FEND);
        // Malformed escape sequence (FESC followed by 0x55)
        wire.extend_from_slice(&[FEND, 0x00, b'B', FESC, 0x55, FEND]);
        // Valid recovery frame
        wire.extend_from_slice(&encode_data_frame(0, b"ok").expect("ok"));

        let out = dec.push_bytes(&wire);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].payload, b"ok");
    }

    #[test]
    fn encode_rejects_invalid_port_or_oversized_payload() {
        assert!(encode_data_frame(16, b"hi").is_err());
        let too_big = vec![0u8; MAX_KISS_FRAME_LEN + 1];
        assert!(encode_data_frame(0, &too_big).is_err());
    }
}
