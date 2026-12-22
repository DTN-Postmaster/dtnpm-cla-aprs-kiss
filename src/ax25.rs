//! AX.25 v2.2 Unnumbered Information (UI) frame codec (`Control = 0x03`, `PID = 0xF0`).
//!
//! Handles 7-byte shifted callsign + SSID encoding/decoding, up to 8 digipeater path
//! entries, the `H-bit` (`0x80` on the SSID byte) repeated flag, `final_unrepeated_alias()`,
//! and callsign normalization between AX.25 uppercase and lowercase `dtn://` node names.

use crate::error::{AprsClaError, Result};

/// AX.25 Unnumbered Information (UI) Control field (`0x03`).
pub const AX25_CONTROL_UI: u8 = 0x03;

/// AX.25 No Layer 3 Protocol Identifier (`0xF0`).
pub const AX25_PID_NO_L3: u8 = 0xF0;

/// Maximum number of digipeater addresses permitted in an AX.25 address header.
pub const AX25_MAX_DIGIPEATERS: usize = 8;

/// Encoded byte length of a single AX.25 address field (6 callsign bytes + 1 SSID byte).
pub const AX25_ADDR_LEN: usize = 7;

/// Maximum valid AX.25 SSID (`0..=15`).
pub const AX25_MAX_SSID: u8 = 15;

/// Maximum length of an APRS 1.01 addressee field (`:ADDR9    :`).
pub const MAX_APRS_ADDRESSEE_LEN: usize = 9;

/// Decoded or constructed AX.25 address (destination, source, or digipeater entry).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Ax25Address {
    /// Uppercase ASCII alphanumeric base callsign (`1..=6` characters, no trailing spaces).
    pub callsign: String,
    /// Station Secondary Identifier (`0..=15`).
    pub ssid: u8,
    /// `H-bit` (`0x80` on SSID byte): has-been-repeated flag on digipeaters (or C-bit on dst/src).
    pub repeated: bool,
}

/// Parses and validates an AX.25 SSID suffix (`0..=15`, 1..=2 ASCII digits).
fn parse_ssid(raw: &str, ssid_str: &str) -> Result<u8> {
    if ssid_str.is_empty() || ssid_str.len() > 2 || !ssid_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AprsClaError::InvalidCallsign(format!(
            "invalid SSID in '{raw}'"
        )));
    }
    let ssid = ssid_str
        .parse::<u8>()
        .map_err(|_| AprsClaError::InvalidCallsign(format!("invalid SSID number in '{raw}'")))?;
    if ssid > AX25_MAX_SSID {
        return Err(AprsClaError::InvalidCallsign(format!(
            "SSID {ssid} exceeds maximum {AX25_MAX_SSID} in '{raw}'"
        )));
    }
    Ok(ssid)
}

impl Ax25Address {
    /// Constructs a validated [`Ax25Address`] with `repeated = false`.
    pub fn new(callsign: &str, ssid: u8) -> Result<Self> {
        let base = callsign.trim().to_ascii_uppercase();
        if base.is_empty() || base.len() > 6 || !base.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(AprsClaError::InvalidCallsign(format!(
                "base callsign '{callsign}' must be 1..=6 ASCII alphanumeric characters"
            )));
        }
        if ssid > AX25_MAX_SSID {
            return Err(AprsClaError::InvalidCallsign(format!(
                "SSID {ssid} exceeds maximum {AX25_MAX_SSID}"
            )));
        }
        Ok(Self {
            callsign: base,
            ssid,
            repeated: false,
        })
    }

    /// Parses a strict AX.25 callsign string (`CALL` or `CALL-SSID`, SSID `0..=15`) without `*`.
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(AprsClaError::InvalidCallsign(
                "callsign cannot be empty".to_string(),
            ));
        }
        if let Some((base, ssid_str)) = trimmed.split_once('-') {
            let ssid = parse_ssid(raw, ssid_str)?;
            Self::new(base, ssid)
        } else {
            Self::new(trimmed, 0)
        }
    }

    /// Parses a digipeater path token allowing an optional trailing `*` to set `repeated = true`.
    pub fn parse_digipeater(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let (addr_part, repeated) = match trimmed.strip_suffix('*') {
            Some(stripped) => (stripped, true),
            None => (trimmed, false),
        };
        let mut addr = Self::parse(addr_part)?;
        addr.repeated = repeated;
        Ok(addr)
    }

    /// Formats the callsign in canonical uppercase AX.25 form (`CALL` when `ssid == 0`, else `CALL-SSID`).
    #[must_use]
    pub fn format_normalized(&self) -> String {
        if self.ssid == 0 {
            self.callsign.clone()
        } else {
            format!("{}-{}", self.callsign, self.ssid)
        }
    }

    /// Formats the callsign as a lowercase DTN node name (`-0` stripped, non-zero SSID preserved).
    #[must_use]
    pub fn to_dtn_node_name(&self) -> String {
        let lower = self.callsign.to_ascii_lowercase();
        if self.ssid == 0 {
            lower
        } else {
            format!("{lower}-{}", self.ssid)
        }
    }

    /// Formats the callsign as a `dtn://<node>/chat` EID string.
    #[must_use]
    pub fn to_dtn_chat_eid(&self) -> String {
        format!("dtn://{}/chat", self.to_dtn_node_name())
    }

    /// Encodes this address into its 7-byte AX.25 wire representation.
    pub fn encode(&self, is_last: bool, set_c_or_h_bit: bool) -> Result<[u8; AX25_ADDR_LEN]> {
        if self.callsign.is_empty()
            || self.callsign.len() > 6
            || !self.callsign.bytes().all(|b| b.is_ascii_alphanumeric())
            || self.ssid > AX25_MAX_SSID
        {
            return Err(AprsClaError::InvalidCallsign(self.format_normalized()));
        }

        let mut out = [b' ' << 1; AX25_ADDR_LEN];
        for (slot, b) in out.iter_mut().zip(self.callsign.bytes()) {
            *slot = b.to_ascii_uppercase() << 1;
        }
        // AX.25 v2.2 SSID octet: [H/C:1][R1=1][R0=1][SSID:4][EXT:1]
        let mut ssid_byte = 0x60 | ((self.ssid & 0x0F) << 1);
        if self.repeated || set_c_or_h_bit {
            ssid_byte |= 0x80;
        }
        if is_last {
            ssid_byte |= 0x01;
        }
        out[6] = ssid_byte;
        Ok(out)
    }

    /// Decodes a 7-byte AX.25 address field, returning `(address, is_last)`.
    pub fn decode(bytes: &[u8; AX25_ADDR_LEN]) -> Result<(Self, bool)> {
        let mut chars = [0u8; 6];
        for (dst, &src) in chars.iter_mut().zip(&bytes[..6]) {
            let shifted = src >> 1;
            if !(0x20..=0x7E).contains(&shifted) {
                return Err(AprsClaError::Ax25(
                    "non-printable character in AX.25 address".to_string(),
                ));
            }
            *dst = shifted;
        }

        // Trim trailing ASCII spaces only (embedded spaces are invalid).
        let mut end = 6;
        while end > 0 && chars[end - 1] == b' ' {
            end -= 1;
        }
        if end == 0 {
            return Err(AprsClaError::Ax25("empty AX.25 callsign".to_string()));
        }
        let call_slice = &chars[..end];
        if !call_slice.iter().all(|b| b.is_ascii_alphanumeric()) {
            return Err(AprsClaError::Ax25(
                "invalid non-alphanumeric byte in AX.25 callsign".to_string(),
            ));
        }

        let callsign = String::from_utf8(call_slice.to_vec())
            .map_err(|_| AprsClaError::Ax25("invalid UTF-8 in AX.25 callsign".to_string()))?
            .to_ascii_uppercase();

        let ssid_byte = bytes[6];
        let repeated = (ssid_byte & 0x80) != 0;
        let ssid = (ssid_byte >> 1) & 0x0F;
        let is_last = (ssid_byte & 0x01) != 0;

        Ok((
            Self {
                callsign,
                ssid,
                repeated,
            },
            is_last,
        ))
    }
}

/// Normalizes a strict AX.25 callsign to uppercase `CALL` (if SSID 0) or `CALL-SSID`.
pub fn normalize_callsign_ax25(raw: &str) -> Result<String> {
    Ok(Ax25Address::parse(raw)?.format_normalized())
}

/// Validates and normalizes an APRS 1.01 addressee (`1..=9` uppercase characters).
///
/// Accepts standard AX.25 `CALL[-SSID]` (base `1..=6` alnum, SSID `0..=15`, stripping `-0`)
/// as well as 1..=9 alphanumeric APRS tactical/service addressees (e.g. `ANSRVR`, `BLN1`).
pub fn normalize_aprs_addressee(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_APRS_ADDRESSEE_LEN {
        return Err(AprsClaError::InvalidCallsign(format!(
            "APRS addressee '{raw}' must be 1..={MAX_APRS_ADDRESSEE_LEN} characters"
        )));
    }
    if let Some((base, ssid_str)) = trimmed.split_once('-') {
        if base.is_empty() || base.len() > 6 || !base.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(AprsClaError::InvalidCallsign(format!(
                "invalid APRS addressee '{raw}'"
            )));
        }
        let ssid = parse_ssid(raw, ssid_str)?;
        let upper_base = base.to_ascii_uppercase();
        if ssid == 0 {
            Ok(upper_base)
        } else {
            Ok(format!("{upper_base}-{ssid}"))
        }
    } else {
        if !trimmed.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(AprsClaError::InvalidCallsign(format!(
                "invalid characters in APRS addressee '{raw}'"
            )));
        }
        Ok(trimmed.to_ascii_uppercase())
    }
}

/// Converts a callsign or APRS addressee to a lowercase `dtn://` node name,
/// stripping `-0` while preserving non-zero SSIDs (e.g. `F4XYZ-0` -> `f4xyz`, `F4XYZ-7` -> `f4xyz-7`).
pub fn callsign_to_dtn_node(raw: &str) -> Result<String> {
    let norm = normalize_aprs_addressee(raw)?;
    Ok(norm.to_ascii_lowercase())
}

/// Decoded or constructed AX.25 v2.2 UI frame (`Control = 0x03`, `PID = 0xF0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ax25UiFrame {
    /// Destination tocall address (e.g., `APZDTN`).
    pub destination: Ax25Address,
    /// Source station callsign + SSID.
    pub source: Ax25Address,
    /// Ordered digipeater path (`0..=8` entries).
    pub digipeaters: Vec<Ax25Address>,
    /// Unframed AX.25 Information payload (APRS body).
    pub info: Vec<u8>,
}

impl Ax25UiFrame {
    /// Encodes this AX.25 UI frame into raw bytes ready for KISS encapsulation.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.digipeaters.len() > AX25_MAX_DIGIPEATERS {
            return Err(AprsClaError::Ax25(format!(
                "too many digipeaters ({} > {AX25_MAX_DIGIPEATERS})",
                self.digipeaters.len()
            )));
        }

        let total_addrs = 2 + self.digipeaters.len();
        let mut out = Vec::with_capacity(total_addrs * AX25_ADDR_LEN + 2 + self.info.len());

        // Destination C-bit = 1 for AX.25 v2.2 UI command frames; extension bit = 0.
        out.extend_from_slice(&self.destination.encode(false, true)?);
        // Source C-bit = 0; extension bit = 1 iff there are no digipeaters.
        out.extend_from_slice(&self.source.encode(self.digipeaters.is_empty(), false)?);

        let digi_len = self.digipeaters.len();
        for (idx, digi) in self.digipeaters.iter().enumerate() {
            let is_last = idx + 1 == digi_len;
            out.extend_from_slice(&digi.encode(is_last, false)?);
        }

        out.push(AX25_CONTROL_UI);
        out.push(AX25_PID_NO_L3);
        out.extend_from_slice(&self.info);
        Ok(out)
    }

    /// Decodes raw bytes (from a KISS Data frame payload) as an AX.25 v2.2 UI frame.
    ///
    /// Frames with `Control != 0x03`, `PID != 0xF0`, truncated headers, missing end-of-address
    /// markers, or more than 8 digipeaters are rejected safely without panicking.
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let min_len = 2 * AX25_ADDR_LEN + 2;
        if raw.len() < min_len {
            return Err(AprsClaError::Ax25(format!(
                "truncated AX.25 frame ({} bytes < minimum {min_len})",
                raw.len()
            )));
        }

        let dst_arr: [u8; AX25_ADDR_LEN] = raw[0..AX25_ADDR_LEN]
            .try_into()
            .map_err(|_| AprsClaError::Ax25("truncated destination address".to_string()))?;
        let (destination, dst_is_last) = Ax25Address::decode(&dst_arr)?;
        if dst_is_last {
            return Err(AprsClaError::Ax25(
                "AX.25 extension bit set prematurely on destination address".to_string(),
            ));
        }

        let src_arr: [u8; AX25_ADDR_LEN] = raw[AX25_ADDR_LEN..2 * AX25_ADDR_LEN]
            .try_into()
            .map_err(|_| AprsClaError::Ax25("truncated source address".to_string()))?;
        let (source, mut is_last) = Ax25Address::decode(&src_arr)?;

        let mut offset = 2 * AX25_ADDR_LEN;
        let mut digipeaters = Vec::new();
        while !is_last {
            if digipeaters.len() >= AX25_MAX_DIGIPEATERS {
                return Err(AprsClaError::Ax25(format!(
                    "AX.25 frame exceeds maximum {AX25_MAX_DIGIPEATERS} digipeaters"
                )));
            }
            let next_end = offset
                .checked_add(AX25_ADDR_LEN)
                .ok_or_else(|| AprsClaError::Ax25("address offset overflow".to_string()))?;
            if raw.len() < next_end {
                return Err(AprsClaError::Ax25(
                    "truncated digipeater address or missing end-of-address bit".to_string(),
                ));
            }
            let digi_arr: [u8; AX25_ADDR_LEN] = raw[offset..next_end]
                .try_into()
                .map_err(|_| AprsClaError::Ax25("truncated digipeater slice".to_string()))?;
            let (digi, last) = Ax25Address::decode(&digi_arr)?;
            digipeaters.push(digi);
            is_last = last;
            offset = next_end;
        }

        let info_start = offset
            .checked_add(2)
            .ok_or_else(|| AprsClaError::Ax25("control/PID offset overflow".to_string()))?;
        if raw.len() < info_start {
            return Err(AprsClaError::Ax25(
                "truncated AX.25 Control/PID header".to_string(),
            ));
        }

        let control = raw[offset];
        let pid = raw[offset + 1];
        if control != AX25_CONTROL_UI {
            return Err(AprsClaError::Ax25(format!(
                "unsupported AX.25 control field 0x{control:02X} (expected UI 0x03)"
            )));
        }
        if pid != AX25_PID_NO_L3 {
            return Err(AprsClaError::Ax25(format!(
                "unsupported AX.25 PID 0x{pid:02X} (expected No-L3 0xF0)"
            )));
        }

        Ok(Self {
            destination,
            source,
            digipeaters,
            info: raw[info_start..].to_vec(),
        })
    }

    /// Returns the final digipeater path entry iff its `H-bit` (`repeated`) is unset.
    ///
    /// For example, on `WIDE1-1*,DTN` this returns `Some(DTN)`; on `WIDE1-1*,DTN*`
    /// or an empty path it returns `None`.
    #[must_use]
    pub fn final_unrepeated_alias(&self) -> Option<&Ax25Address> {
        self.digipeaters.last().filter(|d| !d.repeated)
    }

    /// Returns the next (first) unrepeated digipeater in the path, if any.
    #[must_use]
    pub fn next_unrepeated_digipeater(&self) -> Option<&Ax25Address> {
        self.digipeaters.iter().find(|d| !d.repeated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_ax25_ui_with_digipeaters_and_h_bit() {
        let frame = Ax25UiFrame {
            destination: Ax25Address::parse("APZDTN").expect("tocall"),
            source: Ax25Address::parse("my0cal-0").expect("src"),
            digipeaters: vec![
                Ax25Address::parse_digipeater("WIDE1-1*").expect("d1"),
                Ax25Address::parse_digipeater("DTN").expect("d2"),
            ],
            info: b":N0COLL   :Hello DTN{42".to_vec(),
        };

        let wire = frame.encode().expect("encode");
        let decoded = Ax25UiFrame::decode(&wire).expect("decode");

        assert_eq!(decoded.destination.format_normalized(), "APZDTN");
        assert_eq!(decoded.source.format_normalized(), "MY0CAL");
        assert_eq!(decoded.source.to_dtn_node_name(), "my0cal");
        assert_eq!(decoded.digipeaters.len(), 2);
        assert!(decoded.digipeaters[0].repeated);
        assert_eq!(decoded.digipeaters[0].format_normalized(), "WIDE1-1");
        assert!(!decoded.digipeaters[1].repeated);
        assert_eq!(
            decoded
                .final_unrepeated_alias()
                .map(Ax25Address::format_normalized)
                .as_deref(),
            Some("DTN")
        );
        assert_eq!(decoded.info, frame.info);
    }

    #[test]
    fn ssid_normalization_strips_zero_and_preserves_nonzero() {
        assert_eq!(callsign_to_dtn_node("N0CALL-0").expect("0"), "n0call");
        assert_eq!(callsign_to_dtn_node("N0CALL").expect("none"), "n0call");
        assert_eq!(callsign_to_dtn_node("F4XYZ-7").expect("7"), "f4xyz-7");
        assert_eq!(callsign_to_dtn_node("f4xyz-15").expect("15"), "f4xyz-15");
        assert!(callsign_to_dtn_node("F4XYZ-16").is_err());
        assert!(callsign_to_dtn_node("").is_err());
    }

    #[test]
    fn final_unrepeated_alias_none_when_all_repeated() {
        let frame = Ax25UiFrame {
            destination: Ax25Address::parse("APZDTN").expect("tocall"),
            source: Ax25Address::parse("F4XYZ-7").expect("src"),
            digipeaters: vec![
                Ax25Address::parse_digipeater("WIDE1-1*").expect("d1"),
                Ax25Address::parse_digipeater("DTN*").expect("d2"),
            ],
            info: b":N0CALL   :hi".to_vec(),
        };
        assert!(frame.final_unrepeated_alias().is_none());
        assert!(frame.next_unrepeated_digipeater().is_none());
    }

    #[test]
    fn next_unrepeated_digipeater_returns_first_unrepeated_hop() {
        let empty = Ax25UiFrame {
            destination: Ax25Address::parse("APZDTN").expect("tocall"),
            source: Ax25Address::parse("F4XYZ-7").expect("src"),
            digipeaters: vec![],
            info: b":N0CALL   :hi".to_vec(),
        };
        assert!(empty.next_unrepeated_digipeater().is_none());

        let mid = Ax25UiFrame {
            destination: Ax25Address::parse("APZDTN").expect("tocall"),
            source: Ax25Address::parse("F4XYZ-7").expect("src"),
            digipeaters: vec![
                Ax25Address::parse_digipeater("WIDE1-1*").expect("d1"),
                Ax25Address::parse_digipeater("WIDE2-1").expect("d2"),
                Ax25Address::parse_digipeater("DTN").expect("d3"),
            ],
            info: b":N0CALL   :hi".to_vec(),
        };
        assert_eq!(
            mid.next_unrepeated_digipeater()
                .map(Ax25Address::format_normalized)
                .as_deref(),
            Some("WIDE2-1")
        );
        assert_eq!(
            mid.final_unrepeated_alias()
                .map(Ax25Address::format_normalized)
                .as_deref(),
            Some("DTN")
        );
    }

    #[test]
    fn reject_non_ui_wrong_pid_and_excess_digipeaters() {
        let frame = Ax25UiFrame {
            destination: Ax25Address::parse("APZDTN").expect("tocall"),
            source: Ax25Address::parse("N0CALL").expect("src"),
            digipeaters: vec![],
            info: b"hi".to_vec(),
        };
        let mut bad_ctrl = frame.encode().expect("enc");
        bad_ctrl[14] = 0x13;
        assert!(Ax25UiFrame::decode(&bad_ctrl).is_err());

        let mut bad_pid = frame.encode().expect("enc");
        bad_pid[15] = 0xCC;
        assert!(Ax25UiFrame::decode(&bad_pid).is_err());

        // 8 digipeaters is the exact maximum allowed
        let mut max_ok = frame.clone();
        max_ok.digipeaters = (0..AX25_MAX_DIGIPEATERS)
            .map(|i| Ax25Address::parse(&format!("DIGI{i}")).expect("digi"))
            .collect();
        let encoded_max = max_ok.encode().expect("8 digipeaters must encode");
        let decoded_max = Ax25UiFrame::decode(&encoded_max).expect("8 digipeaters must decode");
        assert_eq!(decoded_max.digipeaters.len(), AX25_MAX_DIGIPEATERS);

        // 9 digipeaters exceeds max 8
        let mut too_many = frame;
        too_many.digipeaters = (0..9)
            .map(|i| Ax25Address::parse(&format!("DIGI{i}")).expect("digi"))
            .collect();
        assert!(too_many.encode().is_err());
    }
}
