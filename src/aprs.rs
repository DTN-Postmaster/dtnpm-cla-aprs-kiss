//! APRS 1.01 message codec (`:ADDR9    :text{msgno`, `ack<msgno>`, `rej<msgno>`)
//! and deterministic ASCII transliteration sanitizer without RF fragmentation.

use crate::MAX_APRS_MESSAGE_LEN;
use crate::ax25::normalize_aprs_addressee;
use crate::error::{AprsClaError, Result};

/// Minimum length of an APRS 1.01 message header (`:` + 9-byte addressee + `:`).
const APRS_MSG_HEADER_LEN: usize = 11;

/// Maximum length of an APRS 1.01 message number (`1..=5` ASCII alphanumeric characters).
pub const MAX_APRS_MSGNO_LEN: usize = 5;

/// Parsed APRS 1.01 message payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AprsMessage {
    /// User text message (`:ADDR9    :text` or `:ADDR9    :text{msgno`).
    Text {
        /// Normalized uppercase addressee (`1..=9` characters).
        addressee: String,
        /// Printable ASCII message text (`1..=67` bytes, excluding `{`, `|`, `~`).
        text: String,
        /// Optional message number (`1..=5` ASCII alphanumeric characters).
        msgno: Option<String>,
    },
    /// Message acknowledgement (`:ADDR9    :ack<msgno>`).
    Ack {
        /// Normalized uppercase addressee.
        addressee: String,
        /// Acknowledged message number (`1..=5` ASCII alphanumeric characters).
        msgno: String,
    },
    /// Message rejection (`:ADDR9    :rej<msgno>`).
    Rej {
        /// Normalized uppercase addressee.
        addressee: String,
        /// Rejected message number (`1..=5` ASCII alphanumeric characters).
        msgno: String,
    },
}

/// Returns `true` if `msgno` is a valid APRS 1.01 message number (`1..=5` ASCII alphanumeric chars).
#[must_use]
pub fn is_valid_msgno(msgno: &str) -> bool {
    !msgno.is_empty()
        && msgno.len() <= MAX_APRS_MSGNO_LEN
        && msgno.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Parses an AX.25 Information field as an APRS 1.01 message (`:ADDR9    :...`).
///
/// Enforces printable 7-bit ASCII (`0x20..=0x7E`), classifies `ack<msgno>` / `rej<msgno>`
/// distinctly from user messages, separates `{msgno`, and rejects messages exceeding
/// [`MAX_APRS_MESSAGE_LEN`] (67 bytes) or containing forbidden delimiters (`|`, `~`, `{`).
pub fn parse_aprs_message(info: &[u8]) -> Result<AprsMessage> {
    if info.len() < APRS_MSG_HEADER_LEN {
        return Err(AprsClaError::Aprs(
            "APRS payload shorter than 11-byte message header".to_string(),
        ));
    }
    if info[0] != b':' || info[10] != b':' {
        return Err(AprsClaError::Aprs(
            "not an APRS 1.01 message packet (missing ':' delimiters)".to_string(),
        ));
    }

    let addr_bytes = &info[1..10];
    if !addr_bytes.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
        return Err(AprsClaError::Aprs(
            "non-printable ASCII in APRS addressee field".to_string(),
        ));
    }
    let addr_raw = std::str::from_utf8(addr_bytes)
        .map_err(|_| AprsClaError::Aprs("invalid UTF-8 in APRS addressee".to_string()))?;
    let addressee = normalize_aprs_addressee(addr_raw)?;

    let body_bytes = &info[11..];
    if !body_bytes.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
        return Err(AprsClaError::Aprs(
            "non-printable ASCII control or high byte in APRS message body".to_string(),
        ));
    }
    let body = std::str::from_utf8(body_bytes)
        .map_err(|_| AprsClaError::Aprs("invalid UTF-8 in APRS message body".to_string()))?;

    // Classify `ack<1..=5 alnum>` and `rej<1..=5 alnum>` before user text parsing (ADR 0002 §6).
    if let Some(rest) = body.strip_prefix("ack")
        && is_valid_msgno(rest)
    {
        return Ok(AprsMessage::Ack {
            addressee,
            msgno: rest.to_string(),
        });
    }
    if let Some(rest) = body.strip_prefix("rej")
        && is_valid_msgno(rest)
    {
        return Ok(AprsMessage::Rej {
            addressee,
            msgno: rest.to_string(),
        });
    }

    // Separate optional `{msgno` (also gracefully handling APRS reply-ack `{msgno}ackno`).
    let (text_part, msgno) = if let Some((text_part, suffix)) = body.split_once('{') {
        let raw_msgno = match suffix.split_once('}') {
            Some((m, reply_ack)) => {
                if !reply_ack.is_empty() && !is_valid_msgno(reply_ack) {
                    return Err(AprsClaError::Aprs(format!(
                        "invalid APRS reply-ack suffix '{reply_ack}'"
                    )));
                }
                m
            }
            None => suffix,
        };
        if !is_valid_msgno(raw_msgno) {
            return Err(AprsClaError::Aprs(format!(
                "invalid APRS message number '{raw_msgno}'"
            )));
        }
        (text_part, Some(raw_msgno.to_string()))
    } else {
        (body, None)
    };

    if text_part.trim().is_empty() {
        return Err(AprsClaError::EmptyPayload);
    }
    if text_part.len() > MAX_APRS_MESSAGE_LEN {
        return Err(AprsClaError::PayloadTooLong {
            len: text_part.len(),
            max: MAX_APRS_MESSAGE_LEN,
        });
    }
    if text_part.bytes().any(|b| matches!(b, b'{' | b'|' | b'~')) {
        return Err(AprsClaError::Aprs(
            "APRS message text contains forbidden delimiter ('{', '|', or '~')".to_string(),
        ));
    }

    Ok(AprsMessage::Text {
        addressee,
        text: text_part.to_string(),
        msgno,
    })
}

/// Appends a non-space transliterated fragment (and any buffered interior spaces) to `out`,
/// short-circuiting immediately once the trimmed output would exceed [`MAX_APRS_MESSAGE_LEN`]
/// so arbitrarily large inputs never trigger unbounded heap allocations.
fn push_sanitized_fragment(
    out: &mut String,
    pending_spaces: &mut usize,
    fragment: &str,
) -> Result<()> {
    let new_len = out
        .len()
        .saturating_add(*pending_spaces)
        .saturating_add(fragment.len());
    if new_len > MAX_APRS_MESSAGE_LEN {
        return Err(AprsClaError::PayloadTooLong {
            len: new_len,
            max: MAX_APRS_MESSAGE_LEN,
        });
    }
    for _ in 0..*pending_spaces {
        out.push(' ');
    }
    *pending_spaces = 0;
    out.push_str(fragment);
    Ok(())
}

/// Transliterates UTF-8 text into printable 7-bit APRS ASCII without fragmentation.
///
/// Rules (ADR 0001 §5 & ADR 0002 §7):
/// - Common Latin diacritics are transliterated to ASCII equivalents (`é -> e`, `à -> a`, `ç -> c`, etc.).
/// - `\r\n`, `\r`, `\n`, and `\t` are normalized to ASCII space (`0x20`).
/// - APRS framing delimiters (`{`, `|`, `~`) and all remaining non-printable / non-ASCII
///   characters are stripped.
/// - Leading and trailing ASCII whitespace is trimmed.
/// - Returns [`AprsClaError::EmptyPayload`] if empty after sanitization.
/// - Returns [`AprsClaError::PayloadTooLong`] as soon as the sanitized output exceeds 67 bytes
///   (bounding peak heap allocation to `O(MAX_APRS_MESSAGE_LEN)` even for huge inputs).
pub fn sanitize_for_aprs(input: &str) -> Result<String> {
    let mut out = String::with_capacity(input.len().min(MAX_APRS_MESSAGE_LEN));
    let mut pending_spaces: usize = 0;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    let _ = chars.next();
                }
                if !out.is_empty() {
                    pending_spaces = pending_spaces.saturating_add(1);
                }
            }
            '\n' | '\t' | '\u{00A0}' | ' ' => {
                if !out.is_empty() {
                    pending_spaces = pending_spaces.saturating_add(1);
                }
            }
            '{' | '|' | '~' => {}
            '!'..='}' => {
                let mut buf = [0u8; 4];
                let s = ch.encode_utf8(&mut buf);
                push_sanitized_fragment(&mut out, &mut pending_spaces, s)?;
            }
            other => {
                let mapped = match other {
                    'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' => "a",
                    'À' | 'Á' | 'Â' | 'Ã' | 'Ä' | 'Å' | 'Ā' | 'Ă' | 'Ą' => "A",
                    'æ' => "ae",
                    'Æ' => "AE",
                    'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => "c",
                    'Ç' | 'Ć' | 'Ĉ' | 'Ċ' | 'Č' => "C",
                    'ď' | 'đ' => "d",
                    'Ď' | 'Đ' => "D",
                    'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => "e",
                    'È' | 'É' | 'Ê' | 'Ë' | 'Ē' | 'Ĕ' | 'Ė' | 'Ę' | 'Ě' => "E",
                    'ì' | 'í' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' => "i",
                    'Ì' | 'Í' | 'Î' | 'Ï' | 'Ĩ' | 'Ī' | 'Ĭ' | 'Į' => "I",
                    'ĺ' | 'ļ' | 'ľ' | 'ł' => "l",
                    'Ĺ' | 'Ļ' | 'Ľ' | 'Ł' => "L",
                    'ñ' | 'ń' | 'ņ' | 'ň' => "n",
                    'Ñ' | 'Ń' | 'Ņ' | 'Ň' => "N",
                    'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ŏ' | 'ő' => "o",
                    'Ò' | 'Ó' | 'Ô' | 'Õ' | 'Ö' | 'Ø' | 'Ō' | 'Ŏ' | 'Ő' => "O",
                    'œ' => "oe",
                    'Œ' => "OE",
                    'ŕ' | 'ŗ' | 'ř' => "r",
                    'Ŕ' | 'Ŗ' | 'Ř' => "R",
                    'ś' | 'ŝ' | 'ş' | 'š' => "s",
                    'Ś' | 'Ŝ' | 'Ş' | 'Š' => "S",
                    'ß' => "ss",
                    'ţ' | 'ť' => "t",
                    'Ţ' | 'Ť' => "T",
                    'ù' | 'ú' | 'û' | 'ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => "u",
                    'Ù' | 'Ú' | 'Û' | 'Ü' | 'Ũ' | 'Ū' | 'Ŭ' | 'Ů' | 'Ű' | 'Ų' => "U",
                    'ý' | 'ÿ' | 'ŷ' => "y",
                    'Ý' | 'Ÿ' | 'Ŷ' => "Y",
                    'ź' | 'ż' | 'ž' => "z",
                    'Ź' | 'Ż' | 'Ž' => "Z",
                    '‘' | '’' => "'",
                    '“' | '”' | '«' | '»' => "\"",
                    '–' | '—' => "-",
                    '…' => "...",
                    '€' => "EUR",
                    _ => "",
                };
                if !mapped.is_empty() {
                    push_sanitized_fragment(&mut out, &mut pending_spaces, mapped)?;
                }
            }
        }
    }

    if out.is_empty() {
        return Err(AprsClaError::EmptyPayload);
    }

    Ok(out)
}

/// Validates that `bytes` is valid UTF-8 and applies [`sanitize_for_aprs`].
pub fn sanitize_bytes_for_aprs(bytes: &[u8]) -> Result<String> {
    let text = std::str::from_utf8(bytes).map_err(|_| {
        AprsClaError::Aprs("outbound bundle payload is not valid UTF-8".to_string())
    })?;
    sanitize_for_aprs(text)
}

fn write_aprs_header(out: &mut String, addr: &str) {
    out.push(':');
    out.push_str(addr);
    for _ in addr.len()..9 {
        out.push(' ');
    }
    out.push(':');
}

/// Encodes an outbound APRS 1.01 user message (`:ADDR9    :text` or `:ADDR9    :text{msgno`).
///
/// Sanitizes `text` via [`sanitize_for_aprs`] and refuses to fragment payloads exceeding 67 bytes.
/// When `msgno` is `None`, rejects sanitized text matching APRS control packet syntax
/// (`ack<1..=5 alnum>` or `rej<1..=5 alnum>`) so unnumbered user text cannot spoof control frames;
/// use [`encode_aprs_ack`]/[`encode_aprs_rej`] for control packets or attach a `msgno`.
pub fn encode_aprs_message(addressee: &str, text: &str, msgno: Option<&str>) -> Result<Vec<u8>> {
    let addr = normalize_aprs_addressee(addressee)?;
    let sanitized = sanitize_for_aprs(text)?;
    if let Some(m) = msgno {
        if !is_valid_msgno(m) {
            return Err(AprsClaError::Aprs(format!(
                "invalid APRS message number '{m}'"
            )));
        }
    } else if sanitized.strip_prefix("ack").is_some_and(is_valid_msgno)
        || sanitized.strip_prefix("rej").is_some_and(is_valid_msgno)
    {
        return Err(AprsClaError::Aprs(
            "unnumbered APRS message text cannot match control ack/rej syntax".to_string(),
        ));
    }

    let mut out = String::with_capacity(APRS_MSG_HEADER_LEN + sanitized.len() + 6);
    write_aprs_header(&mut out, &addr);
    out.push_str(&sanitized);
    if let Some(m) = msgno {
        out.push('{');
        out.push_str(m);
    }
    Ok(out.into_bytes())
}

/// Encodes an APRS 1.01 message acknowledgement (`:ADDR9    :ack<msgno>`).
pub fn encode_aprs_ack(addressee: &str, msgno: &str) -> Result<Vec<u8>> {
    encode_aprs_control(addressee, "ack", msgno)
}

/// Encodes an APRS 1.01 message rejection (`:ADDR9    :rej<msgno>`).
pub fn encode_aprs_rej(addressee: &str, msgno: &str) -> Result<Vec<u8>> {
    encode_aprs_control(addressee, "rej", msgno)
}

fn encode_aprs_control(addressee: &str, prefix: &str, msgno: &str) -> Result<Vec<u8>> {
    let addr = normalize_aprs_addressee(addressee)?;
    if !is_valid_msgno(msgno) {
        return Err(AprsClaError::Aprs(format!(
            "invalid APRS message number '{msgno}'"
        )));
    }
    let mut out = String::with_capacity(APRS_MSG_HEADER_LEN + prefix.len() + msgno.len());
    write_aprs_header(&mut out, &addr);
    out.push_str(prefix);
    out.push_str(msgno);
    Ok(out.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_encode_message_with_msgno() {
        let encoded = encode_aprs_message("f4xyz-7", "73 de F4ABC", Some("42")).expect("encode");
        assert_eq!(encoded, b":F4XYZ-7  :73 de F4ABC{42");

        let parsed = parse_aprs_message(&encoded).expect("parse");
        assert_eq!(
            parsed,
            AprsMessage::Text {
                addressee: "F4XYZ-7".to_string(),
                text: "73 de F4ABC".to_string(),
                msgno: Some("42".to_string()),
            }
        );
    }

    #[test]
    fn parse_and_encode_ack_and_rej() {
        let ack = encode_aprs_ack("n0call", "12a").expect("ack");
        assert_eq!(ack, b":N0CALL   :ack12a");
        assert_eq!(
            parse_aprs_message(&ack).expect("parse ack"),
            AprsMessage::Ack {
                addressee: "N0CALL".to_string(),
                msgno: "12a".to_string(),
            }
        );

        let rej = encode_aprs_rej("N0CALL-9", "99").expect("rej");
        assert_eq!(rej, b":N0CALL-9 :rej99");
        assert_eq!(
            parse_aprs_message(&rej).expect("parse rej"),
            AprsMessage::Rej {
                addressee: "N0CALL-9".to_string(),
                msgno: "99".to_string(),
            }
        );

        // "acknowledge" is > 5 chars after "ack", so it must remain normal text.
        let txt = parse_aprs_message(b":N0CALL   :acknowledge").expect("parse text");
        assert_eq!(
            txt,
            AprsMessage::Text {
                addressee: "N0CALL".to_string(),
                text: "acknowledge".to_string(),
                msgno: None,
            }
        );
    }

    #[test]
    fn sanitize_transliterates_accents_strips_delimiters_and_enforces_67_limit() {
        let out = sanitize_for_aprs("Été à Cœur: ça où île ñ ü\r\nOK {|}~ 🚀").expect("sanitize");
        assert_eq!(out, "Ete a Coeur: ca ou ile n u OK }");

        let exact_67 = "A".repeat(67);
        assert_eq!(sanitize_for_aprs(&exact_67).expect("67 ok").len(), 67);

        let over_67 = "A".repeat(68);
        assert!(matches!(
            sanitize_for_aprs(&over_67),
            Err(AprsClaError::PayloadTooLong { len: 68, max: 67 })
        ));

        assert!(matches!(
            sanitize_for_aprs("{|~ \r\n"),
            Err(AprsClaError::EmptyPayload)
        ));
    }

    #[test]
    fn inbound_rejects_control_bytes_and_forbidden_delimiters() {
        assert!(parse_aprs_message(b":N0CALL   :hello\x07world").is_err());
        assert!(parse_aprs_message(b":N0CALL   :hello|world").is_err());
        assert!(parse_aprs_message(b":N0CALL   :hello~world").is_err());
        assert!(parse_aprs_message(b"!4851.00N/00221.00E-pos").is_err());
        assert!(sanitize_bytes_for_aprs(&[0xFF, 0xFE, 0x00]).is_err());

        // APRS reply-ack format `{msgno}ackno` extracts msgno cleanly
        assert_eq!(
            parse_aprs_message(b":N0CALL   :Hi{12}ab").expect("reply-ack"),
            AprsMessage::Text {
                addressee: "N0CALL".to_string(),
                text: "Hi".to_string(),
                msgno: Some("12".to_string()),
            }
        );

        // Whitespace-only inbound APRS text rejected as EmptyPayload
        assert!(matches!(
            parse_aprs_message(b":N0CALL   :   "),
            Err(AprsClaError::EmptyPayload)
        ));
        assert!(matches!(
            parse_aprs_message(b":N0CALL   :   {12"),
            Err(AprsClaError::EmptyPayload)
        ));

        // Huge oversized input short-circuits cleanly without unbounded allocation
        let huge = "A".repeat(100_000);
        assert!(matches!(
            sanitize_for_aprs(&huge),
            Err(AprsClaError::PayloadTooLong { len: 68, max: 67 })
        ));
        let padded_67 = format!("   {}   ", "B".repeat(67));
        assert_eq!(sanitize_for_aprs(&padded_67).expect("trimmed 67").len(), 67);

        // Unnumbered user text matching ack/rej control syntax is rejected; numbered is permitted
        assert!(encode_aprs_message("N0CALL", "ack42", None).is_err());
        assert!(encode_aprs_message("N0CALL", "rej1a", None).is_err());
        assert!(encode_aprs_message("N0CALL", "ack42", Some("1")).is_ok());
        assert!(encode_aprs_message("N0CALL", "acknowledge", None).is_ok());
    }
}
