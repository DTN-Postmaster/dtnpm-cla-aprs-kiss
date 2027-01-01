//! APRS Weather (APRS 1.01 Ch. 12) and Telemetry (APRS 1.01 Ch. 13) decoders,
//! bounded per-station `PARM.`/`UNIT.`/`EQNS.`/`BITS.` metadata cache, imperial-to-SI
//! conversions, and RFC 8428 SenML JSON encoder compatible with `dtnpm-mod-senml`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::aprs::is_valid_msgno;
use crate::ax25::normalize_aprs_addressee;
use crate::error::{AprsClaError, Result};

/// Maximum accepted APRS sensor Information field length (bounds parsing and fuzz work).
pub const MAX_APRS_SENSOR_INFO_LEN: usize = 512;

/// Maximum byte length retained for a single `PARM.` channel or bit name.
pub const MAX_TELEMETRY_PARM_LEN: usize = 32;

/// Maximum byte length retained for a single `UNIT.` engineering unit or bit label.
pub const MAX_TELEMETRY_UNIT_LEN: usize = 24;

/// Maximum byte length retained for a `BITS.` project title.
pub const MAX_TELEMETRY_PROJECT_LEN: usize = 64;

/// Maximum magnitude accepted for raw numeric APRS telemetry analog values or equation coefficients.
const MAX_TELEMETRY_SCALAR_ABS: f64 = 1.0e12;

/// Exact conversion factor from miles per hour to meters per second (`1609.344 / 3600`).
const MPH_TO_MPS: f64 = 0.447_04;

/// Exact conversion factor from knots to meters per second (`1852 / 3600`, used in compressed WX).
const KNOT_TO_MPS: f64 = 1852.0 / 3600.0;

/// Exact conversion factor from hundredths of an inch to millimeters (`25.4 / 100`).
const HUNDREDTH_INCH_TO_MM: f64 = 0.254;

/// Exact conversion factor from tenths of a millibar (0.1 hPa) to Pascals (`100 / 10`).
const TENTH_MBAR_TO_PA: f64 = 10.0;

/// RFC 8428 §4.5.3 boundary (`2^28`): values strictly greater than this are absolute Unix seconds.
const SENML_ABS_TIME_THRESHOLD_SECS: u64 = 268_435_456;

/// Minimum length of an APRS 1.01 message header (`:` + 9-byte addressee + `:`).
const APRS_MSG_HEADER_LEN: usize = 11;

/// Parsed APRS 1.01 weather report converted to SI units.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AprsWeather {
    /// Wind direction in degrees (`0..=360`, unit `deg`).
    pub wind_dir_deg: Option<f64>,
    /// Sustained wind speed in meters per second (unit `m/s`).
    pub wind_speed_mps: Option<f64>,
    /// Peak wind gust speed in meters per second (unit `m/s`).
    pub wind_gust_mps: Option<f64>,
    /// Ambient temperature in degrees Celsius (unit `Cel`).
    pub temp_cel: Option<f64>,
    /// Rainfall in the last 1 hour in millimeters (unit `mm`).
    pub rain_1h_mm: Option<f64>,
    /// Rainfall in the last 24 hours in millimeters (unit `mm`).
    pub rain_24h_mm: Option<f64>,
    /// Rainfall since local midnight in millimeters (unit `mm`).
    pub rain_midnight_mm: Option<f64>,
    /// Relative humidity in percent (`1..=100`, where APRS `h00` = `100`, unit `%RH`).
    pub humidity_rh: Option<f64>,
    /// Barometric pressure in Pascals (unit `Pa`).
    pub pressure_pa: Option<f64>,
    /// Solar radiation / luminosity in watts per square meter (unit `W/m2`).
    pub luminosity_wm2: Option<f64>,
    /// Station latitude in decimal degrees (`-90..=90`), if present in a position weather packet.
    pub latitude: Option<f64>,
    /// Station longitude in decimal degrees (`-180..=180`), if present in a position weather packet.
    pub longitude: Option<f64>,
    /// Raw APRS timestamp token (`MMDDhhmm` or `DDHHMMz`/`/`/`h`), if present.
    pub raw_timestamp: Option<String>,
}

impl AprsWeather {
    /// Returns `true` if at least one finite meteorological measurement was decoded.
    #[must_use]
    pub fn has_measurements(&self) -> bool {
        [
            self.wind_dir_deg,
            self.wind_speed_mps,
            self.wind_gust_mps,
            self.temp_cel,
            self.rain_1h_mm,
            self.rain_24h_mm,
            self.rain_midnight_mm,
            self.humidity_rh,
            self.pressure_pa,
            self.luminosity_wm2,
        ]
        .into_iter()
        .any(|opt| opt.is_some_and(f64::is_finite))
    }
}

/// Parsed raw APRS 1.01 telemetry packet (`T#seq,a1,a2,a3,a4,a5,bits`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AprsTelemetry {
    /// Telemetry sequence number (`0..=999`).
    pub sequence: u16,
    /// Up to five raw analog channel readings (`a1..a5`).
    pub analog: [Option<f64>; 5],
    /// Optional 8-bit digital word (`b1..b8`, `true` = `'1'`, `false` = `'0'`).
    pub bits: Option<[bool; 8]>,
}

/// Quadratic calibration equation `a * v^2 + b * v + c` from an APRS `EQNS.` frame.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TelemetryEquation {
    pub a: f64,
    pub b: f64,
    pub c: f64,
}

impl Default for TelemetryEquation {
    fn default() -> Self {
        Self {
            a: 0.0,
            b: 1.0,
            c: 0.0,
        }
    }
}

impl TelemetryEquation {
    /// Evaluates `a * raw^2 + b * raw + c`, returning `None` if the result is non-finite.
    #[must_use]
    pub fn evaluate(&self, raw: f64) -> Option<f64> {
        if !raw.is_finite() || !self.a.is_finite() || !self.b.is_finite() || !self.c.is_finite() {
            return None;
        }
        let val = self.a * raw * raw + self.b * raw + self.c;
        if val.is_finite() {
            Some(normalize_zero(val))
        } else {
            None
        }
    }
}

/// Parsed APRS telemetry parameter definition frame (`PARM.`, `UNIT.`, `EQNS.`, `BITS.`).
#[derive(Debug, Clone, PartialEq)]
pub enum TelemetryMetaUpdate {
    /// Channel and digital bit names (`PARM.a1..a5,b1..b8`).
    Parm {
        addressee: String,
        analog_names: [Option<String>; 5],
        bit_names: [Option<String>; 8],
    },
    /// Channel engineering units and digital active labels (`UNIT.u1..u5,l1..l8`).
    Unit {
        addressee: String,
        analog_units: [Option<String>; 5],
        bit_labels: [Option<String>; 8],
    },
    /// Quadratic analog calibration equations (`EQNS.a1,b1,c1,...,a5,b5,c5`).
    Eqns {
        addressee: String,
        equations: [Option<TelemetryEquation>; 5],
    },
    /// Digital bit active polarity sense and optional project title (`BITS.bbbbbbbb,title`).
    Bits {
        addressee: String,
        sense: [bool; 8],
        project: Option<String>,
    },
}

impl TelemetryMetaUpdate {
    /// Returns the normalized APRS addressee carried in the metadata message header.
    #[must_use]
    pub fn addressee(&self) -> &str {
        match self {
            Self::Parm { addressee, .. }
            | Self::Unit { addressee, .. }
            | Self::Eqns { addressee, .. }
            | Self::Bits { addressee, .. } => addressee,
        }
    }
}

/// Merged per-station telemetry metadata cached from `PARM.`, `UNIT.`, `EQNS.`, and `BITS.`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StationTelemetryMeta {
    pub analog_names: [Option<String>; 5],
    pub bit_names: [Option<String>; 8],
    pub analog_units: [Option<String>; 5],
    pub bit_labels: [Option<String>; 8],
    pub equations: [Option<TelemetryEquation>; 5],
    pub bit_sense: Option<[bool; 8]>,
    pub project: Option<String>,
}

impl StationTelemetryMeta {
    /// Merges a single `PARM.`, `UNIT.`, `EQNS.`, or `BITS.` update into this station's metadata.
    pub fn apply(&mut self, update: TelemetryMetaUpdate) {
        match update {
            TelemetryMetaUpdate::Parm {
                analog_names,
                bit_names,
                ..
            } => {
                self.analog_names = analog_names;
                self.bit_names = bit_names;
            }
            TelemetryMetaUpdate::Unit {
                analog_units,
                bit_labels,
                ..
            } => {
                self.analog_units = analog_units;
                self.bit_labels = bit_labels;
            }
            TelemetryMetaUpdate::Eqns { equations, .. } => {
                self.equations = equations;
            }
            TelemetryMetaUpdate::Bits { sense, project, .. } => {
                self.bit_sense = Some(sense);
                self.project = project;
            }
        }
    }

    /// Returns `true` if any metadata field has been populated.
    #[must_use]
    pub fn has_any(&self) -> bool {
        self.analog_names.iter().any(Option::is_some)
            || self.bit_names.iter().any(Option::is_some)
            || self.analog_units.iter().any(Option::is_some)
            || self.bit_labels.iter().any(Option::is_some)
            || self.equations.iter().any(Option::is_some)
            || self.bit_sense.is_some()
            || self.project.is_some()
    }
}

struct StationTelemetryMetaEntry {
    meta: StationTelemetryMeta,
    updated_at: Instant,
    seq: u64,
}

/// Bounded TTL cache storing per-station APRS telemetry metadata keyed strictly by `ax25.source`.
pub struct TelemetryMetaCache {
    ttl: Duration,
    max_stations: usize,
    next_seq: u64,
    stations: HashMap<String, StationTelemetryMetaEntry>,
    order: VecDeque<(Instant, u64, String)>,
}

impl TelemetryMetaCache {
    /// Creates a new bounded [`TelemetryMetaCache`] with the given TTL and station capacity.
    #[must_use]
    pub fn new(ttl: Duration, max_stations: usize) -> Self {
        Self {
            ttl,
            max_stations: max_stations.max(1),
            next_seq: 0,
            stations: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Evicts all expired entries relative to `now`.
    pub fn prune_expired(&mut self, now: Instant) {
        while let Some((ts, _, _)) = self.order.front() {
            if now.saturating_duration_since(*ts) >= self.ttl {
                if let Some((_, evicted_seq, evicted_station)) = self.order.pop_front()
                    && self
                        .stations
                        .get(&evicted_station)
                        .is_some_and(|e| e.seq == evicted_seq)
                {
                    self.stations.remove(&evicted_station);
                }
            } else {
                break;
            }
        }
    }

    fn compact_order_if_needed(&mut self) {
        let limit = self.max_stations.saturating_mul(4).max(16);
        if self.order.len() > limit {
            let stations = &self.stations;
            self.order
                .retain(|(_, seq, key)| stations.get(key).is_some_and(|e| e.seq == *seq));
        }
    }

    /// Merges a telemetry metadata update for `station` (normalized `ax25.source`),
    /// enforcing TTL expiration and bounded `max_stations` eviction.
    pub fn update(&mut self, station: &str, update: TelemetryMetaUpdate, now: Instant) {
        self.prune_expired(now);

        if !self.stations.contains_key(station) {
            while self.stations.len() >= self.max_stations {
                if let Some((_, evicted_seq, evicted_station)) = self.order.pop_front() {
                    if self
                        .stations
                        .get(&evicted_station)
                        .is_some_and(|e| e.seq == evicted_seq)
                    {
                        self.stations.remove(&evicted_station);
                    }
                } else {
                    self.stations.clear();
                    break;
                }
            }
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let entry =
            self.stations
                .entry(station.to_string())
                .or_insert_with(|| StationTelemetryMetaEntry {
                    meta: StationTelemetryMeta::default(),
                    updated_at: now,
                    seq,
                });
        entry.meta.apply(update);
        entry.updated_at = now;
        entry.seq = seq;
        self.order.push_back((now, seq, station.to_string()));
        self.compact_order_if_needed();
    }

    /// Looks up non-expired telemetry metadata for `station`.
    pub fn get(&mut self, station: &str, now: Instant) -> Option<&StationTelemetryMeta> {
        self.prune_expired(now);
        self.stations
            .get(station)
            .filter(|e| now.saturating_duration_since(e.updated_at) < self.ttl)
            .map(|e| &e.meta)
    }

    /// Returns the number of cached stations currently retained.
    #[must_use]
    pub fn len(&self) -> usize {
        self.stations.len()
    }

    /// Returns the configured maximum number of cached stations (`>= 1`).
    #[must_use]
    pub const fn max_stations(&self) -> usize {
        self.max_stations
    }

    /// Returns the current number of entries in the internal eviction order queue.
    #[must_use]
    pub fn queue_len(&self) -> usize {
        self.order.len()
    }

    /// Returns `true` when no stations are cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.stations.is_empty()
    }
}

/// Calibrated and labeled APRS telemetry ready for both Rego inspection and SenML encoding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResolvedTelemetry {
    /// Telemetry sequence number (`0..=999`).
    pub sequence: u16,
    /// Calibrated analog values after applying cached `EQNS.` (or raw values if no `EQNS.`).
    pub analog: [Option<f64>; 5],
    /// Raw uncalibrated analog values from `T#seq,a1..a5`.
    pub raw_analog: [Option<f64>; 5],
    /// RFC 8428-safe deduplicated analog channel names (from `PARM.` or `a1..a5`).
    pub channel_names: [String; 5],
    /// Optional engineering units for analog channels (from `UNIT.`).
    pub channel_units: [Option<String>; 5],
    /// Effective digital bit states after applying cached `BITS.` polarity sense.
    pub bits: Option<[bool; 8]>,
    /// RFC 8428-safe deduplicated digital bit names (from `PARM.` or `b1..b8`).
    pub bit_names: [String; 8],
    /// `true` if any cached `PARM.`/`UNIT.`/`EQNS.`/`BITS.` metadata was applied.
    pub has_metadata: bool,
}

#[derive(Debug, Serialize)]
struct SenmlRecord {
    #[serde(skip_serializing_if = "Option::is_none")]
    bn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bt: Option<f64>,
    n: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    u: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    v: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vb: Option<bool>,
}

#[inline]
fn normalize_zero(v: f64) -> f64 {
    if v == 0.0 { 0.0 } else { v }
}

fn trim_trailing_crlf(info: &[u8]) -> &[u8] {
    let mut end = info.len();
    while end > 0 && matches!(info[end - 1], b'\r' | b'\n') {
        end -= 1;
    }
    &info[..end]
}

fn parse_ascii_digits_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut acc: u32 = 0;
    for &b in bytes {
        acc = acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(acc)
}

fn parse_opt_wx_u32(bytes: &[u8]) -> std::result::Result<Option<u32>, ()> {
    if bytes.is_empty() {
        return Err(());
    }
    if bytes.iter().all(|&b| b == b'.') || bytes.iter().all(|&b| b == b' ') {
        return Ok(None);
    }
    parse_ascii_digits_u32(bytes).map(Some).ok_or(())
}

fn parse_opt_wx_signed_3(bytes: &[u8]) -> std::result::Result<Option<i32>, ()> {
    if bytes.len() != 3 {
        return Err(());
    }
    if bytes.iter().all(|&b| b == b'.') || bytes.iter().all(|&b| b == b' ') {
        return Ok(None);
    }
    if bytes[0] == b'-' {
        let mag = parse_ascii_digits_u32(&bytes[1..3]).ok_or(())?;
        let signed = i32::try_from(mag).map_err(|_| ())?;
        return Ok(Some(-signed));
    }
    let val = parse_ascii_digits_u32(bytes).ok_or(())?;
    i32::try_from(val).map(Some).map_err(|_| ())
}

fn is_valid_aprs_7byte_timestamp(bytes: &[u8]) -> bool {
    if bytes.len() != 7 {
        return false;
    }
    let indicator = bytes[6];
    if !matches!(indicator, b'z' | b'/' | b'h') {
        return false;
    }
    let Some(a) = parse_ascii_digits_u32(&bytes[0..2]) else {
        return false;
    };
    let Some(b) = parse_ascii_digits_u32(&bytes[2..4]) else {
        return false;
    };
    let Some(c) = parse_ascii_digits_u32(&bytes[4..6]) else {
        return false;
    };
    if indicator == b'h' {
        // HHMMSSh
        a <= 23 && b <= 59 && c <= 59
    } else {
        // DDHHMMz or DDHHMM/
        (1..=31).contains(&a) && b <= 23 && c <= 59
    }
}

fn is_valid_positionless_timestamp(bytes: &[u8]) -> bool {
    if bytes.len() != 8 {
        return false;
    }
    let Some(mm) = parse_ascii_digits_u32(&bytes[0..2]) else {
        return false;
    };
    let Some(dd) = parse_ascii_digits_u32(&bytes[2..4]) else {
        return false;
    };
    let Some(hh) = parse_ascii_digits_u32(&bytes[4..6]) else {
        return false;
    };
    let Some(min) = parse_ascii_digits_u32(&bytes[6..8]) else {
        return false;
    };
    (1..=12).contains(&mm) && (1..=31).contains(&dd) && hh <= 23 && min <= 59
}

fn parse_ambiguity_digits_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc: u32 = 0;
    let mut saw_space = false;
    for &b in bytes {
        if b == b' ' {
            saw_space = true;
            acc = acc.checked_mul(10)?;
        } else if b.is_ascii_digit() && !saw_space {
            acc = acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
        } else {
            return None;
        }
    }
    Some(acc)
}

fn parse_uncompressed_lat(bytes: &[u8]) -> Option<f64> {
    // DDMM.MMN (8 bytes)
    if bytes.len() != 8 || bytes[4] != b'.' {
        return None;
    }
    let hemi = bytes[7];
    if !matches!(hemi, b'N' | b'S') {
        return None;
    }
    let deg = parse_ascii_digits_u32(&bytes[0..2])?;
    let min_whole = parse_ambiguity_digits_u32(&bytes[2..4])?;
    let min_frac = parse_ambiguity_digits_u32(&bytes[5..7])?;
    if deg > 90 || min_whole >= 60 || min_frac >= 100 {
        return None;
    }
    let minutes = f64::from(min_whole) + f64::from(min_frac) / 100.0;
    let mut lat = f64::from(deg) + minutes / 60.0;
    if lat > 90.0 || !lat.is_finite() {
        return None;
    }
    if hemi == b'S' {
        lat = -lat;
    }
    Some(normalize_zero(lat))
}

fn parse_uncompressed_lon(bytes: &[u8]) -> Option<f64> {
    // DDDMM.MMW (9 bytes)
    if bytes.len() != 9 || bytes[5] != b'.' {
        return None;
    }
    let hemi = bytes[8];
    if !matches!(hemi, b'E' | b'W') {
        return None;
    }
    let deg = parse_ascii_digits_u32(&bytes[0..3])?;
    let min_whole = parse_ambiguity_digits_u32(&bytes[3..5])?;
    let min_frac = parse_ambiguity_digits_u32(&bytes[6..8])?;
    if deg > 180 || min_whole >= 60 || min_frac >= 100 {
        return None;
    }
    let minutes = f64::from(min_whole) + f64::from(min_frac) / 100.0;
    let mut lon = f64::from(deg) + minutes / 60.0;
    if lon > 180.0 || !lon.is_finite() {
        return None;
    }
    if hemi == b'W' {
        lon = -lon;
    }
    Some(normalize_zero(lon))
}

fn is_valid_symbol_table(b: u8) -> bool {
    matches!(b, b'/' | b'\\' | b'A'..=b'Z' | b'0'..=b'9')
}

fn is_valid_compressed_symbol_table(b: u8) -> bool {
    matches!(b, b'/' | b'\\' | b'A'..=b'Z' | b'a'..=b'j')
}

fn decode_base91_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.len() != 4 {
        return None;
    }
    let mut acc: u32 = 0;
    for &b in bytes {
        if !(33..=123).contains(&b) {
            return None;
        }
        acc = acc.checked_mul(91)?.checked_add(u32::from(b - 33))?;
    }
    Some(acc)
}

/// Parses an APRS 1.01 weather report (`_MMDDhhmm...` or `!`/`=`/`/`/`@` position with `_` symbol)
/// and converts imperial measurements to SI units.
pub fn parse_aprs_weather(info: &[u8]) -> Result<AprsWeather> {
    let trimmed = trim_trailing_crlf(info);
    if trimmed.is_empty() {
        return Err(AprsClaError::Aprs("empty APRS weather payload".to_string()));
    }
    if trimmed.len() > MAX_APRS_SENSOR_INFO_LEN {
        return Err(AprsClaError::Aprs(format!(
            "APRS weather payload length {} exceeds maximum {MAX_APRS_SENSOR_INFO_LEN}",
            trimmed.len()
        )));
    }
    if trimmed.iter().any(|&b| !(0x20..=0x7E).contains(&b)) {
        return Err(AprsClaError::Aprs(
            "non-printable ASCII byte in APRS weather payload".to_string(),
        ));
    }

    let mut weather = AprsWeather::default();
    let mut wind_from_header = false;
    let wx_body: &[u8];

    match trimmed[0] {
        b'_' => {
            if trimmed.len() < 9 || !is_valid_positionless_timestamp(&trimmed[1..9]) {
                return Err(AprsClaError::Aprs(
                    "invalid positionless APRS weather timestamp (_MMDDhhmm)".to_string(),
                ));
            }
            let ts = std::str::from_utf8(&trimmed[1..9])
                .map_err(|_| AprsClaError::Aprs("non-UTF8 weather timestamp".to_string()))?;
            weather.raw_timestamp = Some(ts.to_string());
            wx_body = &trimmed[9..];
        }
        b'!' | b'=' | b'/' | b'@' => {
            let pos_offset = if matches!(trimmed[0], b'/' | b'@') {
                if trimmed.len() < 8 || !is_valid_aprs_7byte_timestamp(&trimmed[1..8]) {
                    return Err(AprsClaError::Aprs(
                        "invalid APRS position weather timestamp".to_string(),
                    ));
                }
                let ts = std::str::from_utf8(&trimmed[1..8])
                    .map_err(|_| AprsClaError::Aprs("non-UTF8 position timestamp".to_string()))?;
                weather.raw_timestamp = Some(ts.to_string());
                8
            } else {
                1
            };

            let pos_slice = trimmed.get(pos_offset..).unwrap_or_default();
            if pos_slice.len() >= 19
                && pos_slice[0].is_ascii_digit()
                && is_valid_symbol_table(pos_slice[8])
                && pos_slice[18] == b'_'
            {
                let lat = parse_uncompressed_lat(&pos_slice[0..8]).ok_or_else(|| {
                    AprsClaError::Aprs("invalid uncompressed APRS latitude".to_string())
                })?;
                let lon = parse_uncompressed_lon(&pos_slice[9..18]).ok_or_else(|| {
                    AprsClaError::Aprs("invalid uncompressed APRS longitude".to_string())
                })?;
                weather.latitude = Some(lat);
                weather.longitude = Some(lon);

                let after_sym = &pos_slice[19..];
                if after_sym.len() >= 7 && after_sym[3] == b'/' {
                    if let (Ok(dir_opt), Ok(spd_opt)) = (
                        parse_opt_wx_u32(&after_sym[0..3]),
                        parse_opt_wx_u32(&after_sym[4..7]),
                    ) {
                        if let Some(dir) = dir_opt {
                            if dir > 360 {
                                return Err(AprsClaError::Aprs(format!(
                                    "APRS wind direction {dir} exceeds 360 degrees"
                                )));
                            }
                            weather.wind_dir_deg = Some(f64::from(dir));
                        }
                        if let Some(spd_mph) = spd_opt {
                            weather.wind_speed_mps =
                                Some(normalize_zero(f64::from(spd_mph) * MPH_TO_MPS));
                        }
                        wind_from_header = true;
                        wx_body = &after_sym[7..];
                    } else {
                        wx_body = after_sym;
                    }
                } else {
                    wx_body = after_sym;
                }
            } else if pos_slice.len() >= 13
                && is_valid_compressed_symbol_table(pos_slice[0])
                && pos_slice[9] == b'_'
            {
                let y = decode_base91_u32(&pos_slice[1..5]).ok_or_else(|| {
                    AprsClaError::Aprs("invalid compressed APRS latitude".to_string())
                })?;
                let x = decode_base91_u32(&pos_slice[5..9]).ok_or_else(|| {
                    AprsClaError::Aprs("invalid compressed APRS longitude".to_string())
                })?;
                let lat = 90.0 - (f64::from(y) / 380_926.0);
                let lon = -180.0 + (f64::from(x) / 190_463.0);
                if !(-90.0..=90.0).contains(&lat)
                    || !(-180.0..=180.0).contains(&lon)
                    || !lat.is_finite()
                    || !lon.is_finite()
                {
                    return Err(AprsClaError::Aprs(
                        "compressed APRS coordinates out of range".to_string(),
                    ));
                }
                weather.latitude = Some(normalize_zero(lat));
                weather.longitude = Some(normalize_zero(lon));

                // Bytes 10..13 are compressed `csT`: if `c` is in 33..=122 (not space/dot) and
                // compression type `T` indicates course/speed (bits 3..4 != 0b10), decode wind.
                let c_byte = pos_slice[10];
                let s_byte = pos_slice[11];
                let t_byte = pos_slice[12];
                if (33..=122).contains(&c_byte)
                    && (33..=123).contains(&s_byte)
                    && (33..=123).contains(&t_byte)
                {
                    let nmea_bits = (t_byte - 33) & 0x18;
                    if nmea_bits != 0x10 {
                        let dir = u32::from(c_byte - 33) * 4;
                        let knots = 1.08_f64.powi(i32::from(s_byte - 33)) - 1.0;
                        let mps = knots * KNOT_TO_MPS;
                        if dir <= 360 {
                            weather.wind_dir_deg = Some(f64::from(dir));
                        }
                        if mps.is_finite() && mps >= 0.0 {
                            weather.wind_speed_mps = Some(normalize_zero(mps));
                        }
                        wind_from_header = true;
                    }
                }
                wx_body = &pos_slice[13..];
            } else {
                return Err(AprsClaError::Aprs(
                    "APRS position packet is not a weather report (missing '_' symbol)".to_string(),
                ));
            }
        }
        _ => {
            return Err(AprsClaError::Aprs(
                "not an APRS weather Data Type Identifier".to_string(),
            ));
        }
    }

    parse_weather_tags(wx_body, &mut weather, wind_from_header)?;

    if !weather.has_measurements() {
        return Err(AprsClaError::Aprs(
            "APRS weather packet contains no valid measurements".to_string(),
        ));
    }

    Ok(weather)
}

fn parse_weather_tags(
    body: &[u8],
    weather: &mut AprsWeather,
    wind_from_header: bool,
) -> Result<()> {
    let mut i = 0usize;
    let mut seen_temp = false;

    while i < body.len() {
        match body[i] {
            b'c' if i + 4 <= body.len() => {
                if let Ok(opt) = parse_opt_wx_u32(&body[i + 1..i + 4]) {
                    if let Some(dir) = opt {
                        if dir > 360 {
                            return Err(AprsClaError::Aprs(format!(
                                "APRS wind direction {dir} exceeds 360 degrees"
                            )));
                        }
                        weather.wind_dir_deg = Some(f64::from(dir));
                    }
                    i += 4;
                } else {
                    break;
                }
            }
            b's' if i + 4 <= body.len() => {
                if let Ok(opt) = parse_opt_wx_u32(&body[i + 1..i + 4]) {
                    // Per APRS 1.01 Ch. 12: `s` before `t` (when wind header was not `ddd/sss`)
                    // is sustained wind speed (mph); `s` after `t` is 24h snowfall.
                    if !seen_temp
                        && !wind_from_header
                        && weather.wind_speed_mps.is_none()
                        && let Some(mph) = opt
                    {
                        weather.wind_speed_mps = Some(normalize_zero(f64::from(mph) * MPH_TO_MPS));
                    }
                    i += 4;
                } else {
                    break;
                }
            }
            b'g' if i + 4 <= body.len() => {
                if let Ok(opt) = parse_opt_wx_u32(&body[i + 1..i + 4]) {
                    if let Some(mph) = opt {
                        weather.wind_gust_mps = Some(normalize_zero(f64::from(mph) * MPH_TO_MPS));
                    }
                    i += 4;
                } else {
                    break;
                }
            }
            b't' if i + 4 <= body.len() => {
                if let Ok(opt) = parse_opt_wx_signed_3(&body[i + 1..i + 4]) {
                    seen_temp = true;
                    if let Some(deg_f) = opt {
                        let cel = (f64::from(deg_f) - 32.0) * 5.0 / 9.0;
                        if cel.is_finite() {
                            weather.temp_cel = Some(normalize_zero(cel));
                        }
                    }
                    i += 4;
                } else {
                    break;
                }
            }
            b'r' if i + 4 <= body.len() => {
                if let Ok(opt) = parse_opt_wx_u32(&body[i + 1..i + 4]) {
                    if let Some(h_in) = opt {
                        weather.rain_1h_mm =
                            Some(normalize_zero(f64::from(h_in) * HUNDREDTH_INCH_TO_MM));
                    }
                    i += 4;
                } else {
                    break;
                }
            }
            b'p' if i + 4 <= body.len() => {
                if let Ok(opt) = parse_opt_wx_u32(&body[i + 1..i + 4]) {
                    if let Some(h_in) = opt {
                        weather.rain_24h_mm =
                            Some(normalize_zero(f64::from(h_in) * HUNDREDTH_INCH_TO_MM));
                    }
                    i += 4;
                } else {
                    break;
                }
            }
            b'P' if i + 4 <= body.len() => {
                if let Ok(opt) = parse_opt_wx_u32(&body[i + 1..i + 4]) {
                    if let Some(h_in) = opt {
                        weather.rain_midnight_mm =
                            Some(normalize_zero(f64::from(h_in) * HUNDREDTH_INCH_TO_MM));
                    }
                    i += 4;
                } else {
                    break;
                }
            }
            b'h' if i + 3 <= body.len() => {
                if let Ok(opt) = parse_opt_wx_u32(&body[i + 1..i + 3]) {
                    if let Some(h) = opt {
                        // APRS 1.01 Ch. 12: `h00` denotes 100% relative humidity.
                        let rh = if h == 0 { 100.0 } else { f64::from(h) };
                        weather.humidity_rh = Some(rh);
                    }
                    i += 3;
                } else {
                    break;
                }
            }
            b'b' if i + 6 <= body.len() => {
                if let Ok(opt) = parse_opt_wx_u32(&body[i + 1..i + 6]) {
                    if let Some(tenths_mbar) = opt {
                        weather.pressure_pa =
                            Some(normalize_zero(f64::from(tenths_mbar) * TENTH_MBAR_TO_PA));
                    }
                    i += 6;
                } else {
                    break;
                }
            }
            b'L' if i + 4 <= body.len() => {
                if let Ok(opt) = parse_opt_wx_u32(&body[i + 1..i + 4]) {
                    if let Some(wm2) = opt {
                        weather.luminosity_wm2 = Some(f64::from(wm2));
                    }
                    i += 4;
                } else {
                    break;
                }
            }
            b'l' if i + 4 <= body.len() => {
                if let Ok(opt) = parse_opt_wx_u32(&body[i + 1..i + 4]) {
                    if let Some(wm2) = opt {
                        weather.luminosity_wm2 = Some(f64::from(wm2) + 1000.0);
                    }
                    i += 4;
                } else {
                    break;
                }
            }
            b'#' if i + 4 <= body.len() => {
                // Raw rain counter (Peet/Ultimeter): skip cleanly if 3 digits/dots.
                if parse_opt_wx_u32(&body[i + 1..i + 4]).is_ok() {
                    i += 4;
                } else {
                    break;
                }
            }
            _ => break,
        }
    }

    Ok(())
}

fn parse_finite_scalar(raw: &str) -> Result<f64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AprsClaError::Aprs("empty numeric telemetry field".into()));
    }
    let val: f64 = trimmed
        .parse()
        .map_err(|_| AprsClaError::Aprs(format!("invalid numeric telemetry value '{trimmed}'")))?;
    if !val.is_finite() || val.abs() > MAX_TELEMETRY_SCALAR_ABS {
        return Err(AprsClaError::Aprs(format!(
            "telemetry numeric value '{trimmed}' is non-finite or out of range"
        )));
    }
    Ok(normalize_zero(val))
}

fn parse_8_bits(bytes: &[u8]) -> Option<[bool; 8]> {
    if bytes.len() < 8 {
        return None;
    }
    let mut bits = [false; 8];
    for (dst, &b) in bits.iter_mut().zip(&bytes[..8]) {
        match b {
            b'0' => *dst = false,
            b'1' => *dst = true,
            _ => return None,
        }
    }
    Some(bits)
}

/// Parses an APRS 1.01 telemetry data packet (`T#seq,a1,a2,a3,a4,a5,bbbbbbbb[comment]`).
pub fn parse_aprs_telemetry(info: &[u8]) -> Result<AprsTelemetry> {
    let trimmed = trim_trailing_crlf(info);
    if !trimmed.starts_with(b"T#") {
        return Err(AprsClaError::Aprs(
            "not an APRS telemetry packet (missing 'T#' prefix)".to_string(),
        ));
    }
    if trimmed.len() > MAX_APRS_SENSOR_INFO_LEN {
        return Err(AprsClaError::Aprs(format!(
            "APRS telemetry payload length {} exceeds maximum {MAX_APRS_SENSOR_INFO_LEN}",
            trimmed.len()
        )));
    }
    if trimmed.iter().any(|&b| !(0x20..=0x7E).contains(&b)) {
        return Err(AprsClaError::Aprs(
            "non-printable ASCII byte in APRS telemetry payload".to_string(),
        ));
    }

    let body = std::str::from_utf8(&trimmed[2..])
        .map_err(|_| AprsClaError::Aprs("invalid UTF-8 in APRS telemetry payload".to_string()))?;

    let parts: Vec<&str> = body.splitn(7, ',').collect();
    if parts.len() < 6 {
        return Err(AprsClaError::Aprs(
            "APRS telemetry packet requires at least sequence and 5 analog fields".to_string(),
        ));
    }

    let seq_str = parts[0];
    if seq_str.is_empty() || seq_str.len() > 3 || !seq_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AprsClaError::Aprs(format!(
            "invalid APRS telemetry sequence '{seq_str}'"
        )));
    }
    let sequence: u16 = seq_str
        .parse()
        .map_err(|_| AprsClaError::Aprs(format!("invalid APRS telemetry sequence '{seq_str}'")))?;
    if sequence > 999 {
        return Err(AprsClaError::Aprs(format!(
            "APRS telemetry sequence {sequence} exceeds 999"
        )));
    }

    let mut analog = [None; 5];
    for (idx, field) in parts[1..6].iter().enumerate() {
        let f = field.trim();
        if !f.is_empty() {
            analog[idx] = Some(parse_finite_scalar(f)?);
        }
    }

    let bits = if let Some(&bits_part) = parts.get(6) {
        let trimmed_bits = bits_part.trim_start();
        if trimmed_bits.is_empty() {
            None
        } else {
            let b = trimmed_bits.as_bytes();
            let parsed = parse_8_bits(b).ok_or_else(|| {
                AprsClaError::Aprs("invalid 8-bit digital word in APRS telemetry".to_string())
            })?;
            // Reject 9+ consecutive binary digits (malformed bitfield).
            if b.get(8).is_some_and(|&ch| matches!(ch, b'0' | b'1')) {
                return Err(AprsClaError::Aprs(
                    "APRS telemetry digital bitfield exceeds 8 bits".to_string(),
                ));
            }
            Some(parsed)
        }
    } else {
        None
    };

    if analog.iter().all(Option::is_none) && bits.is_none() {
        return Err(AprsClaError::Aprs(
            "APRS telemetry packet contains no analog or digital measurements".to_string(),
        ));
    }

    Ok(AprsTelemetry {
        sequence,
        analog,
        bits,
    })
}

fn strip_optional_trailing_msgno(body: &str) -> &str {
    if let Some((prefix, suffix)) = body.rsplit_once('{') {
        let msgno_part = suffix.split_once('}').map_or(suffix, |(m, _)| m);
        if is_valid_msgno(msgno_part) {
            return prefix;
        }
    }
    body
}

fn sanitize_bounded_ascii_field(raw: &str, max_len: usize) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(trimmed.len().min(max_len));
    for ch in trimmed.chars() {
        if out.len() >= max_len {
            break;
        }
        if ch.is_ascii() && (0x20..=0x7E).contains(&(ch as u8)) {
            out.push(ch);
        }
    }
    let cleaned = out.trim();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.to_string())
    }
}

/// Parses an APRS 1.01 telemetry metadata message (`:ADDR9    :PARM.`, `UNIT.`, `EQNS.`, `BITS.`).
///
/// Returns `Ok(None)` for packets that are not telemetry metadata definitions (such as standard
/// APRS text messages, `ack`/`rej`, weather reports, or `T#` frames), and `Err(...)` when a
/// `PARM.`/`UNIT.`/`EQNS.`/`BITS.` prefix is present with malformed content.
pub fn parse_aprs_telemetry_meta(info: &[u8]) -> Result<Option<TelemetryMetaUpdate>> {
    let trimmed = trim_trailing_crlf(info);
    if trimmed.len() < APRS_MSG_HEADER_LEN || trimmed[0] != b':' || trimmed[10] != b':' {
        return Ok(None);
    }

    let raw_body = &trimmed[11..];
    let is_meta_prefix = raw_body.starts_with(b"PARM.")
        || raw_body.starts_with(b"UNIT.")
        || raw_body.starts_with(b"EQNS.")
        || raw_body.starts_with(b"BITS.");
    if !is_meta_prefix {
        return Ok(None);
    }

    if trimmed.len() > MAX_APRS_SENSOR_INFO_LEN {
        return Err(AprsClaError::Aprs(format!(
            "APRS telemetry metadata length {} exceeds maximum {MAX_APRS_SENSOR_INFO_LEN}",
            trimmed.len()
        )));
    }
    if trimmed.iter().any(|&b| !(0x20..=0x7E).contains(&b)) {
        return Err(AprsClaError::Aprs(
            "non-printable ASCII byte in APRS telemetry metadata".to_string(),
        ));
    }

    let addr_raw = std::str::from_utf8(&trimmed[1..10])
        .map_err(|_| AprsClaError::Aprs("invalid UTF-8 in telemetry metadata addressee".into()))?;
    let addressee = normalize_aprs_addressee(addr_raw)?;

    let body_full = std::str::from_utf8(raw_body)
        .map_err(|_| AprsClaError::Aprs("invalid UTF-8 in telemetry metadata body".into()))?;
    let body = strip_optional_trailing_msgno(body_full);

    if let Some(rest) = body.strip_prefix("PARM.") {
        let mut analog_names: [Option<String>; 5] = Default::default();
        let mut bit_names: [Option<String>; 8] = Default::default();
        for (idx, part) in rest.split(',').take(13).enumerate() {
            let val = sanitize_bounded_ascii_field(part, MAX_TELEMETRY_PARM_LEN);
            if idx < 5 {
                analog_names[idx] = val;
            } else {
                bit_names[idx - 5] = val;
            }
        }
        return Ok(Some(TelemetryMetaUpdate::Parm {
            addressee,
            analog_names,
            bit_names,
        }));
    }

    if let Some(rest) = body.strip_prefix("UNIT.") {
        let mut analog_units: [Option<String>; 5] = Default::default();
        let mut bit_labels: [Option<String>; 8] = Default::default();
        for (idx, part) in rest.split(',').take(13).enumerate() {
            let val = sanitize_bounded_ascii_field(part, MAX_TELEMETRY_UNIT_LEN);
            if idx < 5 {
                analog_units[idx] = val;
            } else {
                bit_labels[idx - 5] = val;
            }
        }
        return Ok(Some(TelemetryMetaUpdate::Unit {
            addressee,
            analog_units,
            bit_labels,
        }));
    }

    if let Some(rest) = body.strip_prefix("EQNS.") {
        let fields: Vec<&str> = rest.split(',').take(15).collect();
        let mut equations: [Option<TelemetryEquation>; 5] = [None; 5];
        for (ch, eq_slot) in equations.iter_mut().enumerate() {
            let base = ch * 3;
            let a_raw = fields.get(base).copied().unwrap_or("").trim();
            let b_raw = fields.get(base + 1).copied().unwrap_or("").trim();
            let c_raw = fields.get(base + 2).copied().unwrap_or("").trim();
            if a_raw.is_empty() && b_raw.is_empty() && c_raw.is_empty() {
                continue;
            }
            let a = if a_raw.is_empty() {
                0.0
            } else {
                parse_finite_scalar(a_raw)?
            };
            let b = if b_raw.is_empty() {
                1.0
            } else {
                parse_finite_scalar(b_raw)?
            };
            let c = if c_raw.is_empty() {
                0.0
            } else {
                parse_finite_scalar(c_raw)?
            };
            *eq_slot = Some(TelemetryEquation { a, b, c });
        }
        return Ok(Some(TelemetryMetaUpdate::Eqns {
            addressee,
            equations,
        }));
    }

    if let Some(rest) = body.strip_prefix("BITS.") {
        let rest = rest.trim_end();
        let rest_bytes = rest.as_bytes();
        let sense = parse_8_bits(rest_bytes).ok_or_else(|| {
            AprsClaError::Aprs("invalid 8-bit polarity word in APRS BITS. frame".to_string())
        })?;
        let project = if rest_bytes.len() == 8 {
            None
        } else if rest_bytes.get(8) == Some(&b',') {
            sanitize_bounded_ascii_field(&rest[9..], MAX_TELEMETRY_PROJECT_LEN)
        } else {
            return Err(AprsClaError::Aprs(
                "APRS BITS. frame must contain 8 binary digits optionally followed by ',title'"
                    .to_string(),
            ));
        };
        return Ok(Some(TelemetryMetaUpdate::Bits {
            addressee,
            sense,
            project,
        }));
    }

    Ok(None)
}

/// Sanitizes an APRS `PARM.` label into an RFC 8428 §4.5.1 safe metric suffix.
fn sanitize_senml_metric_segment(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len().min(MAX_TELEMETRY_PARM_LEN));
    let mut prev_underscore = false;

    for ch in raw.trim().chars() {
        if out.len() >= MAX_TELEMETRY_PARM_LEN {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | ':' | '.' | '/' | '_') {
            out.push(ch);
            prev_underscore = ch == '_';
        } else if ch.is_ascii_whitespace() && !out.is_empty() && !prev_underscore {
            out.push('_');
            prev_underscore = true;
        }
    }

    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn unique_metric_name(
    preferred: Option<&str>,
    fallback: &str,
    used: &mut HashSet<String>,
) -> String {
    let candidate = preferred
        .and_then(sanitize_senml_metric_segment)
        .unwrap_or_else(|| fallback.to_string());
    if used.insert(candidate.clone()) {
        return candidate;
    }
    let disambiguated = format!("{candidate}_{fallback}");
    if used.insert(disambiguated.clone()) {
        return disambiguated;
    }
    let fallback_owned = fallback.to_string();
    if used.insert(fallback_owned.clone()) {
        return fallback_owned;
    }
    let mut suffix: u32 = 2;
    loop {
        let numbered = format!("{fallback}_{suffix}");
        if used.insert(numbered.clone()) {
            return numbered;
        }
        suffix = suffix.saturating_add(1);
    }
}

/// Applies optional cached per-station `PARM.`/`UNIT.`/`EQNS.`/`BITS.` metadata to a parsed
/// [`AprsTelemetry`] frame, verifying every resulting numeric measurement is strictly finite.
pub fn resolve_telemetry(
    raw: &AprsTelemetry,
    meta: Option<&StationTelemetryMeta>,
) -> Result<ResolvedTelemetry> {
    let mut used_names = HashSet::with_capacity(13);
    let mut analog = [None; 5];
    let mut channel_names = std::array::from_fn(|i| format!("a{}", i + 1));
    let mut channel_units: [Option<String>; 5] = Default::default();

    for i in 0..5 {
        let fallback = format!("a{}", i + 1);
        let preferred = meta.and_then(|m| m.analog_names[i].as_deref());
        channel_names[i] = unique_metric_name(preferred, &fallback, &mut used_names);
        channel_units[i] = meta.and_then(|m| m.analog_units[i].clone());

        if let Some(raw_val) = raw.analog[i] {
            let eq = meta.and_then(|m| m.equations[i]).unwrap_or_default();
            let calibrated = eq.evaluate(raw_val).ok_or_else(|| {
                AprsClaError::Aprs(format!(
                    "APRS telemetry channel a{} produced non-finite calibrated value",
                    i + 1
                ))
            })?;
            analog[i] = Some(calibrated);
        }
    }

    let mut bit_names = std::array::from_fn(|i| format!("b{}", i + 1));
    for (j, slot) in bit_names.iter_mut().enumerate() {
        let fallback = format!("b{}", j + 1);
        let preferred = meta.and_then(|m| m.bit_names[j].as_deref());
        *slot = unique_metric_name(preferred, &fallback, &mut used_names);
    }

    let bits = raw.bits.map(|raw_bits| {
        let sense = meta.and_then(|m| m.bit_sense).unwrap_or([true; 8]);
        let mut effective = [false; 8];
        for j in 0..8 {
            effective[j] = raw_bits[j] == sense[j];
        }
        effective
    });

    Ok(ResolvedTelemetry {
        sequence: raw.sequence,
        analog,
        raw_analog: raw.analog,
        channel_names,
        channel_units,
        bits,
        bit_names,
        has_metadata: meta.is_some_and(StationTelemetryMeta::has_any),
    })
}

fn senml_base_time(received_at_unix_secs: u64) -> Option<f64> {
    if received_at_unix_secs > SENML_ABS_TIME_THRESHOLD_SECS {
        let bt = received_at_unix_secs as f64;
        bt.is_finite().then_some(bt)
    } else {
        None
    }
}

fn serialize_senml_pack(
    callsign: &str,
    received_at_unix_secs: u64,
    mut records: Vec<SenmlRecord>,
) -> Result<Vec<u8>> {
    let normalized_cs = normalize_aprs_addressee(callsign)?;
    let Some(first) = records.first_mut() else {
        return Err(AprsClaError::EmptyPayload);
    };

    first.bn = Some(format!("urn:dev:aprs:{normalized_cs}:"));
    first.bt = senml_base_time(received_at_unix_secs);

    for rec in &records {
        if rec.n.is_empty() {
            return Err(AprsClaError::Aprs("empty SenML record name".to_string()));
        }
        if let Some(bt) = rec.bt
            && !bt.is_finite()
        {
            return Err(AprsClaError::Aprs("non-finite SenML base time".to_string()));
        }
        if let Some(v) = rec.v
            && !v.is_finite()
        {
            return Err(AprsClaError::Aprs(
                "non-finite SenML numeric value".to_string(),
            ));
        }
        if rec.v.is_none() && rec.vb.is_none() {
            return Err(AprsClaError::Aprs(
                "SenML record missing numeric or boolean value".to_string(),
            ));
        }
    }

    serde_json::to_vec(&records)
        .map_err(|e| AprsClaError::Aprs(format!("failed to serialize SenML JSON: {e}")))
}

fn push_numeric_record(
    records: &mut Vec<SenmlRecord>,
    name: &str,
    unit: Option<&str>,
    val: Option<f64>,
) -> Result<()> {
    let Some(v) = val else {
        return Ok(());
    };
    if !v.is_finite() {
        return Err(AprsClaError::Aprs(format!(
            "non-finite SenML value for metric '{name}'"
        )));
    }
    records.push(SenmlRecord {
        bn: None,
        bt: None,
        n: name.to_string(),
        u: unit.filter(|u| !u.is_empty()).map(str::to_string),
        v: Some(normalize_zero(v)),
        vb: None,
    });
    Ok(())
}

/// Encodes a parsed [`AprsWeather`] report as RFC 8428 SenML JSON (`bn: "urn:dev:aprs:<CALLSIGN>:"`).
pub fn encode_weather_senml(
    callsign: &str,
    weather: &AprsWeather,
    received_at_unix_secs: u64,
) -> Result<Vec<u8>> {
    let mut records = Vec::with_capacity(10);
    push_numeric_record(&mut records, "wind_dir", Some("deg"), weather.wind_dir_deg)?;
    push_numeric_record(
        &mut records,
        "wind_speed",
        Some("m/s"),
        weather.wind_speed_mps,
    )?;
    push_numeric_record(
        &mut records,
        "wind_gust",
        Some("m/s"),
        weather.wind_gust_mps,
    )?;
    push_numeric_record(&mut records, "temp", Some("Cel"), weather.temp_cel)?;
    push_numeric_record(&mut records, "rain_1h", Some("mm"), weather.rain_1h_mm)?;
    push_numeric_record(&mut records, "rain_24h", Some("mm"), weather.rain_24h_mm)?;
    push_numeric_record(
        &mut records,
        "rain_midnight",
        Some("mm"),
        weather.rain_midnight_mm,
    )?;
    push_numeric_record(&mut records, "humidity", Some("%RH"), weather.humidity_rh)?;
    push_numeric_record(&mut records, "pressure", Some("Pa"), weather.pressure_pa)?;
    push_numeric_record(
        &mut records,
        "luminosity",
        Some("W/m2"),
        weather.luminosity_wm2,
    )?;

    serialize_senml_pack(callsign, received_at_unix_secs, records)
}

/// Encodes a [`ResolvedTelemetry`] reading as RFC 8428 SenML JSON (`bn: "urn:dev:aprs:<CALLSIGN>:"`).
pub fn encode_resolved_telemetry_senml(
    callsign: &str,
    resolved: &ResolvedTelemetry,
    received_at_unix_secs: u64,
) -> Result<Vec<u8>> {
    let mut records = Vec::with_capacity(13);

    for i in 0..5 {
        push_numeric_record(
            &mut records,
            &resolved.channel_names[i],
            resolved.channel_units[i].as_deref(),
            resolved.analog[i],
        )?;
    }

    if let Some(bits) = resolved.bits {
        for (j, &active) in bits.iter().enumerate() {
            records.push(SenmlRecord {
                bn: None,
                bt: None,
                n: resolved.bit_names[j].clone(),
                u: None,
                v: None,
                vb: Some(active),
            });
        }
    }

    serialize_senml_pack(callsign, received_at_unix_secs, records)
}

/// Resolves and encodes a raw [`AprsTelemetry`] reading with optional per-station metadata
/// as RFC 8428 SenML JSON (`bn: "urn:dev:aprs:<CALLSIGN>:"`).
pub fn encode_telemetry_senml(
    callsign: &str,
    telemetry: &AprsTelemetry,
    meta: Option<&StationTelemetryMeta>,
    received_at_unix_secs: u64,
) -> Result<Vec<u8>> {
    let resolved = resolve_telemetry(telemetry, meta)?;
    encode_resolved_telemetry_senml(callsign, &resolved, received_at_unix_secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_close(actual: Option<f64>, expected: f64, eps: f64) {
        let v = actual.expect("expected Some(f64)");
        assert!(
            (v - expected).abs() <= eps,
            "expected {expected} +/- {eps}, got {v}"
        );
    }

    #[test]
    fn parses_position_and_positionless_weather_with_si_conversions() {
        // 1. Position weather with `ddd/sss` wind header, negative temp, h00 (100% RH), L512
        let pos_wx = b"!4903.50N/07201.75W_220/010g020t077r010p100P050h00b10132L512eMB5";
        let w = parse_aprs_weather(pos_wx).expect("parse position weather");
        assert_close(w.latitude, 49.0 + 3.5 / 60.0, 1e-6);
        assert_close(w.longitude, -(72.0 + 1.75 / 60.0), 1e-6);
        assert_close(w.wind_dir_deg, 220.0, 1e-9);
        assert_close(w.wind_speed_mps, 10.0 * 0.44704, 1e-9);
        assert_close(w.wind_gust_mps, 20.0 * 0.44704, 1e-9);
        assert_close(w.temp_cel, 25.0, 1e-9);
        assert_close(w.rain_1h_mm, 2.54, 1e-9);
        assert_close(w.rain_24h_mm, 25.4, 1e-9);
        assert_close(w.rain_midnight_mm, 12.7, 1e-9);
        assert_close(w.humidity_rh, 100.0, 1e-9);
        assert_close(w.pressure_pa, 101_320.0, 1e-9);
        assert_close(w.luminosity_wm2, 512.0, 1e-9);

        // 2. Positionless weather `_MMDDhhmm` with negative temperature and lowercase `l` (>1000 W/m2)
        let posless = b"_10090556c090s005g012t-04r...p000P...h55b09900l125wRSW";
        let w2 = parse_aprs_weather(posless).expect("parse positionless weather");
        assert_eq!(w2.raw_timestamp.as_deref(), Some("10090556"));
        assert!(w2.latitude.is_none());
        assert_close(w2.wind_dir_deg, 90.0, 1e-9);
        assert_close(w2.wind_speed_mps, 5.0 * 0.44704, 1e-9);
        assert_close(w2.wind_gust_mps, 12.0 * 0.44704, 1e-9);
        assert_close(w2.temp_cel, -20.0, 1e-9);
        assert!(w2.rain_1h_mm.is_none());
        assert_close(w2.rain_24h_mm, 0.0, 1e-9);
        assert!(w2.rain_midnight_mm.is_none());
        assert_close(w2.humidity_rh, 55.0, 1e-9);
        assert_close(w2.pressure_pa, 99_000.0, 1e-9);
        assert_close(w2.luminosity_wm2, 1125.0, 1e-9);

        // 3. Timestamped `@` position weather with `c...s...` directly after `_`
        let ts_wx = b"@092345z4851.00N/00221.00E_c180s004g008t068h60b10150";
        let w3 = parse_aprs_weather(ts_wx).expect("parse timestamped weather");
        assert_eq!(w3.raw_timestamp.as_deref(), Some("092345z"));
        assert_close(w3.wind_dir_deg, 180.0, 1e-9);
        assert_close(w3.wind_speed_mps, 4.0 * 0.44704, 1e-9);
        assert_close(w3.temp_cel, 20.0, 1e-9);

        // 4. Non-weather position packet (symbol code `-` instead of `_`) must fail
        assert!(parse_aprs_weather(b"!4903.50N/07201.75W-Home station").is_err());

        // 5. All unavailable dots must fail (no measurements)
        assert!(parse_aprs_weather(b"_10090556c...s...g...t...r...p...P...h..b.....").is_err());
    }

    #[test]
    fn encodes_weather_senml_json_rfc8428_structure() {
        let wx = parse_aprs_weather(b"!4903.50N/07201.75W_220/010g015t077h50b10132")
            .expect("parse weather");
        let bytes = encode_weather_senml("wx1sta-13", &wx, 1_770_000_000).expect("encode senml");
        let arr: Vec<serde_json::Value> = serde_json::from_slice(&bytes).expect("valid json array");
        assert_eq!(arr.len(), 6);
        assert_eq!(arr[0]["bn"], "urn:dev:aprs:WX1STA-13:");
        assert_eq!(arr[0]["bt"], 1_770_000_000.0);
        assert_eq!(arr[0]["n"], "wind_dir");
        assert_eq!(arr[0]["u"], "deg");
        assert_eq!(arr[0]["v"], 220.0);

        let temp = arr.iter().find(|r| r["n"] == "temp").expect("temp record");
        assert_eq!(temp["u"], "Cel");
        assert_eq!(temp["v"], 25.0);

        let press = arr
            .iter()
            .find(|r| r["n"] == "pressure")
            .expect("pressure record");
        assert_eq!(press["u"], "Pa");
        assert_eq!(press["v"], 101_320.0);
    }

    #[test]
    fn parses_telemetry_and_applies_parm_unit_eqns_bits_cache() {
        let mut cache = TelemetryMetaCache::new(Duration::from_secs(60), 2);
        let t0 = Instant::now();

        let parm = parse_aprs_telemetry_meta(
            b":WX1STA   :PARM.Batt Volt,Board Temp,Solar I,RSSI,CPU,Door,Heater,B3,B4,B5,B6,B7,B8",
        )
        .expect("parse PARM")
        .expect("is PARM");
        let unit = parse_aprs_telemetry_meta(b":WX1STA   :UNIT.V,Cel,mA,dBm,%")
            .expect("parse UNIT")
            .expect("is UNIT");
        let eqns = parse_aprs_telemetry_meta(b":WX1STA   :EQNS.0,0.05,0,0,0.5,-40,0.01,0,1")
            .expect("parse EQNS")
            .expect("is EQNS");
        let bits = parse_aprs_telemetry_meta(b":WX1STA   :BITS.10111111,Mountain Repeater")
            .expect("parse BITS")
            .expect("is BITS");

        cache.update("WX1STA", parm, t0);
        cache.update("WX1STA", unit, t0);
        cache.update("WX1STA", eqns, t0);
        cache.update("WX1STA", bits, t0);

        let raw = parse_aprs_telemetry(b"T#042,250,130,010,080,050,10000001 Repeater OK")
            .expect("parse T#");
        assert_eq!(raw.sequence, 42);

        let meta = cache.get("WX1STA", t0 + Duration::from_secs(5));
        let json_bytes =
            encode_telemetry_senml("WX1STA", &raw, meta, 1_770_000_123).expect("encode senml");
        let arr: Vec<serde_json::Value> = serde_json::from_slice(&json_bytes).expect("json array");

        assert_eq!(arr[0]["bn"], "urn:dev:aprs:WX1STA:");
        assert_eq!(arr[0]["bt"], 1_770_000_123.0);
        assert_eq!(arr[0]["n"], "Batt_Volt");
        assert_eq!(arr[0]["u"], "V");
        assert_close(arr[0]["v"].as_f64(), 12.5, 1e-9);

        assert_eq!(arr[1]["n"], "Board_Temp");
        assert_eq!(arr[1]["u"], "Cel");
        assert_close(arr[1]["v"].as_f64(), 25.0, 1e-9);

        // ch3 quadratic: 0.01 * 10^2 + 0*10 + 1 = 2.0
        assert_eq!(arr[2]["n"], "Solar_I");
        assert_eq!(arr[2]["u"], "mA");
        assert_close(arr[2]["v"].as_f64(), 2.0, 1e-9);

        // ch4 & ch5 default equation (0, 1, 0)
        assert_eq!(arr[3]["n"], "RSSI");
        assert_close(arr[3]["v"].as_f64(), 80.0, 1e-9);
        assert_eq!(arr[4]["n"], "CPU");
        assert_close(arr[4]["v"].as_f64(), 50.0, 1e-9);

        // Bit 0: raw=1, sense=1 -> active true
        assert_eq!(arr[5]["n"], "Door");
        assert_eq!(arr[5]["vb"], true);
        // Bit 1: raw=0, sense=0 (active-low) -> active true
        assert_eq!(arr[6]["n"], "Heater");
        assert_eq!(arr[6]["vb"], true);
        // Bit 2: raw=0, sense=1 -> active false
        assert_eq!(arr[7]["n"], "B3");
        assert_eq!(arr[7]["vb"], false);
        // Bit 7: raw=1, sense=1 -> active true
        assert_eq!(arr[12]["n"], "B8");
        assert_eq!(arr[12]["vb"], true);

        // TTL eviction & max_stations capacity bound
        let p2 = parse_aprs_telemetry_meta(b":ST2      :PARM.A")
            .expect("ok")
            .expect("some");
        let p3 = parse_aprs_telemetry_meta(b":ST3      :PARM.B")
            .expect("ok")
            .expect("some");
        cache.update("ST2", p2, t0 + Duration::from_secs(10));
        cache.update("ST3", p3, t0 + Duration::from_secs(20));
        assert_eq!(cache.len(), 2);
        assert!(cache.get("WX1STA", t0 + Duration::from_secs(21)).is_none());
        assert!(cache.get("ST3", t0 + Duration::from_secs(21)).is_some());
        assert!(cache.get("ST3", t0 + Duration::from_secs(100)).is_none());
    }

    #[test]
    fn non_meta_messages_return_none_and_malformed_meta_fails() {
        assert!(
            parse_aprs_telemetry_meta(b":N0CALL   :Hello world{42")
                .expect("not meta")
                .is_none()
        );
        assert!(
            parse_aprs_telemetry_meta(b":N0CALL   :ack42")
                .expect("not meta")
                .is_none()
        );
        assert!(parse_aprs_telemetry_meta(b":WX1STA   :EQNS.0,notanum,0").is_err());
        assert!(parse_aprs_telemetry_meta(b":WX1STA   :BITS.1010").is_err());
        assert!(parse_aprs_telemetry(b"T#999,1,2,3,4,5,111111111").is_err());
    }

    #[test]
    fn parses_compressed_base91_position_weather() {
        // APRS 1.01 compressed position for 49.5N, 72.75W (`5L!!<*e7`), symbol `_`,
        // compressed wind `c='7'` (88 deg), `s='5'` (1.08^20 - 1 knots), `T='C'` (course/speed).
        let pkt = b"!/5L!!<*e7_75Cg015t077h50b10132";
        let wx = parse_aprs_weather(pkt).expect("parse compressed position weather");
        assert_close(wx.latitude, 49.5, 1e-4);
        assert_close(wx.longitude, -72.75, 1e-4);
        assert_close(wx.wind_dir_deg, 88.0, 1e-9);
        let expected_mps = (1.08_f64.powi(20) - 1.0) * KNOT_TO_MPS;
        assert_close(wx.wind_speed_mps, expected_mps, 1e-9);
        assert_close(wx.wind_gust_mps, 15.0 * MPH_TO_MPS, 1e-9);
        assert_close(wx.temp_cel, 25.0, 1e-9);
        assert_close(wx.humidity_rh, 50.0, 1e-9);
        assert_close(wx.pressure_pa, 101_320.0, 1e-9);

        // Compressed position with space `csT` falls through to explicit `c`/`s` weather tags.
        let pkt_space_cst = b"!/5L!!<*e7_   c180s005t068";
        let wx2 = parse_aprs_weather(pkt_space_cst).expect("parse compressed weather without csT");
        assert_close(wx2.wind_dir_deg, 180.0, 1e-9);
        assert_close(wx2.wind_speed_mps, 5.0 * MPH_TO_MPS, 1e-9);
        assert_close(wx2.temp_cel, 20.0, 1e-9);
    }

    #[test]
    fn senml_base_time_omitted_at_or_below_rfc8428_threshold() {
        let wx = parse_aprs_weather(b"_10090556c180s005t077").expect("parse weather");

        for ts in [0_u64, SENML_ABS_TIME_THRESHOLD_SECS] {
            let bytes = encode_weather_senml("WX1STA", &wx, ts).expect("encode senml");
            let arr: Vec<serde_json::Value> = serde_json::from_slice(&bytes).expect("json array");
            assert!(
                arr[0].get("bt").is_none(),
                "bt must be omitted for received_at_unix_secs={ts}"
            );
        }

        let above = SENML_ABS_TIME_THRESHOLD_SECS + 1;
        let bytes = encode_weather_senml("WX1STA", &wx, above).expect("encode senml");
        let arr: Vec<serde_json::Value> = serde_json::from_slice(&bytes).expect("json array");
        assert_eq!(arr[0]["bt"], above as f64);
    }

    #[test]
    fn rejects_non_finite_floats_in_equations_and_weather_senml() {
        let identity = TelemetryEquation::default();
        assert!(identity.evaluate(f64::NAN).is_none());
        assert!(identity.evaluate(f64::INFINITY).is_none());
        assert!(identity.evaluate(f64::NEG_INFINITY).is_none());

        assert!(
            TelemetryEquation {
                a: f64::NAN,
                b: 1.0,
                c: 0.0,
            }
            .evaluate(5.0)
            .is_none()
        );
        assert!(
            TelemetryEquation {
                a: 0.0,
                b: f64::INFINITY,
                c: 0.0,
            }
            .evaluate(5.0)
            .is_none()
        );
        // Finite coefficients + finite raw overflowing to +inf must also return None.
        assert!(
            TelemetryEquation {
                a: 1.0e200,
                b: 0.0,
                c: 0.0,
            }
            .evaluate(1.0e200)
            .is_none()
        );

        let wx_nan = AprsWeather {
            temp_cel: Some(f64::NAN),
            ..AprsWeather::default()
        };
        assert!(encode_weather_senml("WX1STA", &wx_nan, 1_770_000_000).is_err());

        let wx_inf = AprsWeather {
            pressure_pa: Some(f64::INFINITY),
            ..AprsWeather::default()
        };
        assert!(encode_weather_senml("WX1STA", &wx_inf, 1_770_000_000).is_err());

        let wx_neg_inf = AprsWeather {
            wind_speed_mps: Some(f64::NEG_INFINITY),
            ..AprsWeather::default()
        };
        assert!(encode_weather_senml("WX1STA", &wx_neg_inf, 1_770_000_000).is_err());
    }

    #[test]
    fn rejects_wind_direction_above_360_and_preserves_wind_before_snowfall() {
        assert!(parse_aprs_weather(b"_10090556c361s005g010t070").is_err());
        assert!(parse_aprs_weather(b"!4903.50N/07201.75W_361/010g015t077").is_err());

        // Boundary 360 degrees is valid.
        let wx360 = parse_aprs_weather(b"_10090556c360s005t070").expect("360 deg valid");
        assert_close(wx360.wind_dir_deg, 360.0, 1e-9);

        // `s` after `t` (24h snowfall per APRS 1.01 Ch. 12) must not overwrite sustained wind speed.
        let wx_snow = parse_aprs_weather(b"_10090556c180s010g015t032r000p000P000s025h80b10132")
            .expect("parse weather with snowfall");
        assert_close(wx_snow.wind_speed_mps, 10.0 * MPH_TO_MPS, 1e-9);
        assert_close(wx_snow.temp_cel, 0.0, 1e-9);
        assert_close(wx_snow.humidity_rh, 80.0, 1e-9);
        assert_close(wx_snow.pressure_pa, 101_320.0, 1e-9);

        // `s` appearing only after `t` must not be interpreted as sustained wind speed.
        let wx_snow_only = parse_aprs_weather(b"_10090556t032s025h80").expect("parse snow-only");
        assert!(wx_snow_only.wind_speed_mps.is_none());
        assert_close(wx_snow_only.temp_cel, 0.0, 1e-9);
    }

    #[test]
    fn bits_trims_trailing_whitespace_while_rejecting_nine_binary_digits() {
        let padded = parse_aprs_telemetry_meta(b":WX1STA   :BITS.11111111   ")
            .expect("parse padded BITS")
            .expect("is BITS");
        assert_eq!(padded.addressee(), "WX1STA");
        assert_eq!(
            padded,
            TelemetryMetaUpdate::Bits {
                addressee: "WX1STA".to_string(),
                sense: [true; 8],
                project: None,
            }
        );

        let padded_title = parse_aprs_telemetry_meta(b":WX1STA   :BITS.10101010,Station A   ")
            .expect("parse padded BITS with title")
            .expect("is BITS");
        assert_eq!(
            padded_title,
            TelemetryMetaUpdate::Bits {
                addressee: "WX1STA".to_string(),
                sense: [true, false, true, false, true, false, true, false],
                project: Some("Station A".to_string()),
            }
        );

        assert!(parse_aprs_telemetry_meta(b":WX1STA   :BITS.111111111").is_err());
        assert!(parse_aprs_telemetry_meta(b":WX1STA   :BITS.111111111   ").is_err());
        assert!(parse_aprs_telemetry_meta(b":WX1STA   :BITS.11111111 extra").is_err());
    }

    #[test]
    fn unique_metric_name_disambiguates_colliding_parm_names() {
        let parm = parse_aprs_telemetry_meta(b":WX1STA   :PARM.a3,a3_a3,a3")
            .expect("parse PARM")
            .expect("is PARM");
        let mut meta = StationTelemetryMeta::default();
        meta.apply(parm);

        let raw = parse_aprs_telemetry(b"T#001,10,20,30,40,50,10101010").expect("parse T#");
        let resolved = resolve_telemetry(&raw, Some(&meta)).expect("resolve telemetry");
        assert_eq!(
            resolved.channel_names,
            [
                "a3".to_string(),
                "a3_a3".to_string(),
                "a3_2".to_string(),
                "a4".to_string(),
                "a5".to_string(),
            ]
        );
        let unique: HashSet<&str> = resolved.channel_names.iter().map(String::as_str).collect();
        assert_eq!(unique.len(), 5);
    }

    #[test]
    fn telemetry_meta_cache_same_instant_compacts_and_evicts_lru_order() {
        let mut cache = TelemetryMetaCache::new(Duration::from_secs(60), 2);
        let t0 = Instant::now();

        // Repeated updates to the same station at the exact same Instant must keep `order` bounded.
        for _ in 0..500 {
            let parm = parse_aprs_telemetry_meta(b":ST1      :PARM.Vbat")
                .expect("parse")
                .expect("some");
            cache.update("ST1", parm, t0);
        }
        assert_eq!(cache.len(), 1);
        assert!(
            cache.order.len() <= 16,
            "order queue must stay bounded under same-Instant churn, got {}",
            cache.order.len()
        );

        // Fresh capacity-2 cache: A -> B -> A -> C at the same Instant must evict B, keeping A and C.
        let mut lru_cache = TelemetryMetaCache::new(Duration::from_secs(60), 2);
        let mk_parm = |label: &str| {
            let raw = format!(":STA      :PARM.{label}");
            parse_aprs_telemetry_meta(raw.as_bytes())
                .expect("parse")
                .expect("some")
        };

        lru_cache.update("A", mk_parm("A1"), t0);
        lru_cache.update("B", mk_parm("B1"), t0);
        lru_cache.update("A", mk_parm("A2"), t0);
        lru_cache.update("C", mk_parm("C1"), t0);

        assert_eq!(lru_cache.len(), 2);
        assert!(lru_cache.get("B", t0).is_none(), "B should be evicted");
        let a_meta = lru_cache.get("A", t0).expect("A must remain cached");
        assert_eq!(a_meta.analog_names[0].as_deref(), Some("A2"));
        let c_meta = lru_cache.get("C", t0).expect("C must remain cached");
        assert_eq!(c_meta.analog_names[0].as_deref(), Some("C1"));
    }
}
