#![no_main]

use std::time::{Duration, Instant};

use dtnpm_cla_aprs_kiss::{
    AX25_MAX_DIGIPEATERS, Ax25UiFrame, FEND, KissStreamDecoder, MAX_APRS_MESSAGE_LEN,
    MAX_KISS_FRAME_LEN, TelemetryMetaCache, encode_data_frame, encode_telemetry_senml,
    encode_weather_senml, parse_aprs_message, parse_aprs_telemetry, parse_aprs_telemetry_meta,
    parse_aprs_weather, sanitize_bytes_for_aprs,
};
use libfuzzer_sys::fuzz_target;

const FUZZ_META_MAX_STATIONS: usize = 16;
const MAX_SENML_JSON_BYTES: usize = 8192;

fn assert_meta_cache_invariants(cache: &TelemetryMetaCache) {
    assert!(cache.len() <= cache.max_stations());
    let max_queue = cache.max_stations().saturating_mul(4).max(16);
    assert!(cache.queue_len() <= max_queue);
}

fn fuzz_sensor_payload(callsign: &str, info: &[u8], cache: &mut TelemetryMetaCache) {
    let now = Instant::now();

    if let Ok(Some(meta_update)) = parse_aprs_telemetry_meta(info) {
        cache.update(callsign, meta_update, now);
        assert_meta_cache_invariants(cache);
    }

    if let Ok(wx) = parse_aprs_weather(info) {
        assert!(wx.has_measurements());
        if let Ok(json_bytes) = encode_weather_senml(callsign, &wx, 1_770_000_000) {
            assert!(!json_bytes.is_empty());
            assert!(json_bytes.len() <= MAX_SENML_JSON_BYTES);
            assert!(json_bytes.starts_with(b"["));
            assert!(json_bytes.ends_with(b"]"));
        }
    }

    if let Ok(tel) = parse_aprs_telemetry(info) {
        let meta = cache.get(callsign, now).cloned();
        assert_meta_cache_invariants(cache);
        if let Ok(json_bytes) = encode_telemetry_senml(callsign, &tel, meta.as_ref(), 1_770_000_000)
        {
            assert!(!json_bytes.is_empty());
            assert!(json_bytes.len() <= MAX_SENML_JSON_BYTES);
            assert!(json_bytes.starts_with(b"["));
            assert!(json_bytes.ends_with(b"]"));
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut meta_cache = TelemetryMetaCache::new(Duration::from_secs(60), FUZZ_META_MAX_STATIONS);

    // 1. Streaming KISS deframing & bounded unescaping on arbitrary chunks.
    let mut decoder = KissStreamDecoder::new(MAX_KISS_FRAME_LEN);
    let max_kiss_buf = decoder.max_frame_len().saturating_add(1);
    for chunk in data.chunks(19) {
        let frames = decoder.push_bytes(chunk);
        assert!(decoder.buffered_len() <= max_kiss_buf);
        for frame in frames {
            assert!(frame.payload.len() <= MAX_KISS_FRAME_LEN);
            if let Ok(ax25) = Ax25UiFrame::decode(&frame.payload) {
                assert!(ax25.digipeaters.len() <= AX25_MAX_DIGIPEATERS);
                let _ = ax25.final_unrepeated_alias();
                let _ = ax25.encode();
                let _ = parse_aprs_message(&ax25.info);
                let src = ax25.source.format_normalized();
                fuzz_sensor_payload(&src, &ax25.info, &mut meta_cache);
            }
        }
    }

    // Verify clean recovery and buffer reset after arbitrary garbage input.
    let mut recovery = vec![FEND];
    if let Ok(sentinel) = encode_data_frame(0, b"RECOVERY") {
        recovery.extend_from_slice(&sentinel);
        let recovered = decoder.push_bytes(&recovery);
        assert!(recovered.iter().any(|f| f.payload == b"RECOVERY"));
        assert_eq!(decoder.buffered_len(), 0);
    }

    // 2. Direct AX.25 UI frame decoding.
    if let Ok(ax25) = Ax25UiFrame::decode(data) {
        assert!(ax25.digipeaters.len() <= AX25_MAX_DIGIPEATERS);
        let _ = ax25.final_unrepeated_alias();
        let _ = ax25.encode();
        let _ = parse_aprs_message(&ax25.info);
        let src = ax25.source.format_normalized();
        fuzz_sensor_payload(&src, &ax25.info, &mut meta_cache);
    }

    // 3. Direct APRS 1.01 message / ack / rej, weather, telemetry, and multi-station metadata churn.
    let _ = parse_aprs_message(data);
    fuzz_sensor_payload("WX1FUZZ", data, &mut meta_cache);
    for (idx, sub) in data.split(|&b| b == b'\n').take(32).enumerate() {
        let station = format!("WX{idx}");
        fuzz_sensor_payload(&station, sub, &mut meta_cache);
    }
    assert_meta_cache_invariants(&meta_cache);

    // 4. UTF-8 to APRS ASCII transliteration sanitizer invariants.
    if let Ok(sanitized) = sanitize_bytes_for_aprs(data) {
        assert!(!sanitized.is_empty());
        assert!(sanitized.len() <= MAX_APRS_MESSAGE_LEN);
        assert!(
            sanitized
                .bytes()
                .all(|b| { (0x20..=0x7E).contains(&b) && !matches!(b, b'{' | b'|' | b'~') })
        );
    }
});
