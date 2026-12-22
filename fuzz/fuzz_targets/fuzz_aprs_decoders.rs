#![no_main]

use std::time::{Duration, Instant};

use dtnpm_cla_aprs_kiss::{
    Ax25UiFrame, FEND, KissStreamDecoder, MAX_APRS_MESSAGE_LEN, MAX_KISS_FRAME_LEN,
    TelemetryMetaCache, encode_data_frame, encode_telemetry_senml, encode_weather_senml,
    parse_aprs_message, parse_aprs_telemetry, parse_aprs_telemetry_meta, parse_aprs_weather,
    sanitize_bytes_for_aprs,
};
use libfuzzer_sys::fuzz_target;

fn fuzz_sensor_payload(callsign: &str, info: &[u8], cache: &mut TelemetryMetaCache) {
    let now = Instant::now();

    if let Ok(Some(meta_update)) = parse_aprs_telemetry_meta(info) {
        cache.update(callsign, meta_update, now);
        assert!(cache.len() <= 16);
    }

    if let Ok(wx) = parse_aprs_weather(info) {
        assert!(wx.has_measurements());
        if let Ok(json_bytes) = encode_weather_senml(callsign, &wx, 1_770_000_000) {
            assert!(!json_bytes.is_empty());
            assert!(json_bytes.starts_with(b"["));
        }
    }

    if let Ok(tel) = parse_aprs_telemetry(info) {
        let meta = cache.get(callsign, now).cloned();
        if let Ok(json_bytes) = encode_telemetry_senml(callsign, &tel, meta.as_ref(), 1_770_000_000)
        {
            assert!(!json_bytes.is_empty());
            assert!(json_bytes.starts_with(b"["));
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut meta_cache = TelemetryMetaCache::new(Duration::from_secs(60), 16);

    // 1. Streaming KISS deframing & bounded unescaping on arbitrary chunks.
    let mut decoder = KissStreamDecoder::new(MAX_KISS_FRAME_LEN);
    for chunk in data.chunks(19) {
        for frame in decoder.push_bytes(chunk) {
            assert!(frame.payload.len() <= MAX_KISS_FRAME_LEN);
            if let Ok(ax25) = Ax25UiFrame::decode(&frame.payload) {
                let _ = ax25.final_unrepeated_alias();
                let _ = ax25.encode();
                let _ = parse_aprs_message(&ax25.info);
                let src = ax25.source.format_normalized();
                fuzz_sensor_payload(&src, &ax25.info, &mut meta_cache);
            }
        }
    }

    // Verify clean recovery after arbitrary garbage input.
    let mut recovery = vec![FEND];
    if let Ok(sentinel) = encode_data_frame(0, b"RECOVERY") {
        recovery.extend_from_slice(&sentinel);
        let recovered = decoder.push_bytes(&recovery);
        assert!(recovered.iter().any(|f| f.payload == b"RECOVERY"));
    }

    // 2. Direct AX.25 UI frame decoding.
    if let Ok(ax25) = Ax25UiFrame::decode(data) {
        let _ = ax25.final_unrepeated_alias();
        let _ = ax25.encode();
        let _ = parse_aprs_message(&ax25.info);
        let src = ax25.source.format_normalized();
        fuzz_sensor_payload(&src, &ax25.info, &mut meta_cache);
    }

    // 3. Direct APRS 1.01 message / ack / rej, weather, telemetry, and metadata parsing.
    let _ = parse_aprs_message(data);
    fuzz_sensor_payload("WX1FUZZ", data, &mut meta_cache);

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
