//! Encode real screen frames and decode them again. Needs an interactive
//! desktop and a GPU, so it is `#[ignore]`d in CI:
//! `cargo test -p rapport-decoder -- --ignored`
#![cfg(windows)]

use rapport_capture::Capturer;
use rapport_decoder::windows::{MfDecoder, Presenter, create_device};
use rapport_encoder::{Codec, EncoderConfig};
use std::time::{Duration, Instant};

#[test]
#[ignore = "needs an interactive desktop and a GPU"]
fn decodes_what_the_encoder_produces() {
    rapport_capture::windows::init_process();
    let mut cap = rapport_capture::windows::DxgiCapturer::new(None).unwrap();
    let d = cap.display().clone();
    let (w, h) = EncoderConfig::fit(d.width, d.height, 720);
    let cfg = EncoderConfig {
        codec: Codec::H264,
        width: w,
        height: h,
        fps: 30,
        bitrate_kbps: 4000,
        keyframe_interval_s: 60,
    };
    let mut enc = rapport_encoder::windows::create(
        cap.device(),
        (d.width, d.height),
        cfg,
        Default::default(),
    )
    .unwrap();
    let device = create_device().unwrap();
    let mut dec = MfDecoder::new(&device, w, h).unwrap();
    assert!(dec.is_hardware(), "expected DXVA hardware decoding");

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut id = 0u64;
    let mut decoded = Vec::new();
    while decoded.is_empty() && Instant::now() < deadline {
        let Some(f) = cap.capture(Duration::from_millis(50)).unwrap().frame else {
            continue;
        };
        if let Some(e) = enc.encode(&f, id == 0).unwrap() {
            decoded.extend(dec.decode(&e.data, id).unwrap());
            id += 1;
        }
    }
    let first = decoded.first().expect("no frame decoded within 5 s");
    assert_eq!(first.id, 0, "frame ids must survive the decoder");
    let (tw, th) = Presenter::texture_size(first);
    // Decoders may pad to macroblock alignment (16), never shrink.
    assert!(
        tw >= w && th >= h && tw < w + 16 && th < h + 16,
        "{tw}x{th} vs {w}x{h}"
    );
}
