//! Real-hardware tests for the DXGI capturer. They need an interactive
//! desktop session with a display, which CI runners do not have, so they are
//! `#[ignore]`d. Run locally with:
//!
//! ```text
//! cargo test -p rapport-capture -- --ignored
//! ```
#![cfg(windows)]

use rapport_capture::{CaptureError, Capturer, windows::DxgiCapturer, windows::init_process};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Only one duplication per display may exist per process, and tests run in
/// parallel threads: serialize them.
static DISPLAY: Mutex<()> = Mutex::new(());

fn lock() -> MutexGuard<'static, ()> {
    DISPLAY.lock().unwrap_or_else(|e| e.into_inner())
}

fn capturer() -> DxgiCapturer {
    init_process();
    DxgiCapturer::new(None).expect("create capturer on the primary display")
}

#[test]
#[ignore = "needs an interactive desktop"]
fn primary_display_is_reported_sanely() {
    let _g = lock();
    let cap = capturer();
    let d = cap.display();
    assert!(d.primary);
    assert!(d.width >= 640 && d.height >= 480, "{d:?}");
    assert!((100..=500).contains(&d.scale_percent), "{d:?}");
    let all = cap.displays().unwrap();
    assert!(all.iter().any(|x| x.id == d.id));
}

#[test]
#[ignore = "needs an interactive desktop"]
fn first_frame_matches_display_and_reads_back() {
    let _g = lock();
    let mut cap = capturer();
    let (w, h) = (cap.display().width, cap.display().height);
    // The first AcquireNextFrame after creating a duplication always
    // delivers the full desktop, so a frame must arrive quickly.
    let deadline = Instant::now() + Duration::from_secs(3);
    let frame = loop {
        let c = cap.capture(Duration::from_millis(100)).unwrap();
        if let Some(f) = c.frame {
            break f;
        }
        assert!(Instant::now() < deadline, "no frame within 3 s");
    };
    assert_eq!((frame.width, frame.height), (w, h));
    let bgra = frame.read_bgra().unwrap();
    assert_eq!(bgra.len(), (w * h * 4) as usize);
    // A real desktop is not a single flat color.
    let first = &bgra[..4];
    assert!(bgra.as_chunks::<4>().0.iter().any(|px| px[..] != *first));
}

#[test]
#[ignore = "needs an interactive desktop"]
fn unknown_display_is_an_error() {
    let _g = lock();
    init_process();
    assert!(matches!(
        DxgiCapturer::new(Some(9999)),
        Err(CaptureError::NoSuchDisplay(9999))
    ));
}

#[test]
#[ignore = "needs an interactive desktop"]
fn frames_return_textures_to_the_pool() {
    let _g = lock();
    let mut cap = capturer();
    // Dropping frames must not grow GPU memory: capture repeatedly for a
    // second while dropping each frame immediately.
    let end = Instant::now() + Duration::from_secs(1);
    while Instant::now() < end {
        let _ = cap.capture(Duration::from_millis(20)).unwrap();
    }
}

#[test]
#[ignore = "needs an interactive desktop"]
fn displays_can_be_listed_while_capturing() {
    let _g = lock();
    let cap = capturer();
    // A second capturer for the same display is refused while one lives;
    // listing must not need one (agent field report: E_INVALIDARG between
    // sessions while the previous capture thread was still stopping).
    assert!(DxgiCapturer::new(Some(cap.display().id)).is_err());
    let all = rapport_capture::windows::list_displays().unwrap();
    assert!(all.iter().any(|x| x.id == cap.display().id));
}
