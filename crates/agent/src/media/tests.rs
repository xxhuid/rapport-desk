use std::sync::atomic::AtomicUsize;

use super::*;
use crate::media::quality::NATIVE;

/// Emits a frame every millisecond; counts how often it was started.
struct Synthetic {
    starts: Arc<AtomicUsize>,
    /// Fail after this many frames.
    fail_after: Option<usize>,
}

impl FrameSource for Synthetic {
    fn run(
        &mut self,
        ctl: &Control,
        out: &mut dyn FnMut(SourceOutput),
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.starts.fetch_add(1, Ordering::SeqCst);
        let mut n = 0usize;
        while !ctl.stopped() {
            if self.fail_after.is_some_and(|f| n >= f) {
                return Err("synthetic failure".into());
            }
            out(SourceOutput::Video(VideoFrame {
                data: Arc::from(n.to_be_bytes().as_slice()),
                duration: Duration::from_millis(1),
                keyframe: ctl.take_keyframe(),
            }));
            n += 1;
            std::thread::sleep(Duration::from_millis(1));
        }
        Ok(())
    }
}

fn pipeline(fail_after: Option<usize>) -> (MediaPipeline, Arc<AtomicUsize>) {
    let starts = Arc::new(AtomicUsize::new(0));
    let s = starts.clone();
    let p = MediaPipeline::new(move || {
        Box::new(Synthetic {
            starts: s.clone(),
            fail_after,
        })
    });
    (p, starts)
}

fn limits() -> StreamLimits {
    StreamLimits {
        max_kbps: 20_000,
        start_kbps: 10_000,
        max_height: NATIVE,
        quality: QualityMode::QualityAuto,
    }
}

/// Waits for the next frame (or the end of the stream).
fn next(sub: &mut Subscription) -> Option<VideoFrame> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match sub.video.try_recv() {
            Ok(f) => return Some(f),
            Err(mpsc::error::TryRecvError::Disconnected) => return None,
            Err(mpsc::error::TryRecvError::Empty) => {
                assert!(Instant::now() < deadline, "no frame within 5 s");
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

fn wait_until(mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !cond() {
        assert!(Instant::now() < deadline, "condition not met within 5 s");
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn thread_runs_only_while_subscribed() {
    let (p, starts) = pipeline(None);
    assert!(!p.is_running());
    let mut sub = p.subscribe(1, limits(), Instant::now());
    assert!(p.is_running());
    assert!(next(&mut sub).is_some());
    drop(sub);
    assert!(!p.is_running());
    // Subscribing again starts a new source after the old one stopped.
    let mut sub = p.subscribe(1, limits(), Instant::now());
    assert!(next(&mut sub).is_some());
    assert_eq!(starts.load(Ordering::SeqCst), 2);
    // A second subscriber shares the thread.
    let _other = p.subscribe(1, limits(), Instant::now());
    assert_eq!(starts.load(Ordering::SeqCst), 2);
}

#[test]
fn slow_subscriber_skips_to_the_next_keyframe() {
    let (p, _) = pipeline(None);
    let mut sub = p.subscribe(1, limits(), Instant::now());
    assert!(next(&mut sub).is_some_and(|f| f.keyframe));
    // Stop reading until frames are dropped (queue full).
    std::thread::sleep(Duration::from_millis(50));
    for _ in 0..VIDEO_QUEUE {
        assert!(next(&mut sub).is_some());
    }
    // The queue was full, so frames were lost: the next frame delivered is
    // a keyframe, with no undecodable frames before it.
    let f = next(&mut sub).expect("stream continues");
    assert!(f.keyframe);
    // After that, normal frames flow again.
    assert!(next(&mut sub).is_some_and(|f| !f.keyframe));
}

#[test]
fn late_subscriber_starts_with_a_keyframe() {
    let (p, _) = pipeline(None);
    let mut first = p.subscribe(1, limits(), Instant::now());
    assert!(next(&mut first).is_some_and(|f| f.keyframe));
    assert!(next(&mut first).is_some_and(|f| !f.keyframe));
    let mut late = p.subscribe(1, limits(), Instant::now());
    assert!(next(&mut late).is_some_and(|f| f.keyframe));
}

#[test]
fn encoder_uses_the_lowest_target_and_height() {
    let (p, _) = pipeline(None);
    let now = Instant::now();
    let a = p.subscribe(1, limits(), now);
    let ctl = &p.inner.ctl;
    assert_eq!(ctl.target_kbps(), 8_500);
    assert_eq!(ctl.max_height(), 1440);
    let b = p.subscribe(1, limits(), now);
    b.update_bandwidth(now, 2_000);
    assert_eq!(ctl.target_kbps(), 1_700);
    assert_eq!(ctl.max_height(), 1080);
    a.update_bandwidth(now, 1_000);
    assert_eq!(ctl.target_kbps(), 850);
    drop(a);
    assert_eq!(ctl.target_kbps(), 1_700);
    // Never below the floor.
    b.update_bandwidth(now, 10);
    assert_eq!(ctl.target_kbps(), MIN_KBPS);
}

#[test]
fn controller_bitrate_cap_stays_under_the_operator_cap() {
    let (p, _) = pipeline(None);
    let now = Instant::now();
    let s = p.subscribe(1, limits(), now);
    let ctl = &p.inner.ctl;
    s.set_quality(QualityMode::Unspecified, 1_000);
    assert_eq!(ctl.target_kbps(), 1_000);
    s.update_bandwidth(now, 50_000);
    assert_eq!(ctl.target_kbps(), 1_000);
    // Above the operator's ceiling: clamped to it.
    s.set_quality(QualityMode::Unspecified, 90_000);
    s.update_bandwidth(now, 50_000);
    assert_eq!(ctl.target_kbps(), 20_000);
    // 0 lifts the controller's limit.
    s.set_quality(QualityMode::Unspecified, 1_000);
    s.set_quality(QualityMode::Unspecified, 0);
    s.update_bandwidth(now, 50_000);
    assert_eq!(ctl.target_kbps(), 20_000);
}

#[test]
fn quality_mode_changes_the_height_at_once() {
    let (p, _) = pipeline(None);
    let now = Instant::now();
    let s = p.subscribe(1, limits(), now);
    s.update_bandwidth(now, 20_000);
    assert_eq!(p.inner.ctl.max_height(), 1440);
    s.set_quality(QualityMode::QualitySmooth, 0);
    assert_eq!(s.quality_mode(), QualityMode::QualitySmooth);
    s.update_bandwidth(now, 20_000);
    assert_eq!(p.inner.ctl.max_height(), 1080);
    s.set_quality(QualityMode::Unspecified, 0);
    assert_eq!(s.quality_mode(), QualityMode::QualitySmooth);
}

#[test]
fn display_selection_requests_a_keyframe() {
    let (p, _) = pipeline(None);
    let mut s = p.subscribe(1, limits(), Instant::now());
    assert_eq!(p.inner.ctl.display_id(), 1);
    assert!(next(&mut s).is_some_and(|f| f.keyframe));
    s.select_display(2);
    assert_eq!(p.inner.ctl.display_id(), 2);
    wait_until(|| next(&mut s).is_some_and(|f| f.keyframe));
}

#[test]
fn source_failure_ends_the_video_and_a_new_subscription_restarts_it() {
    let (p, starts) = pipeline(Some(3));
    let mut s = p.subscribe(1, limits(), Instant::now());
    let mut frames = 0;
    while next(&mut s).is_some() {
        frames += 1;
    }
    assert!(frames <= 3);
    wait_until(|| !p.is_running());
    let mut again = p.subscribe(1, limits(), Instant::now());
    assert!(next(&mut again).is_some());
    assert_eq!(starts.load(Ordering::SeqCst), 2);
}

#[test]
fn cursor_and_desktop_state_reach_subscribers() {
    struct Once;
    impl FrameSource for Once {
        fn run(
            &mut self,
            ctl: &Control,
            out: &mut dyn FnMut(SourceOutput),
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            out(SourceOutput::CursorPos(CursorPos {
                display_id: 1,
                x: 5,
                y: 6,
                visible: true,
            }));
            out(SourceOutput::CursorShape(CursorShape {
                width: 1,
                height: 1,
                hotspot: (0, 0),
                rgba: Arc::from([0u8, 0, 0, 255].as_slice()),
            }));
            out(SourceOutput::Desktop(DesktopState::Secure));
            while !ctl.stopped() {
                std::thread::sleep(Duration::from_millis(1));
            }
            Ok(())
        }
    }
    let p = MediaPipeline::new(|| Box::new(Once));
    let s = p.subscribe(1, limits(), Instant::now());
    // The values may arrive before or after `subscribe` returns.
    wait_until(|| *s.desktop.borrow() == DesktopState::Secure);
    assert_eq!(s.cursor_pos.borrow().map(|c| (c.x, c.y)), Some((5, 6)));
    assert!(s.cursor_shape.borrow().is_some());
}

#[test]
fn next_yields_frames_and_state() {
    let (p, _) = pipeline(None);
    let mut s = p.subscribe(1, limits(), Instant::now());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let mut video = false;
        let mut desktop = false;
        while !(video && desktop) {
            match s.next().await {
                Some(MediaEvent::Video(_)) => video = true,
                Some(MediaEvent::Desktop(d)) => {
                    assert_eq!(d, DesktopState::Available);
                    desktop = true;
                }
                Some(other) => panic!("unexpected {other:?}"),
                None => panic!("ended"),
            }
        }
    });
}
