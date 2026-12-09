//! A closed session must free everything it allocated: the agent serves one
//! session after another for weeks. Regression test for a reference cycle
//! (connection internals -> our handler -> channels -> connection internals)
//! that kept every session's connection and media buffers alive.
//!
//! Its own test binary because it installs a counting global allocator.

// Helpers outside `#[test]` functions are test code too.
#![allow(clippy::unwrap_used)]

use rapport_transport::{Channel, Event, Peer, Role, TransportConfig};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::time::Duration;
use tokio::sync::mpsc::Receiver;

const TIMEOUT: Duration = Duration::from_secs(15);

/// Bytes currently allocated through the Rust allocator.
static LIVE: AtomicIsize = AtomicIsize::new(0);

struct Counting;

// SAFETY: forwards to the system allocator unchanged; only counts sizes.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        LIVE.fetch_add(l.size() as isize, Ordering::Relaxed);
        // SAFETY: same contract as ours.
        unsafe { System.alloc(l) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size() as isize, Ordering::Relaxed);
        // SAFETY: same contract as ours.
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

fn cfg(role: Role) -> TransportConfig {
    let mut c = TransportConfig::new(role);
    c.udp_addrs = vec!["127.0.0.1:0".into()];
    c
}

async fn wait_connected(rx: &mut Receiver<Event>) {
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    loop {
        let e = tokio::time::timeout_at(deadline, rx.recv())
            .await
            .expect("timed out waiting to connect")
            .expect("event channel closed");
        if e == Event::Connected {
            return;
        }
    }
}

/// One connected session with video and data, closed the way the agent
/// closes it (`close()`), or only dropped.
async fn session(close: bool) {
    let (ctrl, mut crx) = Peer::new(cfg(Role::Controller)).await.unwrap();
    let (agent, mut arx) = Peer::new(cfg(Role::Agent)).await.unwrap();
    ctrl.create_offer().await.unwrap();
    let offer = ctrl.local_sdp_after_gathering(TIMEOUT).await.unwrap();
    agent.accept_offer(&offer).await.unwrap();
    let answer = agent.local_sdp_after_gathering(TIMEOUT).await.unwrap();
    ctrl.accept_answer(&answer).await.unwrap();
    wait_connected(&mut crx).await;
    wait_connected(&mut arx).await;

    // Enough video to fill the NACK history (the bulk of the leak).
    let mut frame = vec![0, 0, 0, 1, 0x41];
    frame.extend((0..60_000u32).map(|n| (n as u8) | 1));
    for i in 0..120u32 {
        let _ = agent.send_video(&frame, Duration::from_millis(16)).await;
        if i % 30 == 0 {
            let _ = agent.send(Channel::Control, b"x").await;
        }
        while crx.try_recv().is_ok() {}
        while arx.try_recv().is_ok() {}
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    if close {
        let _ = agent.close().await;
        let _ = ctrl.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sessions_free_their_memory() {
    for close in [true, false] {
        // The first session warms up lazily created state (codecs, runtime).
        session(close).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let before = LIVE.load(Ordering::Relaxed);
        for _ in 0..3 {
            session(close).await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let grown = LIVE.load(Ordering::Relaxed) - before;
        // Each leaked session kept ~12 MB; allow noise well below that.
        assert!(
            grown < 2_000_000,
            "3 sessions (close: {close}) left {grown} bytes allocated"
        );
    }
}
