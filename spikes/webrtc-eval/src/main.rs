//! Stage 1.3 spike (ADR 0001): webrtc-rs vs str0m under identical load.
//!
//! Usage: webrtc-eval <webrtc-rs|str0m|both> [scenario|all] [seconds]
//! Scenarios: clean, eu-cn, eu-cn-peak, capped-3m; by name only:
//! to-hotspot, to-hotspot-3m, to-far (60 s; EST chooses the estimator)

#[path = "../../../crates/transport/src/bitrate.rs"]
#[allow(dead_code)]
mod bitrate;
mod estimator;
mod netem;
mod s0;
mod workload;
mod wrtc;

use netem::{Impairment, Netem};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use workload::{Recorder, Workload, percentile};

fn scenario(name: &str) -> Option<Impairment> {
    let ms = Duration::from_millis;
    Some(match name {
        "clean" => Impairment::NONE,
        "to-hotspot" | "to-hotspot-3m" | "to-far" => Impairment {
            one_way_delay: ms(2),
            ..Impairment::NONE
        },
        // Europe <-> mainland China, normal hours: ~220 ms RTT, light loss.
        "eu-cn" => Impairment {
            one_way_delay: ms(110),
            jitter: ms(5),
            loss: 0.005,
            rate_bps: Some(20_000_000),
            queue_limit: ms(300),
        },
        // Evening peak: higher RTT, 3% loss, 6 Mbps bottleneck.
        "eu-cn-peak" => Impairment {
            one_way_delay: ms(130),
            jitter: ms(15),
            loss: 0.03,
            rate_bps: Some(6_000_000),
            queue_limit: ms(300),
        },
        // Bandwidth well below the 8 Mbps the sender would like: does BWE back off?
        "capped-3m" => Impairment {
            one_way_delay: ms(40),
            jitter: ms(0),
            loss: 0.0,
            rate_bps: Some(3_000_000),
            queue_limit: ms(400),
        },
        _ => return None,
    })
}

/// Scenarios whose path changes: LAN with a still picture for 25 s, then a
/// phone hotspot (field test 2026-12-30, R-7) with a moving one.
fn change(name: &str) -> Option<(Duration, Impairment)> {
    // (bottleneck, one-way delay in ms)
    let (rate, delay) = match name {
        "to-hotspot" => (1_500_000, 60),
        "to-hotspot-3m" => (3_000_000, 60),
        // The quickest round trip on the old path says nothing here.
        "to-far" => (3_000_000, 180),
        _ => return None,
    };
    let hotspot = Impairment {
        one_way_delay: Duration::from_millis(delay),
        jitter: Duration::from_millis(10),
        loss: 0.005,
        rate_bps: Some(rate),
        queue_limit: Duration::from_secs(5),
    };
    Some((Duration::from_secs(25), hotspot))
}

const SCENARIOS: [&str; 4] = ["clean", "eu-cn", "eu-cn-peak", "capped-3m"];

fn main() -> anyhow::Result<()> {
    // Raise the Windows timer resolution from ~15.6 ms to 1 ms, as the
    // product agent will; otherwise every runtime timer snaps to 15.6 ms.
    #[cfg(windows)]
    // SAFETY: plain Win32 call with a constant argument.
    unsafe {
        use windows_sys::Win32::System::Threading::{
            GetCurrentProcess, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION, PROCESS_POWER_THROTTLING_STATE,
            ProcessPowerThrottling, SetProcessInformation,
        };
        // Windows 11 ignores timeBeginPeriod for processes without a visible
        // window unless they opt out of timer-resolution throttling. The
        // product agent runs as a windowless service, so it needs this too.
        let state = PROCESS_POWER_THROTTLING_STATE {
            Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            ControlMask: PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION,
            StateMask: 0,
        };
        let ok = SetProcessInformation(
            GetCurrentProcess(),
            ProcessPowerThrottling,
            (&raw const state).cast(),
            std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        );
        if ok == 0 {
            eprintln!("warning: SetProcessInformation(IGNORE_TIMER_RESOLUTION) failed");
        }
        windows_sys::Win32::Media::timeBeginPeriod(1);
    }
    let args: Vec<String> = std::env::args().collect();
    let lib = args.get(1).map(String::as_str).unwrap_or("both");
    let scen = args.get(2).map(String::as_str).unwrap_or("all");
    let secs: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(30);

    let libs: Vec<&str> = if lib == "both" { vec!["webrtc-rs", "str0m"] } else { vec![lib] };
    let scens: Vec<&str> = if scen == "all" { SCENARIOS.to_vec() } else { vec![scen] };

    let w = Workload {
        fps: 60,
        max_bitrate_bps: 8_000_000,
        initial_bitrate_bps: 1_000_000,
        duration: Duration::from_secs(secs),
        change: None,
        still_bps: 1_400_000,
    };

    println!(
        "| lib | scenario | connect ms | frames rx/tx | lat p50 | p95 | p99 | max | disp p50 | disp p95 | disp p99 | rx Mbps | BWE end Mbps | ping p50/p95 | unrel. % | fp A/B | CPU s | errors |"
    );
    println!("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|");
    for s in &scens {
        let imp = scenario(s).ok_or_else(|| anyhow::anyhow!("unknown scenario {s}"))?;
        let mut w = w;
        w.change = change(s);
        if w.change.is_some() {
            w.max_bitrate_bps = 20_000_000; // as the product
        }
        for l in &libs {
            let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
            let rec = Arc::new(Mutex::new(Recorder::default()));
            let cpu0 = cpu_time::ProcessTime::now();
            let res = rt.block_on(async {
                let net = Netem::start(imp).await?;
                let r = match *l {
                    "webrtc-rs" => wrtc::run(w, &net, rec.clone()).await,
                    "str0m" => s0::run(w, &net, rec.clone()).await,
                    other => Err(anyhow::anyhow!("unknown lib {other}")),
                };
                let st = &net.a_to_b;
                Ok::<_, anyhow::Error>((
                    r,
                    st.dropped_random.load(Ordering::Relaxed),
                    st.dropped_queue.load(Ordering::Relaxed),
                ))
            });
            let cpu = cpu0.elapsed().as_secs_f64();
            rt.shutdown_timeout(Duration::from_secs(2));
            let rec = rec.lock().unwrap();
            if std::env::var("DUMP").is_ok() {
                // Per-second latency p50/max and BWE, by send time.
                let fps = u64::from(w.fps);
                let secs = rec.frames_sent / fps;
                for sec in 0..=secs {
                    let l: Vec<f64> = rec.latency_by_index.iter().filter(|(i, _)| i / fps == sec).map(|(_, v)| *v).collect();
                    let b = rec.bwe_samples_bps.get((sec * fps) as usize).map_or(f64::NAN, |(_, b)| b / 1e6);
                    eprintln!("  t={sec:>3}s frames={:>3} p50={:>6.1} max={:>6.1} bwe={b:.2}", l.len(), percentile(&l, 50.0), percentile(&l, 100.0));
                }
            }
            let (run_err, qdrop) = match res {
                Ok((r, _rand, q)) => (r.err().map(|e| format!("{e:#}")), q),
                Err(e) => (Some(format!("{e:#}")), 0),
            };
            let rx_secs = match (rec.first_rx, rec.last_rx) {
                (Some(a), Some(b)) if b > a => (b - a).as_secs_f64(),
                _ => f64::NAN,
            };
            let lat = &rec.latencies_ms;
            let disp = rec.displayable_latencies_ms();
            let ping = &rec.ping_rtt_ms;
            let mut errs: Vec<String> = rec.errors.clone();
            if let Some(e) = run_err {
                errs.push(e);
            }
            if qdrop > 0 {
                errs.push(format!("netem queue drops: {qdrop}"));
            }
            let fp = |o: Option<bool>| match o {
                Some(true) => "ok",
                Some(false) => "FAIL",
                None => "-",
            };
            println!(
                "| {l} | {s} | {:.0} | {}/{} | {:.0} | {:.0} | {:.0} | {:.0} | {:.0} | {:.0} | {:.0} | {:.2} | {:.2} | {:.0}/{:.0} | {:.1} | {}/{} | {:.1} | {} |",
                rec.connect_ms.unwrap_or(f64::NAN),
                rec.frames_received,
                rec.frames_sent,
                percentile(lat, 50.0),
                percentile(lat, 95.0),
                percentile(lat, 99.0),
                percentile(lat, 100.0),
                percentile(&disp, 50.0),
                percentile(&disp, 95.0),
                percentile(&disp, 99.0),
                rec.bytes_received as f64 * 8.0 / rx_secs / 1e6,
                rec.bwe_samples_bps.last().map_or(f64::NAN, |(_, b)| b / 1e6),
                percentile(ping, 50.0),
                percentile(ping, 95.0),
                if rec.unreliable_sent > 0 {
                    rec.unreliable_received as f64 * 100.0 / rec.unreliable_sent as f64
                } else {
                    f64::NAN
                },
                fp(rec.fingerprint_ok[0]),
                fp(rec.fingerprint_ok[1]),
                cpu,
                errs.join("; ")
            );
        }
    }
    Ok(())
}
