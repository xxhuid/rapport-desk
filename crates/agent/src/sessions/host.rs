//! What sessions need from the computer they run on
//! (`docs/stage2-agent-design.md` §2): the picture pipeline, the list of
//! displays and the input injector. Platform code lives behind this; the
//! session logic and its tests do not see it.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use rapport_protocol::v1::DisplayInfo;
use rapport_session::agent::InputCommand;

use crate::media::MediaPipeline;

/// One job for the injector thread.
#[derive(Debug, Clone, PartialEq)]
pub enum InputJob {
    /// The display layout the next absolute moves refer to; sent when a
    /// session starts.
    Layout(Vec<DisplayInfo>),
    Cmd(InputCommand),
    /// Release every key and button injected so far.
    ReleaseAll,
}

/// Stops remote input at the injector while the agent asks the person at
/// the computer something (the trust prompt, design §3.3). The session
/// stops forwarding input too, but jobs already queued for the injector
/// thread (text waits between messages) would still run: a controller
/// could queue a click on "Allow" behind seconds of text (review of
/// PR #72, H1). The injector checks this right before every job.
#[derive(Clone, Default)]
pub struct InputGate(Arc<AtomicUsize>);

impl InputGate {
    /// Closes the gate until the returned guard is dropped.
    pub fn close(&self) -> GateClosed {
        self.0.fetch_add(1, Ordering::SeqCst);
        GateClosed(self.0.clone())
    }

    /// Whether `job` may be injected now. Releasing keys and the layout
    /// always pass; remote input only while no prompt is open.
    // Only the Windows injector and the tests check it so far.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn admits(&self, job: &InputJob) -> bool {
        !matches!(job, InputJob::Cmd(_)) || self.0.load(Ordering::SeqCst) == 0
    }
}

/// Keeps an [`InputGate`] closed while alive.
pub struct GateClosed(Arc<AtomicUsize>);

impl Drop for GateClosed {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

type Displays = dyn Fn() -> Result<Vec<DisplayInfo>, String> + Send + Sync;

/// Shared by every session of the process.
pub struct Host {
    pub pipeline: MediaPipeline,
    displays: Arc<Displays>,
    input: std::sync::mpsc::Sender<InputJob>,
    /// The injector is gone, for good, and the log says so.
    input_gone: AtomicBool,
    gate: InputGate,
}

impl Host {
    // Only the Windows host and the tests build one so far.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn new(
        pipeline: MediaPipeline,
        displays: impl Fn() -> Result<Vec<DisplayInfo>, String> + Send + Sync + 'static,
        input: std::sync::mpsc::Sender<InputJob>,
        gate: InputGate,
    ) -> Self {
        Self {
            pipeline,
            displays: Arc::new(displays),
            input,
            input_gone: AtomicBool::new(false),
            gate,
        }
    }

    /// The gate the injector checks before every job.
    pub fn input_gate(&self) -> &InputGate {
        &self.gate
    }

    /// The displays now (listed per session: they may change in between).
    pub fn displays(&self) -> Result<Vec<DisplayInfo>, String> {
        (self.displays)()
    }

    /// Queues a job for the injector. Fails only if its thread is gone.
    pub fn inject(&self, job: InputJob) {
        if self.input.send(job).is_err() && !self.input_gone.swap(true, Ordering::Relaxed) {
            tracing::warn!("input injection is not running");
        }
    }
}

#[cfg(windows)]
pub mod windows {
    //! The Windows host: DXGI capture + encoder, `SendInput`.

    use super::*;
    use crate::media::windows::DxgiSource;
    use rapport_input::DisplayRect;
    use rapport_session::log_limit::LogLimit;
    use std::time::Instant;

    /// Frame rate of the capture.
    pub const FPS: u32 = 60;

    pub fn host() -> Host {
        let pipeline = MediaPipeline::new(|| Box::new(DxgiSource::new(FPS)));
        let gate = InputGate::default();
        Host::new(pipeline, list_displays, spawn_injector(gate.clone()), gate)
    }

    fn list_displays() -> Result<Vec<DisplayInfo>, String> {
        // Without a capturer: a capture thread may hold the duplication
        // (one per display and process), see the LAN mode.
        let list = rapport_capture::windows::list_displays().map_err(|e| e.to_string())?;
        Ok(list
            .into_iter()
            .map(|d| DisplayInfo {
                display_id: d.id,
                name: d.name,
                x: d.x,
                y: d.y,
                width: d.width,
                height: d.height,
                scale_percent: d.scale_percent,
                primary: d.primary,
            })
            .collect())
    }

    /// One injector thread for the process (text input sleeps between
    /// characters, so it does not run on the async runtime).
    fn spawn_injector(gate: InputGate) -> std::sync::mpsc::Sender<InputJob> {
        let (tx, rx) = std::sync::mpsc::channel::<InputJob>();
        std::thread::spawn(move || {
            let Ok(mut inj) = rapport_input::create() else {
                tracing::error!("input injection unavailable");
                return;
            };
            let mut failures = LogLimit::default();
            for job in rx {
                if !gate.admits(&job) {
                    continue;
                }
                let r = match job {
                    InputJob::Layout(displays) => {
                        let rects: Vec<DisplayRect> = displays
                            .iter()
                            .map(|d| DisplayRect {
                                id: d.display_id,
                                x: d.x,
                                y: d.y,
                                width: d.width,
                                height: d.height,
                            })
                            .collect();
                        inj.set_displays(&rects);
                        Ok(())
                    }
                    InputJob::ReleaseAll => inj.release_all(),
                    InputJob::Cmd(InputCommand::Key { hid_usage, down }) => {
                        inj.key(hid_usage, down)
                    }
                    InputJob::Cmd(InputCommand::Text(t)) => inj.text(&t),
                    InputJob::Cmd(InputCommand::Mouse(m)) => inj.mouse(m),
                    InputJob::Cmd(InputCommand::SyncLocks(l)) => inj.sync_locks(l),
                };
                if let Err(e) = r
                    && let Some(more) = failures.check(Instant::now(), &e.to_string())
                {
                    tracing::warn!("inject: {e}{more}");
                }
            }
            let _ = inj.release_all();
        });
        tx
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rapport_session::agent::InputCommand;

    #[test]
    fn a_closed_gate_stops_remote_input_but_not_releases() {
        let gate = InputGate::default();
        let click = InputJob::Cmd(InputCommand::Key {
            hid_usage: 0x28,
            down: true,
        });
        assert!(gate.admits(&click));
        let first = gate.close();
        let second = gate.clone().close();
        assert!(!gate.admits(&click));
        assert!(gate.admits(&InputJob::ReleaseAll));
        assert!(gate.admits(&InputJob::Layout(Vec::new())));
        drop(first);
        assert!(!gate.admits(&click), "still closed by the second guard");
        drop(second);
        assert!(gate.admits(&click));
    }
}
