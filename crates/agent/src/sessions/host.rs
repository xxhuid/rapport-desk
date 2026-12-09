//! What sessions need from the computer they run on
//! (`docs/stage2-agent-design.md` §2): the picture pipeline, the list of
//! displays and the input injector. Platform code lives behind this; the
//! session logic and its tests do not see it.

use std::sync::Arc;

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

type Displays = dyn Fn() -> Result<Vec<DisplayInfo>, String> + Send + Sync;

/// Shared by every session of the process.
pub struct Host {
    pub pipeline: MediaPipeline,
    displays: Arc<Displays>,
    input: std::sync::mpsc::Sender<InputJob>,
}

impl Host {
    // Only the Windows host and the tests build one so far.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn new(
        pipeline: MediaPipeline,
        displays: impl Fn() -> Result<Vec<DisplayInfo>, String> + Send + Sync + 'static,
        input: std::sync::mpsc::Sender<InputJob>,
    ) -> Self {
        Self {
            pipeline,
            displays: Arc::new(displays),
            input,
        }
    }

    /// The displays now (listed per session: they may change in between).
    pub fn displays(&self) -> Result<Vec<DisplayInfo>, String> {
        (self.displays)()
    }

    /// Queues a job for the injector. Fails only if its thread is gone.
    pub fn inject(&self, job: InputJob) {
        if self.input.send(job).is_err() {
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

    /// Frame rate of the capture.
    pub const FPS: u32 = 60;

    pub fn host() -> Host {
        let pipeline = MediaPipeline::new(|| Box::new(DxgiSource::new(FPS)));
        Host::new(pipeline, list_displays, spawn_injector())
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
    fn spawn_injector() -> std::sync::mpsc::Sender<InputJob> {
        let (tx, rx) = std::sync::mpsc::channel::<InputJob>();
        std::thread::spawn(move || {
            let Ok(mut inj) = rapport_input::create() else {
                tracing::error!("input injection unavailable");
                return;
            };
            for job in rx {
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
                if let Err(e) = r {
                    tracing::warn!("inject: {e}");
                }
            }
            let _ = inj.release_all();
        });
        tx
    }
}
