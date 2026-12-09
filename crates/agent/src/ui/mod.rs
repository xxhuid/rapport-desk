//! The agent's desktop shell (`docs/stage2-agent-design.md` §8): tray
//! icon, "being controlled" indicator, single instance, error dialogs.
//! Windows only so far; the texts come from [`crate::shell`].

#[cfg(windows)]
pub mod windows;

use std::path::PathBuf;

use rapport_i18n::Localizer;
use tokio::sync::{mpsc, watch};

use crate::shell::{ShellCommand, View};

/// What the shell needs to run.
pub struct UiContext {
    pub commands: mpsc::UnboundedSender<ShellCommand>,
    pub view: watch::Receiver<View>,
    pub localizer: Localizer,
    pub logs_dir: PathBuf,
    pub config_file: PathBuf,
    pub autostart: bool,
    /// Whether this agent owns the Run entry (not with `--data-dir`, not in
    /// debug builds); otherwise the menu item is greyed out.
    pub manages_autostart: bool,
}
