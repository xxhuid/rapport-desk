//! Process-wide setup required by AGENTS.md (Windows timer resolution, see
//! ADR 0001) and by capture/injection (Per-Monitor DPI Aware V2).

pub fn init() {
    #[cfg(windows)]
    // SAFETY: plain Win32 calls with constant arguments and a local struct.
    unsafe {
        use windows_sys::Win32::System::Threading::{
            GetCurrentProcess, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION, PROCESS_POWER_THROTTLING_STATE,
            ProcessPowerThrottling, SetProcessInformation,
        };
        // Windows 11 ignores timeBeginPeriod for windowless processes (the
        // agent service) unless timer-resolution throttling is disabled.
        let state = PROCESS_POWER_THROTTLING_STATE {
            Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            ControlMask: PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION,
            StateMask: 0,
        };
        SetProcessInformation(
            GetCurrentProcess(),
            ProcessPowerThrottling,
            (&raw const state).cast(),
            std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        );
        windows_sys::Win32::Media::timeBeginPeriod(1);
    }
    #[cfg(windows)]
    rapport_capture::windows::init_process();
}
