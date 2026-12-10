## Agent (controlled side): tray, indicator and notices.
## Message IDs must exist in every locale (checked by `cargo test -p rapport-i18n`).

agent-tray-tooltip = { app-name } · { $status }

agent-status-connecting = Connecting…
agent-status-online = Online, ready to be controlled
agent-status-offline = Offline, reconnecting…
agent-status-revoked = Removed from the server; no longer reachable
agent-status-upgrade = Update required; not reachable until updated
agent-status-controlled = Being controlled by { $peer }

agent-menu-device-id = Device ID: { $id } (click to copy)
agent-menu-device-id-none = Device ID: not assigned yet
agent-menu-disconnect = End the remote session
agent-menu-open-logs = Open the log folder
agent-menu-autostart = Start when I sign in
agent-menu-quit = Quit

agent-notice-clock-skew-title = The clock is off
agent-notice-clock-skew = This computer's clock is off by { $seconds } seconds. Correct it, or logins with a verification code will fail.
agent-notice-id-changed-title = Device ID changed
agent-notice-id-changed = This computer's device ID is now { $id }.
agent-notice-revoked-title = Device removed
agent-notice-revoked = The server removed this device. It can no longer be controlled remotely.
agent-notice-upgrade-title = Update required
agent-notice-upgrade = This version is too old for the server. Update { app-name } to be reachable again.

agent-already-running = { app-name } is already running on this computer.
agent-start-failed = { app-name } could not start: { $error }
