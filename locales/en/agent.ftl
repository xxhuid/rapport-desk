## Agent (controlled side): tray, indicator and notices.
## Message IDs must exist in every locale (checked by `cargo test -p rapport-i18n`).

agent-tray-tooltip = { app-name } · { $status }

agent-status-connecting = Connecting…
agent-status-online = Online, ready to be controlled
agent-status-offline = Offline, reconnecting…
agent-status-revoked = Removed from the server; no longer reachable
agent-status-upgrade = Update required; not reachable until updated
agent-status-invite-required = An invite code is needed to go online
agent-status-invite-invalid = The invite code is not valid, expired or used up
agent-status-controlled = Being controlled by { $peer }

agent-banner-recovering = { $peer } is controlling this computer (connection lost, waiting to reconnect)

agent-menu-device-id = Device ID: { $id } (click to copy)
agent-menu-device-id-none = Device ID: not assigned yet
agent-menu-disconnect = End the remote session
agent-menu-settings = Remote access settings…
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
agent-notice-invite-title = Invite code needed
agent-notice-invite-required = The first time this computer goes online it needs an invite code from the server's administrator. Click here to enter it.
agent-notice-invite-invalid = The invite code is not valid, expired or used up. Ask the server's administrator for a new one and click here to enter it.
agent-notice-no-client-title = Client program not found
agent-notice-no-client = Remote access settings are in the client program. Put rapport-client.exe in the same folder as rapport-agent.exe, then try again.
agent-notice-pipe-taken-title = Local channel in use
agent-notice-pipe-taken = Another program holds the channel { app-name } uses on this computer. This computer can still be controlled remotely, but controlling other computers from here will not work until you restart it.
agent-notice-no-password-title = No connection password yet
agent-notice-no-password = Nobody can control this computer remotely yet. Click here to set a password.
agent-notice-controller-locked-title = A device was paused
agent-notice-controller-locked = Device { $id } entered a wrong password too often and cannot connect to this computer for { $minutes ->
    [one] 1 minute
   *[other] { $minutes } minutes
}.
agent-notice-controller-locked-unknown = A device entered a wrong password too often and cannot connect to this computer for { $minutes ->
    [one] 1 minute
   *[other] { $minutes } minutes
}.
agent-notice-logins-paused-title = Too many connection attempts
agent-notice-logins-paused = Many connection attempts failed in a short time. Only trusted devices can connect for { $minutes ->
    [one] 1 minute
   *[other] { $minutes } minutes
}.
agent-notice-second-factor-locked-title = Connection password may be known
agent-notice-second-factor-locked = Verification codes were entered wrong several times, so someone may know the connection password. Only trusted devices can connect for 24 hours. Click here to change the password.
agent-notice-audit-unavailable-title = Cannot write the audit log
agent-notice-audit-unavailable = The activity record of this computer cannot be saved (is the disk full?). Until it can, nobody can control this computer remotely.
agent-notice-trusted-added-title = Trusted device added
agent-notice-trusted-added = Device { $id } added itself to the trusted devices and can now connect without the password. You can remove it in the remote access settings.
agent-notice-trusted-expired-title = Trusted devices removed
agent-notice-trusted-expired = { $count ->
    [one] A trusted device was not used for a long time and was removed. It needs the password again.
   *[other] { $count } trusted devices were not used for a long time and were removed. They need the password again.
}
agent-notice-list-invalid-title = Trusted devices turned off
agent-notice-list-invalid = The list of trusted devices on this computer was changed outside { app-name } or is damaged. Until you reset it in the remote access settings, every device needs the password.

agent-trust-title = Trust this device?
agent-trust-body = Device { $id } wants to connect to this computer without the password from now on.
    Name it gives: { $name }
    Key: { $key }
    Only allow this if you know this device. Remote input is paused until you answer.
agent-trust-allow = Allow
agent-trust-deny = Deny

agent-already-running = { app-name } is already running on this computer.
agent-start-failed = { app-name } could not start: { $error }
