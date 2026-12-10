## Desktop client (controller) UI.

language-label = Language
language-system = System default

connect-title = Connect to a computer
connect-dev-notice = Development mode (stage 1): enter the other computer's LAN address and the one-time pairing code shown by rapport-agent. Use only on your own network.
connect-host-label = Address
connect-host-placeholder = e.g. 192.168.1.23
connect-code-label = Pairing code
connect-view-only = View only (do not send keyboard or mouse)
connect-connecting = Connecting…
connect-device-id-placeholder = e.g. 123 4567 8903
connect-password-label = Password
connect-second-factor-toggle = Does the other computer use two-step verification?
connect-second-factor-label = Verification code
connect-second-factor-placeholder = 6 digits, or a recovery code XXXXX-XXXXX
connect-lockout-hint = Repeated wrong passwords or codes lock you out for a while.
connect-stage-contacting = Contacting the other computer…
connect-stage-authenticating = Checking the password…
connect-stage-connecting = Establishing the connection…
connect-cancel = Cancel
connect-dev-lan-toggle = Development mode (LAN)

this-device-label = This computer
this-device-copy = Copy
this-device-copied = Copied
agent-state-starting = Starting…
agent-state-not-running = The local service is not running. Start rapport-agent so this computer can connect to others or be connected to.
agent-state-untrusted = Local service problem: the local channel is not served by Rapport. It is not used, for safety; check that the installation is complete.
agent-state-unsupported = The local service is not supported on this operating system yet.
agent-state-connecting = Connecting to the server…
agent-state-online = Online
agent-state-offline = Not connected to the server.
agent-offline-device-revoked = The server has disabled this computer.
agent-offline-upgrade-required = This version is too old. Please update Rapport.
agent-offline-invite-required = This computer is not registered yet and needs an invitation code.
agent-offline-invite-invalid = The invitation code is invalid, expired or used up.
agent-offline-other = The server refused this computer.

identity-title = The other device's identity has changed
identity-body = The identity key of { $device } differs from the last connection. The other side may have reinstalled the system or replaced the computer, or someone may be impersonating it. If you are not sure, check with them first.
identity-old = Previous fingerprint
identity-new = Current fingerprint
identity-hint = "Connect anyway" connects again with the password you just entered and remembers the new identity once connected.
identity-cancel = Cancel
identity-continue = Connect anyway
key-regenerate = Generate a new key for this computer

toolbar-fullscreen = Full screen
toolbar-exit-fullscreen = Exit full screen
toolbar-stats = Statistics
toolbar-view-only = View only
toolbar-keyboard-hint = Ctrl+Alt+Home gives the keyboard back to this computer
toolbar-quality = { $mode ->
        [clarity] Quality: clarity
        [smooth] Quality: smooth
       *[auto] Quality: auto
    }
    .title = Click to switch: auto → clarity → smooth

stats-summary = { $width } × { $height } · { $fps } fps · { $rtt ->
        [none] RTT –
       *[other] RTT { $rtt } ms
    } · { $decoder ->
        [hw] hardware decoding
       *[sw] software decoding
    }
notice-secure-desktop = The remote computer is showing a UAC prompt or the sign-in screen, which cannot be viewed or controlled remotely yet. Someone at that computer has to handle it; the picture comes back on its own afterwards.
stats-waiting = Waiting for video…

connect-failed-title = Could not connect
session-ended-title = Session ended
session-ended-back = Back
session-ended-details = Details: { $detail }

end-reason-hangup = The other computer ended the session.
end-reason-session-lost = The connection was lost (no response for 3 seconds).
end-reason-connection-lost = The network connection was interrupted.
end-reason-security = Security check failed: the connection was not established with the expected computer.
end-reason-wrong-pairing-code = Wrong pairing code. Check the code shown in the agent window (each code allows one attempt; after a wrong one the agent shows a new code).
end-reason-agent-unreachable = Can't reach the agent. Check the address, and make sure the agent is running and allowed through the firewall.
end-reason-pairing-failed = Could not pair. Check the address and the pairing code (each code can be used only once).
end-reason-unsupported-platform = Remote control from this operating system is not supported yet.
end-reason-already-connected = A session is already active.
end-reason-internal = Something went wrong.
end-reason-bad-device-id = The device ID is not valid. Please check it.
end-reason-bad-code-format = The code has the wrong format: 6 digits, or a recovery code like XXXXX-XXXXX.
end-reason-taken-over = The idle connection was taken over by another device.
end-reason-cancelled = Cancelled.
end-reason-identity-expired = The confirmation timed out. Enter the password and connect again.
end-reason-key-corrupt = This computer's key cannot be read. After generating a new one, devices that trusted this computer will no longer recognize it.
end-reason-storage-unavailable = This computer cannot store its key and address book.
end-reason-agent-not-running = The local service is not running. Start rapport-agent first.
end-reason-agent-untrusted = Local service problem: the local channel is not served by Rapport.
end-reason-agent-disconnected = The local service disconnected.
end-reason-agent-no-reply = The local service did not respond.
end-reason-signal-offline = This computer is not connected to the server.
end-reason-too-many-sessions = Too many connections from this computer. Try again later.
end-reason-server-busy = { $seconds ->
        [0] The server is limiting requests from this computer. Try again later.
       *[other] The server is limiting requests from this computer. Try again in { $seconds } seconds.
    }
end-reason-no-answer = The other computer did not respond.
end-reason-peer-offline = The other computer is offline.
end-reason-peer-busy = The other computer has too many connections. Try again later.
end-reason-locked = { $minutes ->
        [0] Too many failed attempts; locked for a while. Try again later.
        [one] Too many failed attempts; locked. Try again in 1 minute.
       *[other] Too many failed attempts; locked. Try again in { $minutes } minutes.
    }
end-reason-not-allowed = The other computer does not allow this one to connect.
end-reason-no-password = The other computer has no password set (unattended access is off). Set one on that computer first.
end-reason-version-mismatch = The versions are not compatible. Update both computers.
end-reason-wrong-password = Wrong password.
end-reason-second-factor-needed = The other computer uses two-step verification. Enter the code.
end-reason-second-factor-rejected = The code is wrong or was already used. If the other computer does not use two-step verification, leave the code empty.
end-reason-identity-changed = The other device's identity has changed.
end-reason-in-use-by-other = The other computer is being controlled from another device. Try again later.
end-reason-ended-by-remote-user = The person at the other computer ended the connection.
end-reason-connect-failed = No connection could be established. Check the network on both sides.
end-reason-remote-error = The other side reported an error.
