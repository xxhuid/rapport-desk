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
    }{ $loss ->
        [none] {""}
       *[other] {" · "}loss { NUMBER($loss, maximumFractionDigits: 1) }%
    } · { $decoder ->
        [hw] hardware decoding
       *[sw] software decoding
    }
notice-recovering = Connection lost, reconnecting… ({ $seconds } s so far). Keyboard and mouse input is paused.
notice-input-held = The remote computer is not responding at the moment. Key presses, clicks and scrolling are not being sent.
notice-secure-desktop = The remote computer is showing a UAC prompt or the sign-in screen, which cannot be viewed or controlled remotely yet. Someone at that computer has to handle it; the picture comes back on its own afterwards.
path-lan = LAN
path-direct-v6 = Direct · IPv6
path-direct-v4 = Direct · IPv4
path-relay = Relay · { $region } · { $transport ->
        [tcp] TCP
        [tls] TLS
       *[udp] UDP
    }
path-relay-no-region = Relay · { $transport ->
        [tcp] TCP
        [tls] TLS
       *[udp] UDP
    }
# Names of relay region codes (signaling `[[turn.servers]] region`); codes not listed are shown as they are.
region-usw = US West
region-use = US East
region-hk = Hong Kong
region-eu = Europe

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
end-reason-server-busy = { $minutes ->
        [0] Too many attempts. Try again later.
        [one] Too many attempts. Try again in 1 minute.
       *[other] Too many attempts. Try again in { $minutes } minutes.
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

## Remote access settings (docs/stage2-unattended-design.md §2)

this-device-auth-none = ⚠ No connection password: nobody can control this computer
this-device-auth-password = Connection password set · a verification code is recommended
this-device-auth-totp = Connection password and verification code set
this-device-recovery-low = { $count ->
        [one] Only 1 recovery code left
       *[other] Only { $count } recovery codes left
    }
this-device-settings = Settings

unattended-back = ← Back
unattended-title = Remote access to this computer
unattended-intro = Others can control this computer with its ID and the password below (and the verification code). These settings can only be changed on this computer.
unattended-no-agent = The local service is not running, so the settings cannot be read or changed. Start rapport-agent first.
unattended-elevated = Running as administrator: the connection password can be reset without the current one.
unattended-password-label = Connection password
unattended-password-set-at = Set ({ $date })
unattended-password-set = Set
unattended-password-not-set = Not set: nobody can control this computer
unattended-password-set-button = Set password
unattended-password-change-button = Change password
unattended-password-reset-button = Reset password
unattended-forgot = Forgot the password?
unattended-forgot-hint = Open Rapport again as administrator to set a new password without the current one. Windows asks for confirmation (UAC), which needs someone at this computer.
unattended-restart-elevated = Open again as administrator
unattended-totp-label = Verification code (two-step)
unattended-totp-on = { $count ->
        [one] On · 1 recovery code left
       *[other] On · { $count } recovery codes left
    }
unattended-totp-off = Off (strongly recommended for unattended computers)
unattended-totp-enable = Turn on
unattended-totp-needs-password = Set a connection password before turning on the verification code.
unattended-recovery-regenerate = New recovery codes
unattended-invite-hint = This computer is not registered with the server yet and needs an invite code. Ask your administrator for one.
unattended-invite-label = Invite code
unattended-invite-save = Submit
unattended-invite-sent = Submitted; registering…

password-dialog-title-set = Set the connection password
password-dialog-title-change = Change the connection password
password-dialog-title-reset = Reset the connection password
password-current = Current password
password-new = New password
password-repeat = New password again
password-rules-hint = At least 12 characters; no common passwords, birthdays or this computer's ID. A few unrelated words strung together are easy to remember and hard to guess.
password-save = Save
password-saving = Saving; this takes a few seconds…
password-saved = Password saved. It applies from the next connection; remote control in progress is not affected.
dialog-cancel = Cancel
dialog-close = Close
settings-continue = Continue
settings-checking = Checking the password…

totp-enable-title = Turn on the verification code
totp-disable-title = Turn off the verification code
totp-regenerate-title = New recovery codes
totp-enable-intro = Once on, connecting to this computer also needs the 6 digits from an authenticator app on your phone. Enter the current connection password first.
totp-disable-intro = Once off, the password alone is enough to connect to this computer. Enter the current connection password to confirm.
totp-regenerate-intro = New recovery codes replace the old ones at once. Enter the current connection password to confirm.
totp-disable = Turn off
totp-scan = Scan the QR code with an authenticator app on your phone (such as Microsoft Authenticator or Google Authenticator), then enter the 6 digits it shows.
totp-qr-label = Verification code setup QR code
totp-manual = If you cannot scan it, type this key into the authenticator:
totp-code-label = 6 digits from the authenticator
totp-expires = Please finish by { $time }.
totp-confirm = Turn on
totp-enabled = The verification code is on.
totp-disabled = The verification code is off.

recovery-intro = { $count ->
        [one] Here is 1 recovery code. If you lose your phone, it replaces the verification code for one connection. It is shown only this once: keep it somewhere other than this computer.
       *[other] Here are { $count } recovery codes. If you lose your phone, each replaces the verification code for one connection. They are shown only this once: keep them somewhere other than this computer.
    }
recovery-copy = Copy
recovery-copied = Copied
recovery-save = Save as a text file
recovery-saved = Saved
recovery-ack = I have kept the recovery codes somewhere else
recovery-done = Done
recovery-file-heading = Rapport recovery codes (each works once)
recovery-file-name = rapport-recovery-codes.txt

settings-error-password-rejected = This password cannot be used.
settings-error-current-password-wrong = { $attempts ->
        [0] The current password is wrong.
        [one] The current password is wrong. One more wrong try locks the settings for 15 minutes.
       *[other] The current password is wrong. { $attempts } tries left.
    }
settings-error-settings-locked = { $minutes ->
        [one] Too many wrong current passwords. The settings are locked; try again in 1 minute.
       *[other] Too many wrong current passwords. The settings are locked; try again in { $minutes } minutes.
    }
settings-error-totp-code-wrong = The code is wrong. Check that your phone's clock is right and enter the 6 digits the authenticator shows now.
settings-error-totp-setup-expired = Turning on the verification code timed out or was cancelled. Please start again.
settings-error-password-needed = Set a connection password first.
settings-error-permission-denied = These settings can only be changed on this computer.
settings-error-invite-invalid = The invite code should look like XXXX-XXXX-XXXX-XXXX.
settings-error-agent-not-running = The local service is not running. Start rapport-agent first.
settings-error-agent-no-reply = The local service did not answer. Please try again.
settings-error-elevation-cancelled = Opening as administrator was cancelled.
settings-error-mismatch = The two new passwords are different.
settings-error-internal = Something went wrong.

password-rule-too-short = It needs at least 12 characters.
password-rule-too-long = It can have at most 128 characters.
password-rule-too-weak = It is too easy to guess.
password-rule-contains-device-id = It must not contain this computer's ID.

password-warning-straight-rows-of-keys-are-easy-to-guess = Straight rows of keys are easy to guess.
password-warning-short-keyboard-patterns-are-easy-to-guess = Short keyboard patterns are easy to guess.
password-warning-repeats-like-aaa-are-easy-to-guess = Repeats like "aaa" are easy to guess.
password-warning-repeats-like-abc-abc-are-only-slightly-harder-to-guess = Repeats like "abcabc" are only slightly harder to guess than "abc".
password-warning-this-is-a-common-password = This is a common password.
password-warning-this-is-similar-to-a-commonly-used-password = This is similar to a commonly used password.
password-warning-sequences-like-abc-are-easy-to-guess = Sequences like "abc" or "6543" are easy to guess.
password-warning-recent-years-are-easy-to-guess = Recent years are easy to guess.
password-warning-a-word-by-itself-is-easy-to-guess = A word by itself is easy to guess.
password-warning-dates-are-often-easy-to-guess = Dates are often easy to guess.
password-warning-names-and-surnames-by-themselves-are-easy-to-guess = Names and surnames by themselves are easy to guess.
password-warning-common-names-and-surnames-are-easy-to-guess = Common names and surnames are easy to guess.

password-suggestion-use-a-few-words-avoid-common-phrases = Use a few words; avoid common phrases.
password-suggestion-no-need-for-symbols-digits-or-uppercase-letters = No need for symbols, digits or uppercase letters: length matters more.
password-suggestion-add-another-word-or-two = Add another word or two. Uncommon words are better.
password-suggestion-capitalization-doesnt-help-very-much = Capitalization doesn't help very much.
password-suggestion-all-uppercase-is-almost-as-easy-to-guess-as-all-lowercase = All-uppercase is almost as easy to guess as all-lowercase.
password-suggestion-reversed-words-arent-much-harder-to-guess = Reversed words aren't much harder to guess.
password-suggestion-predictable-substitutions-dont-help-very-much = Predictable substitutions like "@" instead of "a" don't help very much.
password-suggestion-use-a-longer-keyboard-pattern-with-more-turns = Use a longer keyboard pattern with more turns.
password-suggestion-avoid-repeated-words-and-characters = Avoid repeated words and characters.
password-suggestion-avoid-sequences = Avoid sequences.
password-suggestion-avoid-recent-years = Avoid recent years.
password-suggestion-avoid-years-that-are-associated-with-you = Avoid years that are associated with you.
password-suggestion-avoid-dates-and-years-that-are-associated-with-you = Avoid dates and years that are associated with you.
