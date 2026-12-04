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
end-reason-unsupported-build = This build cannot connect. Development builds need the dev-lan feature.
end-reason-unsupported-platform = Remote control from this operating system is not supported yet.
end-reason-already-connected = A session is already active.
end-reason-internal = Something went wrong.
