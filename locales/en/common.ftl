## Shared strings for every Rapport component.
## Message IDs must exist in every locale (checked by `cargo test -p rapport-i18n`).

app-name = Rapport

device-id-label = Device ID
device-id-invalid = This device ID is not valid. Please check it and try again.

connect-button = Connect
disconnect-button = Disconnect

being-controlled-banner = { $peer } is controlling this computer

error-unknown = Unknown error (code { $code })
error-auth-failed = Incorrect password.
error-auth-locked =
    Too many failed attempts. Try again in { $minutes ->
        [one] { $minutes } minute
       *[other] { $minutes } minutes
    }.
error-peer-offline = The device is offline.
error-upgrade-required = Please update Rapport to continue. Download: { $download_url }
