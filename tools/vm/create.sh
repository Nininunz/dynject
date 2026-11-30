#!/bin/bash
# recreate the blank dedicated guest from an apple macos 27.2.1 restore image.
set -euo pipefail

ipsw=${1:?usage: create.sh /path/to/UniversalMac_27.2.1_26B131_Restore.ipsw}
[ -f "$ipsw" ] || { echo "missing ipsw: $ipsw" >&2; exit 1; }
ipsw=$(cd "$(dirname "$ipsw")" && pwd)/$(basename "$ipsw")
[ "$(basename "$ipsw")" = UniversalMac_27.2.1_26B131_Restore.ipsw ] || {
    echo 'use the pinned macos 27.2.1 (26B131) ipsw' >&2
    exit 1
}
utm=/Applications/UTM.app/Contents/MacOS/utmctl
if "$utm" list | grep -F 'Dynject Test' >/dev/null; then
    echo 'Dynject Test already exists; refusing to replace it' >&2
    exit 1
fi

/usr/bin/osascript - "$ipsw" <<'APPLESCRIPT'
on run arguments
    set imageFile to POSIX file (item 1 of arguments)
    tell application "UTM"
        set vm to make new virtual machine with properties {backend:apple, configuration:{name:"Dynject Test", os:macOS, macRecoveryIpsw:imageFile, memory:8192, drives:{{guest size:131072}}}}
        install vm
        repeat
            set progressState to query install vm
            if not installing of progressState then exit repeat
            delay 10
        end repeat
    end tell
end run
APPLESCRIPT
echo 'macos installed and stopped. run first-boot.sh next; do not start it in utm first.'
