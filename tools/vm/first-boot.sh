#!/bin/bash
# the owner runs this once. the guest password is read from their terminal.
set -euo pipefail

utm=/Applications/UTM.app/Contents/MacOS/utmctl
[ "$("$utm" status 'Dynject Test')" = stopped ] || {
    echo 'Dynject Test must be stopped after macos installation' >&2
    exit 1
}
read -r -s -p 'choose the new test guest password: ' guest_password
echo
[ -n "$guest_password" ] || { echo 'empty password refused' >&2; exit 1; }
printf '%s\n' "$guest_password" | "$utm" start 'Dynject Test' \
    --provision-username test --provision-full-name test \
    --provision-password-stdin --provision-auto-login --provision-ssh
unset guest_password
echo 'first boot started with test account, automatic login, and ssh enabled'
