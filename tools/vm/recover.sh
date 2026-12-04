#!/bin/bash
# force-stop the dedicated guest and put its disk back to the clean snapshot.
# for use from another terminal when a test run is stuck, or after one was
# interrupted. it never touches anything but the vm named below.
set -euo pipefail

utm=/Applications/UTM.app/Contents/MacOS/utmctl
vm='Dynject Test'
snapshot='clean-dynject-test'

[ -x "$utm" ] || { echo 'UTM is missing' >&2; exit 1; }
"$utm" snapshot list "$vm" | grep -F "$snapshot" >/dev/null || { echo 'baseline snapshot is missing' >&2; exit 1; }

stopped() { "$utm" status "$vm" | grep -qi stopped; }

if ! stopped; then
    "$utm" stop "$vm" --force || true
    for attempt in $(seq 1 15); do
        stopped && break
        sleep 2
    done
fi
if ! stopped; then
    "$utm" stop "$vm" --kill || true
    for attempt in $(seq 1 15); do
        stopped && break
        sleep 2
    done
fi
stopped || { echo 'the guest did not stop' >&2; exit 1; }
"$utm" snapshot restore "$vm" --snapshot "$snapshot"
echo "guest stopped and restored to $snapshot"
