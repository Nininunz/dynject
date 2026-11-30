#!/bin/bash
# one-time host setup after the owner's first login and recovery configuration.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
project=$(cd "$here/../.." && pwd)
source_bundle=${1:-"$project/../notes/vm-test-2026-11-26-custom-engine-3-staged"}
utm=/Applications/UTM.app/Contents/MacOS/utmctl
vm='Dynject Test'
local_dir="$here/.local"
key="$local_dir/id_ed25519"
known_hosts="$local_dir/known_hosts"
guest_bundle=/Users/test/dynject-setup

[ -x "$utm" ] || { echo 'UTM is missing' >&2; exit 1; }
[ -f "$source_bundle/SHA256SUMS" ] || { echo 'test package is missing' >&2; exit 1; }
(cd "$source_bundle" && shasum -a 256 -s -c SHA256SUMS)
mkdir -p "$local_dir"
chmod 700 "$local_dir"
if [ ! -f "$key" ]; then
    ssh-keygen -q -t ed25519 -N '' -C dynject-test-vm -f "$key"
fi

echo 'guest security state (must match the older test vm):'
echo '  sip: filesystem and debugging protection off; other protections on'
echo 'this script will set library validation inside the guest during setup.'
if "$utm" status "$vm" | grep -qi stopped; then
    "$utm" start "$vm"
fi

ip=''
for attempt in $(seq 1 60); do
    ip=$("$utm" ip-address "$vm" 2>/dev/null | grep -Eo '[0-9]{1,3}(\.[0-9]{1,3}){3}' | grep -v '^127\.' | head -1 || true)
    [ -n "$ip" ] && break
    sleep 2
done
[ -n "$ip" ] || { echo 'guest IP unavailable' >&2; exit 1; }
echo "guest IP: $ip"
for attempt in $(seq 1 60); do
    nc -G 2 -z "$ip" 22 >/dev/null 2>&1 && break
    sleep 2
done
nc -G 2 -z "$ip" 22 >/dev/null 2>&1 || { echo 'guest ssh unavailable' >&2; exit 1; }

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cp -R "$source_bundle"/. "$stage"/
cp "$project/com.dynject.dynjectd.plist" "$here/guest-setup.sh" "$key.pub" "$stage"/
scp -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$known_hosts" -i "$key" -r "$stage" "test@$ip:$guest_bundle"
ssh -tt -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$known_hosts" -i "$key" "test@$ip" "sudo /bin/sh '$guest_bundle/guest-setup.sh' '$guest_bundle'"
ssh_opts=(-o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$known_hosts" -i "$key")
state=$(ssh "${ssh_opts[@]}" "test@$ip" "sudo -n '$guest_bundle/amfid_tool' state")
[ "$state" = ORIGINAL ] || { echo "amfid is $state, expected ORIGINAL" >&2; exit 1; }
ssh "${ssh_opts[@]}" "test@$ip" 'test "$(sudo -n pgrep -x dynjectd | wc -l | tr -d " ")" = 1 && defaults read /Library/Preferences/com.apple.security.libraryvalidation.plist DisableLibraryValidation | grep -qx 1'
echo 'verified one running daemon, original amfid entry, and guest library validation setting.'
ssh "${ssh_opts[@]}" "test@$ip" 'sudo -n /sbin/shutdown -h now' || true
for attempt in $(seq 1 60); do
    "$utm" status "$vm" | grep -qi stopped && break
    sleep 2
done
"$utm" status "$vm" | grep -qi stopped || { echo 'guest did not shut down for snapshot' >&2; exit 1; }
if "$utm" snapshot list "$vm" | grep -E '^clean-dynject-test[[:space:]]' >/dev/null; then
    "$utm" snapshot overwrite "$vm" --snapshot clean-dynject-test
else
    "$utm" snapshot create "$vm" --name clean-dynject-test
fi
echo 'clean baseline snapshot ready: clean-dynject-test'
