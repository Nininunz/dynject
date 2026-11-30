#!/bin/bash
# install the pinned official UTM guest tools release over SSH.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
utm=/Applications/UTM.app/Contents/MacOS/utmctl
vm='Dynject Test'
known_hosts="$here/.local/known_hosts"
cache="$here/.local/cache"
pkg="$cache/spice-vdagent-0.22.1-2.pkg"
pkg_sha=b9b9ac590738d26f1d734ed9c9b082e1bcdaab109189d1c04803fef97cf59714
pkg_url=https://github.com/utmapp/vd_agent/releases/download/v0.22.1-2/spice-vdagent-0.22.1-2.pkg
mkdir -p "$cache"
chmod 700 "$here/.local"
if [ ! -f "$pkg" ]; then
    curl -fsSL --retry 3 -o "$pkg" "$pkg_url"
fi
actual_sha=$(shasum -a 256 "$pkg" | awk '{print $1}')
[ "$actual_sha" = "$pkg_sha" ] || { echo 'UTM guest tools checksum mismatch' >&2; exit 1; }

if "$utm" status "$vm" | grep -qi stopped; then
    "$utm" start "$vm"
fi
ip=''
for attempt in $(seq 1 60); do
    ip=$("$utm" ip-address "$vm" 2>/dev/null | grep -Eo '[0-9]{1,3}(\.[0-9]{1,3}){3}' | grep -v '^127\.' | head -1 || true)
    [ -n "$ip" ] && break
    sleep 2
done
[ -n "$ip" ] || { echo 'Dynject Test did not get an IP address' >&2; exit 1; }
for attempt in $(seq 1 60); do
    nc -G 2 -z "$ip" 22 >/dev/null 2>&1 && break
    sleep 2
done
nc -G 2 -z "$ip" 22 >/dev/null 2>&1 || { echo 'guest SSH is unavailable' >&2; exit 1; }
echo "Installing pinned UTM guest tools in $vm ($ip)."
echo 'Enter the test guest password when SSH and sudo ask for it. It is not stored.'
ssh_opts=(-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$known_hosts" -o PreferredAuthentications=password -o PubkeyAuthentication=no)
scp "${ssh_opts[@]}" "$pkg" "test@$ip:/Users/test/spice-vdagent-0.22.1-2.pkg"
ssh -tt "${ssh_opts[@]}" \
    "test@$ip" \
    'sudo /usr/sbin/installer -pkg /Users/test/spice-vdagent-0.22.1-2.pkg -target / && /usr/sbin/pkgutil --pkgs | grep -Fx com.redhat.spice.vdagent'
echo 'Guest tools installed. They activate on the next guest boot.'
