#!/bin/sh
# run as root inside the dedicated guest after the owner sets its recovery state.
set -eu

bundle=${1:?usage: guest-setup.sh bundle-directory}
[ "$(id -u)" -eq 0 ] || { echo 'run with sudo in the guest' >&2; exit 1; }
[ "$(id -un 501)" = test ] || { echo 'uid 501 must be test' >&2; exit 1; }
[ "$(sw_vers -buildVersion)" = 26B131 ] || { echo 'unexpected macos build' >&2; exit 1; }
[ -f "$bundle/SHA256SUMS" ] || { echo 'missing checksums' >&2; exit 1; }
(cd "$bundle" && shasum -a 256 -s -c SHA256SUMS)
sip=$(csrutil status)
printf '%s\n' "$sip" | grep -Fq 'Filesystem Protections: disabled' || { echo 'filesystem SIP setting is missing' >&2; exit 1; }
printf '%s\n' "$sip" | grep -Fq 'Debugging Restrictions: disabled' || { echo 'debugging SIP setting is missing' >&2; exit 1; }
defaults write /Library/Preferences/com.apple.security.libraryvalidation.plist DisableLibraryValidation -bool true
[ "$(defaults read /Library/Preferences/com.apple.security.libraryvalidation.plist DisableLibraryValidation)" = 1 ] || {
    echo 'guest library validation setting did not stick' >&2
    exit 1
}
scutil --set ComputerName 'Dynject Test'
scutil --set LocalHostName Dynject-Test
scutil --set HostName Dynject-Test.local

for dir in /opt/dynject/bin /opt/dynject/etc /opt/dynject/lib/tweaks /opt/dynject/log; do
    install -d -o root -g wheel -m 755 "$dir"
done
install -o root -g wheel -m 755 "$bundle/dynjectd.new" /opt/dynject/bin/dynjectd
install -o root -g wheel -m 755 "$bundle/dynject_loader.new" /opt/dynject/bin/dynject_loader
install -o root -g wheel -m 755 "$bundle/amfid_state" /opt/dynject/bin/amfid_state
install -o root -g wheel -m 755 "$bundle/libDynjectBaseline.dylib" /opt/dynject/lib/tweaks/libDynjectBaseline.dylib
install -o root -g wheel -m 644 "$bundle/com.dynject.dynjectd.plist" /Library/LaunchDaemons/com.dynject.dynjectd.plist
baseline_sha=$(shasum -a 256 /opt/dynject/lib/tweaks/libDynjectBaseline.dylib | awk '{print $1}')
cat > /opt/dynject/etc/dynjectd.conf <<CONF
# clean test baseline: the sole configured tweak is denied everywhere.
ui_apps:no
skip_helpers:yes
dylib-approval:enforce
dylib:/opt/dynject/lib/tweaks/libDynjectBaseline.dylib:deny
dylib-sha256:/opt/dynject/lib/tweaks/libDynjectBaseline.dylib:$baseline_sha
CONF
chown root:wheel /opt/dynject/etc/dynjectd.conf
chmod 644 /opt/dynject/etc/dynjectd.conf
touch /opt/dynject/log/dynjectd.log /opt/dynject/log/dynjectd.error.log
chown root:wheel /opt/dynject/log/dynjectd.log /opt/dynject/log/dynjectd.error.log
chmod 644 /opt/dynject/log/dynjectd.log
: > /opt/dynject/log/dynjectd.log
: > /opt/dynject/log/dynjectd.error.log

home=$(dscl . -read /Users/test NFSHomeDirectory | awk '{print $2}')
[ -n "$home" ] || exit 1
install -d -o test -g staff -m 700 "$home/.ssh"
touch "$home/.ssh/authorized_keys"
grep -Fqx -f "$bundle/id_ed25519.pub" "$home/.ssh/authorized_keys" ||
    cat "$bundle/id_ed25519.pub" >> "$home/.ssh/authorized_keys"
chown test:staff "$home/.ssh/authorized_keys"
chmod 600 "$home/.ssh/authorized_keys"

cat > /etc/sudoers.d/dynject-test <<'SUDOERS'
# disposable dynject guest only; enables the host test runner.
test ALL=(ALL) NOPASSWD: ALL
SUDOERS
chown root:wheel /etc/sudoers.d/dynject-test
chmod 440 /etc/sudoers.d/dynject-test
visudo -cf /etc/sudoers.d/dynject-test

launchctl print system/com.dynject.dynjectd >/dev/null 2>&1 ||
    launchctl bootstrap system /Library/LaunchDaemons/com.dynject.dynjectd.plist
launchctl kickstart -k system/com.dynject.dynjectd
sleep 3
pgrep -x dynjectd >/dev/null || { echo 'dynjectd did not start; check guest security settings and log' >&2; exit 1; }
echo 'guest setup complete; inspect log and amfid state before taking baseline snapshot'
