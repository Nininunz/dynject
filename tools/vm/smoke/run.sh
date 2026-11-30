#!/bin/sh
# Small, disposable guest check for a repo-built baseline engine.
set -eu

results=$(cd "$(dirname "$0")" && pwd)/results
mkdir -p "$results"
app_pid=
finish() {
    [ -z "$app_pid" ] || kill -TERM "$app_pid" 2>/dev/null || true
}
trap finish EXIT
fail() { echo "STOPPED smoke: $*" | tee "$results/summary.txt" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || fail 'run as root in the test guest'
[ "$(hostname)" = Dynject-Test.local ] || fail 'wrong guest'
[ "$(sw_vers -buildVersion)" = 26B131 ] || fail 'unexpected macos build'
[ "$(pgrep -x dynjectd | wc -l | tr -d ' ')" = 1 ] || fail 'expected one daemon'
codesign --verify /opt/dynject/bin/dynjectd || fail 'daemon signature invalid'
codesign --verify /opt/dynject/bin/dynject_loader || fail 'loader signature invalid'
[ "$(/opt/dynject/bin/amfid_state)" = ORIGINAL ] || fail 'amfid entry is not original'
grep -Fq 'dylib-approval:enforce' /opt/dynject/etc/dynjectd.conf || fail 'approval mode is not enforce'
grep -Fq 'approval: enforce; 1 of 1 dylib(s) have a dylib-sha256 line' /opt/dynject/log/dynjectd.log || fail 'approval startup line missing'
pgrep -x TextEdit >/dev/null && fail 'TextEdit was already running'
launchctl asuser 501 sudo -u test open -g -a TextEdit || fail 'TextEdit launch failed'
for attempt in 1 2 3 4 5 6 7 8 9 10; do
    app_pid=$(pgrep -x TextEdit | head -1 || true)
    [ -z "$app_pid" ] || break
    sleep 1
done
[ -n "$app_pid" ] || fail 'TextEdit did not start'
sleep 1
lsof -p "$app_pid" > "$results/textedit-lsof.txt" || fail 'could not inspect TextEdit libraries'
if grep -Fq 'libDynjectBaseline.dylib' "$results/textedit-lsof.txt"; then
    fail 'denied baseline dylib loaded in TextEdit'
fi
echo "DONE smoke: one daemon, approval enforced, TextEdit launched without denied baseline dylib" | tee "$results/summary.txt"
