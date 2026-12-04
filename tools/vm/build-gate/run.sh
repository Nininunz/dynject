#!/bin/bash
# the loader's rule for a macOS build it was not tested on (docs/architecture.md, 9).
# guest only: it replaces the engine's loader and restarts the engine.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
results="$here/results"
sum="$results/summary.txt"
mkdir -p "$results"; : > "$sum"
note() { echo "$*" | tee -a "$sum"; }
fail() { note "STOPPED build gate: $*"; exit 1; }
[ "$(id -u)" = 0 ] || fail 'run as root in the test guest'
[ "$(hostname)" = Dynject-Test.local ] || fail 'wrong guest'
build=$(sw_vers -buildVersion)
[ "$build" = "$(cat "$here/guest-build.txt")" ] || fail "the package was built for $(cat "$here/guest-build.txt"), the guest runs $build"
note "build $build"

tw=/opt/dynject/lib/tweaks
base=$tw/libDynjectBaseline.dylib
conf=/opt/dynject/etc/dynjectd.conf
allow=/opt/dynject/etc/allow-build
log=/opt/dynject/log/dynjectd.log
job=system/com.dynject.dynjectd
state=/opt/dynject/bin/amfid_state

install -o root -g wheel -m 755 "$here/libDynjectBaseline.dylib" "$base" || fail 'baseline dylib'
install -o root -g wheel -m 755 "$here/amfid_state" "$state" || fail 'amfid_state'
install -o root -g wheel -m 755 "$here/dynjectd.new" /opt/dynject/bin/dynjectd || fail 'daemon'
sha=$(shasum -a 256 "$base" | awk '{print $1}')
printf 'ui_apps:yes\nskip_helpers:yes\ndylib-approval:enforce\ndylib:%s\ndylib-sha256:%s:%s\n' "$base" "$base" "$sha" > "$conf"
chown root:wheel "$conf"; chmod 644 "$conf"
rm -f "$allow"

use_loader() { install -o root -g wheel -m 755 "$here/loader.$1" /opt/dynject/bin/dynject_loader || fail "loader.$1"; }
mark=0
run_engine() { # kickstarts the job and waits for the loader to finish; leaves its exit status in $status
  pkill -x TextEdit 2>/dev/null
  mark=$(wc -l < "$log" | tr -d ' ')
  launchctl kickstart -k "$job" >/dev/null 2>&1
  local i
  for i in $(seq 1 100); do
    sleep 0.2
    tail -n +$((mark + 1)) "$log" | grep -qE 'dynject_loader: (done|PAUSED|ERROR)' && ! pgrep -x dynject_loader >/dev/null && break
  done
  sleep 0.5
  status=$(launchctl print "$job" 2>/dev/null | awk '/last exit code/ {print $NF; exit}')
}
since() { tail -n +$((mark + 1)) "$log"; }
daemons() { pgrep -x dynjectd | wc -l | tr -d ' '; }
injected() { # launches TextEdit and says whether the baseline dylib is in it
  launchctl asuser 501 sudo -u test open -g -a TextEdit >/dev/null 2>&1
  local i pid=
  for i in $(seq 1 50); do pid=$(pgrep -x TextEdit | head -1); [ -n "$pid" ] && break; sleep 0.2; done
  [ -n "$pid" ] || return 2
  sleep 1
  lsof -p "$pid" 2>/dev/null | grep -Fq libDynjectBaseline.dylib
}
expect_paused() { # case name
  run_engine
  since > "$results/$1.log"
  [ "$(daemons)" = 0 ] || fail "$1: a daemon is running"
  since | grep -q 'dynject_loader: PAUSED' || fail "$1: no PAUSED line"
  since | grep -q 'amfid' && fail "$1: the loader went on to amfid"
  [ "$("$state")" = ORIGINAL ] || fail "$1: amfid entry is not original"
  injected; local r=$?
  [ "$r" = 1 ] || fail "$1: TextEdit did not launch clean (result $r)"
  note "  $1: paused, exit code ${status:-?}, no daemon, amfid ORIGINAL, TextEdit launched without the dylib"
  note "    $(since | grep -m1 PAUSED | cut -c1-230)"
}
expect_running() { # case name, pattern the loader must log (or '')
  run_engine
  since > "$results/$1.log"
  [ "$(daemons)" = 1 ] || fail "$1: expected one daemon, found $(daemons)"
  since | grep -q 'dynject_loader: PAUSED' && fail "$1: paused"
  [ -z "$2" ] || since | grep -q "$2" || fail "$1: the loader did not log: $2"
  [ "$("$state")" = ORIGINAL ] || fail "$1: amfid entry is not original"
  injected || fail "$1: TextEdit was not injected"
  note "  $1: running, one daemon, amfid ORIGINAL, TextEdit injected"
}

note 'a. loader tested on this build'
use_loader tested;      expect_running tested ''
note 'b. loader with no tested build recorded (a development build)'
use_loader unrecorded;  expect_running unrecorded ''
note 'c. loader tested on another build: starts nothing, also while a daemon is running'
use_loader other
run_engine; since > "$results/other-over-running.log"
since | grep -q 'dynject_loader: PAUSED' || fail 'c: no PAUSED line'
note "  the daemon that was already running: $( [ "$(daemons)" = 1 ] && echo 'left running (the loader touched nothing)' || echo "count $(daemons)")"
pkill -TERM -x dynjectd; sleep 1
expect_paused other
note 'd. the allow file must name the running build, be root-owned and not writable by others'
printf '26Z999\n' > "$allow"; chown root:wheel "$allow"; chmod 644 "$allow"
expect_paused allow-other-build
printf '%s\n' "$build" > "$allow"; chown root:wheel "$allow"; chmod 666 "$allow"
expect_paused allow-world-writable
chmod 644 "$allow"; chown test "$allow"
expect_paused allow-not-root
rm -f "$allow"; printf '%s\n' "$build" > /Users/test/allow-build; ln -s /Users/test/allow-build "$allow"
expect_paused allow-symlink
rm -f "$allow" /Users/test/allow-build
note 'e. a root-owned allow file naming this build: runs, with a warning in the log'
printf '%s\n' "$build" > "$allow"; chown root:wheel "$allow"; chmod 644 "$allow"
expect_running allowed 'WARNING macOS build'
note "    $(since | grep -m1 'WARNING macOS build' | cut -c1-230)"
note 'f. without the allow file it pauses again'
rm -f "$allow"
pkill -TERM -x dynjectd; sleep 1
expect_paused paused-again
pkill -x TextEdit 2>/dev/null
note 'DONE build gate: tested and unrecorded loaders run; a loader tested on another build starts nothing and patches nothing; only a root-owned allow file naming the running build lets it run'
