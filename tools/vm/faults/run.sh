#!/bin/zsh
# what a launch does when the daemon freezes or dies. guest only: it stops and
# kills the engine on purpose. the cases are in docs/architecture.md, section 10.
#
# while the daemon is frozen no program can be started in the guest, this
# script's own commands included. those parts use shell builtins only.
set -u
zmodload zsh/datetime zsh/zselect

here=${0:A:h}
results=$here/results
sum=$results/summary.txt
tw=/opt/dynject/lib/tweaks
base=$tw/libDynjectBaseline.dylib
conf=/opt/dynject/etc/dynjectd.conf
dlog=/opt/dynject/log/dynjectd.log
job=system/com.dynject.dynjectd
big_count=31

mkdir -p $results
: > $sum
note() { print -r -- "$*" >> $sum; print -r -- "$*" }
fail() { note "STOPPED faults: $*"; exit 1 }
nap() { zselect -t $1 }                     # hundredths of a second, no program started
since() { printf '%.2f' $(( EPOCHREALTIME - $1 )) }

[[ $(id -u) -eq 0 ]] || fail 'run as root in the test guest'
[[ $(hostname) == Dynject-Test.local ]] || fail 'wrong guest'
note "build $(sw_vers -buildVersion)"
touch $results/.start
# the two test files come with the package (faults/build.sh), so an older
# snapshot that lacks them still works.
install -o root -g wheel -m 755 $here/libDynjectBaseline.dylib $base || fail 'baseline dylib missing from the package'
install -o root -g wheel -m 755 $here/amfid_state /opt/dynject/bin/amfid_state || fail 'amfid_state missing from the package'
install -o root -g wheel -m 755 $here/dynjectd.new /opt/dynject/bin/dynjectd || fail 'daemon missing from the package'
note "daemon under test: sha256 $(shasum -a 256 /opt/dynject/bin/dynjectd | cut -c1-16)"

# a config that makes the decision slow: the baseline dylib is allowed and
# approved, and 31 large files without an approval are hashed before each is
# skipped. the daemon holds the launch for that long.
sha=$(shasum -a 256 $base | awk '{print $1}')
{
    print 'ui_apps:yes'
    print 'skip_helpers:yes'
    print 'dylib-approval:enforce'
    print "dylib:$base"
    print "dylib-sha256:$base:$sha"
    for i in {1..$big_count}; do
        mkfile -n 250m $tw/big-$i.dylib
        chmod 644 $tw/big-$i.dylib
        print "dylib:$tw/big-$i.dylib"
    done
} > $conf
chown root:wheel $conf; chmod 644 $conf

# verbose, in the guest only: the daemon then logs how long the system gives
# it for each message. the job has to be loaded again to pick the change up.
plist=/Library/LaunchDaemons/com.dynject.dynjectd.plist
if ! grep -Fq '<string>-v</string>' $plist; then
    sed -i '' 's|<string>/opt/dynject/bin/dynject_loader</string>|&\
        <string>-v</string>|' $plist
    plutil -lint $plist >/dev/null || fail 'job plist broke'
    pkill -x dynjectd 2>/dev/null
    launchctl bootout $job 2>/dev/null
    nap 100
    : > $dlog
    launchctl bootstrap system $plist || fail 'job did not load again'
    # loading starts the daemon. let it finish starting, or its start lines
    # would be taken for the next daemon's.
    for i in {1..300}; do grep -qF 'events:' $dlog && break; nap 20; done
fi

log_mark=0
mark_log() { log_mark=$(wc -l < $dlog | tr -d ' ') }
save_log() { tail -n +$(( log_mark + 1 )) $dlog > $results/$1-daemon.log 2>/dev/null }

# starts the engine the supported way and leaves the daemon's pid in $dpid.
dpid=
start_engine() {
    local i ready=$(grep -cF 'events:' $dlog 2>/dev/null)
    launchctl kickstart -k $job >/dev/null 2>&1
    for i in {1..50}; do
        nap 20
        dpid=$(pgrep -x dynjectd | head -1)
        [[ -n $dpid ]] && ! pgrep -x dynject_loader >/dev/null && break
    done
    [[ $(pgrep -x dynjectd | wc -l | tr -d ' ') == 1 ]] || return 1
    # the daemon checks every dylib before it takes launches; wait for that
    for i in {1..300}; do
        (( $(grep -cF 'events:' $dlog 2>/dev/null) > ready )) && break
        nap 20
    done
    note "  engine started: daemon pid $dpid, amfid entry $(/opt/dynject/bin/amfid_state 2>&1)"
}

quit_apps() {
    pkill -x TextEdit 2>/dev/null; pkill -x Calculator 2>/dev/null
    local i
    for i in {1..25}; do pgrep -x TextEdit >/dev/null || break; nap 20; done
}
launch() { launchctl asuser 501 sudo -u test open -g -a $1 >/dev/null 2>&1 & }
# waits for an app's process. leaves the seconds it took in $took, or 'never'.
took=
wait_app() {
    local t0=$EPOCHREALTIME i
    took=never
    for i in {1..$(( $2 * 10 ))}; do
        if pgrep -x $1 >/dev/null; then took=$(since $t0); return 0; fi
        nap 10
    done
    return 1
}
cold() { touch $tw/big-*.dylib }            # the daemon's digest cache misses again
has_baseline() {
    local pid=$(pgrep -x $1 | head -1)
    [[ -n $pid ]] && lsof -p $pid 2>/dev/null | grep -Fq libDynjectBaseline.dylib
}
# a program start, timed from outside. writes "<exit status> <seconds>".
probe() {
    local t0=$EPOCHREALTIME
    ( /usr/bin/true; print -r -- "$? $(since $t0)" > $1 ) &
}
# an app launch, timed the same way: until the app's process exists.
probe_app() {
    local t0=$EPOCHREALTIME
    ( launchctl asuser 501 sudo -u test open -g -a $2 >/dev/null 2>&1
      while ! pgrep -x $2 >/dev/null; do zselect -t 10; done
      print -r -- "$(since $t0)" > $1 ) &
}

# ── a: launches with the slow config ──────────────────────────────────
note 'case a: first launch after a start (digests already checked)'
start_engine || fail 'engine did not start (a)'
note "  start lines: $(grep -F 'before the first launch' $dlog | tail -1 | cut -c12-) / $(grep -F 'events:' $dlog | tail -1 | cut -c12-)"
mark_log; quit_apps
launch TextEdit
wait_app TextEdit 120
note "  TextEdit process appeared after $took s"
nap 150
has_baseline TextEdit && note '  baseline dylib loaded: yes' || note '  baseline dylib loaded: no'
save_log case-a

note 'case b: a launch whose decision is slow (files changed, about 4 s of hashing)'
mark_log; quit_apps; cold
launch TextEdit
nap 70
note "  after 0.7 s: TextEdit pids [$(pgrep -x TextEdit | tr '\n' ' ')]"
wait_app TextEdit 120
note "  TextEdit process appeared after $took s more"
nap 150
has_baseline TextEdit && note '  baseline dylib loaded: yes' || note '  baseline dylib loaded: no'
nap 500
save_log case-b
note "  log: $(grep -F 'TextEdit' $results/case-b-daemon.log | grep -F SKIP | tail -1 | cut -c12-)"
quit_apps
launch TextEdit
wait_app TextEdit 120
nap 150
has_baseline TextEdit && note "  the launch after that: injected (after $took s)" || note "  the launch after that: NOT injected ($took)"

# ── s: a normal stop with a launch held ───────────────────────────────
note 'case s: daemon asked to stop (SIGTERM) while a launch is held'
quit_apps
start_engine || fail 'engine did not start (s)'
mark_log; cold
launch TextEdit
nap 70
note "  held: TextEdit pids [$(pgrep -x TextEdit | tr '\n' ' ')]"
t0=$EPOCHREALTIME
kill -TERM $dpid
dgone=never
for i in {1..60}; do kill -0 $dpid 2>/dev/null || { dgone=$(since $t0); break }; nap 10; done
wait_app TextEdit 15
note "  daemon exited after $dgone s; TextEdit running afterwards: $took"
save_log case-s
note "  log: $(grep -F 'stopping on signal' $results/case-s-daemon.log | tail -1 | cut -c12-)"

# ── 3: the daemon is killed with a launch held ────────────────────────
note 'case 3: daemon killed (SIGKILL) while a launch is held'
quit_apps
start_engine || fail 'engine did not start (3)'
mark_log; cold
launch TextEdit
nap 70
held=$(pgrep -x xpcproxy | head -1)
note "  held xpcproxy pid: ${held:-none}"
t0=$EPOCHREALTIME
kill -KILL $dpid
if [[ -n $held ]]; then
    gone=never
    for i in {1..150}; do
        kill -0 $held 2>/dev/null || { gone=$(since $t0); break }
        pgrep -x TextEdit >/dev/null && break
        nap 10
    done
    note "  held pid gone after: $gone s; process now: $(ps -o pid=,stat=,comm= -p $held 2>/dev/null | tr -s ' ')"
fi
wait_app TextEdit 15
note "  TextEdit running 15 s later: $took"
[[ $took != never ]] && { has_baseline TextEdit && note '  with baseline dylib: yes' || note '  with baseline dylib: no' }
save_log case-3

# ── 6: launches while no daemon runs ──────────────────────────────────
note 'case 6: a launch with no daemon running'
note "  daemons running: $(pgrep -x dynjectd | wc -l | tr -d ' ')"
quit_apps
launch Calculator
wait_app Calculator 20
note "  Calculator appeared after: $took s"
has_baseline Calculator && note '  with baseline dylib: yes' || note '  with baseline dylib: no'

# ── 7: one loader run afterwards ──────────────────────────────────────
recovered() {
    quit_apps
    start_engine || { note "  loader run did not bring a daemon back ($1)"; return 1 }
    mark_log
    launch TextEdit
    wait_app TextEdit 120
    nap 150
    save_log $1-recovery
    has_baseline TextEdit && note "  after a loader run: injected again (TextEdit after $took s)" ||
        note "  after a loader run: NOT injected (TextEdit: $took)"
}
note 'case 7: one loader run after case 3'
recovered case-3

# ── 4: the daemon is frozen, nothing held ─────────────────────────────
note 'case 4: daemon frozen (SIGSTOP), nothing held'
quit_apps
start_engine || fail 'engine did not start (4)'
mark_log
rm -f $results/probe-4.txt
kill -STOP $dpid
t0=$EPOCHREALTIME
probe $results/probe-4.txt
rm -f $results/probe-4-app.txt
probe_app $results/probe-4-app.txt Calculator
dgone=; pdone=
for i in {1..300}; do
    [[ -z $dgone ]] && ! kill -0 $dpid 2>/dev/null && dgone=$(since $t0)
    [[ -z $pdone && -e $results/probe-4.txt ]] && pdone=$(since $t0)
    [[ -n $dgone && -n $pdone ]] && break
    nap 50
done
note "  frozen daemon gone by itself after: ${dgone:-not within 150 s}"
note "  a program started during the freeze finished after: ${pdone:-not within 150 s} (status and own time: $(<$results/probe-4.txt 2>/dev/null))"
nap 100
note "  an app launched during the freeze had a process after: $(<$results/probe-4-app.txt 2>/dev/null) s"
if [[ -z $dgone ]]; then kill -KILL $dpid; note '  daemon killed by the test'; nap 200; fi
save_log case-4
note 'case 7: one loader run after case 4'
recovered case-4

# ── 1: the daemon dies while an auth reply is owed ────────────────────
note 'case 1: daemon killed while a program start waits for its reply'
quit_apps
start_engine || fail 'engine did not start (1)'
rm -f $results/probe-1.txt
kill -STOP $dpid
probe $results/probe-1.txt
nap 100
[[ -e $results/probe-1.txt ]] && note '  the start did not wait at all' || note '  the start is waiting after 1 s'
t0=$EPOCHREALTIME
kill -KILL $dpid
pdone=
for i in {1..300}; do
    [[ -e $results/probe-1.txt ]] && { pdone=$(since $t0); break }
    nap 20
done
note "  after the kill the start finished in: ${pdone:-not within 60 s} (status and own time: $(<$results/probe-1.txt 2>/dev/null))"
note 'case 7: one loader run after case 1'
recovered case-1

# ── 5: the daemon is frozen with a launch held ────────────────────────
note 'case 5: daemon frozen (SIGSTOP) while a launch is held'
quit_apps
start_engine || fail 'engine did not start (5)'
mark_log; cold
launch TextEdit
nap 70
held=$(pgrep -x xpcproxy | head -1)
kill -STOP $dpid
t0=$EPOCHREALTIME
note "  held xpcproxy pid: ${held:-none}"
dgone=; hgone=
for i in {1..300}; do
    [[ -z $dgone ]] && ! kill -0 $dpid 2>/dev/null && dgone=$(since $t0)
    [[ -n $held && -z $hgone ]] && ! kill -0 $held 2>/dev/null && hgone=$(since $t0)
    [[ -n $dgone ]] && { nap 300; [[ -n $held && -z $hgone ]] && ! kill -0 $held 2>/dev/null && hgone=$(since $t0); break }
    nap 50
done
note "  frozen daemon gone by itself after: ${dgone:-not within 150 s}"
if [[ -z $dgone ]]; then kill -KILL $dpid; note '  daemon killed by the test'; nap 300; fi
note "  held pid gone after: ${hgone:-still there}; process now: $([[ -n $held ]] && ps -o pid=,stat=,comm= -p $held 2>/dev/null | tr -s ' ')"
wait_app TextEdit 10
note "  TextEdit running afterwards: $took"
save_log case-5
note 'case 7: one loader run after case 5'
recovered case-5

# ── 2: the daemon dies after arming, before the breakpoint is hit ─────
note 'case 2: daemon exits right after arming a launch (test build with a fault point)'
quit_apps
install -o root -g wheel -m 755 $here/dynjectd.fault /opt/dynject/bin/dynjectd || fail 'fault build missing from the package'
start_engine || fail 'engine did not start (2)'
mark_log
touch /opt/dynject/etc/fault-after-arm
t0=$EPOCHREALTIME
launch TextEdit
dgone=never
for i in {1..100}; do kill -0 $dpid 2>/dev/null || { dgone=$(since $t0); break }; nap 10; done
wait_app TextEdit 15
save_log case-2
note "  daemon gone after: $dgone s; log: $(grep -F FAULT $results/case-2-daemon.log | tail -1 | cut -c12-)"
note "  TextEdit running 15 s later: $took"
[[ $took != never ]] && { has_baseline TextEdit && note '  with baseline dylib: yes' || note '  with baseline dylib: no' }
note "  xpcproxy crash reports so far: $(find /Library/Logs/DiagnosticReports /Users/test/Library/Logs/DiagnosticReports -name 'xpcproxy*' -newer $results/.start 2>/dev/null | wc -l | tr -d ' ')"
rm -f /opt/dynject/etc/fault-after-arm
install -o root -g wheel -m 755 $here/dynjectd.new /opt/dynject/bin/dynjectd
note 'case 7: one loader run after case 2'
recovered case-2

# ── d: what the system allows, and the daemon's own deadline check ────
note 'case d: the time the system gives the daemon per message'
allow=($(grep -Eo '[0-9]+ ms to answer' $dlog | awk '{print $1}' | sort -n))
note "  $#allow messages; shortest ${allow[1]:-?} ms, median ${allow[$(( ($#allow + 1) / 2 ))]:-?} ms, longest ${allow[-1]:-?} ms"
app_allow=($(grep -F 'application.com.apple.TextEdit' $dlog | grep -Eo '[0-9]+ ms to answer' | awk '{print $1}' | sort -n))
note "  for TextEdit launches: ${app_allow[*]:-none}"
quit_apps
start_engine || fail 'engine did not start (d)'
mark_log
d=${app_allow[1]:-0}
if (( d > 1600 )); then
    # frozen until less than the daemon's one second margin is left, then let go
    hold=$(( (d - 500) / 10 ))
    kill -STOP $dpid
    launch TextEdit
    nap $hold
    kill -CONT $dpid
    wait_app TextEdit 20
    nap 150
    save_log case-d
    note "  frozen for $(( hold * 10 )) ms of $d: TextEdit appeared after $took s more"
    note "  daemon still running: $(kill -0 $dpid 2>/dev/null && print yes || print no)"
    note "  skip line: $(grep -F 'SKIP (deadline' $results/case-d-daemon.log | tail -1)"
    has_baseline TextEdit && note '  with baseline dylib: yes (not expected)' || note '  with baseline dylib: no (expected)'
else
    note "  not staged: no usable allowance was logged ($d ms)"
fi

# ── what the system wrote down ────────────────────────────────────────
mkdir -p $results/reports
for dir in /Library/Logs/DiagnosticReports /Users/test/Library/Logs/DiagnosticReports; do
    find $dir -type f -newer $results/.start 2>/dev/null | while read -r f; do
        head -c 6000 $f > $results/reports/${f:t}.head
    done
done
note "crash reports written during the run: $(ls $results/reports | tr '\n' ' ')"
log show --last 15m --style compact --predicate \
    'eventMessage CONTAINS[c] "dynjectd" OR (process == "kernel" AND eventMessage CONTAINS[c] "EndpointSecurity")' \
    2>/dev/null | tail -n 120 > $results/system-log.txt
cp /opt/dynject/log/dynjectd.error.log $results/dynjectd.error.log 2>/dev/null
note "amfid entry at the end: $(/opt/dynject/bin/amfid_state 2>&1)"
note 'DONE faults: all cases ran; read the lines above for what happened'
