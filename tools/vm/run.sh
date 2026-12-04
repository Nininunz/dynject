#!/bin/bash
# restore, run, collect, and discard changes in the dedicated guest.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
package=${1:?usage: run.sh test-package-directory}
package=$(cd "$package" && pwd)
utm=/Applications/UTM.app/Contents/MacOS/utmctl
vm='Dynject Test'
snapshot='clean-dynject-test'
local_dir="$here/.local"
key="$local_dir/id_ed25519"
known_hosts="$local_dir/known_hosts"
guest_package=/Users/test/vmrun
# the longest the guest test may run, and the longest each later ssh step may
# take. a fault test can leave the guest unable to start any program, and then
# ssh stays connected and never returns.
limit=${DYNJECT_VM_TIMEOUT:-900}

# bounded seconds command...: runs the command, ends it after that many
# seconds. returns its status, or 124 when it was ended.
bounded() {
    local seconds=$1 pid ends status
    shift
    "$@" </dev/null &
    pid=$!
    ends=$((SECONDS + seconds))
    while kill -0 "$pid" 2>/dev/null; do
        if [ "$SECONDS" -ge "$ends" ]; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
            return 124
        fi
        sleep 1
    done
    status=0
    wait "$pid" || status=$?
    return "$status"
}

[ -f "$package/SHA256SUMS" ] && [ -f "$package/run.sh" ] || { echo 'test package needs SHA256SUMS and run.sh' >&2; exit 1; }
[ -f "$key" ] || { echo 'run setup.sh first' >&2; exit 1; }
(cd "$package" && shasum -a 256 -s -c SHA256SUMS)
"$utm" snapshot list "$vm" | grep -F "$snapshot" >/dev/null || { echo 'baseline snapshot is missing' >&2; exit 1; }
"$utm" status "$vm" | grep -qi stopped || { echo 'stop the guest before a test run' >&2; exit 1; }

stage=$(mktemp -d)
started=0
cleanup() {
    if [ "$started" = 1 ]; then
        "$utm" stop "$vm" --force || true
    fi
    rm -rf "$stage"
}
trap cleanup EXIT
mkdir "$stage/package"
cp -R "$package"/. "$stage/package/"
(cd "$stage/package" && shasum -a 256 -s -c SHA256SUMS)

"$utm" snapshot restore "$vm" --snapshot "$snapshot"
"$utm" start "$vm" --disposable
started=1
ip=''
for attempt in $(seq 1 90); do
    ip=$("$utm" ip-address "$vm" 2>/dev/null | grep -Eo '[0-9]{1,3}(\.[0-9]{1,3}){3}' | grep -v '^127\.' | head -1 || true)
    [ -n "$ip" ] && break
    sleep 2
done
[ -n "$ip" ] || { echo 'guest IP unavailable' >&2; exit 1; }
ssh_opts=(-o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$known_hosts" -i "$key")
ready=0
for attempt in $(seq 1 90); do
    if ssh "${ssh_opts[@]}" -o ConnectTimeout=3 "test@$ip" 'test "$(hostname)" = Dynject-Test.local && sudo -n true' >/dev/null 2>&1; then
        ready=1
        break
    fi
    sleep 2
done
[ "$ready" = 1 ] || { echo 'guest ssh or sudo unavailable' >&2; exit 1; }
scp "${ssh_opts[@]}" -r "$stage/package" "test@$ip:$guest_package"

stamp=$(date '+%Y%m%d-%H%M%S')
results="$local_dir/results/$stamp"
mkdir -p "$results"
run_status=0
bounded "$limit" ssh "${ssh_opts[@]}" "test@$ip" "cd '$guest_package' && sudo -n ./run.sh" || run_status=$?
bounded 60 scp "${ssh_opts[@]}" -o ConnectTimeout=5 -r "test@$ip:$guest_package/results/." "$results/" || true
bounded 20 ssh "${ssh_opts[@]}" -o ConnectTimeout=5 "test@$ip" 'sync' || true
echo "results: $results"
if [ "$run_status" -eq 124 ]; then
    echo "guest test did not finish in ${limit}s; the guest is being force-stopped" >&2
fi
[ "$run_status" -eq 0 ] || exit "$run_status"
grep -q '^DONE ' "$results/summary.txt" || { echo 'test did not reach DONE' >&2; exit 1; }
echo 'test reached DONE; review summary and detailed logs before accepting it'
