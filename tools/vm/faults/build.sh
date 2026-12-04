#!/bin/bash
# puts the fault package and the two test files it needs into a directory:
# ./tools/vm/faults/build.sh <dir> && ./tools/vm/run.sh <dir>
# nothing is run or installed on the host.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
project=$(cd "$here/../../.." && pwd)
out=${1:?usage: build.sh output-directory}
mkdir -p "$out"
out=$(cd "$out" && pwd)
cp "$here/run.sh" "$out/run.sh"
# the daemon from this checkout, so the run observes this source and not
# whatever the snapshot was made with.
make -C "$project" all >/dev/null
cp "$project/build/dynjectd" "$out/dynjectd.new"
# the same daemon with its fault point compiled in, for the one case that
# can't be staged from outside. it is never installed anywhere but the guest.
clang -Wall -Wextra -arch arm64e -fblocks -isysroot "$(xcrun --sdk macosx --show-sdk-path)" \
    -lEndpointSecurity -lbsm -framework CoreFoundation -DDYNJECT_FAULT_POINTS \
    -o "$out/dynjectd.fault" "$project/dynjectd.c" "$project/log.c" "$project/tweak_trust.c"
codesign -f -s - --entitlements "$project/dynjectd.entitlements" "$out/dynjectd.fault"
clang -dynamiclib -arch arm64e -o "$out/libDynjectBaseline.dylib" "$here/../baseline.c"
codesign -f -s - "$out/libDynjectBaseline.dylib"
clang -arch arm64e -lobjc -o "$out/amfid_state" "$here/../amfid-state.c" "$project/amfid_stub.s" "$project/log.c" "$project/build_gate.c" "$project/tweak_trust.c"
codesign -f -s - "$out/amfid_state"
(cd "$out" && shasum -a 256 run.sh libDynjectBaseline.dylib amfid_state dynjectd.new dynjectd.fault > SHA256SUMS)
echo "package: $out"
