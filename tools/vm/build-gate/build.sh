#!/bin/bash
# puts the build-gate package into a directory:
# ./tools/vm/build-gate/build.sh <dir> && ./tools/vm/run.sh <dir>
# three loaders from this checkout: tested on the guest's build, tested on a
# build that does not exist, and with no tested build. nothing runs on the host.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
project=$(cd "$here/../../.." && pwd)
out=${1:?usage: build.sh output-directory}
guest_build=${DYNJECT_GUEST_BUILD:-26B131}
mkdir -p "$out"
out=$(cd "$out" && pwd)
cp "$here/run.sh" "$out/run.sh"
loader() { # name, tested build ('' for none)
  make -C "$project" clean >/dev/null
  if [ -n "$2" ]; then make -C "$project" all TESTED_BUILD="$2" >/dev/null; else make -C "$project" all >/dev/null; fi
  cp "$project/build/dynject_loader" "$out/loader.$1"
}
loader other 26A000
loader unrecorded ''
loader tested "$guest_build"
cp "$project/build/dynjectd" "$out/dynjectd.new"
make -C "$project" clean >/dev/null
clang -dynamiclib -arch arm64e -o "$out/libDynjectBaseline.dylib" "$here/../baseline.c"
codesign -f -s - "$out/libDynjectBaseline.dylib"
clang -arch arm64e -lobjc -o "$out/amfid_state" "$here/../amfid-state.c" "$project/amfid_stub.s" "$project/log.c" "$project/build_gate.c" "$project/tweak_trust.c"
codesign -f -s - "$out/amfid_state"
printf '%s\n' "$guest_build" > "$out/guest-build.txt"
(cd "$out" && shasum -a 256 run.sh libDynjectBaseline.dylib amfid_state dynjectd.new loader.tested loader.other loader.unrecorded guest-build.txt > SHA256SUMS)
echo "package: $out"
