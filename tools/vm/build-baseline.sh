#!/bin/bash
# Build a guest baseline bundle from this checkout; no VM or host installation.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
project=$(cd "$here/../.." && pwd)
out=${1:?usage: build-baseline.sh output-directory ssh-public-key}
pubkey=${2:?usage: build-baseline.sh output-directory ssh-public-key}
[ -f "$pubkey" ] || { echo 'SSH public key is missing' >&2; exit 1; }
mkdir -p "$out"
out=$(cd "$out" && pwd)
make -C "$project" all
cp "$project/build/dynjectd" "$out/dynjectd.new"
cp "$project/build/dynject_loader" "$out/dynject_loader.new"
cp "$project/com.dynject.dynjectd.plist" "$here/guest-setup.sh" "$out"/
cp "$pubkey" "$out/id_ed25519.pub"
clang -dynamiclib -arch arm64e -o "$out/libDynjectBaseline.dylib" "$here/baseline.c"
codesign -f -s - "$out/libDynjectBaseline.dylib"
clang -arch arm64e -lobjc -o "$out/amfid_state" "$here/amfid-state.c" "$project/amfid_stub.s" "$project/log.c" "$project/build_gate.c" "$project/tweak_trust.c"
codesign -f -s - "$out/amfid_state"
(cd "$out" && shasum -a 256 dynjectd.new dynject_loader.new amfid_state com.dynject.dynjectd.plist guest-setup.sh id_ed25519.pub libDynjectBaseline.dylib > SHA256SUMS)
(cd "$out" && shasum -a 256 -s -c SHA256SUMS)
