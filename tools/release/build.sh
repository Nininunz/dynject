#!/bin/bash
# Local release-asset builder. Does not install, tag, push, or create a GitHub release.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
version= minimum= key= out= keychain=0
usage() {
    echo 'usage: build.sh --version SEMVER --min-workbench SEMVER (--keychain | --signing-key /absolute/private.key) --out /absolute/new-directory' >&2
    exit 2
}
while [ "$#" -gt 0 ]; do
    case "$1" in --version|--min-workbench|--signing-key|--out) [ "$#" -ge 2 ] || usage ;; esac
    case "$1" in
        --version) version=${2-}; shift 2 ;;
        --min-workbench) minimum=${2-}; shift 2 ;;
        --signing-key) key=${2-}; shift 2 ;;
        --keychain) keychain=1; shift ;;
        --out) out=${2-}; shift 2 ;;
        *) usage ;;
    esac
done
[ -n "$version" ] && [ -n "$minimum" ] && [ -n "$out" ] || usage
if [ "$keychain" = 1 ]; then
    [ -z "$key" ] || usage
else
    [ -n "$key" ] || usage
fi
case "$out" in /*) ;; *) echo 'output directory path must be absolute' >&2; exit 1 ;; esac
if [ "$keychain" = 0 ]; then
    case "$key" in /*) ;; *) echo 'signing key path must be absolute' >&2; exit 1 ;; esac
    key=$(realpath "$key")
    project=$(cd "$root/.." && pwd -P)
    case "$key" in "$project/dynject-fork"/*|"$project/dynject-upstream"/*|"$project/dynject-workbench"/*) echo 'signing key must be outside the project repositories' >&2; exit 1 ;; esac
fi
out_parent=$(dirname "$out")
mkdir -p "$out_parent"
out_parent=$(cd "$out_parent" && pwd)
out="$out_parent/$(basename "$out")"
[ ! -e "$out" ] || { echo "output already exists: $out" >&2; exit 1; }
[ "$(uname -m)" = arm64 ] || { echo 'Apple Silicon host required' >&2; exit 1; }
build=$(sw_vers -buildVersion)
[ "$build" = 26B131 ] || { echo "v1 releases require tested macOS build 26B131; found $build" >&2; exit 1; }
[ -z "$(git -C "$root" status --porcelain)" ] || { echo 'release build needs a clean checkout' >&2; exit 1; }
[ -z "$(git -C "$root" tag -l "v$version")" ] || { echo "tag v$version already exists" >&2; exit 1; }
commit=$(git -C "$root" rev-parse HEAD)

tmp=$(mktemp -d "$out_parent/.dynject-release.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/files" "$tmp/assets" "$tmp/clang-cache" "$tmp/swift-cache"
make -C "$root" clean
make -C "$root" test
# the loader starts nothing on a macOS build other than the one it is built and tested on here
make -C "$root" all TESTED_BUILD="$build"
strings "$root/build/dynject_loader" | grep -qx "$build" || { echo "loader does not record build $build" >&2; exit 1; }
cp "$root/build/dynjectd" "$root/build/dynject_loader" "$tmp/files/"
cp "$root/com.dynject.dynjectd.plist" "$root/dynjectd.conf.example" "$root/LICENSE" "$tmp/files/"
clang -arch arm64e -lobjc -o "$tmp/files/amfid_state" "$root/tools/vm/amfid-state.c" "$root/amfid_stub.s" "$root/log.c" "$root/build_gate.c" "$root/tweak_trust.c"
codesign -f -s - "$tmp/files/amfid_state"
for name in dynjectd dynject_loader amfid_state; do
    [ "$(lipo -archs "$tmp/files/$name")" = arm64e ] || { echo "$name is not arm64e" >&2; exit 1; }
    codesign --verify --strict "$tmp/files/$name"
done
codesign -d --entitlements :- "$tmp/files/dynjectd" > "$tmp/actual-entitlements.plist" 2>/dev/null
python3 - "$root/dynjectd.entitlements" "$tmp/actual-entitlements.plist" <<'PY'
import plistlib,sys
with open(sys.argv[1], 'rb') as f: expected=plistlib.load(f)
with open(sys.argv[2], 'rb') as f: actual=plistlib.load(f)
if actual != expected:
    raise SystemExit('daemon entitlements differ from source')
PY
python3 "$here/package.py" "$version" "$minimum" "$build" "$commit" "$tmp/files" "$tmp/assets"
if [ "$keychain" = 1 ]; then
    [ -f "$here/public.key" ] || { echo 'pinned release public key is missing' >&2; exit 1; }
    CLANG_MODULE_CACHE_PATH="$tmp/clang-cache" SWIFT_MODULE_CACHE_PATH="$tmp/swift-cache" swift "$here/crypto.swift" keychain-public "$tmp/keychain-public.key"
    cmp -s "$here/public.key" "$tmp/keychain-public.key" || { echo 'Keychain release key does not match pinned public key' >&2; exit 1; }
    CLANG_MODULE_CACHE_PATH="$tmp/clang-cache" SWIFT_MODULE_CACHE_PATH="$tmp/swift-cache" swift "$here/crypto.swift" sign-keychain "$tmp/assets/dynject-engine.json" "$tmp/assets/dynject-engine.json.sig"
else
    CLANG_MODULE_CACHE_PATH="$tmp/clang-cache" SWIFT_MODULE_CACHE_PATH="$tmp/swift-cache" swift "$here/crypto.swift" sign "$key" "$tmp/assets/dynject-engine.json" "$tmp/assets/dynject-engine.json.sig"
fi
mv "$tmp/assets" "$out"
echo "release assets ready: $out"
