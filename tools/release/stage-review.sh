#!/bin/bash
# Build and review a Keychain-signed candidate locally. Never publishes or installs it.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
workbench=$(cd "$root/../dynject-workbench" && pwd)
[ -z "$(git -C "$workbench" status --porcelain)" ] || { echo 'stage review needs a clean Workbench checkout' >&2; exit 1; }
if [ "$#" -ne 3 ]; then
    echo 'usage: stage-review.sh VERSION MIN_WORKBENCH /absolute/new-review-directory' >&2
    exit 2
fi
version=$1
minimum=$2
out=$3
case "$out" in /*) ;; *) echo 'review directory must be absolute' >&2; exit 1 ;; esac
[ -d "$(dirname "$out")" ] || { echo 'review directory parent must exist' >&2; exit 1; }
parent=$(cd "$(dirname "$out")" && pwd -P)
out="$parent/$(basename "$out")"
case "$out" in "$root"/*|"$workbench"/*) echo 'review directory must be outside project repositories' >&2; exit 1 ;; esac
[ ! -e "$out" ] || { echo "review directory already exists: $out" >&2; exit 1; }
mkdir -p "$out"
cache=$(mktemp -d /private/tmp/dynject-stage-swift.XXXXXX)
trap 'rm -rf "$cache"' EXIT
export CLANG_MODULE_CACHE_PATH="$cache/clang" SWIFT_MODULE_CACHE_PATH="$cache/swift"
mkdir -p "$CLANG_MODULE_CACHE_PATH" "$SWIFT_MODULE_CACHE_PATH"

"$here/build.sh" --version "$version" --min-workbench "$minimum" --keychain --out "$out/assets"
swift build --package-path "$workbench" --disable-sandbox --product dw
commit=$(git -C "$root" rev-parse HEAD)
DY_ENGINE_TEST_ASSETS="$out/assets" \
DY_ENGINE_TEST_PUBLIC_KEY="$here/public.key" \
DY_ENGINE_TEST_SOURCE_COMMIT="$commit" \
swift test --package-path "$workbench" --disable-sandbox --filter EngineReleaseTests/testProducerAssetsWhenProvided \
    > "$out/integration-test.log" 2>&1

{
    echo "Engine source commit: $commit"
    echo "Workbench source commit: $(git -C "$workbench" rev-parse HEAD)"
    echo "Review time: $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
    echo
    shasum -a 256 "$out/assets"/*
    echo
    "$workbench/.build/debug/dw" engine plan "$out/assets"
    echo
    echo 'Local review only: no tag, push, release, or installation was made.'
} > "$out/review.txt"
cat "$out/review.txt"
