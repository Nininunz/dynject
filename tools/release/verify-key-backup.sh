#!/bin/bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
backup=${1:-"$HOME/Documents/dynject-engine-release-key-v1.dykey"}
swift "$here/crypto.swift" verify-backup "$backup" "$here/public.key"
