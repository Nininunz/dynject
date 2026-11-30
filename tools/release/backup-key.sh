#!/bin/bash
# Run from the owner's Terminal. The passphrase is never a command argument.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
destination=${1:-"$HOME/Documents/dynject-engine-release-key-v1.dykey"}
swift "$here/crypto.swift" backup-keychain "$destination"
echo "Backup: $destination"
echo 'Keep the passphrase separately. Copy this encrypted file off the Mac before publishing a release.'
