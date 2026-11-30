#!/bin/bash
# automated pre-recovery half of a fresh Dynject Test build.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
"$here/create.sh" "${1:?usage: prepare.sh /path/to/UniversalMac_27.2.1_26B131_Restore.ipsw}"
"$here/first-boot.sh"
echo 'next: shut down Dynject Test, run Recovery, and set csrutil enable --without fs --without debug'
echo 'then boot normally and run tools/vm/finish.sh'
