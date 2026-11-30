#!/bin/bash
# automated post-recovery half: guest tools, baseline, and clean snapshot.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
"$here/install-guest-tools.sh"
"$here/setup.sh"
