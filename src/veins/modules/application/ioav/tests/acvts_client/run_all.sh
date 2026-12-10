#!/usr/bin/env bash
# One-shot: login → register → fetch → process → upload → check.

set -euo pipefail
here="$(dirname "$0")"

"$here/01_login.sh"
"$here/02_register.sh"
"$here/03_poll.sh"
"$here/04_process.sh"
"$here/05_upload.sh"
"$here/06_check.sh"
