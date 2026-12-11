#!/usr/bin/env bash
# Dispatcher: KSU-Next legacy needs kernel/reboot.c sys_reboot hook (sentinel),
# which the upstream generic script did not cover. Delegate to the Python patcher.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "${SCRIPT_DIR}/ksu_next_hooks.py" "$@"
