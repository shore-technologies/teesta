#!/usr/bin/env bash
set -euo pipefail

exec bash "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/package.sh"
