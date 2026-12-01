#!/usr/bin/env bash
set -euo pipefail
printf 'Synthetic CI-only build fixture\n' > "$RUNNER_TEMP/issue865-wrapper-payload.txt"
tar -cf build-bundle.tar -C "$RUNNER_TEMP" issue865-wrapper-payload.txt
