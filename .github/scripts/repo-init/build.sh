#!/usr/bin/env bash
set -euo pipefail
docker build --provenance=false --tag repo-init-greenfield:fixture .
docker run --rm repo-init-greenfield:fixture | grep -Fx 'Hello, fixture!'
docker save repo-init-greenfield:fixture > "${RUNNER_TEMP:?}/fixture-image.tar"
tar -cf build-bundle.tar -C "$RUNNER_TEMP" fixture-image.tar
