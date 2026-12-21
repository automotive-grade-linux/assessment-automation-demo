#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Serve the review application over the registry and the runs on this machine.
#
# One job: start the server. It reads, and it writes approvals by calling three
# existing programs, so it binds to loopback unless somebody says otherwise on the
# command line.
#
# Usage: scripts/serve-review.sh [--bind ADDR] [--port N]
#   env: AAA_REGISTRY (default: registry), AAA_RUNS (default: runs)

set -euo pipefail
cd "$(dirname "$0")/.."

exec python3 -m webapp.server "$@"
