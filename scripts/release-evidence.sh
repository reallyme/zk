#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
if [[ -n "${REALLYME_ZK_RELEASE_EVIDENCE_BIN:-}" ]]; then
  exec "${REALLYME_ZK_RELEASE_EVIDENCE_BIN}" "$@"
fi
cd "$root"
exec cargo run --quiet --locked --offline -p reallyme-zk-release-process --bin release-evidence -- "$@"
