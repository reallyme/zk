#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

options=(
  -Z unstable-options --package "$KANI_PACKAGE" --lib
  --jobs "$KANI_JOBS" --harness-timeout "$KANI_HARNESS_TIMEOUT"
  --output-format terse
)
if [[ -n "$KANI_FEATURES" ]]; then
  options+=(--features "$KANI_FEATURES")
fi
if [[ "$KANI_STUBBING" == "true" ]]; then
  options+=(-Z stubbing)
fi

shard="${KANI_SHARD:-}"
command=(cargo kani "${options[@]}")
if [[ -n "$shard" ]]; then
  if [[ "$KANI_PACKAGE" != "reallyme-zk-proto-codec" ]]; then
    printf 'Codec proof partition selected for another crate.\n' >&2
    exit 1
  fi
  command=(python3 scripts/run-kani-codec-shard.py "$shard" "$RUNNER_TEMP" "${options[@]}")
fi

TIMEFORMAT='Kani suite elapsed: %3R seconds'
{
  # Fail inside the suite step so the outer job can still retain its log.
  if time timeout --kill-after=15s "${KANI_SUITE_MINUTES}m" "${command[@]}"; then
    exit 0
  else
    status=$?
    if [[ "$status" == 124 || "$status" == 137 ]]; then
      printf '::error::Kani suite interrupted (exit %s, suite limit %s minutes). Any missing proof result is unverified.\n' \
        "$status" "$KANI_SUITE_MINUTES"
    fi
    exit "$status"
  fi
} 2>&1 | tee "$RUNNER_TEMP/kani-$KANI_PACKAGE${shard:+-$shard}.log"
