#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

TIMEFORMAT='SMT suite elapsed: %3R seconds'
{
  # Retain solver outcomes on failure as well as success. The workflow's job
  # limit remains the outer bound if a solver does not complete.
  time (
    python3 scripts/check-acir-radix-lemma.py
    python3 scripts/test-acir-field-lemmas.py
    python3 scripts/check-prepared-transcript-composition.py
    python3 scripts/test-prepared-transcript-composition.py
    python3 scripts/check-prepared-presentation-observations.py
    python3 scripts/test-prepared-presentation-observations.py
    python3 scripts/check-common-root-observations.py
    python3 scripts/test-common-root-observations.py
    python3 scripts/check-protobuf-payload-copy.py
    python3 scripts/test-protobuf-payload-copy.py
    python3 scripts/check-protobuf-stream-comparison.py
    python3 scripts/test-protobuf-stream-comparison.py
    python3 scripts/check-protobuf-repeated-fields.py
    python3 scripts/test-protobuf-repeated-fields.py
  )
} 2>&1 | tee "$RUNNER_TEMP/formal-smt.log"
