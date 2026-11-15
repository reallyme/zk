#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check the bounded radix division lemma used to interpret compiled ACIR."""

import subprocess
import sys

BN254_SCALAR_MODULUS = (
    21888242871839275222246405745257275088548364400416034343698204186575808495617
)
QUOTIENT_BITS = 64
NUMERATOR_BITS = 128
RADIX_SHIFTS = range(1, 64)
SOLVER_TIMEOUT_SECONDS = 30


def smt_queries() -> str:
    queries = [
        "(set-logic QF_LIA)",
        "(declare-const numerator Int)",
        "(declare-const quotient Int)",
        "(declare-const remainder Int)",
        f"(assert (and (<= 0 numerator) (< numerator {1 << NUMERATOR_BITS})))",
        f"(assert (and (<= 0 quotient) (< quotient {1 << QUOTIENT_BITS})))",
    ]
    # A separate constant radix for each shift keeps the queries linear while
    # covering every power of two representable by the checker's u64 radix.
    for shift in RADIX_SHIFTS:
        radix = 1 << shift
        reconstruction = f"(+ (* {radix} quotient) remainder)"
        queries.extend(
            [
                "(push)",
                f"(assert (and (<= 0 remainder) (< remainder {radix})))",
                f"(assert (= numerator (mod {reconstruction} {BN254_SCALAR_MODULUS})))",
                "(check-sat)",
                f"(assert (or (distinct numerator {reconstruction})"
                f" (distinct quotient (div numerator {radix}))"
                f" (distinct remainder (mod numerator {radix}))))",
                "(check-sat)",
                "(pop)",
            ]
        )
    return "\n".join(queries) + "\n"


def main() -> int:
    try:
        result = subprocess.run(
            ["z3", "-in", "-smt2"],
            input=smt_queries(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=SOLVER_TIMEOUT_SECONDS,
            check=False,
        )
    except FileNotFoundError:
        print("Radix lemma check requires a z3 executable on PATH.", file=sys.stderr)
        return 1
    except subprocess.TimeoutExpired:
        print("Radix lemma check exceeded the solver timeout.", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"Could not run z3: {error}", file=sys.stderr)
        return 1

    answers = result.stdout.splitlines()
    if result.returncode != 0 or result.stderr or len(answers) != 2 * len(RADIX_SHIFTS):
        print("Expected two solver results per radix shift.", file=sys.stderr)
        sys.stderr.write(result.stderr)
        return 1
    for index, shift in enumerate(RADIX_SHIFTS):
        premise, counterexample = answers[2 * index : 2 * index + 2]
        if (premise, counterexample) != ("sat", "unsat"):
            print(
                f"Radix shift {shift}: expected sat premises and an unsat "
                f"counterexample, got {premise} and {counterexample}.",
                file=sys.stderr,
            )
            return 1

    print(f"Verified bounded radix division for all {len(RADIX_SHIFTS)} shifts.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
