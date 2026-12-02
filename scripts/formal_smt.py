#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Run bounded Z3 counterexample and reachability checks."""

import subprocess
import sys
from dataclasses import dataclass

SOLVER_TIMEOUT_SECONDS = 30


@dataclass(frozen=True)
class Lemma:
    name: str
    variables: tuple[str, ...]
    premises: tuple[str, ...]
    counterexample: str
    reachable: tuple[str, ...] = ()
    typed_variables: tuple[tuple[str, str], ...] = ()
    definitions: tuple[str, ...] = ()

    def queries(self) -> list[str]:
        queries = ["(push)"]
        queries.extend(f"(declare-const {variable} Int)" for variable in self.variables)
        queries.extend(f"(declare-const {name} {sort})" for name, sort in self.typed_variables)
        queries.extend(self.definitions)
        queries.extend(f"(assert {premise})" for premise in self.premises)
        queries.append("(check-sat)")
        for condition in self.reachable:
            queries.extend(["(push)", f"(assert {condition})", "(check-sat)", "(pop)"])
        queries.extend([f"(assert {self.counterexample})", "(check-sat)", "(pop)"])
        return queries

    def expected(self) -> list[str]:
        return ["sat"] * (1 + len(self.reachable)) + ["unsat"]


def check_lemmas(lemmas: list[Lemma], *, label: str, description: str) -> int:
    # Constant arrays are a Z3 extension to the named SMT-LIB array logics.
    # ALL admits the same formulas on distribution and current Z3 versions.
    queries = ["(set-logic ALL)"]
    for lemma in lemmas:
        queries.extend(lemma.queries())
    try:
        result = subprocess.run(
            ["z3", "-in", "-smt2"],
            input="\n".join(queries) + "\n",
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=SOLVER_TIMEOUT_SECONDS,
            check=False,
        )
    except FileNotFoundError:
        print(f"{label} checks require a z3 executable on PATH.", file=sys.stderr)
        return 1
    except subprocess.TimeoutExpired:
        print(f"{label} checks exceeded the solver timeout.", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"Could not run z3: {error}", file=sys.stderr)
        return 1

    answers = result.stdout.splitlines()
    if result.returncode != 0 or result.stderr:
        print(f"Z3 failed to evaluate {description}.", file=sys.stderr)
        sys.stderr.write(result.stdout)
        sys.stderr.write(result.stderr)
        return 1
    offset = 0
    for lemma in lemmas:
        expected = lemma.expected()
        end = offset + len(expected)
        actual = answers[offset:end]
        if actual != expected:
            print(
                f"{lemma.name}: expected {expected}, got {actual}.",
                file=sys.stderr,
            )
            return 1
        offset = end
    if len(answers) != offset:
        print("Unexpected trailing results from Z3.", file=sys.stderr)
        return 1

    print(f"Verified {len(lemmas)} {description}.")
    return 0
