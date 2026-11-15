#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check that the arithmetic runner rejects insufficient verification evidence."""

import io
import runpy
import subprocess
import unittest
from contextlib import redirect_stderr
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch


CHECKER = runpy.run_path(str(Path(__file__).with_name("check-acir-radix-lemma.py")))


class FieldLemmaTests(unittest.TestCase):
    def test_missing_canonical_bound_admits_a_second_field_representative(self) -> None:
        (canonical,) = [
            lemma
            for lemma in CHECKER["canonical_encoding_lemmas"]()
            if lemma.name == "canonical BN254 representative"
        ]
        modulus = CHECKER["BN254_SCALAR_MODULUS"]
        original_bound = CHECKER["bounded"]("packed", modulus)
        self.assertIn(original_bound, canonical.premises)
        mutated = replace(
            canonical,
            premises=tuple(
                CHECKER["bounded"]("packed", 1 << (8 * CHECKER["FIELD_BYTES"]))
                if premise == original_bound
                else premise
                for premise in canonical.premises
            ),
            reachable=("(= field 0)",),
        )
        with redirect_stderr(io.StringIO()) as error:
            self.assertEqual(CHECKER["check_lemmas"]([mutated]), 1)
        self.assertIn("got ['sat', 'sat', 'sat']", error.getvalue())

    def test_incomplete_or_inconclusive_solver_output_fails(self) -> None:
        address = CHECKER["memory_address_lemma"]()
        for output in (
            "sat\nsat\nunknown\n",
            "sat\nsat\n",
            "unsat\nsat\nunsat\n",
            "sat\nsat\nunsat\nsat\n",
        ):
            with (
                self.subTest(output=output),
                patch.object(
                    subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess("z3", 0, output, ""),
                ),
                redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(CHECKER["check_lemmas"]([address]), 1)

    def test_widening_the_strict_comparison_remainder_admits_equal_endpoints(self) -> None:
        for bits in (32, 64):
            (strict,) = [
                lemma
                for lemma in CHECKER["unsigned_comparison_lemmas"]()
                if lemma.name == f"unsigned {bits}-bit < comparison, complement"
            ]
            radix = 1 << bits
            remainder_bound = CHECKER["bounded"]("remainder", radix)
            self.assertIn(remainder_bound, strict.premises)
            mutated = replace(
                strict,
                premises=tuple(
                    CHECKER["bounded"]("remainder", radix + 1)
                    if premise == remainder_bound
                    else premise
                    for premise in strict.premises
                ),
            )
            with self.subTest(bits=bits), redirect_stderr(io.StringIO()) as error:
                self.assertEqual(CHECKER["check_lemmas"]([mutated]), 1)
            self.assertIn(f"got {['sat'] * len(strict.expected())}", error.getvalue())

    def test_missing_guarded_memory_premises_admit_divergent_reads(self) -> None:
        lemma = CHECKER["guarded_memory_lemma"]()
        for required in (
            "RELATIVE_EDIT_HAS_NO_ABSOLUTE_SHADOW",
            "ABSOLUTE_EDIT_HAS_NO_RELATIVE_SHADOW",
            "ELIDED_EDIT_EQUALS_ORIGINAL",
        ):
            premise = CHECKER[required]
            self.assertIn(premise, lemma.premises)
            mutated = replace(
                lemma, premises=tuple(p for p in lemma.premises if p != premise)
            )
            with self.subTest(required=required), redirect_stderr(io.StringIO()) as error:
                self.assertEqual(CHECKER["check_lemmas"]([mutated]), 1)
            satisfiable_counterexample = ["sat"] * len(lemma.expected())
            self.assertIn(f"got {satisfiable_counterexample}", error.getvalue())

    def test_unguarded_concrete_write_can_change_an_inactive_cell(self) -> None:
        lemma = CHECKER["guarded_memory_lemma"]()
        guarded_value = "(ite enabled updated (select concrete position))"
        self.assertEqual(sum(guarded_value in rule for rule in lemma.definitions), 1)
        mutated = replace(
            lemma,
            definitions=tuple(rule.replace(guarded_value, "updated") for rule in lemma.definitions),
        )
        with redirect_stderr(io.StringIO()) as error:
            self.assertEqual(CHECKER["check_lemmas"]([mutated]), 1)
        self.assertIn(f"got {['sat'] * len(lemma.expected())}", error.getvalue())

    def test_solver_timeout_fails(self) -> None:
        address = CHECKER["memory_address_lemma"]()
        with (
            patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("z3", 30)),
            redirect_stderr(io.StringIO()) as error,
        ):
            self.assertEqual(CHECKER["check_lemmas"]([address]), 1)
        self.assertIn("exceeded the solver timeout", error.getvalue())

    def test_growing_at_an_exact_chunk_boundary_can_make_the_path_too_long(self) -> None:
        width, _ = CHECKER["status_path_extent_lemmas"]()
        condition = "(< width0 chunks)"
        self.assertEqual(sum(condition in rule for rule in width.definitions), 2)
        mutated = replace(
            width,
            definitions=tuple(
                rule.replace(condition, "(<= width0 chunks)") for rule in width.definitions
            ),
            reachable=(),
        )
        with redirect_stderr(io.StringIO()) as error:
            self.assertEqual(CHECKER["check_lemmas"]([mutated]), 1)
        self.assertIn("got ['sat', 'sat']", error.getvalue())


if __name__ == "__main__":
    unittest.main()
