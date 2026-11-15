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

    def test_solver_timeout_fails(self) -> None:
        address = CHECKER["memory_address_lemma"]()
        with (
            patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("z3", 30)),
            redirect_stderr(io.StringIO()) as error,
        ):
            self.assertEqual(CHECKER["check_lemmas"]([address]), 1)
        self.assertIn("exceeded the solver timeout", error.getvalue())


if __name__ == "__main__":
    unittest.main()
