#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Require counterexamples when the prepared observer assumptions change."""

import io
import runpy
import unittest
from contextlib import redirect_stderr
from dataclasses import replace
from pathlib import Path

from formal_smt import Lemma, check_lemmas

MODEL = runpy.run_path(str(Path(__file__).with_name("check-prepared-presentation-observations.py")))


class PreparedObservationTests(unittest.TestCase):
    def assert_counterexample(self, lemma: Lemma) -> None:
        with redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(check_lemmas(
                [replace(lemma, reachable=())],
                label="Prepared presentation observations",
                description="mutated observation lemmas",
            ), 1)
        self.assertIn("got ['sat', 'sat']", errors.getvalue())

    def test_forwarding_the_holder_changes_the_shared_lookup(self) -> None:
        self.assert_counterexample(MODEL["shared_status_lookup"](include_holder=True))

    def test_a_shared_locator_cannot_identify_one_credential(self) -> None:
        self.assert_counterexample(MODEL["exclusive_status_locator"](require_distinct=False))

    def test_record_matching_requires_access_to_the_records(self) -> None:
        self.assert_counterexample(MODEL["shared_issuance_records"](require_access=False))

    def test_a_collision_makes_the_candidate_lookup_ambiguous(self) -> None:
        self.assert_counterexample(MODEL["shared_issuance_records"](require_unique=False))


if __name__ == "__main__":
    unittest.main()
