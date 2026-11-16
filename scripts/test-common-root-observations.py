#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Require counterexamples when common-root observations change."""

import io
import runpy
import unittest
from contextlib import redirect_stderr
from dataclasses import replace
from pathlib import Path

from formal_smt import Lemma, check_lemmas

MODEL = runpy.run_path(str(Path(__file__).with_name("check-common-root-observations.py")))


class CommonRootObservationTests(unittest.TestCase):
    def assert_counterexample(self, lemma: Lemma) -> None:
        with redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(check_lemmas(
                [replace(lemma, reachable=())],
                label="Common-root presentation observations",
                description="mutated observation lemmas",
            ), 1)
        self.assertIn("got ['sat', 'sat']", errors.getvalue())

    def test_forwarding_the_private_persona_exposes_a_stable_key(self) -> None:
        self.assert_counterexample(MODEL["persona_projection"](include_hidden_persona=True))

    def test_forwarding_the_member_changes_the_status_view(self) -> None:
        self.assert_counterexample(MODEL["shared_status_view"](include_member=True))

    def test_an_issuance_record_recomputes_the_binding_without_salt(self) -> None:
        self.assert_counterexample(MODEL["record_recomputation"](require_salt_for_binding=True))

    def test_attestation_join_recomputation_requires_the_salt(self) -> None:
        self.assert_counterexample(MODEL["record_recomputation"](require_salt_for_join=False))


if __name__ == "__main__":
    unittest.main()
