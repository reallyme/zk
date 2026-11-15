#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Require counterexamples for broken streaming comparison transitions."""

import io
import runpy
import unittest
from contextlib import redirect_stderr
from dataclasses import replace
from pathlib import Path

from formal_smt import Lemma, check_lemmas

MODEL = runpy.run_path(str(Path(__file__).with_name("check-protobuf-stream-comparison.py")))


class StreamComparisonTests(unittest.TestCase):
    def assert_counterexample(self, lemma: Lemma) -> None:
        with redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(
                check_lemmas([replace(lemma, reachable=())],
                             label="Protobuf stream", description="mutated comparison lemmas"),
                1,
            )
        self.assertIn("got ['sat', 'sat']", errors.getvalue())

    def test_a_later_matching_chunk_cannot_restore_a_rejected_prefix(self) -> None:
        self.assert_counterexample(MODEL["compare_chunk"](keep_failure=False))

    def test_a_matching_prefix_cannot_replace_the_complete_input(self) -> None:
        self.assert_counterexample(MODEL["finish"](require_exhaustion=False))

    def test_exact_bytes_do_not_override_size_checks(self) -> None:
        self.assert_counterexample(MODEL["finish"](check_sizes=False))


if __name__ == "__main__":
    unittest.main()
