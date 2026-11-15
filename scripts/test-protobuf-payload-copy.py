#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Confirm that broken payload-copy transitions admit counterexamples."""

import io
import runpy
import unittest
from contextlib import redirect_stderr
from dataclasses import replace
from pathlib import Path

from formal_smt import Lemma, check_lemmas

MODEL = runpy.run_path(str(Path(__file__).with_name("check-protobuf-payload-copy.py")))


class PayloadCopyTests(unittest.TestCase):
    def assert_counterexample(self, lemma: Lemma) -> None:
        with redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(
                check_lemmas([replace(lemma, reachable=())],
                             label="Protobuf payload copy", description="mutated copy lemmas"),
                1,
            )
        self.assertIn("got ['sat', 'sat']", errors.getvalue())

    def test_advancing_by_the_whole_chunk_crosses_the_field_boundary(self) -> None:
        self.assert_counterexample(MODEL["copy_step_lemma"](cursor_advance="chunk"))

    def test_reading_at_a_destination_offset_repeats_the_previous_advance(self) -> None:
        self.assert_counterexample(MODEL["copy_step_lemma"](read_offset="index"))

    def test_publishing_the_capacity_can_expose_unwritten_bytes(self) -> None:
        self.assert_counterexample(MODEL["completion_lemma"](published_length="capacity"))


if __name__ == "__main__":
    unittest.main()
