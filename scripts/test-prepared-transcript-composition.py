#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check that the transcript composition detects broken field contracts."""

import io
import runpy
import unittest
from contextlib import redirect_stderr
from dataclasses import replace
from pathlib import Path

from formal_smt import Lemma, check_lemmas

MODEL = runpy.run_path(str(Path(__file__).with_name("check-prepared-transcript-composition.py")))
transcript_lemma = MODEL["transcript_lemma"]
proof_envelopes_lemma = MODEL["proof_envelopes_lemma"]


class TranscriptCompositionTests(unittest.TestCase):
    def assert_counterexample(self, lemma: Lemma) -> None:
        with redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(
                check_lemmas([replace(lemma, reachable=())],
                             label="Prepared transcript", description="composition lemmas"),
                1,
            )
        self.assertIn("got ['sat', 'sat']", errors.getvalue())

    def test_swapping_two_digest_roles_changes_the_complete_owner(self) -> None:
        self.assert_counterexample(transcript_lemma(
            request=False, destinations=(1, 3, 2, 4),
        ))
        self.assert_counterexample(transcript_lemma(
            request=True, destinations=(1, 2, 4, 3, 5, 6, 7, 8, 9, 10),
        ))

    def test_consuming_the_enclosing_suffix_violates_the_nested_bound(self) -> None:
        for request in (False, True):
            with self.subTest(request=request):
                lemma = transcript_lemma(request=request, consume_trailing_byte=True)
                self.assert_counterexample(replace(lemma, premises=(
                    *lemma.premises, "(> trailing 0)",
                )))

    def test_swapping_envelopes_or_signing_a_status_length_changes_the_transcript(self) -> None:
        self.assert_counterexample(proof_envelopes_lemma(credential_order=(1, 3, 2, 4)))
        self.assert_counterexample(proof_envelopes_lemma(include_status_length=True))


if __name__ == "__main__":
    unittest.main()
