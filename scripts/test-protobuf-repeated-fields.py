#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Require counterexamples for broken repeated-field transitions."""

import io
import runpy
import unittest
from contextlib import redirect_stderr
from dataclasses import replace
from pathlib import Path

from formal_smt import Lemma, check_lemmas

MODEL = runpy.run_path(str(Path(__file__).with_name("check-protobuf-repeated-fields.py")))


class RepeatedFieldTests(unittest.TestCase):
    def assert_counterexample(self, lemma: Lemma) -> None:
        with redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(
                check_lemmas([replace(lemma, reachable=())],
                             label="Protobuf repeated fields", description="mutated lemmas"),
                1,
            )
        self.assertIn("got ['sat', 'sat']", errors.getvalue())

    def test_appending_cannot_replace_an_earlier_item(self) -> None:
        self.assert_counterexample(MODEL["append"](destination="(- count 1)"))

    def test_valid_child_does_not_bypass_the_element_budget(self) -> None:
        self.assert_counterexample(MODEL["append"](check_budget=False))

    def test_role_agreement_does_not_bypass_the_exact_count(self) -> None:
        self.assert_counterexample(MODEL["require_slots"](check_count=False))

    def test_dispatch_matches_only_the_checked_append_path(self) -> None:
        source = MODEL["GENERATED"].read_text(encoding="utf-8")
        check = MODEL["check_generated_dispatch"]
        self.assertTrue(check(source))
        for field in ("stages", "proofs"):
            with self.subTest(field=field):
                insertion = f"self.{field}.push(elem);"
                self.assertIn(insertion, source)
                self.assertFalse(check(source.replace(insertion, f"self.{field}.insert(0, elem);")))

    def test_dispatch_rejects_skipping_budget_or_editing_another_arm(self) -> None:
        source = MODEL["GENERATED"].read_text(encoding="utf-8")
        check = MODEL["check_generated_dispatch"]
        uncharged = source.replace(
            "ctx.register_element_memory(\n"
            "                    ::buffa::__private::element_footprint(&elem),\n"
            "                )?;",
            "",
        )
        self.assertNotEqual(uncharged, source)
        self.assertFalse(check(uncharged))
        self.assertFalse(check(source.replace(
            "self.format_version = ::buffa::types::decode_uint32(buf)?;",
            "self.stages.clear(); self.format_version = ::buffa::types::decode_uint32(buf)?;",
        )))

    def test_encoder_must_measure_and_write_children_in_the_same_order(self) -> None:
        source = MODEL["GENERATED"].read_text(encoding="utf-8")
        check = MODEL["check_generated_dispatch"]
        loop = "for v in &self.stages {"
        self.assertIn(loop, source)
        reversed_order = source.replace(loop, "for v in self.stages.iter().rev() {")
        self.assertFalse(check(reversed_order))
        cache = "__cache.set(__slot, inner_size);"
        self.assertIn(cache, source)
        self.assertFalse(check(source.replace(cache, "__cache.set(__slot, 0);")))

    def test_status_wrapper_must_route_the_compact_child_to_its_own_field(self) -> None:
        source = MODEL["GENERATED"].read_text(encoding="utf-8")
        check = MODEL["check_generated_dispatch"]
        bundle = "self.claim_proof_bundle.get_or_insert_default()"
        self.assertIn(bundle, source)
        substitute = source.replace(bundle, "self.issuer_credential_status.get_or_insert_default()")
        self.assertFalse(check(substitute))


if __name__ == "__main__":
    unittest.main()
