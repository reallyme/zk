#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Require counterexamples for broken proof-message wire contracts."""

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

    def test_optional_children_must_use_their_own_presence_and_value(self) -> None:
        source = MODEL["GENERATED"].read_text(encoding="utf-8")
        check = MODEL["check_generated_dispatch"]
        presence = "self.circuit_ref.as_option()"
        self.assertIn(presence, source)
        self.assertFalse(check(source.replace(presence, "self.public_inputs.as_option()")))
        value = "let inner_size = __v.compute_size(__cache);"
        self.assertIn(value, source)
        self.assertFalse(check(source.replace(
            value, "let inner_size = self.public_inputs.compute_size(__cache);"
        )))

    def test_nested_bytes_must_route_to_the_exact_member(self) -> None:
        source = MODEL["GENERATED"].read_text(encoding="utf-8")
        check = MODEL["check_generated_dispatch"]
        original = "::buffa::types::merge_bytes(&mut self.nonce_hash, buf)?;"
        self.assertIn(original, source)
        changed = source.replace(
            original, "::buffa::types::merge_bytes(&mut self.audience_hash, buf)?;"
        )
        self.assertFalse(check(changed))

    def test_wallet_routes_reject_substitution_reordering_and_missing_erasure(self) -> None:
        source = MODEL["GENERATED"].read_text(encoding="utf-8")
        check = MODEL["check_generated_dispatch"]
        self.assertTrue(check(source))
        mutations = (
            ("ZkRootAssuranceAttestation",
             "self.expires_unix = ::buffa::types::decode_uint64(buf)?;",
             "self.issued_unix = ::buffa::types::decode_uint64(buf)?;"),
            ("ZkRootAssuranceAttestation",
             "::buffa::types::put_uint32_field(6u32, self.epoch, buf);",
             "::buffa::types::put_uint32_field(1u32, self.epoch, buf);"),
            ("ZkP256PublicKey", "::buffa::types::merge_bytes(&mut self.x, buf)?;",
             "::buffa::types::merge_bytes(&mut self.y, buf)?;"),
            ("ZkWalletStoredCredential",
             "::buffa::types::merge_bytes(&mut self.prepared_claims_pb, buf)?;",
             "::buffa::types::merge_bytes(&mut self.credential_pb, buf)?;"),
            ("ZkCommonCredentialRootPreparedClaims",
             "for v in &self.openings {", "for v in self.openings.iter().rev() {"),
            ("ZkCommonCredentialRootPrivateClaimOpening",
             "self.siblings.push(elem);", "self.siblings.insert(0, elem);"),
            ("ZkCommonCredentialRootPrivateLineageMaterial",
             "                ::zeroize::Zeroize::zeroize(&mut self.relationship_did);\n", ""),
            ("ZkCommonCredentialRootPrivateLineageMaterial",
             "                self.relationship_did.clear();\n", ""),
        )
        for owner, before, after in mutations:
            with self.subTest(owner=owner, before=before):
                implementation = MODEL["generated_block"](
                    source, f"impl ::buffa::Message for {owner} {{"
                )
                self.assertIn(before, implementation)
                self.assertFalse(check(
                    source.replace(implementation, implementation.replace(before, after, 1), 1)
                ))

    def test_identity_variants_must_have_the_exact_distinct_child_types(self) -> None:
        source = MODEL["GENERATED_ONEOFS"].read_text(encoding="utf-8")
        check = MODEL["check_identity_types"]
        self.assertTrue(check(source))
        changed = source.replace(
            "Box<super::super::super::ZkArtifactManifestDigest>",
            "Box<super::super::super::ZkArtifactSetIdentity>",
        )
        self.assertNotEqual(source, changed)
        self.assertFalse(check(changed))

    def test_oneof_writer_cannot_use_the_other_identity_tag(self) -> None:
        source = MODEL["GENERATED"].read_text(encoding="utf-8")
        # This tag is the compact package's manifest arm and the raw
        # package's manifest arm in their respective oneof writers.
        header = "::buffa::types::put_len_delimited_header(\n                        8u32,"
        self.assertIn(header, source)
        changed = source.replace(header, header.replace("8u32", "9u32"))
        self.assertFalse(MODEL["check_generated_dispatch"](changed))

    def test_oneof_merge_must_discard_the_old_arm_and_wait_for_child_success(self) -> None:
        self.assert_counterexample(MODEL["merge_identity"](reuse_other_arm=True))
        self.assert_counterexample(MODEL["merge_identity"](publish_on_error=True))

    def test_exact_wire_matching_counts_alternatives_and_rejects_duplicate_singulars(self) -> None:
        self.assert_counterexample(MODEL["preserve_occurrence_count"](count_all_alternatives=False))
        self.assert_counterexample(MODEL["require_unique_singular_field"](repeat_on_write=True))


if __name__ == "__main__":
    unittest.main()
