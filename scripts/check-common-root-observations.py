#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check observations of repeated common-credential-root presentations."""

import sys

from formal_smt import Lemma, check_lemmas


def persona_projection(*, include_hidden_persona: bool = False) -> Lemma:
    visible = "true" if include_hidden_persona else "public_mode"
    return Lemma(
        name="only public mode exposes a stable persona coordinate pair",
        variables=("first_persona", "second_persona", "first_session", "second_session"),
        typed_variables=(("public_mode", "Bool"),),
        # Model a pair of fresh requests with distinct session commitment
        # outputs. This premise is about the pair, not hash injectivity.
        premises=("(distinct first_session second_session)",),
        definitions=(
            f"(define-fun key_match () Bool (and {visible} (= first_persona second_persona)))",
            "(define-fun links_by_persona () Bool (or key_match (= first_session second_session)))",
        ),
        counterexample="(xor links_by_persona (and public_mode (= first_persona second_persona)))",
        reachable=(
            "(and public_mode links_by_persona)",
            "(and public_mode (distinct first_persona second_persona) (not links_by_persona))",
            "(and (not public_mode) (= first_persona second_persona) (not links_by_persona))",
        ),
    )


def shared_status_view(*, include_member: bool = False) -> Lemma:
    # Each locator label covers issuer key, list ID, URL hash, and purpose.
    # The root snapshot label identifies the complete authenticated feed.
    fields = ("snapshot", "first_role", "second_role", "validation_time")
    visible = (*fields, "attestation") if include_member else fields
    equal_fields = " ".join(f"(= {field}_a {field}_b)" for field in visible)
    return Lemma(
        name="shared status feeds can serve different hidden members and credentials",
        variables=tuple(
            f"{field}_{trace}"
            for field in (*fields, "attestation", "credential")
            for trace in ("a", "b")
        ),
        premises=tuple(f"(= {field}_a {field}_b)" for field in fields[:-1]),
        definitions=(f"(define-fun same_view () Bool (and {equal_fields}))",),
        counterexample="(xor same_view (= validation_time_a validation_time_b))",
        reachable=(
            "(and same_view (= attestation_a attestation_b) (= credential_a credential_b))",
            "(and same_view (distinct attestation_a attestation_b) (distinct credential_a credential_b))",
            "(and (not same_view) (distinct validation_time_a validation_time_b))",
        ),
    )


def record_recomputation(
    *, require_salt_for_binding: bool = False, require_salt_for_join: bool = True,
) -> Lemma:
    binding_access = "(and issuance_record salt)" if require_salt_for_binding else "issuance_record"
    join_access = "(and attestation_material salt)" if require_salt_for_join else "attestation_material"
    return Lemma(
        name="credential binding and attestation join have different recomputation inputs",
        variables=("binding", "candidate_binding", "join", "candidate_join"),
        typed_variables=(
            ("issuance_record", "Bool"),
            ("attestation_material", "Bool"),
            ("salt", "Bool"),
        ),
        premises=(),
        definitions=(
            f"(define-fun binding_match () Bool (and {binding_access} (= binding candidate_binding)))",
            f"(define-fun join_match () Bool (and {join_access} (= join candidate_join)))",
        ),
        counterexample=(
            "(or (xor binding_match (and issuance_record (= binding candidate_binding))) "
            "(xor join_match (and attestation_material salt (= join candidate_join))))"
        ),
        reachable=(
            "(and issuance_record attestation_material (not salt) binding_match (not join_match))",
            "(and (not issuance_record) attestation_material salt (not binding_match) join_match)",
            "(and issuance_record attestation_material salt (not binding_match) (not join_match))",
        ),
    )


if __name__ == "__main__":
    sys.exit(check_lemmas(
        [persona_projection(), shared_status_view(), record_recomputation()],
        label="Common-root presentation observations",
        description="common-root presentation observation lemmas",
    ))
