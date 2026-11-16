#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check correlation conditions for two prepared presentations."""

import sys

from formal_smt import Lemma, check_lemmas

LOCATOR_FIELDS = ("issuer", "list_id", "url_hash", "purpose")


def equal_across_presentations(field: str) -> str:
    return f"(= {field}_first {field}_second)"


def shared_status_lookup(*, include_holder: bool = False) -> Lemma:
    # The authority receives these fields and the verifier clock. Fresh
    # holder keys and token nonces are available to the verifier's view.
    lookup_fields = (*LOCATOR_FIELDS, "time")
    if include_holder:
        lookup_fields = (*lookup_fields, "holder")
    equal_lookup = " ".join(map(equal_across_presentations, lookup_fields))
    return Lemma(
        name="shared status lookup retains the clock and excludes the holder and token",
        variables=tuple(
            f"{field}_{presentation}"
            for field in (*LOCATOR_FIELDS, "time", "holder", "token", "credential")
            for presentation in ("first", "second")
        ),
        premises=(
            *map(equal_across_presentations, LOCATOR_FIELDS),
            "(distinct holder_first holder_second)",
            "(distinct token_first token_second)",
        ),
        definitions=(f"(define-fun same_lookup () Bool (and {equal_lookup}))",),
        counterexample="(xor same_lookup (= time_first time_second))",
        reachable=(
            "(and same_lookup (= credential_first credential_second))",
            "(and same_lookup (distinct credential_first credential_second))",
            "(and (not same_lookup) (distinct time_first time_second))",
        ),
    )


def exclusive_status_locator(*, require_distinct: bool = True) -> Lemma:
    # Each locator label represents the complete issuer, list, URL and
    # purpose tuple. This check uses a stable assignment of two credentials.
    return Lemma(
        name="a locator assigned to a single credential identifies that record",
        variables=("locator_a", "locator_b", "credential_first", "credential_second"),
        premises=(
            "(or (= credential_first 0) (= credential_first 1))",
            "(or (= credential_second 0) (= credential_second 1))",
            *(["(distinct locator_a locator_b)"] if require_distinct else []),
        ),
        definitions=(
            "(define-fun first () Int (ite (= credential_first 0) locator_a locator_b))",
            "(define-fun second () Int (ite (= credential_second 0) locator_a locator_b))",
        ),
        counterexample="(xor (= first second) (= credential_first credential_second))",
        reachable=(
            "(and (= first second) (= credential_first credential_second))",
            "(and (distinct first second) (distinct credential_first credential_second))",
        ),
    )


def shared_issuance_records(*, require_access: bool = True, require_unique: bool = True) -> Lemma:
    # These integers are results of recomputing PRECB2 with each candidate
    # record and each observed token context. No hash property is assumed
    # except distinct outputs within each two-record lookup when required.
    access = "records_shared" if require_access else "true"
    return Lemma(
        name="shared issuance records identify both credentials with unique candidate matches",
        variables=("a_first", "b_first", "a_second", "b_second"),
        typed_variables=(
            ("first_is_a", "Bool"),
            ("second_is_a", "Bool"),
            ("records_shared", "Bool"),
        ),
        premises=(
            ("(distinct a_first b_first)", "(distinct a_second b_second)")
            if require_unique else ()
        ),
        definitions=(
            "(define-fun first_binding () Int (ite first_is_a a_first b_first))",
            "(define-fun second_binding () Int (ite second_is_a a_second b_second))",
            f"(define-fun a_matches_first () Bool (and {access} (= first_binding a_first)))",
            f"(define-fun b_matches_first () Bool (and {access} (= first_binding b_first)))",
            f"(define-fun a_matches_second () Bool (and {access} (= second_binding a_second)))",
            f"(define-fun b_matches_second () Bool (and {access} (= second_binding b_second)))",
            "(define-fun two_matches () Bool (and (xor a_matches_first b_matches_first) "
            "(xor a_matches_second b_matches_second)))",
            "(define-fun linked () Bool (and two_matches (= a_matches_first a_matches_second)))",
        ),
        counterexample=(
            "(or (and records_shared (or (not two_matches) "
            "(xor linked (= first_is_a second_is_a)))) "
            "(and (not records_shared) (or a_matches_first b_matches_first "
            "a_matches_second b_matches_second)))"
        ),
        reachable=(
            "(and records_shared linked (distinct first_binding second_binding))",
            "(and records_shared two_matches (not linked))",
            "(and (not records_shared) (not two_matches))",
        ),
    )


if __name__ == "__main__":
    sys.exit(check_lemmas(
        [shared_status_lookup(), exclusive_status_locator(), shared_issuance_records()],
        label="Prepared presentation observations",
        description="prepared presentation observation lemmas",
    ))
