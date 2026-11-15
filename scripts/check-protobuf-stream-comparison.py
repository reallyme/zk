#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compose the streaming comparator's chunk contract over a complete wire."""

import sys

from formal_smt import Lemma, check_lemmas

BYTE_STREAMS = (("original", "(Array Int Int)"), ("generated", "(Array Int Int)"))


def equal_at(position: str) -> str:
    return f"(= (select original {position}) (select generated {position}))"


def difference_within(position: str, start: str, end: str) -> str:
    return f"(and (<= {start} {position}) (< {position} {end}) (not {equal_at(position)}))"


def compare_chunk(*, keep_failure: bool = True) -> Lemma:
    return Lemma(
        name="each chunk preserves the matched prefix or a rejection witness",
        variables=("input_length", "cursor", "chunk_length", "probe", "previous_difference",
                   "chunk_difference"),
        typed_variables=(*BYTE_STREAMS, ("matched", "Bool"), ("chunk_equal", "Bool")),
        premises=(
            "(<= 0 input_length)",
            "(<= 0 cursor)",
            "(<= 0 chunk_length)",
            "(=> matched (<= cursor input_length))",
            f"(=> (and matched (<= 0 probe) (< probe cursor)) {equal_at('probe')})",
            "(=> (and (not matched) (<= cursor input_length)) "
            f"{difference_within('previous_difference', '0', 'cursor')})",
            f"(=> (and fits chunk_equal (<= cursor probe) (< probe next)) {equal_at('probe')})",
            "(=> (and fits (not chunk_equal)) "
            f"{difference_within('chunk_difference', 'cursor', 'next')})",
        ),
        definitions=(
            "(define-fun next () Int (+ cursor chunk_length))",
            "(define-fun fits () Bool (<= next input_length))",
            f"(define-fun next_matched () Bool (and {'matched' if keep_failure else 'true'} "
            "fits chunk_equal))",
            "(define-fun difference () Int (ite matched chunk_difference previous_difference))",
        ),
        counterexample=(
            "(or (and next_matched (not fits)) "
            f"(and next_matched (<= 0 probe) (< probe next) (not {equal_at('probe')})) "
            "(and (not next_matched) fits "
            f"(not {difference_within('difference', '0', 'next')})) "
            "(and (not matched) next_matched))"
        ),
        reachable=(
            "(and matched (= cursor 0) (= chunk_length 0) next_matched)",
            "(and matched (> cursor 0) (< cursor next) (< next input_length) next_matched)",
            "(and matched fits (not chunk_equal) (not next_matched))",
            "(and matched (> next input_length) (not next_matched))",
            "(and (not matched) fits chunk_equal (not next_matched))",
        ),
    )


def finish(*, require_exhaustion: bool = True, check_sizes: bool = True) -> Lemma:
    return Lemma(
        name="admission is equivalent to bounded exact equality of the complete stream",
        variables=("input_length", "measured", "maximum", "cursor", "previous_difference",
                   "expected_difference"),
        typed_variables=(*BYTE_STREAMS, ("matched", "Bool"), ("full_contents_equal", "Bool")),
        premises=(
            "(<= 0 input_length)",
            "(<= 0 measured)",
            "(<= 0 maximum)",
            "(<= 0 cursor)",
            "(=> matched (<= cursor input_length))",
            "(=> (and matched (<= 0 expected_difference) (< expected_difference cursor)) "
            f"{equal_at('expected_difference')})",
            "(=> (and (not matched) (<= cursor input_length)) "
            f"{difference_within('previous_difference', '0', 'cursor')})",
            "(=> (and full_contents_equal (<= 0 previous_difference) "
            f"(< previous_difference min_length)) {equal_at('previous_difference')})",
            "(=> (and (not full_contents_equal) (= cursor input_length)) "
            f"{difference_within('expected_difference', '0', 'cursor')})",
        ),
        definitions=(
            "(define-fun min_length () Int (ite (< cursor input_length) cursor input_length))",
            "(define-fun sizes_pass () Bool (and (<= input_length maximum) "
            "(<= measured maximum) (= measured input_length)))",
            f"(define-fun admitted () Bool (and {'sizes_pass' if check_sizes else 'true'} "
            f"matched {'(= cursor input_length)' if require_exhaustion else 'true'}))",
        ),
        counterexample=(
            "(xor admitted (and sizes_pass (= cursor input_length) full_contents_equal))"
        ),
        reachable=(
            "(and admitted (= cursor 0))",
            "(and admitted (= input_length maximum) (> input_length 0))",
            "(and sizes_pass matched (< cursor input_length) (not admitted))",
            "(and sizes_pass (= cursor input_length) (not full_contents_equal) (not admitted))",
            "(and (= measured input_length) (> input_length maximum) (not admitted))",
        ),
    )


if __name__ == "__main__":
    sys.exit(check_lemmas(
        [compare_chunk(), finish()],
        label="Protobuf stream comparison",
        description="streaming comparison lemmas",
    ))
