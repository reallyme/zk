#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check the per-chunk invariant for Buffa's length-delimited byte copy."""

import sys

from formal_smt import Lemma, check_lemmas

MAX_PROTOBUF_BYTES = (1 << 31) - 1
ARRAY = "(Array Int Int)"
BOUNDS = (
    f"(<= 0 payload_start wire_length {MAX_PROTOBUF_BYTES})",
    "(<= 0 payload_length capacity)",
    "(<= (+ payload_start payload_length) wire_length)",
)
INPUT = ("payload_start", "wire_length", "payload_length", "capacity")


def copy_step_lemma(
    *, cursor_advance: str = "count", read_offset: str = "(- index written)"
) -> Lemma:
    # Each select represents an arbitrary destination position. The primitive
    # installs count bytes from the disjoint source and preserves other cells.
    return Lemma(
        name="copying one chunk establishes the next prefix and cursor",
        variables=(*INPUT, "written", "cursor", "chunk", "index"),
        typed_variables=(("source", ARRAY), ("destination", ARRAY)),
        premises=(
            *BOUNDS,
            "(<= 0 written)",
            "(< written payload_length)",
            "(= cursor (+ payload_start written))",
            "(<= 1 chunk (- wire_length cursor))",
            "(=> (and (<= 0 index) (< index written)) "
            "(= (select destination index) (select source (+ payload_start index))))",
        ),
        definitions=(
            "(define-fun left () Int (- payload_length written))",
            "(define-fun count () Int (ite (< chunk left) chunk left))",
            "(define-fun next_written () Int (+ written count))",
            f"(define-fun next_cursor () Int (+ cursor {cursor_advance}))",
            "(define-fun in_chunk () Bool (and (<= written index) (< index next_written)))",
            f"(define-fun read_address () Int (+ cursor {read_offset}))",
            "(define-fun next_byte () Int (ite in_chunk "
            "(select source read_address) (select destination index)))",
        ),
        counterexample=(
            "(or (not (<= 1 count chunk)) "
            "(not (<= 0 written next_written payload_length capacity)) "
            "(not (= next_cursor (+ payload_start next_written))) "
            "(not (<= next_cursor (+ payload_start payload_length) wire_length)) "
            "(and in_chunk (not (and (<= cursor read_address) (< read_address next_cursor)))) "
            "(not (< (- payload_length next_written) left)) "
            "(and (<= 0 index) (< index next_written) "
            "(not (= next_byte (select source (+ payload_start index))))) "
            "(and (>= index next_written) (not (= next_byte (select destination index)))))"
        ),
        reachable=(
            "(and (= written 0) (= index 0))",
            "(and (> written 0) (< index written) (<= 0 index))",
            "(and (< chunk left) (<= written index) (< index next_written))",
            "(and (> chunk left) (= index next_written))",
            f"(and (= wire_length {MAX_PROTOBUF_BYTES}) "
            "(= index (- next_written 1)) (= next_written payload_length))",
        ),
    )


def completion_lemma(*, published_length: str = "written") -> Lemma:
    return Lemma(
        name="completed copy publishes only initialized payload and preserves enclosing suffix",
        variables=(*INPUT, "written", "cursor", "index"),
        typed_variables=(("source", ARRAY), ("destination", ARRAY)),
        premises=(
            *BOUNDS,
            "(= cursor (+ payload_start written))",
            "(= written payload_length)",
            "(=> (and (<= 0 index) (< index written)) "
            "(= (select destination index) (select source (+ payload_start index))))",
        ),
        definitions=(
            f"(define-fun published () Int {published_length})",
            "(define-fun remaining () Int (- wire_length cursor))",
        ),
        counterexample=(
            "(or (not (= published payload_length)) "
            "(not (<= 0 published capacity)) "
            "(not (= remaining (- wire_length (+ payload_start payload_length)))) "
            "(and (<= 0 index) (< index published) "
            "(not (= (select destination index) (select source (+ payload_start index))))))"
        ),
        reachable=(
            "(and (= payload_length 0) (> remaining 0))",
            "(and (> payload_length 0) (= index (- payload_length 1)) (> remaining 0))",
            "(and (> payload_length 0) (= remaining 0))",
        ),
    )


if __name__ == "__main__":
    sys.exit(check_lemmas(
        [copy_step_lemma(), completion_lemma()],
        label="Protobuf payload copy",
        description="length-delimited payload copy lemmas",
    ))
