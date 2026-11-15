#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compose the verified field contracts for the two prepared transcripts."""

import sys
from dataclasses import dataclass

from formal_smt import Lemma, check_lemmas

MAX_U64 = (1 << 64) - 1
DIGEST_LIMIT = 1 << 256
MAX_VARINT_BYTES = 10
OWNER = "(Array Int Int)"


@dataclass(frozen=True)
class Field:
    tag: int
    value: str
    offset: str
    width: str
    present: str = "true"


HOLDER_FIELDS = (
    Field(0x08, "mode", "0", "2"),
    Field(0x12, "evidence", "2", "34"),
    Field(0x1a, "status", "36", "34"),
    Field(0x22, "request", "70", "34"),
)

REQUEST_FIELDS = (
    Field(0x08, "protocol", "0", "2"),
    Field(0x10, "response", "2", "2"),
    Field(0x1a, "nonce", "4", "34"),
    Field(0x22, "audience", "38", "34"),
    Field(0x2a, "transaction", "72", "34"),
    Field(0x32, "claims", "106", "34"),
    Field(0x3a, "policy", "140", "34"),
    Field(0x42, "transport", "174", "34"),
    Field(0x48, "issued", "208", "(+ 1 issue_width)", "(> issue_width 0)"),
    Field(0x50, "expires", "(+ 208 issue_span)", "(+ 1 expiry_width)"),
)


def cases(arms: list[tuple[str, str]], default: str) -> str:
    for condition, value in reversed(arms):
        default = f"(ite {condition} {value} {default})"
    return default


def varint_bounds(value: str, width: str, *, omit_zero: bool) -> str:
    alternatives = [f"(and (= {width} 0) (= {value} 0))"] if omit_zero else []
    for count in range(1, MAX_VARINT_BYTES + 1):
        minimum = 1 if count == 1 else 1 << (7 * (count - 1))
        maximum = min((1 << (7 * count)) - 1, MAX_U64)
        alternatives.append(f"(and (= {width} {count}) (<= {minimum} {value} {maximum}))")
    return f"(or {' '.join(alternatives)})"


def varint_span(value: str) -> str:
    return cases(
        [
            (f"(< {value} {1 << (7 * count)})", str(1 + count))
            for count in range(1, MAX_VARINT_BYTES)
        ],
        str(1 + MAX_VARINT_BYTES),
    )


def render(
    fields: tuple[Field, ...], offsets: list[str], widths: list[str], values: list[str]
) -> tuple[str, str]:
    arms = [
        (
            f"(and (<= {offset} position) (< position (+ {offset} {width})))",
            f"(encode_byte {field.tag} {value} (- position {offset}))",
        )
        for field, offset, width, value in zip(fields, offsets, widths, values, strict=True)
    ]
    occupied = " ".join(f"(ite {condition} 1 0)" for condition, _ in arms)
    return cases(arms, "0"), f"(= (+ {occupied}) 1)"


def transcript_lemma(
    *,
    request: bool,
    destinations: tuple[int, ...] | None = None,
    consume_trailing_byte: bool = False,
) -> Lemma:
    fields = REQUEST_FIELDS if request else HOLDER_FIELDS
    size = len(fields)
    if destinations is None:
        destinations = tuple(range(1, size + 1))

    variables = ["frame_start", "trailing", "position", "observed_field"]
    variables.extend(field.value for field in fields)
    premises = [
        "(<= 0 frame_start)", "(<= 0 trailing)", f"(<= 1 observed_field {size})",
    ]
    definitions = [
        # The field writer proofs supply this deterministic relationship.
        # The composition checks role, value, and relative byte coordinate
        # for every possible encoding function satisfying that contract.
        "(declare-fun encode_byte (Int Int Int) Int)",
        "(declare-fun enclosing_tag (Int) Int)",
        "(declare-fun enclosing_payload (Int) Int)",
    ]
    if request:
        variables.extend(("issue_width", "expiry_width"))
        premises.extend((
            "(<= 1 response 7)",
            "(= protocol (ite (= response 1) 1 2))",
            "(< issued expires)",
            varint_bounds("issued", "issue_width", omit_zero=True),
            varint_bounds("expires", "expiry_width", omit_zero=False),
        ))
        length = "(+ 209 issue_span expiry_width)"
        header = 3
        definitions.append(
            "(define-fun issue_span () Int (ite (= issue_width 0) 0 (+ 1 issue_width)))"
        )
        width_cases = (
            "(and (= issue_width 0) (= expiry_width 1) (= payload_length 210))",
            "(and (= issue_width 10) (= expiry_width 10) (= payload_length 230))",
        )
    else:
        premises.append("(<= 1 mode 2)")
        length = "104"
        header = 2
        width_cases = ("(= mode 1)", "(= mode 2)")
    premises.extend(
        f"(and (<= 0 {field.value}) (< {field.value} {DIGEST_LIMIT}))"
        for field in fields if field.width == "34"
    )
    definitions.extend((
        f"(define-fun payload_length () Int {length})",
        f"(define-fun payload_start () Int (+ frame_start {header}))",
        "(define-fun payload_end () Int (+ payload_start payload_length))",
        "(define-fun enclosing_end () Int (+ payload_end trailing))",
        # Buffa uses remaining bytes after the nested payload as its limit.
        "(define-fun nested_limit () Int (- (- enclosing_end payload_start) payload_length))",
    ))
    premises.append("(and (<= 0 position) (< position payload_length))")

    def starts_at(field: Field) -> str:
        return f"(and {field.present} (= address (+ payload_start {field.offset})))"

    def dispatch(values: list[str], default: str) -> str:
        return cases(
            [
                (f"(= tag {field.tag})", value)
                for field, value in zip(fields, values, strict=True)
            ],
            default,
        )

    tags = [(starts_at(field), str(field.tag)) for field in fields]
    inputs = [(starts_at(field), field.value) for field in fields]
    definitions.extend((
        "(define-fun tag_at ((address Int)) Int "
        + cases(tags, "(enclosing_tag address)") + ")",
        "(define-fun value_at ((address Int)) Int "
        + cases(inputs, "(enclosing_payload address)") + ")",
        "(define-fun handler_slot ((tag Int)) Int "
        + dispatch([str(slot) for slot in destinations], "0") + ")",
        "(define-fun handler_width ((tag Int)) Int "
        + dispatch([field.width for field in fields], "0") + ")",
    ))
    typed = []
    for step in range(size + 1):
        typed.extend((
            (f"owner{step}", OWNER),
            (f"populated{step}", "(Array Int Bool)"),
            (f"ok{step}", "Bool"),
            (f"cursor{step}", "Int"),
        ))
    premises.extend((
        f"(= owner0 ((as const {OWNER}) 0))",
        "(= populated0 ((as const (Array Int Bool)) false))",
        "(= cursor0 payload_start)", "ok0",
    ))
    limit = "(- nested_limit 1)" if consume_trailing_byte else "nested_limit"
    for step in range(size):
        cursor = f"cursor{step}"
        active = f"active{step}"
        tag = f"tag{step}"
        slot = f"slot{step}"
        width = f"width{step}"
        definitions.extend((
            f"(define-fun {active} () Bool (and ok{step} (> (- enclosing_end {cursor}) {limit})))",
            f"(define-fun {tag} () Int (tag_at {cursor}))",
            f"(define-fun {slot} () Int (handler_slot {tag}))",
            f"(define-fun {width} () Int (handler_width {tag}))",
            f"(define-fun read{step} () Bool "
            f"(and {active} (> {slot} 0) (<= (+ {cursor} {width}) enclosing_end)))",
        ))
        premises.extend((
            f"(= ok{step + 1} (and ok{step} (or (not {active}) read{step})))",
            f"(= cursor{step + 1} (ite read{step} (+ {cursor} {width}) {cursor}))",
            f"(= owner{step + 1} (ite read{step} "
            f"(store owner{step} {slot} (value_at {cursor})) owner{step}))",
            f"(= populated{step + 1} (ite read{step} "
            f"(store populated{step} {slot} true) populated{step}))",
        ))

    # The wire specification uses the fixed field offsets above. The
    # encoder advances an independent cursor from the decoded values.
    # Omitted issuance is emitted only if the parser changed its default.
    owner = f"owner{size}"
    values = [f"(select {owner} {slot})" for slot in range(1, size + 1)]
    observed_value = cases([
        (f"(= observed_field {slot})", field.value) for slot, field in enumerate(fields, 1)
    ], "-1")
    observed_presence = cases([
        (f"(= observed_field {slot})", field.present) for slot, field in enumerate(fields, 1)
    ], "false")
    input_widths = [f"(ite {field.present} {field.width} 0)" for field in fields]
    output_widths = input_widths.copy()
    if request:
        output_widths[-2] = f"(ite (= {values[-2]} 0) 0 {varint_span(values[-2])})"
        output_widths[-1] = f"(ite (= {values[-1]} 0) 0 {varint_span(values[-1])})"
    definitions.append("(define-fun output0 () Int 0)")
    for index, width in enumerate(output_widths):
        definitions.append(f"(define-fun output{index + 1} () Int (+ output{index} {width}))")
    original_byte, original_span = render(
        fields, [field.offset for field in fields], input_widths, [field.value for field in fields]
    )
    rebuilt_byte, rebuilt_span = render(
        fields, [f"output{index}" for index in range(size)], output_widths, values
    )
    transcript = "request" if request else "holder authentication"
    return Lemma(
        f"prepared {transcript} nested owner, suffix, and canonical stream",
        tuple(variables), tuple(premises),
        f"(or (not ok{size}) (distinct cursor{size} payload_end)"
        f" (> (- enclosing_end cursor{size}) {limit})"
        f" (distinct (select {owner} observed_field) {observed_value})"
        f" (distinct (select populated{size} observed_field) {observed_presence})"
        f" (distinct output{size} payload_length) (distinct {rebuilt_byte} {original_byte})"
        f" (not {original_span}) (not {rebuilt_span}))",
        (*width_cases, "(and (> frame_start 0) (> trailing 0))"),
        tuple(typed), tuple(definitions),
    )


def proof_envelopes_lemma(
    *,
    credential_order: tuple[int, ...] = (1, 2, 3, 4),
    include_status_length: bool = False,
) -> Lemma:
    stages = range(1, 6)
    lengths = [f"length{stage}" for stage in stages]
    premises = [
        "(<= 0 first_stage)",
        *(f"(<= 1 {length} {MAX_U64})" for length in lengths),
        "(and (<= 0 status_position) (< status_position length5))",
        "(and (<= 0 position) (< position (- outer5 first_stage)))",
    ]
    definitions = [
        "(declare-fun original_byte (Int) Int)",
        "(define-fun outer1 () Int first_stage)",
        "(define-fun output1 () Int 0)",
    ]
    for stage, length in zip(stages, lengths, strict=True):
        # The tag contributes one byte. The rest is the minimal length
        # varint followed by the retained, otherwise opaque envelope.
        definitions.extend((
            f"(define-fun header{stage} () Int {varint_span(length)})",
            f"(define-fun outer{stage + 1} () Int (+ outer{stage} header{stage} {length}))",
        ))

    output = []
    for slot, source in enumerate(credential_order, 1):
        definitions.append(
            f"(define-fun output{slot + 1} () Int (+ output{slot} header{source} length{source}))"
        )
        output.append((
            f"(and (<= output{slot} position) (< position output{slot + 1}))",
            f"(ite (= position output{slot}) {slot * 8 + 2}"
            f" (original_byte (+ outer{source} (- position output{slot}))))",
        ))

    # The specification takes the original range of four complete fields.
    # It changes each outer tag to its credential-proof-set counterpart.
    changed_tags = [
        (f"(= (+ first_stage position) outer{stage})", str(stage * 8 + 2))
        for stage in range(1, 5)
    ]
    expected = cases(changed_tags, "(original_byte (+ first_stage position))")
    actual = cases(output, "0")
    status_source = "(+ outer5 1)" if include_status_length else "(+ outer5 header5)"
    return Lemma(
        "prepared proof envelopes preserve their exact signed bytes",
        ("first_stage", "position", "status_position", *lengths),
        tuple(premises),
        f"(or (distinct output5 (- outer5 first_stage))"
        f" (distinct {actual} {expected})"
        f" (distinct (+ {status_source} status_position) (+ outer5 header5 status_position))"
        f" (>= (+ {status_source} status_position) outer6))",
        (
            "(and (= length1 127) (= length2 128) (= length3 16383) (= length4 16384))",
            "(and (> first_stage 0) (= position (- outer5 first_stage 1)))",
            "(= status_position (- length5 1))",
        ),
        definitions=tuple(definitions),
    )


def main() -> int:
    return check_lemmas(
        [transcript_lemma(request=False), transcript_lemma(request=True), proof_envelopes_lemma()],
        label="Prepared transcript",
        description="prepared transcript composition lemmas",
    )


if __name__ == "__main__":
    sys.exit(main())
