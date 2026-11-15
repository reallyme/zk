#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check the arithmetic and memory lemmas used to interpret compiled ACIR."""

import subprocess
import sys
from dataclasses import dataclass

BN254_SCALAR_MODULUS = (
    21888242871839275222246405745257275088548364400416034343698204186575808495617
)
QUOTIENT_BITS = 64
NUMERATOR_BITS = 128
RADIX_SHIFTS = range(1, 65)
BYTE_RADIX = 256
FIELD_BYTES = 32
STATUS_BITS_PER_BYTE = 8
STATUS_CHUNK_BYTES = 32
STATUS_CHUNK_BITS = STATUS_BITS_PER_BYTE * STATUS_CHUNK_BYTES
MAX_STATUS_LENGTH = 1_000_000
MAX_STATUS_PATH_DEPTH = 12
SOLVER_TIMEOUT_SECONDS = 30
RELATIVE_EDIT_HAS_NO_ABSOLUTE_SHADOW = (
    "(=> relative_write (= (select absolute_present position) 0))"
)
ABSOLUTE_EDIT_HAS_NO_RELATIVE_SHADOW = (
    "(=> (not relative_write)"
    " (or (< address minimum) (= (select relative_present (- address cursor)) 0)))"
)
ELIDED_EDIT_EQUALS_ORIGINAL = (
    "(=> (and enabled (not retain_edit)) (= (select original position) updated))"
)


@dataclass(frozen=True)
class Lemma:
    name: str
    variables: tuple[str, ...]
    premises: tuple[str, ...]
    counterexample: str
    reachable: tuple[str, ...] = ()
    typed_variables: tuple[tuple[str, str], ...] = ()
    definitions: tuple[str, ...] = ()

    def queries(self) -> list[str]:
        queries = ["(push)"]
        queries.extend(f"(declare-const {variable} Int)" for variable in self.variables)
        queries.extend(f"(declare-const {name} {sort})" for name, sort in self.typed_variables)
        queries.extend(self.definitions)
        queries.extend(f"(assert {premise})" for premise in self.premises)
        queries.append("(check-sat)")
        for condition in self.reachable:
            queries.extend(["(push)", f"(assert {condition})", "(check-sat)", "(pop)"])
        queries.extend([f"(assert {self.counterexample})", "(check-sat)", "(pop)"])
        return queries

    def expected(self) -> list[str]:
        return ["sat"] * (1 + len(self.reachable)) + ["unsat"]


def bounded(name: str, upper_exclusive: int) -> str:
    return f"(and (<= 0 {name}) (< {name} {upper_exclusive}))"


def congruent(left: str, right: str) -> str:
    return f"(= (mod (- {left} {right}) {BN254_SCALAR_MODULUS}) 0)"


def division_lemmas() -> list[Lemma]:
    checks = []
    # The arithmetic checker also accepts a 2^64 radix with a u32 quotient.
    # A u64 quotient still keeps the entire reconstruction below 2^128.
    for shift in RADIX_SHIFTS:
        radix = 1 << shift
        reconstruction = f"(+ (* {radix} quotient) remainder)"
        checks.append(
            Lemma(
                f"radix division, shift {shift}",
                ("numerator", "quotient", "remainder"),
                (
                    bounded("numerator", 1 << NUMERATOR_BITS),
                    bounded("quotient", 1 << QUOTIENT_BITS),
                    bounded("remainder", radix),
                    congruent("numerator", reconstruction),
                ),
                f"(or (distinct numerator {reconstruction})"
                f" (distinct quotient (div numerator {radix}))"
                f" (distinct remainder (mod numerator {radix})))",
            )
        )
    return checks


def byte_lemmas() -> list[Lemma]:
    # Appending a byte gives the induction step for packing an integer at
    # every width. Width 32 still needs the separate field modulus check.
    checks = []
    for width in range(1, FIELD_BYTES + 1):
        prefix_bound = BYTE_RADIX ** (width - 1)
        packed_bound = prefix_bound * BYTE_RADIX
        counterexample = (
            f"(not {bounded('packed', packed_bound)})"
            f" (distinct prefix (div packed {BYTE_RADIX}))"
            f" (distinct byte (mod packed {BYTE_RADIX}))"
        )
        if width < FIELD_BYTES:
            counterexample += f" (>= packed {BN254_SCALAR_MODULUS})"
        checks.append(
            Lemma(
                f"packed bytes, width {width}",
                ("prefix", "byte", "packed"),
                (
                    bounded("prefix", prefix_bound),
                    bounded("byte", BYTE_RADIX),
                    f"(= packed (+ (* {BYTE_RADIX} prefix) byte))",
                ),
                f"(or {counterexample})",
                ("(= packed 0)", f"(= packed {packed_bound - 1})"),
            )
        )
    checks.append(
        Lemma(
            "canonical byte threshold",
            ("byte", "limit", "flag", "remainder"),
            (
                bounded("byte", BYTE_RADIX),
                bounded("limit", BYTE_RADIX),
                bounded("flag", 2),
                bounded("remainder", BYTE_RADIX),
                congruent(
                    f"(+ byte {BYTE_RADIX} (- limit))",
                    f"(+ (* {BYTE_RADIX} flag) remainder)",
                ),
            ),
            "(distinct (= flag 1) (>= byte limit))",
            ("(and (= limit 255) (= byte 254))", "(and (= limit 255) (= byte 255))"),
        )
    )
    return checks


def canonical_encoding_lemmas() -> list[Lemma]:
    checks = []
    # The common prefix cancels. Its first differing byte outweighs any
    # suffix of that width, even with the smallest possible byte difference.
    for suffix_width in range(FIELD_BYTES):
        weight = BYTE_RADIX**suffix_width
        checks.append(
            Lemma(
                f"lexicographic comparison, suffix width {suffix_width}",
                ("lower_byte", "upper_byte", "lower_suffix", "upper_suffix"),
                (
                    bounded("lower_byte", BYTE_RADIX),
                    bounded("upper_byte", BYTE_RADIX),
                    bounded("lower_suffix", weight),
                    bounded("upper_suffix", weight),
                    "(< lower_byte upper_byte)",
                ),
                f"(>= (+ (* {weight} lower_byte) lower_suffix)"
                f" (+ (* {weight} upper_byte) upper_suffix))",
            )
        )
    checks.append(
        Lemma(
            "canonical BN254 representative",
            ("packed", "field"),
            (
                bounded("packed", BN254_SCALAR_MODULUS),
                bounded("field", BN254_SCALAR_MODULUS),
                congruent("packed", "field"),
            ),
            "(distinct packed field)",
            ("(= field 0)", f"(= field {BN254_SCALAR_MODULUS - 1})"),
        )
    )
    return checks


def memory_address_lemma() -> Lemma:
    # MemoryImage partitions edits only when the absolute address is below
    # the minimum cursor. Soundness also requires each relative address
    # to fit before conversion into a field index.
    return Lemma(
        "absolute and relative memory addresses",
        ("capacity", "minimum", "maximum", "cursor", "offset", "absolute", "relative"),
        (
            "(< 0 capacity)",
            f"(<= capacity {1 << 64})",
            "(and (<= 0 minimum) (<= minimum cursor) (<= cursor maximum))",
            "(and (<= 0 offset) (< (+ maximum offset) capacity))",
            "(and (<= 0 absolute) (< absolute minimum))",
            bounded("relative", BN254_SCALAR_MODULUS),
            congruent("relative", "(+ cursor offset)"),
        ),
        "(or (distinct relative (+ cursor offset))"
        " (>= relative capacity) (>= absolute relative))",
        ("(= relative (- capacity 1))",),
    )


def guarded_memory_lemma() -> Lemma:
    # Relate one actual array to the checker's sparse absolute and relative
    # edit maps. An arbitrary observer proves the write step at every cell
    # before this invariant is used for the next read or write.
    arrays = (
        "original",
        "concrete",
        "absolute_edits",
        "relative_edits",
        "absolute_present",
        "relative_present",
    )
    current_maps = "absolute_edits relative_edits absolute_present relative_present"
    abstract_select = f"(abstract_read observer {current_maps})"
    relative_update = (
        "(abstract_read observer absolute_edits (store relative_edits offset updated)"
        " absolute_present (store relative_present offset (ite retain_edit 1 0)))"
    )
    absolute_update = (
        "(abstract_read observer (store absolute_edits address updated) relative_edits"
        " (store absolute_present address (ite retain_edit 1 0)) relative_present)"
    )
    return Lemma(
        "guarded memory write and sparse edit refinement",
        ("cursor", "minimum", "capacity", "address", "offset", "observer", "updated"),
        (
            "(and (<= 0 minimum) (<= minimum cursor) (< cursor capacity))",
            "(and (<= 0 address) (< address capacity))",
            "(and (<= 0 offset) (< (+ cursor offset) capacity))",
            "(and (<= 0 observer) (< observer capacity))",
            f"(= (select concrete observer) {abstract_select})",
            RELATIVE_EDIT_HAS_NO_ABSOLUTE_SHADOW,
            ABSOLUTE_EDIT_HAS_NO_RELATIVE_SHADOW,
            ELIDED_EDIT_EQUALS_ORIGINAL,
        ),
        "(distinct (select concrete_next observer) abstract_next)",
        (
            "(and (not enabled) (= observer position))",
            "(and enabled relative_write (not retain_edit) (= observer position))",
            "(and enabled (not relative_write) retain_edit (= observer position))",
            "(and enabled relative_write retain_edit (distinct observer position))",
        ),
        typed_variables=tuple((name, "(Array Int Int)") for name in arrays)
        + (("relative_write", "Bool"), ("enabled", "Bool"), ("retain_edit", "Bool")),
        definitions=(
            "(define-fun position () Int (ite relative_write (+ cursor offset) address))",
            "(define-fun abstract_read ((index Int) (absolute (Array Int Int))"
            " (relative (Array Int Int)) (has_absolute (Array Int Int))"
            " (has_relative (Array Int Int))) Int"
            " (ite (distinct (select has_absolute index) 0) (select absolute index)"
            " (ite (and (>= index cursor)"
            " (distinct (select has_relative (- index cursor)) 0))"
            " (select relative (- index cursor)) (select original index))))",
            # The compiler still writes when disabled. The guarded value is
            # then the old byte, which must leave the array unchanged.
            "(define-fun concrete_next () (Array Int Int)"
            " (store concrete position (ite enabled updated (select concrete position))))",
            "(define-fun abstract_next () Int"
            f" (ite enabled (ite relative_write {relative_update} {absolute_update})"
            f" {abstract_select}))",
        ),
    )


def unsigned_comparison_lemmas() -> list[Lemma]:
    checks = []
    for bits in (32, 64):
        radix = 1 << bits
        for gap, operator in ((0, "<="), (1, "<")):
            for form, expression in (
                ("difference", f"(- upper lower {gap})"),
                ("complement", f"(+ (- lower upper) {radix - 1 + gap})"),
            ):
                checks.append(
                    Lemma(
                        f"unsigned {bits}-bit {operator} comparison, {form}",
                        ("lower", "upper", "remainder"),
                        (
                            bounded("lower", radix),
                            bounded("upper", radix),
                            bounded("remainder", radix),
                            congruent("remainder", expression),
                        ),
                        f"(not ({operator} lower upper))",
                        (f"(and (= lower 0) (= upper {gap}))",),
                    )
                )
    return checks


def status_lookup_lemmas() -> list[Lemma]:
    # The compiled memory operation bounds the address to the 32-byte chunk.
    # The arithmetic check separately establishes the byte and bit offsets.
    checks = [
        Lemma(
            "status chunk address",
            ("offset", "address", "shift"),
            (
                bounded("offset", 256),
                bounded("address", 32),
                bounded("shift", 8),
                congruent("offset", "(+ (* 8 address) shift)"),
            ),
            "(or (distinct address (div offset 8)) (distinct shift (mod offset 8)))",
            ("(and (= offset 0) (= address 0))", "(and (= offset 255) (= address 31))"),
        )
    ]
    for shift in range(8):
        divisor = 1 << shift
        checks.append(
            Lemma(
                f"status bit, shift {shift}",
                ("byte", "quotient", "remainder", "gap", "upper"),
                (
                    bounded("byte", BYTE_RADIX),
                    bounded("quotient", BYTE_RADIX),
                    bounded("remainder", BYTE_RADIX),
                    bounded("gap", BYTE_RADIX),
                    bounded("upper", BYTE_RADIX // 2),
                    congruent("byte", f"(+ (* {divisor} quotient) remainder)"),
                    congruent("gap", f"(- {divisor - 1} remainder)"),
                    congruent("quotient", "(* 2 upper)"),
                ),
                f"(distinct (mod (div byte {divisor}) 2) 0)",
                ("(= byte 0)", f"(= byte {255 - divisor})"),
            )
        )
    return checks


def status_path_extent_lemmas() -> list[Lemma]:
    chunk_count = f"(div (+ length {STATUS_CHUNK_BITS - 1}) {STATUS_CHUNK_BITS})"
    length_bound = f"(<= 1 length {MAX_STATUS_LENGTH})"
    definitions = [
        f"(define-fun chunks () Int {chunk_count})",
        "(define-fun width0 () Int 1)",
        "(define-fun depth0 () Int 0)",
    ]
    # The issuer status circuit doubles the width while it is too small.
    # The compiled checker checks its depth for every admitted chunk count.
    # Prove minimal width and the bit-length boundaries independently.
    for level in range(MAX_STATUS_PATH_DEPTH):
        grow = f"(< width{level} chunks)"
        definitions.extend(
            (
                f"(define-fun width{level + 1} () Int"
                f" (ite {grow} (* 2 width{level}) width{level}))",
                f"(define-fun depth{level + 1} () Int"
                f" (ite {grow} (+ depth{level} 1) depth{level}))",
            )
        )
    width = f"width{MAX_STATUS_PATH_DEPTH}"
    depth = f"depth{MAX_STATUS_PATH_DEPTH}"
    powers = " ".join(
        f"(and (= {width} {1 << level}) (= {depth} {level}))"
        for level in range(MAX_STATUS_PATH_DEPTH + 1)
    )
    return [
        Lemma(
            "status path width is the least covering power of two",
            ("length",),
            (length_bound,),
            f"(or (< {width} chunks) (and (> {width} 1) (>= (div {width} 2) chunks))"
            f" (not (or {powers})))",
            (
                f"(and (= length 1) (= {depth} 0))",
                f"(and (= length {STATUS_CHUNK_BITS}) (= {depth} 0))",
                f"(and (= length {STATUS_CHUNK_BITS + 1}) (= {depth} 1))",
                f"(and (= length {MAX_STATUS_LENGTH}) (= {depth} {MAX_STATUS_PATH_DEPTH}))",
            ),
            definitions=tuple(definitions),
        ),
        Lemma(
            "a signed status index selects a real chunk and the original list bit",
            ("length", "index"),
            (length_bound, "(<= 0 index)", "(< index length)"),
            "(or (< chunk 0) (>= chunk chunks)"
            f" (distinct (+ (* {STATUS_CHUNK_BYTES} chunk) byte) (div index {STATUS_BITS_PER_BYTE}))"
            f" (distinct shift (mod index {STATUS_BITS_PER_BYTE})))",
            (
                "(and (= length 1) (= index 0) (= byte 0) (= shift 0))",
                f"(and (= length {STATUS_CHUNK_BITS}) (= index {STATUS_CHUNK_BITS - 1})"
                f" (= byte {STATUS_CHUNK_BYTES - 1}) (= shift {STATUS_BITS_PER_BYTE - 1}))",
                f"(and (= index {STATUS_CHUNK_BITS}) (= chunk 1) (= byte 0) (= shift 0))",
                f"(and (= length {MAX_STATUS_LENGTH}) (= index {MAX_STATUS_LENGTH - 1}))",
            ),
            definitions=(
                f"(define-fun chunks () Int {chunk_count})",
                f"(define-fun chunk () Int (div index {STATUS_CHUNK_BITS}))",
                f"(define-fun offset () Int (mod index {STATUS_CHUNK_BITS}))",
                f"(define-fun byte () Int (div offset {STATUS_BITS_PER_BYTE}))",
                f"(define-fun shift () Int (mod offset {STATUS_BITS_PER_BYTE}))",
            ),
        ),
    ]


def check_lemmas(lemmas: list[Lemma]) -> int:
    queries = ["(set-logic QF_AUFLIA)"]
    for lemma in lemmas:
        queries.extend(lemma.queries())
    try:
        result = subprocess.run(
            ["z3", "-in", "-smt2"],
            input="\n".join(queries) + "\n",
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=SOLVER_TIMEOUT_SECONDS,
            check=False,
        )
    except FileNotFoundError:
        print("ACIR arithmetic checks require a z3 executable on PATH.", file=sys.stderr)
        return 1
    except subprocess.TimeoutExpired:
        print("ACIR arithmetic checks exceeded the solver timeout.", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"Could not run z3: {error}", file=sys.stderr)
        return 1

    answers = result.stdout.splitlines()
    if result.returncode != 0 or result.stderr:
        print("Z3 failed to evaluate the ACIR arithmetic lemmas.", file=sys.stderr)
        sys.stderr.write(result.stdout)
        sys.stderr.write(result.stderr)
        return 1
    offset = 0
    for lemma in lemmas:
        expected = lemma.expected()
        end = offset + len(expected)
        actual = answers[offset:end]
        if actual != expected:
            print(
                f"{lemma.name}: expected {expected}, got {actual}.",
                file=sys.stderr,
            )
            return 1
        offset = end
    if len(answers) != offset:
        print("Unexpected trailing results from Z3.", file=sys.stderr)
        return 1

    print(f"Verified {len(lemmas)} ACIR arithmetic and memory lemmas.")
    return 0


def main() -> int:
    return check_lemmas(
        division_lemmas()
        + byte_lemmas()
        + canonical_encoding_lemmas()
        + unsigned_comparison_lemmas()
        + status_lookup_lemmas()
        + status_path_extent_lemmas()
        + [memory_address_lemma(), guarded_memory_lemma()]
    )


if __name__ == "__main__":
    sys.exit(main())
