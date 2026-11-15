#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compose the generated repeated-field step with the typed slot boundary."""

import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from formal_smt import Lemma, check_lemmas

SEQUENCE = "(Array Int Int)"
GENERATED = (
    Path(__file__).resolve().parents[1]
    / "crates/proto/src/generated/buffa/reallyme.zk.v1.manifest.rs"
)


@dataclass(frozen=True)
class Field:
    number: int
    name: str
    kind: Literal["enum", "uint32", "message", "repeated"]
    child: str = ""


LAYOUTS = (
    (
        "ZkClaimProofBundle",
        (Field(1, "bundle_kind", "enum"), Field(2, "format_version", "uint32"),
         Field(3, "stages", "repeated", "ZkClaimProofBundleStageProofPackage"),
         Field(4, "session_binding", "message", "ZkSessionBinding"),
         Field(5, "credential_hash_algorithm", "enum"), Field(6, "proof_suite", "enum")),
    ),
    (
        "ZkCommonCredentialRootPresentation",
        (Field(1, "persona_mode", "enum"), Field(2, "credential_hash_algorithm", "enum"),
         Field(3, "proof_suite", "enum"), Field(4, "session_binding", "message", "ZkSessionBinding"),
         Field(5, "proofs", "repeated", "ZkCommonCredentialRootRawProofPackage")),
    ),
    (
        "ZkStatusQualifiedClaimProofBundle",
        (Field(1, "claim_proof_bundle", "message", "ZkClaimProofBundle"),
         Field(2, "issuer_credential_status", "message", "ZkCredentialStatusProofPackage")),
    ),
)


def wire_type(name: str) -> str:
    return f"::buffa::encoding::check_wire_type(tag, ::buffa::encoding::WireType::{name},)?;"


def merge_arm(field: Field) -> str:
    match field.kind:
        case "enum":
            action = f"""self.{field.name} = ::buffa::EnumValue::from(
                ::buffa::types::decode_int32(buf)?,
            );"""
        case "uint32":
            action = f"self.{field.name} = ::buffa::types::decode_uint32(buf)?;"
        case "message":
            action = f"""::buffa::Message::merge_length_delimited(
                self.{field.name}.get_or_insert_default(), buf, ctx,
            )?;"""
        case "repeated":
            action = f"""let mut elem = ::core::default::Default::default();
                ctx.register_element_memory(::buffa::__private::element_footprint(&elem),)?;
                ::buffa::Message::merge_length_delimited(&mut elem, buf, ctx)?;
                self.{field.name}.push(elem);"""
    kind = "Varint" if field.kind in ("enum", "uint32") else "LengthDelimited"
    return f"{field.number}u32 => {{ {wire_type(kind)} {action} }}"


def merge_method(fields: tuple[Field, ...]) -> str:
    return f"""
    fn merge_field(
        &mut self,
        tag: ::buffa::encoding::Tag,
        buf: &mut impl ::buffa::bytes::Buf,
        ctx: ::buffa::DecodeContext<'_>,
    ) -> ::core::result::Result<(), ::buffa::DecodeError> {{
        #[allow(unused_imports)]
        use ::buffa::bytes::Buf as _;
        #[allow(unused_imports)]
        use ::buffa::Enumeration as _;
        match tag.field_number() {{
            {''.join(merge_arm(field) for field in fields)}
            _ => {{
                self.__buffa_unknown_fields
                    .push(::buffa::encoding::decode_unknown_field(tag, buf, ctx)?);
            }}
        }}
        ::core::result::Result::Ok(())
    }}"""


def emit_field(field: Field, *, measure: bool) -> str:
    member = f"self.{field.name}"
    if field.kind == "enum":
        action = "size += 1u64 + ::buffa::types::int32_encoded_len(val) as u64;" if measure else (
            f"::buffa::types::put_int32_field({field.number}u32, val, buf);"
        )
        return f"{{ let val = {member}.to_i32(); if val != 0 {{ {action} }} }}"
    if field.kind == "uint32":
        action = (
            f"size += 1u64 + ::buffa::types::uint32_encoded_len({member}) as u64;"
            if measure else f"::buffa::types::put_uint32_field({field.number}u32, {member}, buf);"
        )
        return f"if {member} != 0u32 {{ {action} }}"
    repeated = field.kind == "repeated"
    loop = f"for v in &{member}" if repeated else f"if {member}.is_set()"
    element = "v" if repeated else member
    action = f"""let __slot = __cache.reserve();
        let inner_size = {element}.compute_size(__cache);
        __cache.set(__slot, inner_size);
        size += 1u64 + ::buffa::encoding::varint_len(inner_size as u64) as u64 + inner_size as u64;
    """ if measure else f"""::buffa::types::put_len_delimited_header(
        {field.number}u32, u64::from(__cache.consume_next()), buf,
    );
    {element}.write_to(__cache, buf);"""
    return f"{loop} {{ {action} }}"


def size_method(fields: tuple[Field, ...]) -> str:
    return f"""fn compute_size(&self, __cache: &mut ::buffa::SizeCache) -> u32 {{
        #[allow(unused_imports)]
        use ::buffa::Enumeration as _;
        let mut size = 0u64;
        {''.join(emit_field(field, measure=True) for field in fields)}
        size += self.__buffa_unknown_fields.encoded_len() as u64;
        ::buffa::saturate_size(size)
    }}"""


def write_method(fields: tuple[Field, ...]) -> str:
    return f"""fn write_to(
        &self, __cache: &mut ::buffa::SizeCache, buf: &mut impl ::buffa::EncodeSink,
    ) {{
        #[allow(unused_imports)]
        use ::buffa::Enumeration as _;
        {''.join(emit_field(field, measure=False) for field in fields)}
        self.__buffa_unknown_fields.write_to(buf);
    }}"""


def generated_block(source: str, opening: str) -> str:
    # The generator puts the outer closing brace in column zero. Accept
    # exactly one named block and fail on unrecognized generator structure.
    _, start, rest = source.partition(f"\n{opening}\n")
    if not start or f"\n{opening}\n" in rest:
        return ""
    body, close, _ = rest.partition("\n}\n")
    return body if close else ""


def without_whitespace(source: str) -> str:
    return "".join(source.split())


def check_method(implementation: str, name: str, following: str, expected: str) -> bool:
    _, start, rest = implementation.partition(f"\n    fn {name}(")
    body, end, _ = rest.partition(f"\n    fn {following}(")
    return bool(start and end and
                without_whitespace(start + body) == without_whitespace(expected))


def check_generated_dispatch(source: str) -> bool:
    # These complete generated methods instantiate the append and
    # stream contracts. Field declarations pin the wrapper and child types.
    for name, fields in LAYOUTS:
        owner = without_whitespace(generated_block(source, f"pub struct {name} {{"))
        for field in fields:
            if field.kind == "repeated":
                member = f"pub {field.name}: ::buffa::alloc::vec::Vec<{field.child}>,"
                if without_whitespace(member) not in owner:
                    return False
            if field.kind == "message":
                member = f"""pub {field.name}: ::buffa::MessageField<
                    {field.child}, ::buffa::Inline<{field.child}>,
                >,"""
                if without_whitespace(member) not in owner:
                    return False
        implementation = generated_block(source, f"impl ::buffa::Message for {name} {{")
        if not check_method(implementation, "compute_size", "write_to", size_method(fields)):
            return False
        if not check_method(implementation, "write_to", "merge_field", write_method(fields)):
            return False
        if not check_method(implementation, "merge_field", "clear", merge_method(fields)):
            return False
    return True


def append(*, destination: str = "count", check_budget: bool = True) -> Lemma:
    return Lemma(
        name="successful repeated fields append in encounter order within the available budget",
        variables=(
            "count", "budget", "cost", "cursor", "field_end", "input_end", "child", "index",
        ),
        typed_variables=(
            ("parsed", SEQUENCE), ("wire", SEQUENCE),
            ("right_wire_type", "Bool"), ("child_valid", "Bool"),
        ),
        premises=(
            "(<= 0 count)",
            "(<= 0 budget)",
            "(< 0 cost)",
            "(<= 0 cursor input_end)",
            "(< cursor field_end)",
            "(= child (select wire count))",
            "(=> (and (<= 0 index) (< index count)) "
            "(= (select parsed index) (select wire index)))",
        ),
        definitions=(
            "(define-fun bounded () Bool (<= field_end input_end))",
            "(define-fun charge_allowed () Bool (and right_wire_type (<= cost budget)))",
            f"(define-fun charged () Bool {'charge_allowed' if check_budget else 'right_wire_type'})",
            "(define-fun accepted () Bool (and charged child_valid bounded))",
            "(define-fun next_count () Int (ite accepted (+ count 1) count))",
            "(define-fun next_budget () Int (ite charged (- budget cost) budget))",
            "(define-fun accepted_cursor () Int (ite accepted field_end cursor))",
            f"(define-fun next_owner () {SEQUENCE} "
            f"(ite accepted (store parsed {destination} child) parsed))",
        ),
        counterexample=(
            "(or (xor accepted (and charge_allowed child_valid bounded)) "
            "(not (<= 0 next_budget budget)) "
            "(and (not charged) (not (= next_budget budget))) "
            "(and charged (not (= (- budget next_budget) cost))) "
            "(and accepted "
            "(or (not (= next_count (+ count 1))) (not (<= accepted_cursor input_end)) "
            "(not (< cursor accepted_cursor)) "
            "(not (= (select next_owner count) (select wire count))))) "
            "(and (<= 0 index) (< index next_count) "
            "(not (= (select next_owner index) (select wire index)))) "
            "(and (not accepted) "
            "(or (not (= next_count count)) (not (= next_owner parsed)))))"
        ),
        reachable=(
            "(and accepted (= count 0))",
            "(and accepted (> count 0) (< index count) (<= 0 index))",
            "(and accepted (= next_budget 0) (= accepted_cursor input_end))",
            "(and child_valid (not bounded) charge_allowed (not accepted))",
            "(and charge_allowed bounded (not child_valid) (not accepted))",
            "(and child_valid bounded right_wire_type (< budget cost) (not accepted))",
            "(and (not right_wire_type) (not charged))",
        ),
    )


def require_slots(*, check_count: bool = True) -> Lemma:
    return Lemma(
        name="typed admission requires the exact count and role of each wire occurrence",
        variables=("count", "required", "index"),
        typed_variables=(
            ("parsed", SEQUENCE), ("wire", SEQUENCE), ("slots", SEQUENCE),
            ("parse_passed", "Bool"), ("all_roles_match", "Bool"),
        ),
        premises=(
            "(<= 0 count)",
            "(< 0 required)",
            "(=> (and (<= 0 index) (< index count)) "
            "(= (select parsed index) (select wire index)))",
            "(=> (and all_roles_match (<= 0 index) (< index count)) "
            "(= (select parsed index) (select slots index)))",
        ),
        definitions=(
            f"(define-fun admitted () Bool (and parse_passed all_roles_match "
            f"{'(= count required)' if check_count else 'true'}))",
        ),
        counterexample=(
            "(and admitted "
            "(or (not (= count required)) "
            "(and (<= 0 index) (< index required) "
            "(not (= (select wire index) (select slots index))))))"
        ),
        reachable=(
            "(and admitted (= required 4) (= index 3))",
            "(and admitted (= required 9) (= index 8))",
            "(and parse_passed all_roles_match (> count required) (not admitted))",
            "(and parse_passed (= count required) (not all_roles_match) (not admitted))",
            "(and (= count required) all_roles_match (not parse_passed) (not admitted))",
        ),
    )


if __name__ == "__main__":
    if not check_generated_dispatch(GENERATED.read_text(encoding="utf-8")):
        print("Generated repeated-field dispatch does not match the checked transition.",
              file=sys.stderr)
        sys.exit(1)
    sys.exit(check_lemmas(
        [append(), require_slots()],
        label="Protobuf repeated fields",
        description="repeated-field composition lemmas",
    ))
