#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Verify generated protobuf routing and compose the wire contracts."""

import re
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
GENERATED_ONEOFS = GENERATED.with_name("reallyme.zk.v1.manifest.__oneof.rs")


@dataclass(frozen=True)
class Field:
    number: int
    name: str
    kind: Literal["enum", "uint32", "uint64", "message", "repeated", "bytes", "string"]
    target: str = ""
    erase: bool = False


@dataclass(frozen=True)
class Alternative:
    number: int
    variant: str
    target: str


# Child layouts precede their parents so an unchecked child cannot enter
# through an otherwise valid outer dispatch.
LAYOUTS = (
    ("ZkArtifactManifestDigest", (Field(1, "value", "bytes"),)),
    ("ZkArtifactSetIdentity", (Field(1, "value", "bytes"),)),
    ("ZkPublicInputs", (Field(1, "encoded", "bytes", erase=True),)),
    (
        "ZkCircuitRef",
        (Field(1, "credential_hash_algorithm", "enum", "ZkCredentialHashAlgorithm"),
         Field(2, "family", "enum", "ZkCircuitFamily"),
         Field(3, "stage", "enum", "ZkCircuitStage"),
         Field(4, "circuit_revision", "uint32")),
    ),
    (
        "ZkCommonCredentialRootRawPublicInputs",
        (Field(1, "persona_mode", "enum", "ZkCommonCredentialRootPersonaMode"),
         Field(2, "slot", "enum", "ZkCommonCredentialRootProofSlot"),
         Field(3, "circuit_ref", "message", "ZkCircuitRef"),
         Field(4, "raw_fields", "bytes", erase=True)),
    ),
    (
        "NamedPublicInput",
        (Field(1, "name", "string"), Field(2, "value", "bytes", erase=True)),
    ),
    (
        "ZkSessionBinding",
        (Field(1, "nonce_hash", "bytes", erase=True),
         Field(2, "audience_hash", "bytes", erase=True),
         Field(3, "transaction_data_hash", "bytes", erase=True)),
    ),
    (
        "ZkProofPackage",
        (Field(1, "circuit_id", "enum", "ZkCircuitId"), Field(2, "circuit_id_string", "string"),
         Field(3, "circuit_ref", "message", "ZkCircuitRef"),
         Field(4, "proof_suite", "enum", "ZkProofSuite"), Field(5, "proof", "bytes", erase=True),
         Field(6, "public_inputs", "message", "ZkPublicInputs"),
         Field(7, "named_public_inputs", "repeated", "NamedPublicInput")),
    ),
    (
        "ZkClaimProofBundleStageProofPackage",
        (Field(1, "bundle_kind", "enum", "ZkClaimProofBundleKind"),
         Field(2, "stage", "enum", "ZkClaimProofBundleStage"),
         Field(3, "proof", "message", "ZkProofPackage")),
    ),
    (
        "ZkCommonCredentialRootRawProofPackage",
        (Field(1, "persona_mode", "enum", "ZkCommonCredentialRootPersonaMode"),
         Field(2, "slot", "enum", "ZkCommonCredentialRootProofSlot"),
         Field(3, "circuit_ref", "message", "ZkCircuitRef"), Field(4, "proof", "bytes", erase=True),
         Field(5, "public_inputs", "message", "ZkCommonCredentialRootRawPublicInputs"),
         Field(6, "proof_suite", "enum", "ZkProofSuite")),
    ),
    (
        "ZkCredentialStatusProofPackage",
        (Field(1, "circuit_ref", "message", "ZkCircuitRef"),
         Field(2, "proof_suite", "enum", "ZkProofSuite"),
         Field(3, "artifact_set_identity_sha256", "message", "ZkArtifactSetIdentity"),
         Field(4, "proof", "bytes", erase=True),
         Field(5, "public_inputs", "message", "ZkCommonCredentialRootRawPublicInputs")),
    ),
    (
        "ZkClaimProofBundle",
        (Field(1, "bundle_kind", "enum", "ZkClaimProofBundleKind"),
         Field(2, "format_version", "uint32"),
         Field(3, "stages", "repeated", "ZkClaimProofBundleStageProofPackage"),
         Field(4, "session_binding", "message", "ZkSessionBinding"),
         Field(5, "credential_hash_algorithm", "enum", "ZkCredentialHashAlgorithm"),
         Field(6, "proof_suite", "enum", "ZkProofSuite")),
    ),
    (
        "ZkCommonCredentialRootPresentation",
        (Field(1, "persona_mode", "enum", "ZkCommonCredentialRootPersonaMode"),
         Field(2, "credential_hash_algorithm", "enum", "ZkCredentialHashAlgorithm"),
         Field(3, "proof_suite", "enum", "ZkProofSuite"),
         Field(4, "session_binding", "message", "ZkSessionBinding"),
         Field(5, "proofs", "repeated", "ZkCommonCredentialRootRawProofPackage")),
    ),
    (
        "ZkStatusQualifiedClaimProofBundle",
        (Field(1, "claim_proof_bundle", "message", "ZkClaimProofBundle"),
         Field(2, "issuer_credential_status", "message", "ZkCredentialStatusProofPackage")),
    ),
    ("ZkP256PublicKey", (Field(1, "x", "bytes"), Field(2, "y", "bytes"))),
    (
        "ZkRootAssuranceAttestation",
        (Field(1, "format_version", "uint32"),
         Field(2, "root_commitment", "bytes", erase=True),
         Field(3, "assurance_policy_id", "bytes", erase=True),
         Field(4, "issued_unix", "uint64"), Field(5, "expires_unix", "uint64"),
         Field(6, "epoch", "uint32"), Field(7, "signer", "message", "ZkP256PublicKey"),
         Field(8, "signature", "bytes", erase=True)),
    ),
    ("ZkInputBytes32", (Field(1, "value", "bytes", erase=True),)),
    (
        "ZkCommonCredentialRootPrivateClaimOpening",
        (Field(1, "claim_name_hash", "bytes", erase=True),
         Field(2, "claim_value", "bytes", erase=True),
         Field(3, "claim_salt", "bytes", erase=True),
         Field(4, "leaf_index", "uint32"),
         Field(5, "siblings", "repeated", "ZkInputBytes32")),
    ),
    (
        "ZkCommonCredentialRootPreparedClaims",
        (Field(1, "format_version", "uint32"),
         Field(2, "claim_root", "bytes", erase=True),
         Field(3, "issuance_binding", "bytes", erase=True),
         Field(4, "openings", "repeated", "ZkCommonCredentialRootPrivateClaimOpening"),
         Field(5, "credential_hash_algorithm", "enum", "ZkCredentialHashAlgorithm")),
    ),
    (
        "ZkCommonCredentialRootPrivateLineageMaterial",
        (Field(1, "root", "bytes", erase=True),
         Field(2, "relationship_did", "string", erase=True),
         Field(3, "nonce", "bytes", erase=True)),
    ),
    (
        "ZkWalletStoredCredential",
        (Field(1, "format_version", "uint32"),
         Field(2, "credential_pb", "bytes", erase=True),
         Field(3, "prepared_claims_pb", "bytes", erase=True),
         Field(4, "private_lineage", "message", "ZkCommonCredentialRootPrivateLineageMaterial")),
    ),
)

IDENTITIES = {
    "ZkProofPackage": (
        "zk_proof_package",
        (Alternative(8, "ArtifactManifestSha256", "ZkArtifactManifestDigest"),
         Alternative(9, "ArtifactSetIdentitySha256", "ZkArtifactSetIdentity")),
    ),
    "ZkCommonCredentialRootRawProofPackage": (
        "zk_common_credential_root_raw_proof_package",
        (Alternative(7, "ArtifactSetIdentitySha256", "ZkArtifactSetIdentity"),
         Alternative(8, "ArtifactManifestSha256", "ZkArtifactManifestDigest")),
    ),
}


def wire_type(name: str) -> str:
    return f"::buffa::encoding::check_wire_type(tag, ::buffa::encoding::WireType::{name},)?;"


def merge_arm(field: Field) -> str:
    match field.kind:
        case "enum":
            action = f"""self.{field.name} = ::buffa::EnumValue::from(
                ::buffa::types::decode_int32(buf)?,
            );"""
        case "uint32" | "uint64":
            action = f"self.{field.name} = ::buffa::types::decode_{field.kind}(buf)?;"
        case "string" | "bytes":
            member = f"self.{field.name}"
            action = ""
            if field.erase:
                action = f"::zeroize::Zeroize::zeroize(&mut {member}); "
                action += f"{member}.clear(); "
            action += f"::buffa::types::merge_{field.kind}(&mut {member}, buf)?;"
        case "message":
            action = f"""::buffa::Message::merge_length_delimited(
                self.{field.name}.get_or_insert_default(), buf, ctx,
            )?;"""
        case "repeated":
            action = f"""let mut elem = ::core::default::Default::default();
                ctx.register_element_memory(::buffa::__private::element_footprint(&elem),)?;
                ::buffa::Message::merge_length_delimited(&mut elem, buf, ctx)?;
                self.{field.name}.push(elem);"""
    kind = "Varint" if field.kind in ("enum", "uint32", "uint64") else "LengthDelimited"
    return f"{field.number}u32 => {{ {wire_type(kind)} {action} }}"


def variant_path(module: str, variant: str) -> str:
    return f"__buffa::oneof::{module}::ArtifactIdentity::{variant}"


def merge_alternative(module: str, alternative: Alternative) -> str:
    variant = variant_path(module, alternative.variant)
    return f"""{alternative.number}u32 => {{
        {wire_type('LengthDelimited')}
        if let ::core::option::Option::Some(
            {variant}(ref mut existing,),
        ) = self.artifact_identity {{
            ::buffa::Message::merge_length_delimited(&mut **existing, buf, ctx)?;
        }} else {{
            let mut val = ::core::default::Default::default();
            ::buffa::Message::merge_length_delimited(&mut val, buf, ctx)?;
            self.artifact_identity = ::core::option::Option::Some(
                {variant}(::buffa::alloc::boxed::Box::new(val),),
            );
        }}
    }}"""


def merge_method(fields: tuple[Field, ...], group: str) -> str:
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
            {group}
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
    if field.kind in ("uint32", "uint64"):
        integer_type = "u32" if field.kind == "uint32" else "u64"
        action = (
            f"size += 1u64 + ::buffa::types::{field.kind}_encoded_len({member}) as u64;"
            if measure else f"::buffa::types::put_{field.kind}_field({field.number}u32, {member}, buf);"
        )
        return f"if {member} != 0{integer_type} {{ {action} }}"
    if field.kind in ("bytes", "string"):
        writer = "put_shared_bytes_field" if field.kind == "bytes" else "put_string_field"
        action = (
            f"size += 1u64 + ::buffa::types::{field.kind}_encoded_len(&{member}) as u64;"
            if measure else f"::buffa::types::{writer}({field.number}u32, &{member}, buf);"
        )
        return f"if !{member}.is_empty() {{ {action} }}"
    repeated = field.kind == "repeated"
    loop = f"for v in &{member}" if repeated else (
        f"if let ::core::option::Option::Some(__v) = {member}.as_option()"
    )
    element = "v" if repeated else "__v"
    action = f"""let __slot = __cache.reserve();
        let inner_size = {element}.compute_size(__cache);
        __cache.set(__slot, inner_size);
        size += 1u64 + ::buffa::encoding::varint_len(inner_size as u64) as u64 + inner_size as u64;
    """ if measure else f"""::buffa::types::put_len_delimited_header(
        {field.number}u32, u64::from(__cache.consume_next()), buf,
    );
    {element}.write_to(__cache, buf);"""
    return f"{loop} {{ {action} }}"


def emit_alternatives(
    module: str, alternatives: tuple[Alternative, ...], *, measure: bool
) -> str:
    arms = []
    for alternative in alternatives:
        variant = variant_path(module, alternative.variant)
        action = """let __slot = __cache.reserve();
            let inner = x.compute_size(__cache);
            __cache.set(__slot, inner);
            size += 1u64 + ::buffa::encoding::varint_len(inner as u64) as u64 + inner as u64;
        """ if measure else f"""::buffa::types::put_len_delimited_header(
            {alternative.number}u32, u64::from(__cache.consume_next()), buf,
        );
        x.write_to(__cache, buf);"""
        arms.append(f"{variant}(x,) => {{ {action} }}")
    return f"""if let ::core::option::Option::Some(ref v) = self.artifact_identity {{
        match v {{ {''.join(arms)} }}
    }}"""


def size_method(fields: tuple[Field, ...], group: str, cache: str) -> str:
    return f"""fn compute_size(&self, {cache}: &mut ::buffa::SizeCache) -> u32 {{
        #[allow(unused_imports)]
        use ::buffa::Enumeration as _;
        let mut size = 0u64;
        {''.join(emit_field(field, measure=True) for field in fields)}
        {group}
        size += self.__buffa_unknown_fields.encoded_len() as u64;
        ::buffa::saturate_size(size)
    }}"""


def write_method(fields: tuple[Field, ...], group: str, cache: str) -> str:
    return f"""fn write_to(
        &self, {cache}: &mut ::buffa::SizeCache, buf: &mut impl ::buffa::EncodeSink,
    ) {{
        #[allow(unused_imports)]
        use ::buffa::Enumeration as _;
        {''.join(emit_field(field, measure=False) for field in fields)}
        {group}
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


def normalize_method(method: str, name: str) -> str:
    method = without_whitespace(method)
    # Rustfmt may add a trailing comma to these fixed-arity calls. Leave
    # tuples and other punctuation in the checked method intact.
    if name == "merge_field":
        return method.replace(
            "::buffa::EnumValue::from(::buffa::types::decode_int32(buf)?,)",
            "::buffa::EnumValue::from(::buffa::types::decode_int32(buf)?)",
        )
    if name == "write_to":
        return re.sub(
            r"(::buffa::types::put_(?:shared_bytes|string)_field\(\d+u32,&self\.\w+,buf),\);",
            r"\1);",
            method,
        )
    return method


def check_method(implementation: str, name: str, following: str, expected: str) -> bool:
    _, start, rest = implementation.partition(f"\n    fn {name}(")
    body, end, _ = rest.partition(f"\n    fn {following}(")
    return bool(start and end and
                normalize_method(start + body, name) == normalize_method(expected, name))


def check_member(owner: str, field: Field) -> bool:
    match field.kind:
        case "enum":
            member_types = (f"::buffa::EnumValue<{field.target}>",)
        case "uint32":
            member_types = ("u32",)
        case "uint64":
            member_types = ("u64",)
        case "string":
            member_types = ("::buffa::alloc::string::String",)
        case "bytes":
            member_types = ("::buffa::alloc::vec::Vec<u8>",)
        case "repeated":
            member_types = (f"::buffa::alloc::vec::Vec<{field.target}>",)
        case "message":
            prefix = f"::buffa::MessageField<{field.target},::buffa::Inline<{field.target}>"
            member_types = (f"{prefix}>", f"{prefix},>")
    return any(f"pub{field.name}:{member}," in owner for member in member_types)


def check_identity_types(source: str) -> bool:
    for module, alternatives in IDENTITIES.values():
        scope = generated_block(source, f"pub mod {module} {{")
        _, start, rest = scope.partition("\n    pub enum ArtifactIdentity {")
        body, end, _ = rest.partition("\n    }")
        expected = "".join(
            f"{arm.variant}(::buffa::alloc::boxed::Box<super::super::super::{arm.target}>,),"
            for arm in alternatives
        )
        if not start or not end or without_whitespace(body) != expected:
            return False
    return True


def check_generated_dispatch(source: str) -> bool:
    # These complete generated methods instantiate the wire contracts.
    # Each nested edge reaches a child whose own methods were checked.
    checked = set()
    for name, fields in LAYOUTS:
        owner = without_whitespace(generated_block(source, f"pub struct {name} {{"))
        for field in fields:
            if not check_member(owner, field):
                return False
            if field.kind in ("message", "repeated") and field.target not in checked:
                return False
        cache = "__cache" if any(field.kind in ("message", "repeated") for field in fields) else "_cache"
        merge_group = measure_group = write_group = ""
        if name in IDENTITIES:
            module, alternatives = IDENTITIES[name]
            member = without_whitespace(f"""pub artifact_identity: ::core::option::Option<
                __buffa::oneof::{module}::ArtifactIdentity,
            >,""")
            if member not in owner or not all(arm.target in checked for arm in alternatives):
                return False
            merge_group = "".join(merge_alternative(module, arm) for arm in alternatives)
            measure_group = emit_alternatives(module, alternatives, measure=True)
            write_group = emit_alternatives(module, alternatives, measure=False)
        implementation = generated_block(source, f"impl ::buffa::Message for {name} {{")
        if not check_method(
            implementation, "compute_size", "write_to", size_method(fields, measure_group, cache)
        ):
            return False
        if not check_method(
            implementation, "write_to", "merge_field", write_method(fields, write_group, cache)
        ):
            return False
        if not check_method(implementation, "merge_field", "clear", merge_method(fields, merge_group)):
            return False
        checked.add(name)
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


def merge_identity(*, reuse_other_arm: bool = False, publish_on_error: bool = False) -> Lemma:
    return Lemma(
        name="identity switches start fresh and publish only after a successful child",
        variables=("selected", "incoming", "previous_bytes", "decoded_bytes"),
        typed_variables=(
            ("wire_type_passed", "Bool"), ("child_passed", "Bool"), ("has_value_field", "Bool"),
        ),
        premises=(
            "(<= 0 selected 2)",
            "(<= 1 incoming 2)",
            "(<= 0 previous_bytes)",
            "(<= 0 decoded_bytes)",
            "(=> (= selected 0) (= previous_bytes 0))",
        ),
        definitions=(
            "(define-fun same_arm () Bool (= selected incoming))",
            "(define-fun passed () Bool (and wire_type_passed child_passed))",
            f"(define-fun install () Bool {'wire_type_passed' if publish_on_error else 'passed'})",
            "(define-fun next_arm () Int (ite install incoming selected))",
            "(define-fun initial () Int "
            f"(ite {'true' if reuse_other_arm else 'same_arm'} previous_bytes 0))",
            "(define-fun child_bytes () Int (ite has_value_field decoded_bytes initial))",
        ),
        counterexample=(
            "(or (and passed (not (= next_arm incoming))) "
            "(and passed has_value_field (not (= child_bytes decoded_bytes))) "
            "(and passed (not has_value_field) same_arm (not (= child_bytes previous_bytes))) "
            "(and passed (not has_value_field) (not same_arm) (not (= child_bytes 0))) "
            "(and (not passed) (not (= next_arm selected))))"
        ),
        reachable=(
            "(and passed same_arm (not has_value_field) (> child_bytes 0))",
            "(and passed (not same_arm) (not has_value_field) (> previous_bytes 0))",
            "(and passed (not same_arm) has_value_field (> child_bytes 0))",
            "(and wire_type_passed (not same_arm) (not child_passed))",
        ),
    )


def preserve_occurrence_count(*, count_all_alternatives: bool = True) -> Lemma:
    return Lemma(
        name="identical wire streams count the same fields at each message boundary",
        variables=(
            "input_length", "cursor", "encoded_cursor", "count", "encoded_count",
            "first_tag", "second_tag",
        ),
        typed_variables=tuple(
            (name, SEQUENCE) for name in ("input_tags", "encoded_tags", "input_ends", "encoded_ends")
        ),
        premises=(
            "(<= 0 cursor)",
            "(< cursor input_length)",
            "(= encoded_cursor cursor)",
            "(<= 0 count)",
            "(= encoded_count count)",
            "(<= 1 first_tag second_tag)",
            # Matching bytes at the same cursor give the same next tag and
            # end via the deterministic tag and length-delimited contracts.
            "(= (select input_tags cursor) (select encoded_tags encoded_cursor))",
            "(= (select input_ends cursor) (select encoded_ends encoded_cursor))",
            "(< cursor (select input_ends cursor))",
            "(<= (select input_ends cursor) input_length)",
        ),
        definitions=(
            "(define-fun input_tag () Int (select input_tags cursor))",
            "(define-fun output_tag () Int (select encoded_tags encoded_cursor))",
            "(define-fun hit_input () Bool (or (= input_tag first_tag) (= input_tag second_tag)))",
            "(define-fun hit_output () Bool (or (= output_tag first_tag) "
            f"{'(= output_tag second_tag)' if count_all_alternatives else 'false'}))",
            "(define-fun next_input_count () Int (+ count (ite hit_input 1 0)))",
            "(define-fun next_output_count () Int (+ encoded_count (ite hit_output 1 0)))",
        ),
        counterexample=(
            "(or (not (= next_input_count next_output_count)) "
            "(not (= (select input_ends cursor) (select encoded_ends encoded_cursor))))"
        ),
        reachable=(
            "(and (= input_tag first_tag) (= first_tag second_tag))",
            "(and (= input_tag second_tag) (> second_tag first_tag))",
            "(and (not hit_input) (< (select input_ends cursor) input_length))",
        ),
    )


def require_unique_singular_field(*, repeat_on_write: bool = False) -> Lemma:
    return Lemma(
        name="exact canonical admission cannot retain duplicate singular occurrences",
        variables=("input_count", "output_count", "previous_count"),
        typed_variables=(("present", "Bool"), ("identical_streams", "Bool")),
        premises=(
            "(<= 0 input_count)",
            "(<= 0 previous_count)",
            f"(= output_count (ite present {'previous_count' if repeat_on_write else '1'} 0))",
            "(=> identical_streams (= input_count output_count))",
        ),
        counterexample="(and identical_streams (> input_count 1))",
        reachable=(
            "(and identical_streams (not present) (= input_count 0))",
            "(and identical_streams present (= input_count 1))",
            "(and (not identical_streams) (> input_count 1))",
        ),
    )


if __name__ == "__main__":
    if not check_generated_dispatch(GENERATED.read_text(encoding="utf-8")) or not check_identity_types(
        GENERATED_ONEOFS.read_text(encoding="utf-8")
    ):
        print("Generated protobuf routing differs from the checked layout.",
              file=sys.stderr)
        sys.exit(1)
    sys.exit(check_lemmas(
        [append(), require_slots(), merge_identity(), preserve_occurrence_count(),
         require_unique_singular_field()],
        label="Generated protobuf routing",
        description="protobuf composition lemmas",
    ))
