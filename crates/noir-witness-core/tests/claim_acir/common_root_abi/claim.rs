// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{circuit::Circuit, native_types::Witness, FieldElement};
use noirc_abi::Abi;
use reallyme_zk_api::circuits::{ZkCircuitRef, ZkCircuitStage as Stage};

use crate::{
    check_membership,
    error::NonzeroInput,
    layout::{ClaimMembershipInputs, SIGNATURE_BYTES},
    merkle::{
        common_credential_binding, common_root_claim_rules, common_root_subject_join,
        input_guards::InputGuards,
        prepared_authorization::Signer,
        prepared_signatures::{self, Edge},
        request_session::{self, Authority},
    },
    ClaimAcirError,
};

use super::{hash_lane, invalid_abi, Field, Probe, Width};

pub(super) fn check(
    source: ZkCircuitRef,
    abi: &Abi,
    circuit: &Circuit<FieldElement>,
    public_count: u32,
    public: &Probe,
    guards: &InputGuards<'_>,
) -> Result<(), ClaimAcirError> {
    let signature_bytes = usize::try_from(SIGNATURE_BYTES).map_err(|_| invalid_abi())?;
    let mut private = abi.parameters.iter().filter(|param| !param.is_public());
    let mut next_witness = public_count;
    let mut take = |expected: Field| {
        let arg = private.next().ok_or(invalid_abi())?;
        let Width::Bytes(field_count) = expected.width else {
            return Err(invalid_abi());
        };
        if !expected.matches(&arg.name, &arg.typ) {
            return Err(invalid_abi());
        }
        let start = next_witness;
        next_witness = start
            .checked_add(u32::try_from(field_count).map_err(|_| invalid_abi())?)
            .ok_or(invalid_abi())?;
        Ok(start)
    };
    let envelope = take(Field::digest("envelope_hash"))?;
    let root = take(Field::digest("merkle_root"))?;
    let issuer_signature = take(Field {
        name: "issuer_subject_bind_sig",
        width: Width::Bytes(signature_bytes),
    })?;
    let subject = [
        take(Field::digest("pk_subject_x"))?,
        take(Field::digest("pk_subject_y"))?,
    ];
    let (authority, coordinates) = match source.stage {
        Stage::PrivatePersonaClaim => (
            Authority::PrivatePersona,
            [
                take(Field::digest("pk_persona_x"))?,
                take(Field::digest("pk_persona_y"))?,
            ],
        ),
        Stage::PublicPersonaClaim => (
            Authority::PublicPersona,
            [
                public.witness_start("pk_persona_x")?,
                public.witness_start("pk_persona_y")?,
            ],
        ),
        _ => return Err(invalid_abi()),
    };
    let link_signature = take(Field {
        name: "subject_link_sig",
        width: Width::Bytes(signature_bytes),
    })?;
    let join_salt = take(Field::digest("join_salt"))?;
    if !circuit
        .private_parameters
        .iter()
        .copied()
        .take_while(|witness| witness.0 < next_witness)
        .eq((public_count..next_witness).map(Witness))
    {
        return Err(invalid_abi());
    }
    let issuer = [
        public.witness_start("pk_issuer_x")?,
        public.witness_start("pk_issuer_y")?,
    ];
    guards.check_key(NonzeroInput::IssuerKey, issuer)?;
    guards.check_key(NonzeroInput::SubjectKey, subject)?;
    guards.check_key(NonzeroInput::PersonaKey, coordinates)?;
    guards.check_digests([
        (NonzeroInput::EnvelopeHash, envelope),
        (NonzeroInput::ClaimsRoot, root),
    ])?;
    let inputs = ClaimMembershipInputs::from_abi_tail(
        abi,
        circuit,
        Witness(public.witness_start("val_len")?),
        public.witness_start("val_pub")?,
        public.witness_start("name_hash")?,
        root,
        next_witness,
    )?;
    let join = common_root_subject_join::SubjectJoinInputs {
        public_count,
        public_join: public.witness_start("subject_join")?,
        subject,
        join_salt,
        request: public.request()?,
    };
    let membership = common_root_subject_join::check(&circuit.opcodes, join)?;
    common_root_claim_rules::check(
        &circuit.opcodes,
        subject[0],
        coordinates[0],
        public.witness_start("name_hash")?,
    )?;
    let lane = hash_lane(source.credential_hash_algorithm)?;
    let expiry = Witness(public.witness_start("expiry_unix")?);
    request_session::check_binding(
        lane,
        &circuit.opcodes,
        request_session::Inputs {
            authority,
            coordinates,
            request: join.request,
            expiry,
            binding: public.witness_start("session_binding")?,
        },
    )?;
    for edge in [
        Edge::Subject {
            envelope,
            subject,
            signature: issuer_signature,
        },
        Edge::SubjectLink {
            subject: Signer {
                x: subject[0],
                y: subject[1],
                signature: link_signature,
            },
            target: coordinates,
        },
    ] {
        prepared_signatures::check_mutations(lane, &circuit.opcodes, edge)?;
    }
    common_credential_binding::check(
        lane,
        &circuit.opcodes,
        common_credential_binding::Inputs {
            issuer,
            envelope,
            root,
            request: join.request,
            expiry,
            public_binding: public.witness_start("credential_binding")?,
        },
    )?;
    check_membership(lane, membership, &inputs)
}
