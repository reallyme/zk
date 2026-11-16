// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    circuits::ZkCredentialHashAlgorithm as Hash,
    common_root::{
        ZkCommonCredentialRootPersonaMode as Mode, ZkCommonCredentialRootProofSlot as Slot,
    },
    errors::ZkErrorReason,
};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1::{
    self as pb, zk_common_credential_root_stage_prove_operation::Input,
    zk_provider_operation_request::Operation,
};
use reallyme_zk_proto_codec::{
    common_credential_root::common_credential_root_raw_proof_package_to_proto,
    result::{ZkCommonCredentialRootVerificationReport as Report, ZkProviderOperationResult},
};

use super::{
    assert_claim_proof_bundle_verify_failure, dispatch_success,
    status_snapshot_proofs::{require_verified, stage_input, FIELD_BYTES},
    PlatformContextGuard, TestError,
};

#[path = "expiry_proofs/witness.rs"]
mod witness;

use witness::ShorterExpiry;

type Request = pb::ZkProviderOperationRequest;
type Proof = pb::ZkCommonCredentialRootRawProofPackage;

const DIGEST_FIELDS: usize = 32;
const DIGEST_RAW_BYTES: usize = DIGEST_FIELDS * FIELD_BYTES;
const PUBLIC_PERSONA_KEY_FIELDS: usize = 64;
const ATTESTATION_EXPIRY_FIELD: usize = 97;
const LINEAGE_EXPIRY_FIELD: usize = 192;
const CLAIM_EXPIRY_FIELD: usize = 160;
const SESSION_EXPIRY_FIELD: usize = 96;
const ISSUER_STATUS_EXPIRY_FIELD: usize = 160;

pub(super) fn exercise(
    context: &PlatformContextGuard,
    original: &Request,
    stage_request: impl Fn(Slot) -> Result<Request, TestError>,
    report: Report,
    algorithm: Hash,
) -> Result<(), TestError> {
    let mode = report.persona_mode;
    let mut attestation = stage_request(Slot::RootAttestation)?;
    let Input::RootAttestation(attestation_input) = stage_input(&mut attestation)? else {
        return Err(TestError::UnexpectedResponse);
    };
    let mut session = stage_request(Slot::Session)?;
    let policy = &operation(original)?.join_policy;
    let expiry = ShorterExpiry::new(
        algorithm,
        mode,
        policy,
        attestation_input,
        stage_input(&mut session)?,
    )?;
    let mut shorter = original.clone();
    let replacing = Slot::ALL
        .iter()
        .copied()
        .filter(|slot| *slot != Slot::RootStatus);
    for slot in replacing.clone() {
        let mut stage = stage_request(slot)?;
        expiry.apply(stage_input(&mut stage)?)?;
        let ZkProviderOperationResult::CommonCredentialRootStageProof(proof) =
            dispatch_success(context, stage)?
        else {
            return Err(TestError::UnexpectedResponse);
        };
        let package = common_credential_root_raw_proof_package_to_proto(&proof)
            .map_err(|error| TestError::Domain(error.reason()))?;
        let previous = proof_mut(&mut shorter, slot)?;
        require_exact_public_changes(slot, mode, previous, &package, &expiry)?;
        *previous = package;
    }
    require_verified(context, shorter.clone(), report)?;

    for slot in replacing {
        check_substitution(context, original, &shorter, &[slot])?;
    }
    for role in [
        [
            Slot::Lineage0,
            Slot::SelectedClaim0,
            Slot::IssuerCredentialStatus0,
        ],
        [
            Slot::Lineage1,
            Slot::SelectedClaim1,
            Slot::IssuerCredentialStatus1,
        ],
    ] {
        check_substitution(context, original, &shorter, &role)?;
    }
    check_substitution(context, &shorter, original, &[Slot::RootAttestation])?;
    // Attestation is the stage where precisely one public scalar changes.
    // Present that stage's new proof with its old field stream and exact key.
    let mut wrong_fields = shorter.clone();
    proof_mut(&mut wrong_fields, Slot::RootAttestation)?
        .public_inputs
        .as_option_mut()
        .ok_or(TestError::Decode)?
        .raw_fields
        .clone_from(
            &proof_in(original, Slot::RootAttestation)?
                .public_inputs
                .raw_fields,
        );
    assert_claim_proof_bundle_verify_failure(context, wrong_fields, ZkErrorReason::InvalidProof)?;
    check_clock(context, original, &shorter, &expiry, report)
}

fn check_substitution(
    context: &PlatformContextGuard,
    base: &Request,
    alternate: &Request,
    slots: &[Slot],
) -> Result<(), TestError> {
    // Keep each genuine proof with the public inputs it was made for.
    let mut mixed = base.clone();
    for &slot in slots {
        proof_mut(&mut mixed, slot)?.clone_from(proof_in(alternate, slot)?);
    }
    assert_claim_proof_bundle_verify_failure(context, mixed, ZkErrorReason::BindingMismatch)
}

fn check_clock(
    context: &PlatformContextGuard,
    original: &Request,
    shorter: &Request,
    expiry: &ShorterExpiry,
    report: Report,
) -> Result<(), TestError> {
    let before = expiry
        .updated
        .checked_sub(1)
        .ok_or(TestError::UnexpectedResponse)?;
    for (base, now, live) in [
        (shorter, before, true),
        (shorter, expiry.updated, false),
        (original, expiry.updated, true),
        (original, expiry.original, false),
    ] {
        let mut candidate = base.clone();
        let policy = operation_mut(&mut candidate)?
            .join_policy
            .as_option_mut()
            .ok_or(TestError::Decode)?;
        // The unchanged status proofs stay within the permitted age.
        // Only the exclusive presentation deadline can cause rejection.
        policy.status_validation_time_unix = now;
        policy.status_validation_max_age_seconds = expiry
            .original
            .checked_sub(policy.request_time_unix)
            .ok_or(TestError::UnexpectedResponse)?;
        if live {
            require_verified(context, candidate, report)?;
        } else {
            assert_claim_proof_bundle_verify_failure(
                context,
                candidate,
                ZkErrorReason::PresentationExpired,
            )?;
        }
    }
    Ok(())
}

fn require_exact_public_changes(
    slot: Slot,
    mode: Mode,
    previous: &Proof,
    alternate: &Proof,
    expiry: &ShorterExpiry,
) -> Result<(), TestError> {
    let overflow = || TestError::Domain(ZkErrorReason::LengthOverflow);
    let persona_offset = match mode {
        Mode::PrivatePersona => 0,
        Mode::PublicPersona => PUBLIC_PERSONA_KEY_FIELDS,
    };
    // Each digest used by these stages immediately follows the expiry field.
    let (field, digests) = match slot {
        Slot::RootAttestation => (Some(ATTESTATION_EXPIRY_FIELD), 0),
        Slot::Lineage0 | Slot::Lineage1 => (Some(LINEAGE_EXPIRY_FIELD), 1),
        Slot::SelectedClaim0 | Slot::SelectedClaim1 => {
            (CLAIM_EXPIRY_FIELD.checked_add(persona_offset), 2)
        }
        Slot::Session => (SESSION_EXPIRY_FIELD.checked_add(persona_offset), 1),
        Slot::IssuerCredentialStatus0 | Slot::IssuerCredentialStatus1 => {
            (Some(ISSUER_STATUS_EXPIRY_FIELD), 1)
        }
        _ => return Err(TestError::UnexpectedResponse),
    };
    let start = field
        .and_then(|field| field.checked_mul(FIELD_BYTES))
        .ok_or_else(overflow)?;
    let after_expiry = start.checked_add(FIELD_BYTES).ok_or_else(overflow)?;
    let end = DIGEST_RAW_BYTES
        .checked_mul(digests)
        .and_then(|width| after_expiry.checked_add(width))
        .ok_or_else(overflow)?;
    let old = &previous.public_inputs.raw_fields;
    let new = &alternate.public_inputs.raw_fields;
    if previous.persona_mode != alternate.persona_mode
        || previous.slot != alternate.slot
        || previous.circuit_ref != alternate.circuit_ref
        || previous.proof_suite != alternate.proof_suite
        || previous.artifact_identity != alternate.artifact_identity
        || old.get(..start) != new.get(..start)
        || old.get(end..) != new.get(end..)
        || old.get(start..after_expiry) != Some(expiry_field_bytes(expiry.original).as_slice())
        || new.get(start..after_expiry) != Some(expiry_field_bytes(expiry.updated).as_slice())
    {
        return Err(TestError::UnexpectedResponse);
    }
    let old_digests = old.get(after_expiry..end).ok_or(TestError::Decode)?;
    let new_digests = new.get(after_expiry..end).ok_or(TestError::Decode)?;
    let (old_digests, old_remainder) = old_digests.as_chunks::<DIGEST_RAW_BYTES>();
    let (new_digests, new_remainder) = new_digests.as_chunks::<DIGEST_RAW_BYTES>();
    if !old_remainder.is_empty()
        || !new_remainder.is_empty()
        || old_digests
            .iter()
            .zip(new_digests)
            .any(|(before, after)| before == after)
    {
        return Err(TestError::UnexpectedResponse);
    }
    Ok(())
}

fn expiry_field_bytes(expiry: u64) -> [u8; FIELD_BYTES] {
    let mut field = [0_u8; FIELD_BYTES];
    field[FIELD_BYTES - size_of::<u64>()..].copy_from_slice(&expiry.to_be_bytes());
    field
}

fn operation(request: &Request) -> Result<&pb::ZkCommonCredentialRootVerifyOperation, TestError> {
    match request.operation.as_ref() {
        Some(Operation::VerifyCommonCredentialRoot(operation)) => Ok(operation),
        _ => Err(TestError::UnexpectedResponse),
    }
}

fn operation_mut(
    request: &mut Request,
) -> Result<&mut pb::ZkCommonCredentialRootVerifyOperation, TestError> {
    match request.operation.as_mut() {
        Some(Operation::VerifyCommonCredentialRoot(operation)) => Ok(operation),
        _ => Err(TestError::UnexpectedResponse),
    }
}

fn proof_in(request: &Request, slot: Slot) -> Result<&Proof, TestError> {
    operation(request)?
        .presentation
        .proofs
        .get(usize::from(slot.index()))
        .ok_or(TestError::UnexpectedResponse)
}

fn proof_mut(request: &mut Request, slot: Slot) -> Result<&mut Proof, TestError> {
    operation_mut(request)?
        .presentation
        .as_option_mut()
        .ok_or(TestError::Decode)?
        .proofs
        .get_mut(usize::from(slot.index()))
        .ok_or(TestError::UnexpectedResponse)
}
