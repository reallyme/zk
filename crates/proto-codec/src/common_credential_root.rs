// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Strict codec for common-credential-root raw public-input streams.
//!
//! Common-credential-root verification consumes raw Barretenberg field streams whose ABI is
//! intentionally separate from the compact production-bundle public-input ABI.

use buffa::{EnumValue, Message, MessageField};
use reallyme_zk_api::{
    circuits::ZkCircuitRef,
    common_root::{
        ZkCommonCredentialRootPersonaMode, ZkCommonCredentialRootProofSlot,
        ZkCommonCredentialRootRawPublicInputs,
        COMMON_CREDENTIAL_ROOT_V1_MAX_RAW_PUBLIC_INPUT_BYTES,
    },
    errors::{ZkError, ZkErrorReason},
};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;
use zeroize::Zeroizing;

use crate::artifact::circuit_ref_to_proto;
use crate::domain::circuit_ref_from_proto_message;

mod presentation;
#[cfg(any(feature = "native", feature = "wasm"))]
mod selected_record_builder;
mod witness;

pub(crate) use presentation::{
    common_credential_root_join_policy_from_proto, common_credential_root_presentation_from_proto,
    common_credential_root_raw_proof_package_from_proto,
    zeroize_common_credential_root_join_policy_proto,
};

pub use presentation::{
    common_credential_root_persona_mode_to_proto_public,
    common_credential_root_presentation_to_proto,
    common_credential_root_raw_proof_package_to_proto, ZkCommonCredentialRootClaimExpectationOwner,
    ZkCommonCredentialRootJoinPolicyOwner, ZkCommonCredentialRootPresentation,
    ZkCommonCredentialRootRawProofPackage,
};
#[cfg(any(feature = "native", feature = "wasm"))]
pub use selected_record_builder::{
    build_common_credential_root_selected_record_presentation_operation,
    encode_common_credential_root_selected_record_presentation_request,
    ZkCommonCredentialRootPresenterAuthorization, ZkCommonCredentialRootSelectedCredentialRecord,
    ZkCommonCredentialRootSelectedIssuerStatus,
    ZkCommonCredentialRootSelectedRecordPresentationInput,
    ZkCommonCredentialRootSelectedRecordPresentationOperationOwner,
};
pub use witness::{
    common_credential_root_witness_plan, common_credential_root_witness_plan_for_circuit,
    ZkCommonCredentialRootWitnessPlan,
};

const COMMON_CREDENTIAL_ROOT_RAW_INPUT_RECURSION_LIMIT: u32 = 8;
const COMMON_CREDENTIAL_ROOT_RAW_INPUT_OVERHEAD_BYTES: usize = 16 * 1024;
const MAX_COMMON_CREDENTIAL_ROOT_RAW_INPUT_MESSAGE_BYTES: usize =
    COMMON_CREDENTIAL_ROOT_V1_MAX_RAW_PUBLIC_INPUT_BYTES
        + COMMON_CREDENTIAL_ROOT_RAW_INPUT_OVERHEAD_BYTES;

/// Decoded common-credential-root raw public-input package.
pub struct ZkCommonCredentialRootRawPublicInputPackage {
    persona_mode: ZkCommonCredentialRootPersonaMode,
    slot: ZkCommonCredentialRootProofSlot,
    public_inputs: ZkCommonCredentialRootRawPublicInputs,
}

impl ZkCommonCredentialRootRawPublicInputPackage {
    /// Persona mode selected by the complete common-credential-root persona_mode.
    #[must_use]
    pub const fn persona_mode(&self) -> ZkCommonCredentialRootPersonaMode {
        self.persona_mode
    }

    /// Ordered proof slot that produced these raw public inputs.
    #[must_use]
    pub const fn slot(&self) -> ZkCommonCredentialRootProofSlot {
        self.slot
    }

    /// Exact raw public inputs after circuit/slot validation.
    #[must_use]
    pub const fn public_inputs(&self) -> &ZkCommonCredentialRootRawPublicInputs {
        &self.public_inputs
    }

    fn source(&self) -> RawProofSource {
        RawProofSource {
            persona_mode: self.persona_mode,
            slot: self.slot,
            circuit_ref: self.public_inputs.circuit_ref(),
        }
    }

    pub(crate) fn require_source(
        &self,
        mode: ZkCommonCredentialRootPersonaMode,
        slot: ZkCommonCredentialRootProofSlot,
        circuit_ref: ZkCircuitRef,
    ) -> Result<(), ZkError> {
        let expected = RawProofSource {
            persona_mode: mode,
            slot,
            circuit_ref,
        };
        expected.require_same_as(self.source())
    }

    /// Consumes the package and returns the zeroizing input owner.
    #[must_use]
    pub fn into_public_inputs(self) -> ZkCommonCredentialRootRawPublicInputs {
        self.public_inputs
    }
}

impl core::fmt::Debug for ZkCommonCredentialRootRawPublicInputPackage {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ZkCommonCredentialRootRawPublicInputPackage")
            .field("persona_mode", &self.persona_mode)
            .field("slot", &self.slot)
            .field("public_inputs", &self.public_inputs)
            .finish()
    }
}

/// Encodes one validated common-credential-root raw public-input stream.
pub fn encode_common_credential_root_raw_public_inputs(
    persona_mode: ZkCommonCredentialRootPersonaMode,
    slot: ZkCommonCredentialRootProofSlot,
    public_inputs: &ZkCommonCredentialRootRawPublicInputs,
) -> Result<Zeroizing<Vec<u8>>, ZkError> {
    let message =
        common_credential_root_raw_public_inputs_to_proto(persona_mode, slot, public_inputs)?;
    encode_canonical_raw_public_inputs(&message)
}

/// Decodes one canonical common-credential-root raw public-input protobuf message.
pub fn decode_common_credential_root_raw_public_inputs(
    bytes: &[u8],
) -> Result<ZkCommonCredentialRootRawPublicInputPackage, ZkError> {
    let decoded = crate::canonical::decode_generated_bounded(
        bytes,
        MAX_COMMON_CREDENTIAL_ROOT_RAW_INPUT_MESSAGE_BYTES,
        COMMON_CREDENTIAL_ROOT_RAW_INPUT_RECURSION_LIMIT,
    )?;
    common_credential_root_raw_public_inputs_from_proto(decoded)
}

/// Converts a generated protobuf message into the strict common-credential-root package.
pub(crate) fn common_credential_root_raw_public_inputs_from_proto(
    mut input: pb::ZkCommonCredentialRootRawPublicInputs,
) -> Result<ZkCommonCredentialRootRawPublicInputPackage, ZkError> {
    let source = RawProofSource::from_proto(input.persona_mode, input.slot, || {
        circuit_ref_from_proto_message(core::mem::take(&mut input.circuit_ref))
    })?;
    // The generated owner erases raw fields on failure. The typed owner
    // takes that allocation and validates the full ABI under erasure.
    let public_inputs = ZkCommonCredentialRootRawPublicInputs::try_from_bytes(
        source.circuit_ref,
        core::mem::take(&mut input.raw_fields),
    )?;
    Ok(ZkCommonCredentialRootRawPublicInputPackage {
        persona_mode: source.persona_mode,
        slot: source.slot,
        public_inputs,
    })
}

/// Converts strict raw public inputs to generated protobuf without encoding.
pub fn common_credential_root_raw_public_inputs_to_proto(
    persona_mode: ZkCommonCredentialRootPersonaMode,
    slot: ZkCommonCredentialRootProofSlot,
    public_inputs: &ZkCommonCredentialRootRawPublicInputs,
) -> Result<pb::ZkCommonCredentialRootRawPublicInputs, ZkError> {
    let circuit_ref = public_inputs.circuit_ref();
    RawProofSource::try_from_parts(persona_mode, slot, circuit_ref)?;
    Ok(pb::ZkCommonCredentialRootRawPublicInputs {
        persona_mode: EnumValue::from(common_credential_root_persona_mode_to_proto(persona_mode)),
        slot: EnumValue::from(common_credential_root_slot_to_proto(slot)),
        circuit_ref: MessageField::some(circuit_ref_to_proto(circuit_ref)),
        raw_fields: public_inputs.as_bytes().to_vec(),
        __buffa_unknown_fields: Default::default(),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RawProofSource {
    persona_mode: ZkCommonCredentialRootPersonaMode,
    slot: ZkCommonCredentialRootProofSlot,
    circuit_ref: ZkCircuitRef,
}

impl RawProofSource {
    fn from_proto(
        mode: EnumValue<pb::ZkCommonCredentialRootPersonaMode>,
        slot: EnumValue<pb::ZkCommonCredentialRootProofSlot>,
        resolve: impl FnOnce() -> Result<ZkCircuitRef, ZkError>,
    ) -> Result<Self, ZkError> {
        let persona_mode = common_credential_root_persona_mode_from_proto(mode)?;
        let slot = common_credential_root_slot_from_proto(slot)?;
        Self::try_from_parts(persona_mode, slot, resolve()?)
    }

    fn try_from_parts(
        persona_mode: ZkCommonCredentialRootPersonaMode,
        slot: ZkCommonCredentialRootProofSlot,
        circuit_ref: ZkCircuitRef,
    ) -> Result<Self, ZkError> {
        if persona_mode.source_ref(circuit_ref.credential_hash_algorithm, slot) != circuit_ref {
            return Err(ZkError::new(ZkErrorReason::StageMismatch));
        }
        Ok(Self {
            persona_mode,
            slot,
            circuit_ref,
        })
    }

    fn require_same_as(self, nested: Self) -> Result<(), ZkError> {
        // Roles and modes can share a circuit. The reference alone cannot
        // establish that the proof was declared for the same wrapper slot.
        if self != nested {
            return Err(ZkError::new(ZkErrorReason::StageMismatch));
        }
        Ok(())
    }
}

fn encode_canonical_raw_public_inputs(
    input: &pb::ZkCommonCredentialRootRawPublicInputs,
) -> Result<Zeroizing<Vec<u8>>, ZkError> {
    let maximum = u32::try_from(MAX_COMMON_CREDENTIAL_ROOT_RAW_INPUT_MESSAGE_BYTES)
        .map_err(|_| ZkError::new(ZkErrorReason::LengthOverflow))?;
    let encoded_len = input
        .try_encoded_len()
        .map_err(|_| ZkError::new(ZkErrorReason::MessageTooLarge))?;
    if encoded_len > maximum {
        return Err(ZkError::new(ZkErrorReason::MessageTooLarge));
    }
    let encoded_len =
        usize::try_from(encoded_len).map_err(|_| ZkError::new(ZkErrorReason::LengthOverflow))?;
    let mut encoded = Zeroizing::new(Vec::new());
    encoded
        .try_reserve_exact(encoded_len)
        .map_err(|_| ZkError::new(ZkErrorReason::ResourceExhausted))?;
    input
        .try_encode_bounded(maximum, &mut *encoded)
        .map_err(|_| ZkError::new(ZkErrorReason::MessageTooLarge))?;
    Ok(encoded)
}

pub(crate) fn common_credential_root_persona_mode_from_proto(
    persona_mode: EnumValue<pb::ZkCommonCredentialRootPersonaMode>,
) -> Result<ZkCommonCredentialRootPersonaMode, ZkError> {
    match persona_mode.as_known() {
        Some(
            pb::ZkCommonCredentialRootPersonaMode::ZK_COMMON_CREDENTIAL_ROOT_PERSONA_MODE_PRIVATE_PERSONA_V1,
        ) => Ok(ZkCommonCredentialRootPersonaMode::PrivatePersona),
        Some(
            pb::ZkCommonCredentialRootPersonaMode::ZK_COMMON_CREDENTIAL_ROOT_PERSONA_MODE_PUBLIC_PERSONA_V1,
        ) => Ok(ZkCommonCredentialRootPersonaMode::PublicPersona),
        Some(pb::ZkCommonCredentialRootPersonaMode::ZK_COMMON_CREDENTIAL_ROOT_PERSONA_MODE_UNSPECIFIED)
        | None => Err(ZkError::new(ZkErrorReason::InvalidClaimProofBundle)),
    }
}

pub(crate) fn common_credential_root_persona_mode_to_proto(
    persona_mode: ZkCommonCredentialRootPersonaMode,
) -> pb::ZkCommonCredentialRootPersonaMode {
    match persona_mode {
        ZkCommonCredentialRootPersonaMode::PrivatePersona => {
            pb::ZkCommonCredentialRootPersonaMode::ZK_COMMON_CREDENTIAL_ROOT_PERSONA_MODE_PRIVATE_PERSONA_V1
        }
        ZkCommonCredentialRootPersonaMode::PublicPersona => {
            pb::ZkCommonCredentialRootPersonaMode::ZK_COMMON_CREDENTIAL_ROOT_PERSONA_MODE_PUBLIC_PERSONA_V1
        }
    }
}

pub(crate) fn common_credential_root_slot_from_proto(
    slot: EnumValue<pb::ZkCommonCredentialRootProofSlot>,
) -> Result<ZkCommonCredentialRootProofSlot, ZkError> {
    match slot.as_known() {
        Some(pb::ZkCommonCredentialRootProofSlot::ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_ROOT_ATTESTATION) => {
            Ok(ZkCommonCredentialRootProofSlot::RootAttestation)
        }
        Some(pb::ZkCommonCredentialRootProofSlot::ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_ROOT_STATUS) => {
            Ok(ZkCommonCredentialRootProofSlot::RootStatus)
        }
        Some(pb::ZkCommonCredentialRootProofSlot::ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_LINEAGE_0) => {
            Ok(ZkCommonCredentialRootProofSlot::Lineage0)
        }
        Some(pb::ZkCommonCredentialRootProofSlot::ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_LINEAGE_1) => {
            Ok(ZkCommonCredentialRootProofSlot::Lineage1)
        }
        Some(pb::ZkCommonCredentialRootProofSlot::ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_SELECTED_CLAIM_0) => {
            Ok(ZkCommonCredentialRootProofSlot::SelectedClaim0)
        }
        Some(pb::ZkCommonCredentialRootProofSlot::ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_SELECTED_CLAIM_1) => {
            Ok(ZkCommonCredentialRootProofSlot::SelectedClaim1)
        }
        Some(pb::ZkCommonCredentialRootProofSlot::ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_SESSION) => {
            Ok(ZkCommonCredentialRootProofSlot::Session)
        }
        Some(pb::ZkCommonCredentialRootProofSlot::ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_ISSUER_CREDENTIAL_STATUS_0) => {
            Ok(ZkCommonCredentialRootProofSlot::IssuerCredentialStatus0)
        }
        Some(pb::ZkCommonCredentialRootProofSlot::ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_ISSUER_CREDENTIAL_STATUS_1) => {
            Ok(ZkCommonCredentialRootProofSlot::IssuerCredentialStatus1)
        }
        Some(pb::ZkCommonCredentialRootProofSlot::ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_UNSPECIFIED) | None => {
            Err(ZkError::new(ZkErrorReason::InvalidClaimProofBundle))
        }
    }
}

pub(crate) fn common_credential_root_slot_to_proto(
    slot: ZkCommonCredentialRootProofSlot,
) -> pb::ZkCommonCredentialRootProofSlot {
    match slot {
        ZkCommonCredentialRootProofSlot::RootAttestation => {
            pb::ZkCommonCredentialRootProofSlot::ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_ROOT_ATTESTATION
        }
        ZkCommonCredentialRootProofSlot::RootStatus => {
            pb::ZkCommonCredentialRootProofSlot::ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_ROOT_STATUS
        }
        ZkCommonCredentialRootProofSlot::Lineage0 => {
            pb::ZkCommonCredentialRootProofSlot::ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_LINEAGE_0
        }
        ZkCommonCredentialRootProofSlot::Lineage1 => {
            pb::ZkCommonCredentialRootProofSlot::ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_LINEAGE_1
        }
        ZkCommonCredentialRootProofSlot::SelectedClaim0 => {
            pb::ZkCommonCredentialRootProofSlot::ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_SELECTED_CLAIM_0
        }
        ZkCommonCredentialRootProofSlot::SelectedClaim1 => {
            pb::ZkCommonCredentialRootProofSlot::ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_SELECTED_CLAIM_1
        }
        ZkCommonCredentialRootProofSlot::Session => {
            pb::ZkCommonCredentialRootProofSlot::ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_SESSION
        }
        ZkCommonCredentialRootProofSlot::IssuerCredentialStatus0 => {
            pb::ZkCommonCredentialRootProofSlot::ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_ISSUER_CREDENTIAL_STATUS_0
        }
        ZkCommonCredentialRootProofSlot::IssuerCredentialStatus1 => {
            pb::ZkCommonCredentialRootProofSlot::ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_ISSUER_CREDENTIAL_STATUS_1
        }
        _ => pb::ZkCommonCredentialRootProofSlot::ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_UNSPECIFIED,
    }
}

#[cfg(kani)]
#[path = "common_credential_root/tests/proofs.rs"]
mod proofs;
