// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    circuits::ZkCredentialHashAlgorithm,
    common_root::{ZkCommonCredentialRootPersonaMode, ZkCommonCredentialRootProofSlot},
    errors::{ZkError, ZkErrorReason},
    proofs::ZkProofSuite,
};
use reallyme_zk_proto_codec::common_credential_root::ZkCommonCredentialRootPresentation;

use super::{admit_presentation, presentation};

#[test]
fn common_credential_root_presentation_accepts_canonical_slot_order() -> Result<(), ZkError> {
    let decoded = admit_presentation(presentation(
        ZkCommonCredentialRootPersonaMode::PrivatePersona,
    ))?;

    assert_eq!(
        decoded.persona_mode(),
        ZkCommonCredentialRootPersonaMode::PrivatePersona
    );
    assert_eq!(
        decoded.proofs().len(),
        ZkCommonCredentialRootProofSlot::ALL.len()
    );
    assert_eq!(
        decoded.proofs()[0].slot(),
        ZkCommonCredentialRootProofSlot::RootAttestation
    );
    assert_eq!(
        decoded.proofs()[6].slot(),
        ZkCommonCredentialRootProofSlot::Session
    );
    Ok(())
}

#[test]
fn common_credential_root_presentation_rejects_reordered_slots() {
    let mut message = presentation(ZkCommonCredentialRootPersonaMode::PrivatePersona);
    message.proofs.swap(0, 1);

    assert!(matches!(
        admit_presentation(message),
        Err(error) if error.reason() == ZkErrorReason::StageMismatch
    ));
}

#[test]
fn common_credential_root_presentation_owner_reassembles_decoded_packages() -> Result<(), ZkError> {
    let decoded = admit_presentation(presentation(
        ZkCommonCredentialRootPersonaMode::PrivatePersona,
    ))?;
    let (persona_mode, credential_hash_algorithm, proof_suite, session_binding, proofs) =
        decoded.into_parts();

    let reassembled = ZkCommonCredentialRootPresentation::try_from_raw_packages(
        persona_mode,
        credential_hash_algorithm,
        proof_suite,
        session_binding,
        proofs,
    )?;

    assert_eq!(
        reassembled.persona_mode(),
        ZkCommonCredentialRootPersonaMode::PrivatePersona
    );
    assert_eq!(
        reassembled.credential_hash_algorithm(),
        ZkCredentialHashAlgorithm::Poseidon2
    );
    assert_eq!(reassembled.proof_suite(), ZkProofSuite::PRODUCTION);
    assert_eq!(reassembled.session_binding().nonce_hash, [1; 32]);
    assert_eq!(
        reassembled.proofs().len(),
        ZkCommonCredentialRootProofSlot::ALL.len()
    );
    Ok(())
}

#[test]
fn common_credential_root_presentation_owner_rejects_missing_package() -> Result<(), ZkError> {
    let decoded = admit_presentation(presentation(
        ZkCommonCredentialRootPersonaMode::PrivatePersona,
    ))?;
    let (persona_mode, credential_hash_algorithm, proof_suite, session_binding, mut proofs) =
        decoded.into_parts();
    let _removed = proofs.pop();

    assert!(matches!(
        ZkCommonCredentialRootPresentation::try_from_raw_packages(
            persona_mode,
            credential_hash_algorithm,
            proof_suite,
            session_binding,
            proofs,
        ),
        Err(error) if error.reason() == ZkErrorReason::MissingStage
    ));
    Ok(())
}

#[test]
fn common_credential_root_presentation_owner_rejects_reordered_packages() -> Result<(), ZkError> {
    let decoded = admit_presentation(presentation(
        ZkCommonCredentialRootPersonaMode::PrivatePersona,
    ))?;
    let (persona_mode, credential_hash_algorithm, proof_suite, session_binding, mut proofs) =
        decoded.into_parts();
    proofs.swap(0, 1);

    assert!(matches!(
        ZkCommonCredentialRootPresentation::try_from_raw_packages(
            persona_mode,
            credential_hash_algorithm,
            proof_suite,
            session_binding,
            proofs,
        ),
        Err(error) if error.reason() == ZkErrorReason::StageMismatch
    ));
    Ok(())
}

#[test]
fn common_credential_root_presentation_owner_rejects_mismatched_hash_or_suite(
) -> Result<(), ZkError> {
    let decoded = admit_presentation(presentation(
        ZkCommonCredentialRootPersonaMode::PrivatePersona,
    ))?;
    let (persona_mode, credential_hash_algorithm, proof_suite, session_binding, proofs) =
        decoded.into_parts();
    assert_eq!(
        credential_hash_algorithm,
        ZkCredentialHashAlgorithm::Poseidon2
    );
    assert_eq!(proof_suite, ZkProofSuite::PRODUCTION);

    assert!(matches!(
        ZkCommonCredentialRootPresentation::try_from_raw_packages(
            persona_mode,
            ZkCredentialHashAlgorithm::Sha256,
            proof_suite,
            session_binding,
            proofs,
        ),
        Err(error) if error.reason() == ZkErrorReason::StageMismatch
    ));

    let decoded = admit_presentation(presentation(
        ZkCommonCredentialRootPersonaMode::PrivatePersona,
    ))?;
    let (persona_mode, credential_hash_algorithm, _proof_suite, session_binding, proofs) =
        decoded.into_parts();
    assert!(matches!(
        ZkCommonCredentialRootPresentation::try_from_raw_packages(
            persona_mode,
            credential_hash_algorithm,
            ZkProofSuite::BarretenbergUltraHonkPoseidon2ZkNoIpa,
            session_binding,
            proofs,
        ),
        Err(error) if error.reason() == ZkErrorReason::StageMismatch
    ));
    Ok(())
}

#[test]
fn common_credential_root_presentation_owner_rejects_invalid_session_binding() -> Result<(), ZkError>
{
    let decoded = admit_presentation(presentation(
        ZkCommonCredentialRootPersonaMode::PrivatePersona,
    ))?;
    let (persona_mode, credential_hash_algorithm, proof_suite, mut session_binding, proofs) =
        decoded.into_parts();
    session_binding.nonce_hash = [0; 32];

    assert!(matches!(
        ZkCommonCredentialRootPresentation::try_from_raw_packages(
            persona_mode,
            credential_hash_algorithm,
            proof_suite,
            session_binding,
            proofs,
        ),
        Err(error) if error.reason() == ZkErrorReason::BindingMismatch
    ));
    Ok(())
}
