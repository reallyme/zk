// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    circuits::{ZkCircuitFamily, ZkCircuitRef, ZkCircuitStage, ZkCredentialHashAlgorithm},
    errors::ZkErrorReason,
};

use super::{
    ZkPublicInputDescriptor, ZkPublicInputName, ZkPublicInputs, ZkSessionBinding,
    ABSENT_TRANSACTION_DATA_HASH, HASH_BYTES, MAX_PUBLIC_INPUT_BYTES,
};

mod fixed_reads;

// Pin the v1 contract independently of the descriptor and current-revision
// constant so a layout or registry change requires reviewing the proof scope.
const CLAIM_V1: ZkCircuitRef = ZkCircuitRef {
    credential_hash_algorithm: ZkCredentialHashAlgorithm::Poseidon2,
    family: ZkCircuitFamily::CredentialSubjectClaimV1,
    stage: ZkCircuitStage::Claim,
    revision: 1,
};
const CLAIM_V1_BYTES: usize = 332;
const ZERO_HASH: [u8; HASH_BYTES] = [0; HASH_BYTES];

#[kani::proof]
#[kani::unwind(33)]
fn claim_v1_rejects_invalid_request_digests() {
    let expected = ZkSessionBinding {
        nonce_hash: kani::any(),
        audience_hash: kani::any(),
        transaction_data_hash: kani::any(),
    };
    let valid = expected.nonce_hash != ZERO_HASH
        && expected.audience_hash != ZERO_HASH
        && expected
            .transaction_data_hash
            .is_none_or(|digest| digest != ZERO_HASH && digest != ABSENT_TRANSACTION_DATA_HASH);
    assert_eq!(
        expected
            .validate_for_circuit(CLAIM_V1)
            .map_err(|error| error.reason()),
        if valid {
            Ok(())
        } else {
            Err(ZkErrorReason::BindingMismatch)
        }
    );
}

// This comparison is also used after decoding other compact ABIs. Model both
// capability outcomes and all digest values, including those rejected by the
// preceding request validation. Unwinding includes the 32-byte loop exit.
#[kani::proof]
#[kani::unwind(33)]
fn decoded_session_binding_requires_matching_request_digests() {
    let expected = ZkSessionBinding {
        nonce_hash: kani::any(),
        audience_hash: kani::any(),
        transaction_data_hash: kani::any(),
    };
    let decoded = ZkSessionBinding {
        nonce_hash: kani::any(),
        audience_hash: kani::any(),
        transaction_data_hash: kani::any(),
    };
    let transaction_supported = kani::any();

    let digests_match = decoded.nonce_hash == expected.nonce_hash
        && decoded.audience_hash == expected.audience_hash;
    let transaction_matches = match (
        transaction_supported,
        expected.transaction_data_hash,
        decoded.transaction_data_hash,
    ) {
        (false, _, None) => true,
        (true, None, Some(actual)) => actual == ABSENT_TRANSACTION_DATA_HASH,
        (true, Some(expected), Some(actual)) => actual == expected,
        _ => false,
    };

    assert_eq!(
        expected
            .validate_decoded_binding(decoded, transaction_supported)
            .map_err(|error| error.reason()),
        if digests_match && transaction_matches {
            Ok(())
        } else {
            Err(ZkErrorReason::BindingMismatch)
        }
    );
}

// The 11-field claim descriptor is traversed by its length and range checks.
#[kani::proof]
#[kani::unwind(12)]
fn claim_v1_descriptor_enforces_layout_length_and_revision() {
    let revision: u32 = kani::any();
    let descriptor = ZkPublicInputDescriptor::for_circuit(ZkCircuitRef {
        revision,
        ..CLAIM_V1
    });
    if revision != CLAIM_V1.revision {
        assert!(matches!(
            descriptor,
            Err(error) if error.reason() == ZkErrorReason::UnsupportedCircuit
        ));
        return;
    }

    assert!(descriptor.is_ok(), "the selected v1 ABI must be registered");
    let Ok(descriptor) = descriptor else {
        return;
    };
    assert_eq!(
        descriptor.field_range(ZkPublicInputName::Challenge),
        Ok(64..96)
    );
    assert_eq!(
        descriptor.field_range(ZkPublicInputName::AudienceHash),
        Ok(96..128)
    );
    assert_eq!(
        descriptor.field_range(ZkPublicInputName::TransactionDataHash),
        Ok(128..160)
    );
    let length: usize = kani::any();
    assert_eq!(
        descriptor
            .validate_encoded_len(length)
            .map_err(|error| error.reason()),
        if length == CLAIM_V1_BYTES {
            Ok(())
        } else {
            Err(ZkErrorReason::InvalidProofEncoding)
        }
    );
}

#[kani::proof]
fn compact_public_input_transport_length_is_bounded() {
    let length: usize = kani::any();
    let expected = if length == 0 {
        Err(ZkErrorReason::EmptyInput)
    } else if (1..=MAX_PUBLIC_INPUT_BYTES).contains(&length) {
        Ok(())
    } else {
        Err(ZkErrorReason::PublicInputsTooLarge)
    };
    assert_eq!(
        ZkPublicInputs::validate_length(length).map_err(|error| error.reason()),
        expected
    );
}
