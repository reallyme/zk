// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Independent v1 compact field coordinates for descriptor admission.

#![cfg(any(kani, test))]

use core::ops::Range;

use crate::circuits::ZkCircuitStage;

use super::ZkPublicInputName as Name;

type Field = (Name, Range<usize>);

const SESSION: &[Field] = &[
    (Name::Challenge, 0..32),
    (Name::AudienceHash, 32..64),
    (Name::TransactionDataHash, 64..96),
    (Name::ExpiryUnix, 96..104),
    (Name::SessionBinding, 104..136),
];
const PREFIX: &[Field] = &[
    (Name::IssuerPublicKeyX, 0..32),
    (Name::IssuerPublicKeyY, 32..64),
    (Name::Challenge, 64..96),
    (Name::AudienceHash, 96..128),
    (Name::TransactionDataHash, 128..160),
    (Name::ExpiryUnix, 160..168),
];
const ENVELOPE: &[Field] = &[(Name::EnvelopeBinding, 168..200)];
const ROOT: &[Field] = &[
    (Name::EnvelopeBinding, 168..200),
    (Name::CredentialBinding, 200..232),
];
const CLAIM: &[Field] = &[
    (Name::SessionBinding, 168..200),
    (Name::CredentialBinding, 200..232),
    (Name::ValueLength, 232..236),
    (Name::Value, 236..300),
    (Name::ClaimNameHash, 300..332),
];
const BUNDLE: &[Field] = &[
    (Name::SessionBinding, 168..200),
    (Name::CredentialBinding, 200..232),
    (Name::BundleCount, 232..236),
    (Name::BundleHash, 236..268),
];

const EMPTY: &[Field] = &[];

#[cfg(kani)]
pub(super) const DECODED_FIELDS: [Name; 14] = [
    Name::Challenge,
    Name::AudienceHash,
    Name::TransactionDataHash,
    Name::ExpiryUnix,
    Name::SessionBinding,
    Name::EnvelopeBinding,
    Name::CredentialBinding,
    Name::IssuerPublicKeyX,
    Name::IssuerPublicKeyY,
    Name::PersonaPublicKeyX,
    Name::PersonaPublicKeyY,
    Name::ValueLength,
    Name::Value,
    Name::ClaimNameHash,
];

pub(super) fn v1_layout(
    stage: ZkCircuitStage,
) -> Option<(&'static [Field], &'static [Field], usize)> {
    Some(match stage {
        ZkCircuitStage::Session => (SESSION, EMPTY, 136),
        ZkCircuitStage::CredentialEnvelope => (PREFIX, ENVELOPE, 200),
        ZkCircuitStage::CredentialRoot => (PREFIX, ROOT, 232),
        ZkCircuitStage::Claim => (PREFIX, CLAIM, 332),
        ZkCircuitStage::ClaimBundle4 => (PREFIX, BUNDLE, 268),
        _ => return None,
    })
}

#[cfg(kani)]
use super::ZkPublicInputDescriptor;
#[cfg(kani)]
use crate::circuits::{ZkCircuitFamily, ZkCircuitRef, ZkCredentialHashAlgorithm};

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(13)]
fn compact_descriptor_has_exact_v1_field_order_and_byte_ranges() {
    let case: u8 = kani::any();
    kani::assume(case <= 4);
    let stage = match case {
        0 => ZkCircuitStage::Session,
        1 => ZkCircuitStage::CredentialEnvelope,
        2 => ZkCircuitStage::CredentialRoot,
        3 => ZkCircuitStage::Claim,
        _ => ZkCircuitStage::ClaimBundle4,
    };
    let (prefix, suffix, length) = v1_layout(stage).expect("fixture covers all compact stages");
    let circuit = ZkCircuitRef {
        credential_hash_algorithm: if kani::any() {
            ZkCredentialHashAlgorithm::Sha256
        } else {
            ZkCredentialHashAlgorithm::Poseidon2
        },
        family: if kani::any() {
            ZkCircuitFamily::PrivatePersonaClaimV1
        } else {
            ZkCircuitFamily::CredentialSubjectClaimV1
        },
        stage,
        revision: 1,
    };
    let descriptor = ZkPublicInputDescriptor::for_circuit(circuit).expect("v1 layout exists");
    let count = prefix.len() + suffix.len();
    assert_eq!(descriptor.encoded_len(), Ok(length));
    assert_eq!(descriptor.fields().len(), count);

    // One symbolic position covers every descriptor field without iterating
    // and recomputing all ranges in the same model-checking path.
    let position: usize = kani::any();
    kani::assume(position < count);
    let (name, expected) = if position < prefix.len() {
        &prefix[position]
    } else {
        &suffix[position - prefix.len()]
    };
    assert_eq!(descriptor.fields()[position].name, *name);
    assert_eq!(descriptor.field_range(*name), Ok(expected.clone()));
    assert_eq!(
        descriptor.fields()[position].input_type.encoded_len(),
        expected.len()
    );

    // The decoder also depends on exact absence for optional fields that
    // the ABI does not expose, including both persona coordinates.
    let index: usize = kani::any();
    kani::assume(index < DECODED_FIELDS.len());
    let name = DECODED_FIELDS[index];
    let expected = prefix
        .iter()
        .chain(suffix)
        .find(|(field, _)| *field == name)
        .map(|(_, range)| range.clone());
    let actual = descriptor.field_range(name);
    match expected {
        Some(range) => {
            assert_eq!(actual, Ok(range));
        }
        None => {
            assert!(
                matches!(actual, Err(error) if error.reason() == crate::errors::ZkErrorReason::InvalidPublicInputName)
            );
        }
    }
    kani::cover!(case == 0 && position == 0);
    kani::cover!(case == 3 && position == 10);
    kani::cover!(case == 4 && position == 9);
}
