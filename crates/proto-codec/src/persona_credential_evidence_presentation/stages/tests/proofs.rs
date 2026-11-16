// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::cell::Cell;

use reallyme_zk_api::errors::ZkErrorReason;

use super::{rejected, Reason, Stages, ZkError};

const CREDENTIAL_STAGES: usize = 4;
const TOTAL_STAGES: usize = 5;
const STATUS_POSITION: usize = CREDENTIAL_STAGES;
const SELECTED_CLAIM_POSITION: usize = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Wire {
    role: usize,
    bytes: [u8; 2],
}

#[derive(Debug, Eq, PartialEq)]
struct Decoded {
    from_wire: Wire,
    raw_input: u8,
}

#[derive(Debug, Eq, PartialEq)]
struct Receipt {
    holder: u8,
    selected_claim: Wire,
    receipt_code: u8,
}

#[derive(Clone, Copy, kani::Arbitrary)]
enum Authentication {
    Accepted,
    Missing,
    SignatureFailed,
    AlreadyConsumed,
    StoreUnavailable,
}

impl Authentication {
    const fn result(self) -> Result<(), Reason> {
        match self {
            Self::Accepted => Ok(()),
            Self::Missing => Err(Reason::InvalidEncoding),
            Self::SignatureFailed => Err(Reason::HolderAuthenticationFailed),
            Self::AlreadyConsumed => Err(Reason::NonceReplay),
            Self::StoreUnavailable => Err(Reason::ReplayStoreUnavailable),
        }
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn exact_packages_precede_authenticated_acceptance() {
    let present: [bool; TOTAL_STAGES] = kani::any();
    let convertible: [bool; TOTAL_STAGES] = kani::any();
    let bytes: [[u8; 2]; TOTAL_STAGES] = kani::any();
    let raw_inputs: [u8; TOTAL_STAGES] = kani::any();
    let wire: [Wire; TOTAL_STAGES] = core::array::from_fn(|role| Wire {
        role,
        bytes: bytes[role],
    });
    let decoded = |role| Decoded {
        from_wire: wire[role],
        raw_input: raw_inputs[role],
    };
    let package = |role: usize| present[role].then_some(wire[role]);
    let stages = Stages {
        issuer_envelope: package(0),
        claim_root: package(1),
        signed_validity: package(2),
        selected_claim: package(SELECTED_CLAIM_POSITION),
        current_state: package(STATUS_POSITION),
    };
    let backend_accepts: bool = kani::any();
    let transcript_capacity: bool = kani::any();
    let auth: Authentication = kani::any();
    let holder: u8 = kani::any();
    let receipt_code: u8 = kani::any();
    let receipt = || Receipt {
        holder,
        selected_claim: wire[SELECTED_CLAIM_POSITION],
        receipt_code,
    };
    let credentials_encoded = Cell::new(false);
    let status_encoded = Cell::new(false);
    let converted = Cell::new(0_usize);
    let verified = Cell::new(false);
    let authenticated = Cell::new(false);
    let result = stages
        .verify_and_authenticate(
            |issuer, root, validity, claim| {
                assert!(!credentials_encoded.replace(true));
                assert_eq!(converted.get(), 0);
                assert_eq!(
                    [*issuer, *root, *validity, *claim],
                    wire[..CREDENTIAL_STAGES]
                );
                if !transcript_capacity {
                    return Err(ZkError::new(ZkErrorReason::ResourceExhausted));
                }
                Ok([Some(*issuer), Some(*root), Some(*validity), Some(*claim)])
            },
            |status| {
                assert!(!status_encoded.replace(true));
                assert_eq!(converted.get(), CREDENTIAL_STAGES);
                assert_eq!(*status, wire[STATUS_POSITION]);
                [Some(*status), None, None, None]
            },
            |package| {
                let role = converted.get();
                assert!(role < TOTAL_STAGES);
                assert!(credentials_encoded.get());
                assert!(convertible[..role].iter().all(|value| *value));
                assert_eq!(status_encoded.get(), role == STATUS_POSITION);
                assert_eq!(package, wire[role]);
                converted.set(role + 1);
                if !convertible[role] {
                    return Err(ZkError::new(ZkErrorReason::StageMismatch));
                }
                Ok(decoded(role))
            },
            |proofs| {
                assert!(!verified.replace(true));
                assert_eq!(converted.get(), TOTAL_STAGES);
                assert_eq!(proofs.issuer_envelope, decoded(0));
                assert_eq!(proofs.claim_root, decoded(1));
                assert_eq!(proofs.signed_validity, decoded(2));
                assert_eq!(proofs.selected_claim, decoded(SELECTED_CLAIM_POSITION));
                assert_eq!(proofs.current_state, decoded(STATUS_POSITION));
                if !backend_accepts {
                    return Err(ZkError::new(ZkErrorReason::InvalidProof));
                }
                Ok(receipt())
            },
            |verified, evidence, status| {
                assert!(!authenticated.replace(true));
                assert_eq!(*verified, receipt());
                assert_eq!(
                    *evidence,
                    [Some(wire[0]), Some(wire[1]), Some(wire[2]), Some(wire[3])]
                );
                assert_eq!(*status, [Some(wire[STATUS_POSITION]), None, None, None]);
                auth.result().map_err(rejected)
            },
        )
        .map_err(|error| error.reason());

    let has_credentials = present[..CREDENTIAL_STAGES].iter().all(|value| *value);
    let credentials_converted =
        transcript_capacity && convertible[..CREDENTIAL_STAGES].iter().all(|value| *value);
    let has_status = has_credentials && credentials_converted && present[STATUS_POSITION];
    let can_verify = has_status && convertible[STATUS_POSITION];
    let can_authenticate = can_verify && backend_accepts;
    let expected = if !has_credentials {
        Err(Reason::InvalidEncoding)
    } else if !credentials_converted {
        Err(Reason::EvidenceRejected)
    } else if !has_status {
        Err(Reason::InvalidEncoding)
    } else if !can_authenticate {
        Err(Reason::EvidenceRejected)
    } else {
        auth.result().map(|()| receipt())
    };

    assert_eq!(result, expected);
    assert_eq!(credentials_encoded.get(), has_credentials);
    assert_eq!(status_encoded.get(), has_status);
    assert_eq!(verified.get(), can_verify);
    assert_eq!(authenticated.get(), can_authenticate);
    kani::cover!(result.is_ok());
    kani::cover!(has_credentials && !transcript_capacity && !verified.get());
    kani::cover!(has_credentials && !credentials_converted);
    kani::cover!(has_credentials && credentials_converted && !has_status);
    kani::cover!(has_status && !can_verify);
    kani::cover!(can_verify && !backend_accepts);
    kani::cover!(can_authenticate && result == Err(Reason::NonceReplay));
}
