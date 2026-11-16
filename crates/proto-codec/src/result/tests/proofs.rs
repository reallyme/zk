// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::EnumValue;
use reallyme_zk_api::{
    common_root::ZkCommonCredentialRootPersonaMode as Mode,
    errors::{ZkError, ZkErrorReason},
    proofs::ZkProofSuite,
};

use super::{
    common_credential_root_verification_from_proto, pb, ZkCommonCredentialRootVerificationReport,
};

// These discriminants and the count describe the v1 wire contract
// independently of the generated conversions and verifier registry.
const PRIVATE: i32 = 1;
const PUBLIC: i32 = 2;
const PRODUCTION_SUITE: i32 = 1;
const REQUIRED_PROOFS: u8 = 9;

#[kani::proof]
fn common_root_verification_report_requires_exact_production_metadata() {
    let mode: i32 = kani::any();
    let suite: i32 = kani::any();
    let count: u32 = kani::any();
    let decoded =
        common_credential_root_verification_from_proto(pb::ZkCommonCredentialRootVerification {
            persona_mode: EnumValue::from(mode),
            verified_proof_count: count,
            proof_suite: EnumValue::from(suite),
            __buffa_unknown_fields: Default::default(),
        });
    let expected = match mode {
        PRIVATE | PUBLIC if count > u32::from(u8::MAX) => {
            Err(ZkError::new(ZkErrorReason::LengthOverflow))
        }
        PRIVATE | PUBLIC if count != u32::from(REQUIRED_PROOFS) => {
            Err(ZkError::new(ZkErrorReason::InvalidClaimProofBundle))
        }
        PRIVATE | PUBLIC if suite != PRODUCTION_SUITE => {
            Err(ZkError::new(ZkErrorReason::UnsupportedProofSuite))
        }
        PRIVATE => Ok(report(Mode::PrivatePersona)),
        PUBLIC => Ok(report(Mode::PublicPersona)),
        _ => Err(ZkError::new(ZkErrorReason::InvalidClaimProofBundle)),
    };
    assert_eq!(decoded, expected);
    let exact_count = count == u32::from(REQUIRED_PROOFS);
    kani::cover!(mode == PRIVATE && exact_count && suite == PRODUCTION_SUITE);
    kani::cover!(mode == PUBLIC && exact_count && suite == PRODUCTION_SUITE);
    kani::cover!(mode == PUBLIC && exact_count && suite == 2);
    kani::cover!(mode == PRIVATE && exact_count && suite < 0);
    kani::cover!(mode == PRIVATE && count == u32::MAX);
    kani::cover!(mode == PUBLIC && count == u32::from(u8::MAX));
    kani::cover!(mode < 0 && exact_count && suite == PRODUCTION_SUITE);
}

fn report(persona_mode: Mode) -> ZkCommonCredentialRootVerificationReport {
    ZkCommonCredentialRootVerificationReport {
        persona_mode,
        verified_proof_count: REQUIRED_PROOFS,
        proof_suite: ZkProofSuite::BarretenbergUltraHonkKeccakZkNoIpa,
    }
}
