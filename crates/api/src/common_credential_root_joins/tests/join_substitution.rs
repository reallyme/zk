// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    check_common_credential_root_v1_joins, reason, set_bytes, Fixture, ZkError, ZkErrorReason,
};
use crate::{
    circuits::ZkCredentialHashAlgorithm,
    common_root::{
        ZkCommonCredentialRootPersonaMode, ZkCommonCredentialRootProofSlot as Slot,
        ZkCommonCredentialRootPublicInputs, ZkCommonCredentialRootRawPublicInputs,
    },
};

#[test]
fn independently_consistent_requests_cannot_supply_each_others_slots() -> Result<(), ZkError> {
    for &mode in ZkCommonCredentialRootPersonaMode::ALL {
        let active = Fixture::new(mode);
        for (field, foreign_value) in [[0xe1; 32], [0xe2; 32], [0xe3; 32]].into_iter().enumerate() {
            let mut foreign = Fixture::new(mode);
            let mut foreign_policy = foreign.policy();
            match field {
                0 => foreign_policy.challenge = foreign_value,
                1 => foreign_policy.audience_hash = foreign_value,
                _ => foreign_policy.transaction_data_hash = foreign_value,
            }
            for &slot in Slot::ALL {
                let (stream, start) = request_stream(&mut foreign, slot);
                set_bytes(stream, start + field * 32, &foreign_value);
            }
            for &lane in ZkCredentialHashAlgorithm::ALL {
                check_raw_abi(&active, lane)?;
                check_raw_abi(&foreign, lane)?;
                check_common_credential_root_v1_joins(active.inputs(), active.policy())?;
                check_common_credential_root_v1_joins(foreign.inputs(), foreign_policy)?;
                for &slot in Slot::ALL {
                    let mut mixed = active.inputs();
                    *stream(&mut mixed, slot) = *stream(&mut foreign.inputs(), slot);
                    assert_eq!(
                        reason(check_common_credential_root_v1_joins(mixed, active.policy())),
                        Some(ZkErrorReason::BindingMismatch),
                        "{lane:?} {mode:?} {slot:?} request field {field}"
                    );
                }
            }
        }
    }
    Ok(())
}

fn check_raw_abi(fixture: &Fixture, lane: ZkCredentialHashAlgorithm) -> Result<(), ZkError> {
    let mut inputs = fixture.inputs();
    for &slot in Slot::ALL {
        ZkCommonCredentialRootRawPublicInputs::try_copy_from_slice(
            fixture.mode.source_ref(lane, slot),
            stream(&mut inputs, slot),
        )?;
    }
    Ok(())
}

fn request_stream(fixture: &mut Fixture, slot: Slot) -> (&mut [u8], usize) {
    let offset = if fixture.mode == ZkCommonCredentialRootPersonaMode::PublicPersona {
        64
    } else {
        0
    };
    match slot {
        Slot::RootAttestation => (&mut fixture.attestation, 98),
        Slot::RootStatus => (&mut fixture.status, 0),
        Slot::Lineage0 => (&mut fixture.lineage[0], 0),
        Slot::Lineage1 => (&mut fixture.lineage[1], 0),
        Slot::SelectedClaim0 => (&mut fixture.claims[0], 64 + offset),
        Slot::SelectedClaim1 => (&mut fixture.claims[1], 64 + offset),
        Slot::Session => (&mut fixture.session, offset),
        Slot::IssuerCredentialStatus0 => (&mut fixture.issuer_status[0], 0),
        Slot::IssuerCredentialStatus1 => (&mut fixture.issuer_status[1], 0),
    }
}

fn stream<'a, 'b>(
    inputs: &'a mut ZkCommonCredentialRootPublicInputs<'b>,
    slot: Slot,
) -> &'a mut &'b [u8] {
    match slot {
        Slot::RootAttestation => &mut inputs.attestation,
        Slot::RootStatus => &mut inputs.status,
        Slot::Lineage0 => &mut inputs.lineage[0],
        Slot::Lineage1 => &mut inputs.lineage[1],
        Slot::SelectedClaim0 => &mut inputs.selected_claim[0],
        Slot::SelectedClaim1 => &mut inputs.selected_claim[1],
        Slot::Session => &mut inputs.session,
        Slot::IssuerCredentialStatus0 => &mut inputs.issuer_credential_status[0],
        Slot::IssuerCredentialStatus1 => &mut inputs.issuer_credential_status[1],
    }
}
