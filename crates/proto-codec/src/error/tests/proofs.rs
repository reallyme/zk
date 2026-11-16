// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::EnumValue;
use reallyme_zk_api::errors::{ZkError, ZkErrorReason};

use super::{error_from_proto, error_to_proto, pb};
use pb::__buffa::oneof::zk_error::Detail;

#[kani::proof]
#[kani::unwind(8)]
fn structured_error_accepts_exactly_the_canonical_reason_and_detail() {
    let (top_level_code, detail_code): (i32, i32) = kani::any();
    let detail = arbitrary_detail(detail_code);
    let reason = EnumValue::from(top_level_code);
    let domain = u32::try_from(top_level_code)
        .ok()
        .and_then(|code| ZkErrorReason::from_reason_code(code).ok())
        .map(ZkError::new);

    // The existing reason-code contract and the produced wire value define the
    // admitted pairs. Quantify over raw enums so unknown numbers and a known
    // detail under the wrong oneof arm are also checked.
    let expected = domain.filter(|error| {
        let canonical = error_to_proto(*error);
        canonical.reason == reason && canonical.detail == detail
    });
    let missing_detail = detail.is_none();
    let supplied = pb::ZkError {
        reason,
        detail,
        __buffa_unknown_fields: Default::default(),
    };
    let result = error_from_proto(supplied);
    assert_eq!(
        result,
        expected.ok_or(ZkError::new(ZkErrorReason::MalformedProtobuf))
    );
    kani::cover!(result.is_ok());
    kani::cover!(domain.is_some() && missing_detail && result.is_err());
    kani::cover!(domain.is_some() && detail_code == i32::MIN && !missing_detail && result.is_err());
    kani::cover!(top_level_code == i32::MIN && result.is_err());
}

fn arbitrary_detail(code: i32) -> Option<Detail> {
    // Keep the arms aligned with ZkError.detail in the protobuf schema.
    match kani::any::<u8>() {
        0 => Some(Detail::CircuitReason(EnumValue::from(code))),
        1 => Some(Detail::InputReason(EnumValue::from(code))),
        2 => Some(Detail::ProofReason(EnumValue::from(code))),
        3 => Some(Detail::BundleReason(EnumValue::from(code))),
        4 => Some(Detail::BindingReason(EnumValue::from(code))),
        5 => Some(Detail::ArtifactReason(EnumValue::from(code))),
        6 => Some(Detail::BackendReason(EnumValue::from(code))),
        7 => Some(Detail::TransportReason(EnumValue::from(code))),
        _ => None,
    }
}
