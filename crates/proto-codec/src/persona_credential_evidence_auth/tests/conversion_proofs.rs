// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    profile_from_proto, protocol_from_proto, reference::exact_digest, response_mode_from_proto,
    EnumValue, ZkPersonaCredentialEvidenceAuthReason as Reason,
    ZkPersonaCredentialEvidenceMode as Mode,
    ZkPersonaCredentialEvidenceRequestProtocol as Protocol,
    ZkPersonaCredentialEvidenceResponseMode as Response,
};

#[kani::proof]
#[kani::unwind(35)]
fn fixed_digest_conversion_accepts_only_exact_width() {
    let bytes: [u8; 256] = kani::any();
    let length = usize::from(kani::any::<u16>());
    kani::assume(length <= bytes.len());
    let digest = exact_digest(&bytes[..length]);
    if length == 32 {
        let position = usize::from(kani::any::<u8>());
        kani::assume(position < 32);
        assert_eq!(
            digest.expect("exact-width digest converts")[position],
            bytes[position]
        );
    } else {
        assert_eq!(
            digest.expect_err("every other width fails").reason(),
            Reason::InvalidField
        );
    }
    kani::cover!(length == 32);
    kani::cover!(length == 256);
}

#[kani::proof]
fn typed_enums_admit_exactly_the_defined_i32_values() {
    let raw: i32 = kani::any();
    let mode = profile_from_proto(&EnumValue::from(raw)).map_err(|err| err.reason());
    let protocol = protocol_from_proto(&EnumValue::from(raw)).map_err(|err| err.reason());
    let response = response_mode_from_proto(&EnumValue::from(raw)).map_err(|err| err.reason());
    assert_eq!(
        mode,
        match raw {
            1 => Ok(Mode::PublicPersonaV1),
            2 => Ok(Mode::PrivatePersonaOneTimeV1),
            _ => Err(Reason::InvalidField),
        }
    );
    assert_eq!(
        protocol,
        match raw {
            1 => Ok(Protocol::ReallyMeDirect),
            2 => Ok(Protocol::OpenId4Vp),
            _ => Err(Reason::InvalidField),
        }
    );
    assert_eq!(
        response,
        match raw {
            1 => Ok(Response::Direct),
            2 => Ok(Response::DirectPost),
            3 => Ok(Response::DirectPostJwt),
            4 => Ok(Response::Fragment),
            5 => Ok(Response::FormPost),
            6 => Ok(Response::DcApi),
            7 => Ok(Response::DcApiJwt),
            _ => Err(Reason::InvalidField),
        }
    );
    kani::cover!(raw == -1 && mode.is_err());
    kani::cover!(raw == i32::MAX && protocol.is_err());
    kani::cover!(raw == 7 && response.is_ok());
}
