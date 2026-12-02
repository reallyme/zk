// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;

use reallyme_openid4vp_dcql::QueryId;
use reallyme_openid4vp_types::{AuthorizationResponse, PresentationValue};
use zeroize::Zeroizing;

use crate::error::HarnessError;

pub(crate) fn authorization_response<const N: usize>(
    presentations: [(&str, PresentationValue); N],
) -> Result<AuthorizationResponse, HarnessError> {
    let mut vp_token = BTreeMap::new();
    for (query_id, value) in presentations {
        if vp_token
            .insert(QueryId::parse(query_id)?, vec![value])
            .is_some()
        {
            return Err(HarnessError::AmbiguousField);
        }
    }
    Ok(AuthorizationResponse {
        vp_token,
        state: None,
    })
}

pub(crate) fn direct_post_body<const N: usize>(
    presentations: [(&str, PresentationValue); N],
) -> Result<Vec<u8>, HarnessError> {
    let response = authorization_response(presentations)?;
    // OpenID4VP owns the VP-token shape and presentation representations. The
    // fixture adapter only puts that typed value into the standard form field.
    let encoded = Zeroizing::new(serde_json::to_string(&response.vp_token)?);
    Ok(url::form_urlencoded::Serializer::new(String::new())
        .append_pair("vp_token", encoded.as_str())
        .finish()
        .into_bytes())
}

#[cfg(test)]
#[path = "body_tests.rs"]
mod body_tests;
