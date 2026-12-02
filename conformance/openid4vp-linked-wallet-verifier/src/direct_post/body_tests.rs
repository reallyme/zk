// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_openid4vp_types::{PresentationValue, VpToken};
use serde_json::json;

use super::direct_post_body;
use crate::error::HarnessError;

#[test]
fn typed_token_preserves_json_and_compact_presentations() -> Result<(), HarnessError> {
    let body = direct_post_body([
        (
            "compact",
            PresentationValue::Compact("a.b.c+space value".to_owned()),
        ),
        (
            "structured",
            PresentationValue::Json(json!({"fixture": "&=+"})),
        ),
    ])?;
    let fields = url::form_urlencoded::parse(&body).collect::<Vec<_>>();
    assert_eq!(fields.len(), 1);
    assert_eq!(fields[0].0, "vp_token");
    let token: VpToken = serde_json::from_str(&fields[0].1)?;
    assert_eq!(token.len(), 2);
    let compact = token.iter().find(|(key, _)| key.as_str() == "compact");
    assert!(
        matches!(compact, Some((_, values)) if values == &[PresentationValue::Compact("a.b.c+space value".to_owned())])
    );
    Ok(())
}

#[test]
fn duplicate_query_ids_cannot_overwrite_an_earlier_presentation() {
    let result = direct_post_body([
        ("same", PresentationValue::Compact("first".to_owned())),
        ("same", PresentationValue::Compact("second".to_owned())),
    ]);
    assert!(matches!(result, Err(HarnessError::AmbiguousField)));
}

#[test]
fn malformed_query_ids_return_the_shared_typed_error() {
    let result = direct_post_body([("invalid id", PresentationValue::Compact("first".to_owned()))]);
    assert!(matches!(result, Err(HarnessError::Dcql(_))));
}
