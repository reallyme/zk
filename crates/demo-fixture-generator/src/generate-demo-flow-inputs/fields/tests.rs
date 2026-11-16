// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{FixtureError, ProverFields};
use crate::{stage_input::stage_witness_input, PROFILE_CREDENTIAL_SUBJECT_CLAIM, STAGE_SESSION};

#[test]
fn witness_fixture_rejects_missing_or_malformed_required_bytes() {
    let mut fields = ProverFields {
        values: toml::map::Map::new(),
    };
    assert!(matches!(
        stage_witness_input(PROFILE_CREDENTIAL_SUBJECT_CLAIM, STAGE_SESSION, &fields),
        Err(FixtureError::MissingField)
    ));

    let mut challenge = vec![toml::Value::Integer(0); 31];
    challenge.push(toml::Value::Integer(256));
    fields
        .values
        .insert(String::from("challenge"), toml::Value::Array(challenge));
    assert!(matches!(
        stage_witness_input(PROFILE_CREDENTIAL_SUBJECT_CLAIM, STAGE_SESSION, &fields),
        Err(FixtureError::Decode)
    ));
}
