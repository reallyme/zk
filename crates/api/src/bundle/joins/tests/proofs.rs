// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    require_optional_consistent, CommitmentJoins, StatementJoins, ZkClaimedStatement,
    ZkDecodedPublicInputs, ZkErrorReason, ZkIssuerPublicKey, ZkPersonaPublicKey, HASH_BYTES,
    VALUE_BYTES,
};

// The single-step invariant applies from an empty accumulator and after every
// successful observation. Missing fields preserve it. A conflict cannot be
// hidden by an intermediate stage that omits the field.
#[kani::proof]
#[kani::unwind(65)]
fn optional_byte_fields_preserve_the_first_value_and_reject_every_conflict() {
    assert_agreement_step::<[u8; HASH_BYTES]>(kani::any(), kani::any());
    assert_agreement_step::<[u8; VALUE_BYTES]>(kani::any(), kani::any());
}

#[kani::proof]
#[kani::unwind(65)]
fn optional_keys_and_scalars_use_the_same_agreement_rule() {
    assert_agreement_step::<u64>(kani::any(), kani::any());
    assert_agreement_step::<u32>(kani::any(), kani::any());
    assert_agreement_step(arbitrary_issuer(), arbitrary_issuer());
    assert_agreement_step(arbitrary_persona(), arbitrary_persona());
}

fn assert_agreement_step<T: Copy + Eq>(prior: Option<T>, incoming: Option<T>) {
    let mut slot = prior;
    let actual = require_optional_consistent(&mut slot, incoming);
    assert_eq!(
        actual.map_err(|error| error.reason()),
        expected_result(conflict(prior, incoming))
    );
    assert!(slot == prior.or(incoming));
}

// Observe one decoded stage at a time with an arbitrary history. The other
// proof checks the invariant independently of the stage and input layout.
#[kani::proof]
#[kani::unwind(65)]
#[kani::stub(<CommitmentJoins as core::ops::Drop>::drop, drop_commitments)]
#[kani::stub(<ZkDecodedPublicInputs as core::ops::Drop>::drop, drop_decoded)]
fn baseline_commitment_joins_map_every_decoded_field_to_its_own_slot() {
    let stage: ZkDecodedPublicInputs = kani::any();
    let (expiry, session, envelope, credential) = kani::any();
    let mut joins = CommitmentJoins {
        expiry,
        session,
        envelope,
        credential,
    };
    let next_expiry = Some(stage.expiry_unix());
    let mismatch = conflict(expiry, next_expiry)
        || conflict(session, stage.session_binding())
        || conflict(envelope, stage.envelope_binding())
        || conflict(credential, stage.credential_binding());
    let actual = joins.observe(&stage);
    assert_eq!(
        actual.map_err(|error| error.reason()),
        expected_result(mismatch)
    );
    if actual.is_ok() {
        assert_eq!(joins.expiry, expiry.or(next_expiry));
        assert_eq!(joins.session, session.or(stage.session_binding()));
        assert_eq!(joins.envelope, envelope.or(stage.envelope_binding()));
        assert_eq!(joins.credential, credential.or(stage.credential_binding()));
    }
    kani::cover!(actual.is_ok());
    kani::cover!(actual.is_err());
}

#[kani::proof]
#[kani::unwind(65)]
#[kani::stub(<StatementJoins as core::ops::Drop>::drop, drop_statement)]
#[kani::stub(<ZkDecodedPublicInputs as core::ops::Drop>::drop, drop_decoded)]
fn baseline_statement_joins_preserve_key_roles_and_route_the_claim_fields() {
    let stage: ZkDecodedPublicInputs = kani::any();
    let issuer = arbitrary_issuer();
    let persona = arbitrary_persona();
    let (credential, claim_name, claim_value, claim_length, expiry) = kani::any();
    let mut joins = StatementJoins {
        issuer,
        persona,
        credential,
        claim_name,
        claim_value,
        claim_length,
        expiry,
    };
    let next_issuer = stage.issuer_key.map(|coordinates| ZkIssuerPublicKey {
        x: coordinates.x,
        y: coordinates.y,
    });
    let next_persona = stage.persona_key.map(|coordinates| ZkPersonaPublicKey {
        x: coordinates.x,
        y: coordinates.y,
    });
    let next_expiry = Some(stage.expiry_unix());
    let mismatch = conflict(issuer, next_issuer)
        || conflict(persona, next_persona)
        || conflict(credential, stage.credential_binding())
        || conflict(claim_name, stage.claim_name_hash())
        || conflict(claim_value, stage.value())
        || conflict(claim_length, stage.value_length())
        || conflict(expiry, next_expiry);
    let actual = joins.observe(&stage);
    assert_eq!(
        actual.map_err(|error| error.reason()),
        expected_result(mismatch)
    );
    if actual.is_ok() {
        assert_eq!(joins.issuer, issuer.or(next_issuer));
        assert_eq!(joins.persona, persona.or(next_persona));
        assert_eq!(joins.credential, credential.or(stage.credential_binding()));
        assert_eq!(joins.claim_name, claim_name.or(stage.claim_name_hash()));
        assert_eq!(joins.claim_value, claim_value.or(stage.value()));
        assert_eq!(joins.claim_length, claim_length.or(stage.value_length()));
        assert_eq!(joins.expiry, expiry.or(next_expiry));
    }
    kani::cover!(actual.is_ok());
    kani::cover!(actual.is_err());
}

#[kani::proof]
#[kani::unwind(66)]
#[kani::stub(<StatementJoins as core::ops::Drop>::drop, drop_statement)]
#[kani::stub(<ZkClaimedStatement as core::ops::Drop>::drop, drop_claimed)]
fn baseline_claimed_statement_requires_every_mandatory_join_and_preserves_values() {
    let issuer = arbitrary_issuer();
    let persona = arbitrary_persona();
    let (credential, claim_name, claim_value, claim_length, expiry) = kani::any();
    let joins = StatementJoins {
        issuer,
        persona,
        credential,
        claim_name,
        claim_value,
        claim_length,
        expiry,
    };
    let complete = issuer.zip(credential).zip(claim_name).zip(expiry);
    let value = claim_value.zip(claim_length).and_then(|(bytes, length)| {
        let length = usize::try_from(length).ok()?;
        let tail = bytes.get(length..)?;
        (length > 0 && tail.iter().all(|byte| *byte == 0)).then_some((bytes, length))
    });
    let actual = joins.into_statement();
    if let Some(((((issuer, credential), claim_name), expiry), (bytes, length))) =
        complete.zip(value)
    {
        assert!(actual.is_ok());
        if let Ok(statement) = actual {
            assert_eq!(statement.issuer(), issuer);
            assert_eq!(statement.persona(), persona);
            assert_eq!(statement.credential_binding(), credential);
            assert_eq!(statement.claim_name_hash(), claim_name);
            assert_eq!(statement.presentation_expiry_unix(), expiry);
            assert!(statement.claim_value() == &bytes[..length]);
        }
        kani::cover!(persona.is_none());
        kani::cover!(persona.is_some());
    } else {
        assert!(
            matches!(actual, Err(error) if error.reason() == ZkErrorReason::InvalidProofEncoding)
        );
    }
}

fn conflict<T: Eq>(prior: Option<T>, incoming: Option<T>) -> bool {
    prior.zip(incoming).is_some_and(|(a, b)| a != b)
}

fn expected_result(mismatch: bool) -> Result<(), ZkErrorReason> {
    if mismatch {
        Err(ZkErrorReason::BindingMismatch)
    } else {
        Ok(())
    }
}

fn arbitrary_issuer() -> Option<ZkIssuerPublicKey> {
    kani::any::<bool>().then(|| ZkIssuerPublicKey {
        x: kani::any(),
        y: kani::any(),
    })
}

fn arbitrary_persona() -> Option<ZkPersonaPublicKey> {
    kani::any::<bool>().then(|| ZkPersonaPublicKey {
        x: kani::any(),
        y: kani::any(),
    })
}

// Erasure happens after observation. These models leave Rust field drops in
// place and omit overwriting the fixture bytes after their final read.
#[allow(dead_code, reason = "Used by the Kani stub resolver")]
fn drop_commitments(_: &mut CommitmentJoins) {}

#[allow(dead_code, reason = "Used by the Kani stub resolver")]
fn drop_statement(_: &mut StatementJoins) {}

#[allow(dead_code, reason = "Used by the Kani stub resolver")]
fn drop_decoded(_: &mut ZkDecodedPublicInputs) {}

#[allow(dead_code, reason = "Used by the Kani stub resolver")]
fn drop_claimed(_: &mut ZkClaimedStatement) {}
