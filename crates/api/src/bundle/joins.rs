// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    claim_bundle::ZkClaimedStatement,
    errors::{ZkError, ZkErrorReason},
    keys::{ZkIssuerPublicKey, ZkPersonaPublicKey},
    proofs::ZkDecodedPublicInputs,
    public_inputs::{HASH_BYTES, VALUE_BYTES},
};

#[cfg(kani)]
#[path = "joins/tests/proofs.rs"]
mod proofs;

#[derive(Default, ZeroizeOnDrop)]
pub(super) struct CommitmentJoins {
    expiry: Option<u64>,
    session: Option<[u8; HASH_BYTES]>,
    envelope: Option<[u8; HASH_BYTES]>,
    credential: Option<[u8; HASH_BYTES]>,
}

impl CommitmentJoins {
    pub(super) fn observe(&mut self, stage: &ZkDecodedPublicInputs) -> Result<(), ZkError> {
        require_optional_consistent(&mut self.expiry, Some(stage.expiry_unix()))?;
        require_optional_consistent(&mut self.session, stage.session_binding())?;
        require_optional_consistent(&mut self.envelope, stage.envelope_binding())?;
        require_optional_consistent(&mut self.credential, stage.credential_binding())
    }
}

#[derive(Default)]
pub(crate) struct StatementJoins {
    issuer: Option<ZkIssuerPublicKey>,
    persona: Option<ZkPersonaPublicKey>,
    credential: Option<[u8; HASH_BYTES]>,
    claim_name: Option<[u8; HASH_BYTES]>,
    claim_value: Option<[u8; VALUE_BYTES]>,
    claim_length: Option<u32>,
    expiry: Option<u64>,
}

impl StatementJoins {
    pub(crate) fn observe(&mut self, stage: &ZkDecodedPublicInputs) -> Result<(), ZkError> {
        require_optional_consistent(&mut self.expiry, Some(stage.expiry_unix()))?;
        require_optional_consistent(
            &mut self.issuer,
            stage
                .issuer_key
                .map(|key| ZkIssuerPublicKey { x: key.x, y: key.y }),
        )?;
        require_optional_consistent(
            &mut self.persona,
            stage
                .persona_key
                .map(|key| ZkPersonaPublicKey { x: key.x, y: key.y }),
        )?;
        require_optional_consistent(&mut self.credential, stage.credential_binding())?;
        require_optional_consistent(&mut self.claim_name, stage.claim_name_hash())?;
        require_optional_consistent(&mut self.claim_value, stage.value())?;
        require_optional_consistent(&mut self.claim_length, stage.value_length())
    }

    pub(crate) fn into_statement(self) -> Result<ZkClaimedStatement, ZkError> {
        let missing = ZkError::new(ZkErrorReason::InvalidProofEncoding);
        ZkClaimedStatement::try_from_parts(
            self.issuer.ok_or(missing)?,
            self.persona,
            self.credential.ok_or(missing)?,
            self.claim_name.ok_or(missing)?,
            self.claim_value.ok_or(missing)?,
            self.claim_length.ok_or(missing)?,
            self.expiry.ok_or(missing)?,
        )
    }
}

impl Drop for StatementJoins {
    fn drop(&mut self) {
        if let Some(key) = &mut self.issuer {
            key.x.zeroize();
            key.y.zeroize();
        }
        if let Some(key) = &mut self.persona {
            key.x.zeroize();
            key.y.zeroize();
        }
        self.issuer = None;
        self.persona = None;
        self.credential.zeroize();
        self.claim_name.zeroize();
        self.claim_value.zeroize();
        self.claim_length.zeroize();
        self.expiry.zeroize();
    }
}

impl ZeroizeOnDrop for StatementJoins {}

// A stage can omit a field outside its ABI. Every stage that supplies it
// must agree with the first supplied value for the lifetime of the join.
pub(crate) fn require_optional_consistent<T: Copy + Eq>(
    slot: &mut Option<T>,
    value: Option<T>,
) -> Result<(), ZkError> {
    if let Some(value) = value {
        match slot {
            Some(existing) if *existing != value => {
                return Err(ZkError::new(ZkErrorReason::BindingMismatch));
            }
            Some(_) => {}
            None => *slot = Some(value),
        }
    }
    Ok(())
}
