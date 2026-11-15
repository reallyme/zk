// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    circuits::ZkCircuitStage, common_root::ZkCommonCredentialRootPersonaMode as Mode,
};
use reallyme_zk_noir_witness_core::{
    circuits::{
        common_credential_root_v1_public_session as public,
        private_persona_claim_v1_session as private,
    },
    AudienceHash, ChallengeNonceHash, PersonaFreshSignature, PersonaSessionAuthorization,
    PersonaSignature, PublicPersonaSessionAuthorization, SecretInputs, SessionBindingHash,
    SessionContext, TransactionDataHash, UnixTimestamp,
};

use super::{
    coordinates, fixture_error, hash, program, public_key, replace, request_table, sign, uint,
    value, ClaimAcirError, Coordinates, DigestBytes, HashLane, Program, PublicWitness, Reason,
    SigningKey, AUDIENCE, CHALLENGE, TRANSACTION,
};

const PRIVATE_NAMES: [&str; 5] = [
    "challenge",
    "audience_hash",
    "transaction_data_hash",
    "expiry_unix",
    "session_binding",
];
const PUBLIC_NAMES: [&str; 7] = [
    "pk_persona_x",
    "pk_persona_y",
    "challenge",
    "audience_hash",
    "transaction_data_hash",
    "expiry_unix",
    "session_binding",
];

pub(super) fn binding(
    lane: HashLane,
    mode: Mode,
    persona: &Coordinates,
    expiry: u64,
) -> Result<DigestBytes, ClaimAcirError> {
    let tag = match mode {
        Mode::PublicPersona => b"PSESB1",
        Mode::PrivatePersona => b"PSESB2",
    };
    hash(
        lane,
        &[
            tag,
            &persona[0],
            &persona[1],
            &CHALLENGE,
            &AUDIENCE,
            &TRANSACTION,
            &expiry.to_be_bytes(),
        ],
    )
}

pub(super) fn check(
    lane: HashLane,
    mode: Mode,
    persona: &SigningKey,
    expiry: u64,
    expected_commitment: DigestBytes,
) -> Result<PublicWitness, ClaimAcirError> {
    let program = match mode {
        Mode::PublicPersona => program(
            lane,
            ZkCircuitStage::PublicSession,
            "public_session",
            "public_session",
            &PUBLIC_NAMES,
        )?,
        Mode::PrivatePersona => Program::load_compiled(
            lane,
            ZkCircuitStage::Session,
            "families/private_persona_claim_v1/session",
            "target/credential_private_persona_claim_v1_session.json",
            &PRIVATE_NAMES,
        )?,
    };
    let [x, y] = coordinates(persona)?;
    let actual = binding(lane, mode, &[x, y], expiry)?;
    if actual != expected_commitment {
        return Err(ClaimAcirError(Reason::CommonRootReferenceMismatch));
    }
    let tag = match mode {
        Mode::PublicPersona => b"PERS1",
        Mode::PrivatePersona => b"PERS2",
    };
    let digest = hash(
        lane,
        &[
            tag,
            &CHALLENGE,
            &AUDIENCE,
            &TRANSACTION,
            &expiry.to_be_bytes(),
        ],
    )?;
    let signature = sign(persona, &digest)?;
    let mut expected = request_table()?;
    expected.insert("expiry_unix".into(), uint(expiry));
    expected.insert("session_binding".into(), value(actual)?);
    expected.insert("pk_persona_x".into(), value(x)?);
    expected.insert("pk_persona_y".into(), value(y)?);
    let session_context = SessionContext {
        challenge_nonce_hash: ChallengeNonceHash::new(CHALLENGE),
        audience_hash: AudienceHash::new(AUDIENCE),
        transaction_data_hash: TransactionDataHash::new(TRANSACTION),
        expiry_unix: UnixTimestamp::new(expiry),
        session_binding_hash: SessionBindingHash::new(actual),
    };
    let generated = match mode {
        Mode::PublicPersona => {
            expected.insert("persona_fresh_sig".into(), value(signature.as_slice())?);
            public::generate_witness_from_artifact_json(
                program.json()?,
                &public::CommonCredentialRootV1PublicSessionInputs {
                    public_inputs: public::CommonCredentialRootV1PublicSessionPublicInputs {
                        persona_public_key: public_key([x, y]),
                        session_context,
                    },
                    private_inputs: SecretInputs::new(
                        public::CommonCredentialRootV1PublicSessionPrivateInputs {
                            authorization: PublicPersonaSessionAuthorization {
                                persona_fresh_signature: PersonaFreshSignature::new(signature),
                            },
                        },
                    ),
                },
            )
        }
        Mode::PrivatePersona => {
            expected.insert("persona_sig".into(), value(signature.as_slice())?);
            private::generate_witness_from_artifact_json(
                program.json()?,
                &private::PrivatePersonaClaimV1SessionInputs {
                    public_inputs: private::PrivatePersonaClaimV1SessionPublicInputs {
                        session_context,
                    },
                    private_inputs: SecretInputs::new(
                        private::PrivatePersonaClaimV1SessionPrivateInputs {
                            authorization: PersonaSessionAuthorization {
                                persona_public_key: public_key([x, y]),
                                persona_signature: PersonaSignature::new(signature),
                            },
                        },
                    ),
                },
            )
        }
    };
    let observed = program.capture(generated, &expected, expiry)?;
    // Give the changed request its exact new binding while retaining the
    // original signature. Its failure exercises the signed expiry check.
    let later = expiry.checked_add(1).ok_or_else(fixture_error)?;
    replace(&mut expected, "expiry_unix", uint(later))?;
    replace(
        &mut expected,
        "session_binding",
        value(binding(lane, mode, &[x, y], later)?)?,
    )?;
    program.reject(&expected, "session signature for a different expiry")?;
    Ok(observed)
}
