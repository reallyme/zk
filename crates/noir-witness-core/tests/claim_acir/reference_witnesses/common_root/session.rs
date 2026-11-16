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
    coordinates, fixture_error, hash, program, public_key, replace, sign, uint, value,
    ClaimAcirError, Coordinates, DigestBytes, HashLane, Program, PublicWitness, Reason, Request,
    SigningKey, AUDIENCE, TRANSACTION,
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
    request: Request,
) -> Result<DigestBytes, ClaimAcirError> {
    let tag = match mode {
        Mode::PublicPersona => b"PSESB1",
        Mode::PrivatePersona => b"PSESB2",
    };
    binding_with_tag(lane, tag, persona, expiry, request)
}

fn binding_with_tag(
    lane: HashLane,
    tag: &[u8; 6],
    persona: &Coordinates,
    expiry: u64,
    request: Request,
) -> Result<DigestBytes, ClaimAcirError> {
    hash(
        lane,
        &[
            tag,
            &persona[0],
            &persona[1],
            &request.challenge,
            &AUDIENCE,
            &TRANSACTION,
            &expiry.to_be_bytes(),
        ],
    )
}

fn authorization(
    lane: HashLane,
    tag: &[u8; 5],
    expiry: u64,
    request: Request,
) -> Result<DigestBytes, ClaimAcirError> {
    hash(
        lane,
        &[
            tag,
            &request.challenge,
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
    request: Request,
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
    let actual = binding(lane, mode, &[x, y], expiry, request)?;
    if actual != expected_commitment {
        return Err(ClaimAcirError(Reason::CommonRootReferenceMismatch));
    }
    let (tag, opposite_tag, opposite_mode, signature_field) = match mode {
        Mode::PublicPersona => (
            b"PERS1",
            b"PERS2",
            Mode::PrivatePersona,
            "persona_fresh_sig",
        ),
        Mode::PrivatePersona => (b"PERS2", b"PERS1", Mode::PublicPersona, "persona_sig"),
    };
    let signature = sign(persona, &authorization(lane, tag, expiry, request)?)?;
    let mut expected = request.table()?;
    expected.insert("expiry_unix".into(), uint(expiry));
    expected.insert("session_binding".into(), value(actual)?);
    expected.insert("pk_persona_x".into(), value(x)?);
    expected.insert("pk_persona_y".into(), value(y)?);
    expected.insert(signature_field.into(), value(signature.as_slice())?);
    let session_context = SessionContext {
        challenge_nonce_hash: ChallengeNonceHash::new(request.challenge),
        audience_hash: AudienceHash::new(AUDIENCE),
        transaction_data_hash: TransactionDataHash::new(TRANSACTION),
        expiry_unix: UnixTimestamp::new(expiry),
        session_binding_hash: SessionBindingHash::new(actual),
    };
    let generated = match mode {
        Mode::PublicPersona => public::generate_witness_from_artifact_json(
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
        ),
        Mode::PrivatePersona => private::generate_witness_from_artifact_json(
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
        ),
    };
    let observed = program.capture(generated, &expected, expiry)?;
    // Sign with the same key and request in each protocol. A rejection
    // then depends on the authorization transcript selected by the circuit.
    for (other_tag, description) in [
        (opposite_tag, "session signature for the other persona mode"),
        (b"SESS1", "credential-subject session signature"),
    ] {
        let other_signature = sign(persona, &authorization(lane, other_tag, expiry, request)?)?;
        replace(
            &mut expected,
            signature_field,
            value(other_signature.as_slice())?,
        )?;
        program.reject(&expected, description)?;
    }
    replace(&mut expected, signature_field, value(signature.as_slice())?)?;

    // Hold the valid signature fixed and change only the public commitment.
    let opposite_binding = binding(lane, opposite_mode, &[x, y], expiry, request)?;
    replace(&mut expected, "session_binding", value(opposite_binding)?)?;
    program.reject(&expected, "session binding for the other persona mode")?;
    let subject_binding = binding_with_tag(lane, b"SESSB1", &[x, y], expiry, request)?;
    replace(&mut expected, "session_binding", value(subject_binding)?)?;
    program.reject(&expected, "credential-subject session binding")?;

    // Give the changed request its exact new binding while retaining the
    // original signature. Its failure exercises the signed expiry check.
    let later = expiry.checked_add(1).ok_or_else(fixture_error)?;
    replace(&mut expected, "expiry_unix", uint(later))?;
    replace(
        &mut expected,
        "session_binding",
        value(binding(lane, mode, &[x, y], later, request)?)?,
    )?;
    program.reject(&expected, "session signature for a different expiry")?;
    Ok(observed)
}
