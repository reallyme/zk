// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use p256::ecdsa::SigningKey;
use reallyme_zk_noir_witness_core::{
    circuits::{
        persona_credential_evidence_v1_claim_root as root,
        persona_credential_evidence_v1_issuer_envelope as envelope,
    },
    SecretInputs,
};
use toml::Table;

use super::super::super::{
    hash,
    prepared::{sign, uint},
    value,
};
use super::{
    Binding, ClaimAcirError, ClaimStatement, DigestBytes, HashLane, Program, PublicWitness, Stage,
    NONCE,
};

const PUBLIC_FIELDS: &[&str] = &[
    "pk_issuer_x",
    "pk_issuer_y",
    "holder_x",
    "holder_y",
    "token_nonce",
    "prepared_from",
    "prepared_until",
    "credential_binding",
];

pub(super) fn capture(
    lane: HashLane,
    issuer: &SigningKey,
    context: &Binding<'_>,
    statement: &ClaimStatement,
) -> Result<(PublicWitness, PublicWitness), ClaimAcirError> {
    let (public, private) = statement.parts();
    let Binding {
        issuer: &[issuer_x, issuer_y],
        holder: &[holder_x, holder_y],
        subject: &[subject_x, subject_y],
        envelope: &envelope_hash,
        root: &claims_root,
        nonce: &token_nonce,
        window: [prepared_from, prepared_until],
    } = *context;
    let credential_binding = context.digest(lane)?;
    let envelope_sig = sign(issuer, &envelope_hash)?;
    // The issuer signs this edge using SHA-256 in both lanes. The prepared
    // credential binding commits to the resulting root in the selected lane.
    let root_sig = sign(
        issuer,
        &hash(
            HashLane::Sha256,
            &[b"BINDMRK1", &envelope_hash, &claims_root],
        )?,
    )?;
    let table = Table::from_iter([
        ("pk_issuer_x".into(), value(issuer_x)?),
        ("pk_issuer_y".into(), value(issuer_y)?),
        ("holder_x".into(), value(holder_x)?),
        ("holder_y".into(), value(holder_y)?),
        ("token_nonce".into(), value(token_nonce)?),
        ("prepared_from".into(), uint(prepared_from)),
        ("prepared_until".into(), uint(prepared_until)),
        ("credential_binding".into(), value(credential_binding)?),
        ("envelope_hash".into(), value(envelope_hash)?),
        ("claims_root".into(), value(claims_root)?),
        ("pk_subject_x".into(), value(subject_x)?),
        ("pk_subject_y".into(), value(subject_y)?),
    ]);
    assert_eq!(credential_binding, public.credential_binding);
    let envelope = Program::load(
        lane,
        Stage::IssuerEnvelope,
        "issuer_envelope",
        PUBLIC_FIELDS,
    )?;
    let mut envelope_table = table.clone();
    envelope_table.insert(
        "issuer_envelope_sig".into(),
        value(envelope_sig.as_slice())?,
    );
    envelope_table.insert(
        "issuer_subject_bind_sig".into(),
        value(private.issuer_subject_binding_signature.as_slice())?,
    );
    let envelope_witness = envelope.capture(
        envelope::generate_witness_from_artifact_json(
            envelope.json()?,
            &envelope::PersonaCredentialEvidenceV1IssuerEnvelopeInputs {
                public_inputs: envelope::PersonaCredentialEvidenceV1IssuerEnvelopePublicInputs {
                    issuer_x,
                    issuer_y,
                    holder_x,
                    holder_y,
                    token_nonce,
                    prepared_from,
                    prepared_until,
                    credential_binding,
                },
                private_inputs: SecretInputs::new(
                    envelope::PersonaCredentialEvidenceV1IssuerEnvelopePrivateInputs {
                        envelope_hash,
                        claims_root,
                        subject_x,
                        subject_y,
                        issuer_envelope_signature: envelope_sig,
                        issuer_subject_binding_signature: private.issuer_subject_binding_signature,
                    },
                ),
            },
        ),
        &envelope_table,
        statement.index(),
    )?;

    let root = Program::load(lane, Stage::ClaimRoot, "claim_root", PUBLIC_FIELDS)?;
    let mut root_table = table;
    root_table.insert("issuer_root_bind_sig".into(), value(root_sig.as_slice())?);
    let root_witness = root.capture(
        root::generate_witness_from_artifact_json(
            root.json()?,
            &root::PersonaCredentialEvidenceV1ClaimRootInputs {
                public_inputs: root::PersonaCredentialEvidenceV1ClaimRootPublicInputs {
                    issuer_x,
                    issuer_y,
                    holder_x,
                    holder_y,
                    token_nonce,
                    prepared_from,
                    prepared_until,
                    credential_binding,
                },
                private_inputs: SecretInputs::new(
                    root::PersonaCredentialEvidenceV1ClaimRootPrivateInputs {
                        envelope_hash,
                        claims_root,
                        subject_x,
                        subject_y,
                        issuer_root_binding_signature: root_sig,
                    },
                ),
            },
        ),
        &root_table,
        statement.index(),
    )?;

    if token_nonce == NONCE {
        let zero_nonce = DigestBytes::default();
        let zero_context = Binding {
            nonce: &zero_nonce,
            ..*context
        };
        let binding = zero_context.digest(lane)?;
        for (program, original) in [(&envelope, &envelope_table), (&root, &root_table)] {
            // The issuer signatures cover the same credential in both cases.
            // Recompute the binding so it agrees with the zero nonce as well.
            let mut input = original.clone();
            input.insert("token_nonce".into(), value(zero_nonce)?);
            input.insert("credential_binding".into(), value(binding)?);
            program.reject(&input, "zero token nonce with matching credential binding")?;
        }
    }

    // Reuse well-formed issuer signatures over other transcripts. These
    // cases isolate the signed edge from the unchanged credential binding.
    for (program, table, field, signature) in [
        (
            &envelope,
            &mut envelope_table,
            "issuer_envelope_sig",
            root_sig,
        ),
        (&root, &mut root_table, "issuer_root_bind_sig", envelope_sig),
    ] {
        table.insert(field.into(), value(signature.as_slice())?);
        program.reject(table, field)?;
    }
    Ok((envelope_witness, root_witness))
}
