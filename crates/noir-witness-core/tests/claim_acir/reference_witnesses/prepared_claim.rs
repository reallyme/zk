// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::persona_evidence::ZkPersonaCredentialEvidenceSourceStage as Stage;
use reallyme_zk_noir_witness_core::{
    circuits::persona_credential_evidence_v1_claim::generate_witness_from_artifact_json as generate_claim,
    WitnessErrorReason,
};
use toml::{Table, Value};

use super::{
    fixture_error,
    prepared::{compressed, key, opposite_key, Program, SIGNATURE_BYTES},
    value, ClaimAcirError, DigestBytes, HashLane, Reason, LEAVES, MAX_VALUE, SALT,
    SHA256_TRANSITION, SINGLE_BIT_CLAIM_SALT, ZERO_CLAIM_SALT,
};

use fixture::{Authorization, ClaimStatement, IssuerSubject, Opening, NONCE, WINDOW};

#[path = "prepared_claim/fixture.rs"]
mod fixture;
#[path = "prepared_claim/paired.rs"]
mod paired;

const PUBLIC_INPUTS: [&str; 11] = [
    "pk_issuer_x",
    "pk_issuer_y",
    "holder_x",
    "holder_y",
    "token_nonce",
    "prepared_from",
    "prepared_until",
    "credential_binding",
    "val_len",
    "val_pub",
    "name_hash",
];
const FIRST: usize = 0;
const LAST: usize = LEAVES - 1;

#[test]
#[ignore = "requires pinned Noir artifacts; run scripts/check-claim-acir.sh with prepared"]
fn prepared_evidence_acir_accepts_claim_reference_witnesses() -> Result<(), ClaimAcirError> {
    let keys = IssuerSubject::new()?;
    let personas = [key(17)?, key(21)?];
    let holders = [key(19)?, key(23)?];
    for pair in [&personas, &holders] {
        assert_eq!(compressed(&pair[0])?.first(), Some(&0x02));
        assert_eq!(compressed(&pair[1])?.first(), Some(&0x03));
    }

    for lane in [HashLane::Sha256, HashLane::Poseidon2] {
        let public = Program::load(lane, Stage::PublicClaim, "public_claim", &PUBLIC_INPUTS)?;
        let private = Program::load(lane, Stage::PrivateClaim, "private_claim", &PUBLIC_INPUTS)?;

        let public_mode = [
            Authorization::Public {
                persona: &personas[0],
            },
            Authorization::Public {
                persona: &personas[1],
            },
        ];
        let private_mode = [
            Authorization::Private {
                persona: &personas[0],
                holder: &holders[0],
            },
            Authorization::Private {
                persona: &personas[1],
                holder: &holders[1],
            },
            Authorization::Private {
                persona: &personas[0],
                holder: &holders[1],
            },
            Authorization::Private {
                persona: &personas[1],
                holder: &holders[0],
            },
        ];
        for (case, (length, index, salt)) in [
            (1, FIRST, SINGLE_BIT_CLAIM_SALT),
            (1, LAST, SALT),
            (SHA256_TRANSITION, 21, SALT),
            (SHA256_TRANSITION + 1, 42, SALT),
            (MAX_VALUE, FIRST, SALT),
            (MAX_VALUE, LAST, SALT),
        ]
        .into_iter()
        .enumerate()
        {
            let opening = Opening::with_salt(lane, length, index, salt)?;
            let window = if length == MAX_VALUE {
                [u64::MAX - 1, u64::MAX]
            } else {
                WINDOW
            };
            for (auth, program) in [
                (public_mode[case % public_mode.len()], &public),
                (private_mode[case % private_mode.len()], &private),
            ] {
                let statement = ClaimStatement::new(lane, &keys, auth, &opening, NONCE, window)?;
                accept(lane, program, statement)?;
            }
        }

        let first = Opening::new(lane, 1, FIRST)?;
        let last = Opening::new(lane, MAX_VALUE, LAST)?;
        for (auth, program) in [(public_mode[0], &public), (private_mode[0], &private)] {
            check_rejections(lane, &keys, auth, program, &first, &last)?;
        }

        // Both compiled private witnesses disclose the same eleven fields
        // while the authorized hidden persona and link signature change.
        let alternate_persona = Authorization::Private {
            persona: &personas[1],
            holder: &holders[0],
        };
        check_private_projection(
            lane,
            &keys,
            &private,
            &first,
            private_mode[0],
            alternate_persona,
        )?;
        check_private_authorization(
            lane,
            &keys,
            &private,
            &first,
            private_mode[0],
            private_mode[1],
        )?;

        for (auth, wrong_program) in [(public_mode[0], &private), (private_mode[0], &public)] {
            let statement = ClaimStatement::new(lane, &keys, auth, &first, NONCE, WINDOW)?;
            assert_eq!(
                generate_claim(wrong_program.json()?, &statement.into_inputs())
                    .err()
                    .map(|error| error.reason),
                Some(WitnessErrorReason::ArtifactAbiMismatch),
            );
        }
    }
    Ok(())
}

fn accept(
    lane: HashLane,
    program: &Program,
    statement: ClaimStatement,
) -> Result<Table, ClaimAcirError> {
    statement.compare_wallet(lane)?;
    let expected = statement.table()?;
    let index = statement.index();
    program.check(
        generate_claim(program.json()?, &statement.into_inputs()),
        &expected,
        index,
    )?;
    Ok(expected)
}

fn check_rejections(
    lane: HashLane,
    keys: &IssuerSubject,
    authorization: Authorization<'_>,
    program: &Program,
    first: &Opening,
    last: &Opening,
) -> Result<(), ClaimAcirError> {
    let original = ClaimStatement::new(lane, keys, authorization, first, NONCE, WINDOW)?.table()?;
    let last = ClaimStatement::new(lane, keys, authorization, last, NONCE, WINDOW)?.table()?;
    let mut wrong_value = [0_u8; MAX_VALUE];
    wrong_value[0] = 2;
    let mut dirty_tail = [0_u8; MAX_VALUE];
    dirty_tail[0] = 1;
    dirty_tail[MAX_VALUE - 1] = 1;
    for (base, label, field, replacement) in [
        (&original, "empty claim", "val_len", value(0_u32)?),
        (&last, "oversized claim", "val_len", value(MAX_VALUE + 1)?),
        (
            &original,
            "value inside the prefix",
            "val_pub",
            value(wrong_value.as_slice())?,
        ),
        (
            &original,
            "nonzero tail after the prefix",
            "val_pub",
            value(dirty_tail.as_slice())?,
        ),
        (
            &original,
            "name substitution",
            "name_hash",
            value([0xfb_u8; 32])?,
        ),
        (
            &original,
            "salt substitution",
            "salt",
            value([0x2b_u8; SALT.len()])?,
        ),
        (&original, "reversed path direction", "index", value(1_u32)?),
        (&last, "index exceeds the tree", "index", value(LEAVES)?),
        (
            &original,
            "issuer binding signature",
            "issuer_subject_bind_sig",
            value([0_u8; SIGNATURE_BYTES].as_slice())?,
        ),
        (
            &original,
            "subject link signature",
            "subject_link_sig",
            value([0_u8; SIGNATURE_BYTES].as_slice())?,
        ),
        (
            &original,
            "credential binding",
            "credential_binding",
            value(DigestBytes::default())?,
        ),
    ] {
        let mut altered = base.clone();
        replace(&mut altered, field, replacement)?;
        program.reject(&altered, label)?;
    }

    let shallow = ClaimStatement::new(
        lane,
        keys,
        authorization,
        &first.without_path(),
        NONCE,
        WINDOW,
    )?;
    program.reject(&shallow.table()?, "coherent depth-zero claim tree")?;
    let equal_endpoints =
        ClaimStatement::new(lane, keys, authorization, first, NONCE, [WINDOW[0]; 2])?;
    program.reject(&equal_endpoints.table()?, "fully signed empty interval")?;

    let zero_salt = Opening::with_salt(lane, 1, FIRST, ZERO_CLAIM_SALT)?;
    let statement = ClaimStatement::new(lane, keys, authorization, &zero_salt, NONCE, WINDOW)?;
    program.reject(
        &statement.table()?,
        "zero salt with matching root and binding",
    )?;
    let zero_nonce = ClaimStatement::new(
        lane,
        keys,
        authorization,
        first,
        DigestBytes::default(),
        WINDOW,
    )?;
    program.reject(
        &zero_nonce.table()?,
        "zero token nonce with matching binding and authorization",
    )?;

    let opposite = opposite_key(&keys.subject)?;
    let subject_linked = match authorization {
        Authorization::Public { .. } => Authorization::Public { persona: &opposite },
        Authorization::Private { holder, .. } => Authorization::Private {
            persona: &opposite,
            holder,
        },
    };
    let equal_subject_persona =
        ClaimStatement::new(lane, keys, subject_linked, first, NONCE, WINDOW)?;
    program.reject(
        &equal_subject_persona.table()?,
        "valid link to a persona with the subject x coordinate",
    )?;
    Ok(())
}

fn check_private_projection(
    lane: HashLane,
    keys: &IssuerSubject,
    program: &Program,
    first: &Opening,
    original: Authorization<'_>,
    alternate: Authorization<'_>,
) -> Result<(), ClaimAcirError> {
    let first_proof = accept(
        lane,
        program,
        ClaimStatement::new(lane, keys, original, first, NONCE, WINDOW)?,
    )?;
    let second_proof = accept(
        lane,
        program,
        ClaimStatement::new(lane, keys, alternate, first, NONCE, WINDOW)?,
    )?;
    if first_proof.get("pk_persona_x") == second_proof.get("pk_persona_x")
        || first_proof.get("subject_link_sig") == second_proof.get("subject_link_sig")
        || !PUBLIC_INPUTS
            .iter()
            .all(|name| first_proof.get(*name) == second_proof.get(*name))
    {
        return Err(ClaimAcirError(
            Reason::PreparedReferencePublicProjectionMismatch,
        ));
    }
    Ok(())
}

fn check_private_authorization(
    lane: HashLane,
    keys: &IssuerSubject,
    program: &Program,
    first: &Opening,
    original: Authorization<'_>,
    alternate: Authorization<'_>,
) -> Result<(), ClaimAcirError> {
    let Authorization::Private { persona, .. } = original else {
        return Err(fixture_error());
    };
    let Authorization::Private { holder, .. } = alternate else {
        return Err(fixture_error());
    };
    let different_holder = Authorization::Private { persona, holder };
    let original_table =
        ClaimStatement::new(lane, keys, original, first, NONCE, WINDOW)?.table()?;
    let original_signature = original_table
        .get("persona_token_auth_sig")
        .ok_or_else(fixture_error)?;
    let [from, until] = WINDOW;
    for (label, authorization, nonce, window) in [
        (
            "token authorization under a different holder",
            different_holder,
            NONCE,
            WINDOW,
        ),
        (
            "token authorization under a different nonce",
            original,
            [0x31; 32],
            WINDOW,
        ),
        (
            "token authorization under a different start",
            original,
            NONCE,
            [from + 1, until],
        ),
        (
            "token authorization under a different end",
            original,
            NONCE,
            [from, until + 1],
        ),
    ] {
        // This produces a coherent replacement credential binding. Only the
        // retained signature uses the original token authorization context.
        let mut replacement =
            ClaimStatement::new(lane, keys, authorization, first, nonce, window)?.table()?;
        replace(
            &mut replacement,
            "persona_token_auth_sig",
            original_signature.clone(),
        )?;
        program.reject(&replacement, label)?;
    }
    let opposite = opposite_key(persona)?;
    let reused_persona = Authorization::Private {
        persona,
        holder: &opposite,
    };
    let equal_keys = ClaimStatement::new(lane, keys, reused_persona, first, NONCE, WINDOW)?;
    program.reject(
        &equal_keys.table()?,
        "valid authorization for a holder with the hidden persona x coordinate",
    )?;
    Ok(())
}

fn replace(input: &mut Table, field: &str, replacement: Value) -> Result<(), ClaimAcirError> {
    let field = input.get_mut(field).ok_or_else(fixture_error)?;
    *field = replacement;
    Ok(())
}
