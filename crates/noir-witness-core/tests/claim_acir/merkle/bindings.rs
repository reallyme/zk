// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{
    circuit::{
        opcodes::{BlackBoxFuncCall, FunctionInput},
        Opcode,
    },
    native_types::Witness,
    AcirField, FieldElement as F,
};

use crate::layout::{ClaimInputs, DIGEST_BYTES, SIGNATURE_BYTES};

use super::{
    affine::{evaluate, Affine, Values},
    canonical, digest_range,
    equations::{Equations, DIVISION_BOUND_BITS},
    poseidon, sha, ClaimAcirError, ClaimAcirErrorReason, Digest, HashLane, Stage, BYTE_BITS,
};

#[path = "bindings/mutations.rs"]
pub(crate) mod mutations;

const ISSUER_SUBJECT_TAG: &[u8] = b"BINDSUB1";
const SESSION_TAG: &[u8] = b"SESSB1";
const CREDENTIAL_TAG: &[u8] = b"CREDB1";
const EXPIRY_BYTES: usize = size_of::<u64>();
const SHA_LENGTH_SUFFIX_BYTES: usize = 1 + size_of::<u64>();

pub(crate) fn prove(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    inputs: &ClaimInputs,
) -> Result<(), ClaimAcirError> {
    if F::modulus().bits() <= DIVISION_BOUND_BITS {
        return Err(ClaimAcirError(ClaimAcirErrorReason::UnsupportedField));
    }
    let equations = Equations::new(opcodes);
    let binding = &inputs.binding;
    let issuer_x = digest_range(binding.issuer_x)?;
    let issuer_y = digest_range(binding.issuer_y)?;
    let subject_x = digest_range(binding.subject_x)?;
    let subject_y = digest_range(binding.subject_y)?;
    let envelope = digest_range(binding.envelope)?;
    let root = digest_range(inputs.membership.root_start)?;
    let challenge = digest_range(binding.challenge)?;
    let audience = digest_range(binding.audience)?;
    let transaction = digest_range(binding.transaction)?;
    let signature_end = binding
        .signature
        .checked_add(SIGNATURE_BYTES)
        .ok_or(ClaimAcirError(ClaimAcirErrorReason::InvalidAbi))?;
    let signature = binding.signature..signature_end;
    let session_public = digest_range(binding.session)?;
    let credential_public = digest_range(binding.credential)?;

    let expiry = expiry_bytes(&equations, binding.expiry)?;
    let request = [&challenge[..], &audience, &transaction, &expiry];
    let issuer_preimage =
        Preimage::new(ISSUER_SUBJECT_TAG, [&envelope[..], &subject_x, &subject_y]);
    let session_preimage = Preimage::new(
        SESSION_TAG,
        [&subject_x[..], &subject_y].into_iter().chain(request),
    );
    let credential_preimage = Preimage::new(
        CREDENTIAL_TAG,
        [&issuer_x[..], &issuer_y, &envelope, &root]
            .into_iter()
            .chain(request),
    );

    let preimages = [&issuer_preimage, &session_preimage, &credential_preimage];
    if !preimages
        .iter()
        .flat_map(|preimage| preimage.symbols.keys())
        .copied()
        .chain(signature.clone().map(Witness))
        .all(|byte| equations.fits(byte, BYTE_BITS))
    {
        return Err(ClaimAcirError(ClaimAcirErrorReason::MissingByteRange));
    }

    let [issuer, session, credential] = match lane {
        HashLane::Poseidon2 => {
            let mut stages = poseidon::collect_stages(opcodes, &equations)?;
            stages.truncate(preimages.len());
            stages
                .try_into()
                .map_err(|_| ClaimAcirError(ClaimAcirErrorReason::InvalidBindingTrace))?
        }
        HashLane::Sha256 => sha_stages(
            opcodes,
            &equations,
            preimages.map(|preimage| preimage.bytes.len()),
        )?,
    };
    let checks = [
        (
            &issuer,
            &issuer_preimage,
            ClaimAcirErrorReason::InvalidIssuerSubjectHash,
        ),
        (
            &session,
            &session_preimage,
            ClaimAcirErrorReason::InvalidSessionHash,
        ),
        (
            &credential,
            &credential_preimage,
            ClaimAcirErrorReason::InvalidCredentialHash,
        ),
    ];
    for (stage, preimage, invalid) in checks {
        let before = opcodes
            // Shared SHA-256 words can be constructed before another
            // binding's compression. Their equations are still available.
            .get(..stage.end)
            .ok_or(ClaimAcirError(ClaimAcirErrorReason::InvalidBindingTrace))?;
        let mut values = equations.constants.clone();
        values.extend(preimage.symbols.clone());
        let valid = match lane {
            HashLane::Poseidon2 => poseidon::verify_hash(before, stage, values, &preimage.bytes),
            HashLane::Sha256 => {
                sha::verify_hash(before, stage, values, &preimage.symbols, &preimage.bytes)
            }
        };
        if !valid {
            return Err(ClaimAcirError(invalid));
        }
    }
    verify_signature(
        opcodes,
        &equations,
        &issuer_x,
        &issuer_y,
        signature.map(Witness),
        &issuer.digest,
    )?;
    for (position, ((session, session_public), (credential, credential_public))) in
        (0..DIGEST_BYTES).zip(
            session
                .digest
                .into_iter()
                .zip(session_public)
                .zip(credential.digest.into_iter().zip(credential_public)),
        )
    {
        if !equations.equal(session, session_public) {
            return Err(ClaimAcirError(
                ClaimAcirErrorReason::MissingSessionEquality { position },
            ));
        }
        if !equations.equal(credential, credential_public) {
            return Err(ClaimAcirError(
                ClaimAcirErrorReason::MissingCredentialEquality { position },
            ));
        }
    }
    if matches!(lane, HashLane::Poseidon2) {
        for (stage, next) in [
            (&issuer, Some(&session)),
            (&session, Some(&credential)),
            (&credential, None),
        ] {
            let end = next
                .and_then(|stage| stage.hashes.first())
                .copied()
                .unwrap_or(opcodes.len());
            let constraints = opcodes
                .get(stage.end..end)
                .ok_or(ClaimAcirError(ClaimAcirErrorReason::InvalidBindingTrace))?;
            if !canonical::prove(constraints, &stage.digest) {
                return Err(ClaimAcirError(ClaimAcirErrorReason::InvalidDigestEncoding));
            }
        }
    }
    Ok(())
}

pub(super) struct Preimage {
    pub(super) bytes: Vec<Affine>,
    pub(super) symbols: Values,
}

impl Preimage {
    pub(super) fn new<'a>(tag: &[u8], fields: impl IntoIterator<Item = &'a [Witness]>) -> Self {
        let mut bytes: Vec<_> = tag
            .iter()
            .copied()
            .map(|byte| Affine::constant(F::from(u32::from(byte))))
            .collect();
        let mut symbols = Values::new();
        for &witness in fields.into_iter().flatten() {
            let byte = Affine::witness(witness);
            bytes.push(byte.clone());
            symbols.insert(witness, byte);
        }
        Self { bytes, symbols }
    }
}

pub(super) fn expiry_bytes(
    equations: &Equations<'_>,
    expiry: Witness,
) -> Result<[Witness; EXPIRY_BYTES], ClaimAcirError> {
    unsigned_be_bytes(equations, expiry)
}

pub(super) fn unsigned_be_bytes<const N: usize>(
    equations: &Equations<'_>,
    input: Witness,
) -> Result<[Witness; N], ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidExpiryEncoding);
    let bits = u32::try_from(N)
        .ok()
        .and_then(|width| width.checked_mul(BYTE_BITS))
        .ok_or(invalid)?;
    if !equations.fits(input, bits) {
        return Err(ClaimAcirError(ClaimAcirErrorReason::MissingExpiryRange));
    }
    // The ABI field and each bounded quotient have a unique unsigned
    // division. In big-endian order select its high byte, the low byte of
    // each shifted quotient, and finally the low byte of expiry itself.
    let high_shift = bits.checked_sub(BYTE_BITS).ok_or(invalid)?;
    let high = equations
        .divisions(input, high_shift)
        .map(|division| division.quotient)
        .find(|byte| equations.fits(*byte, BYTE_BITS))
        .ok_or(invalid)?;
    let mut bytes = vec![high];
    for offset in (1..high_shift / BYTE_BITS).rev() {
        let shift = offset.checked_mul(BYTE_BITS).ok_or(invalid)?;
        let byte = equations
            .divisions(input, shift)
            .flat_map(|division| equations.divisions(division.quotient, BYTE_BITS))
            .map(|division| division.remainder)
            .next()
            .ok_or(invalid)?;
        bytes.push(byte);
    }
    let low = equations
        .divisions(input, BYTE_BITS)
        .find(|division| {
            equations
                .divisions(division.quotient, BYTE_BITS)
                .next()
                .is_none()
        })
        .ok_or(invalid)?
        .remainder;
    bytes.push(low);
    bytes.try_into().map_err(|_| invalid)
}

pub(super) fn sha_stages<const N: usize>(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    lengths: [usize; N],
) -> Result<[Stage; N], ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidBindingTrace);
    let mut positions = sha::compression_positions(opcodes);
    let mut stages = Vec::new();
    for length in lengths {
        let block_count = length
            .checked_add(SHA_LENGTH_SUFFIX_BYTES)
            .ok_or(invalid)?
            .div_ceil(sha::BLOCK_BYTES);
        let hashes: Vec<_> = positions.by_ref().take(block_count).collect();
        if hashes.len() != block_count {
            return Err(invalid);
        }
        let last = *hashes.last().ok_or(invalid)?;
        let Some(Opcode::BlackBoxFuncCall(BlackBoxFuncCall::Sha256Compression { outputs, .. })) =
            opcodes.get(last)
        else {
            return Err(invalid);
        };
        stages.push(Stage {
            end: last.checked_add(1).ok_or(invalid)?,
            digest: sha::digest_bytes(outputs.as_ref(), equations)?,
            hashes,
        });
    }
    stages.try_into().map_err(|_| invalid)
}

fn verify_signature(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    issuer_x: &Digest,
    issuer_y: &Digest,
    signature_bytes: impl ExactSizeIterator<Item = Witness>,
    digest: &Digest,
) -> Result<(), ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidIssuerSignatureWiring);
    let verifications: Vec<_> = opcodes
        .iter()
        .filter_map(|opcode| match opcode {
            Opcode::BlackBoxFuncCall(call @ BlackBoxFuncCall::EcdsaSecp256r1 { .. }) => Some(call),
            _ => None,
        })
        .collect();
    let [BlackBoxFuncCall::EcdsaSecp256r1 {
        public_key_x,
        public_key_y,
        signature,
        hashed_message,
        predicate,
        output,
    }] = verifications.as_slice()
    else {
        return Err(invalid);
    };
    if !matches_bytes(public_key_x.as_ref(), issuer_x.iter().copied(), equations)
        || !matches_bytes(public_key_y.as_ref(), issuer_y.iter().copied(), equations)
        || !matches_bytes(signature.as_ref(), signature_bytes, equations)
        || !matches_bytes(hashed_message.as_ref(), digest.iter().copied(), equations)
        || evaluate(*predicate, &equations.constants).and_then(|value| value.scalar())
            != Some(F::one())
    {
        return Err(invalid);
    }
    if equations.constants.get(output).and_then(Affine::scalar) != Some(F::one()) {
        return Err(ClaimAcirError(
            ClaimAcirErrorReason::MissingIssuerSignatureCheck,
        ));
    }
    Ok(())
}

pub(super) fn matches_bytes(
    opcode: &[FunctionInput<F>],
    expected: impl ExactSizeIterator<Item = Witness>,
    equations: &Equations<'_>,
) -> bool {
    opcode.len() == expected.len() && opcode.iter().zip(expected)
        .all(|(input, byte)| matches!(input, FunctionInput::Witness(witness) if equations.equal(*witness, byte)))
}
