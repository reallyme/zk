// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{Inline, MessageField, ProtoBox};
use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use reallyme_zk_api::{
    circuits::ZkCredentialHashAlgorithm as Hash,
    common_root::{
        common_credential_root_poseidon2_persona_session_authorization,
        common_credential_root_poseidon2_persona_session_binding,
        common_credential_root_sha256_persona_session_authorization,
        common_credential_root_sha256_persona_session_binding,
        derive_common_credential_root_credential_binding,
        ZkCommonCredentialRootCredentialBindingInputs, ZkCommonCredentialRootPersonaMode as Mode,
        ZkCommonCredentialRootRequestJoinContext, ZkCommonCredentialRootSubjectPublicKey,
    },
    errors::ZkErrorReason,
    keys::ZkIssuerPublicKey,
};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1::{
    self as pb, zk_common_credential_root_stage_prove_operation::Input,
};
use zeroize::Zeroizing;

use super::super::TestError;

const DIGEST_BYTES: usize = 32;
const SIGNATURE_BYTES: usize = 64;
// Scalar from the checked-in generate_split_fixtures.py test persona.
const FIXTURE_PERSONA_SCALAR: u8 = 29;
type InlineField<T> = MessageField<T, Inline<T>>;

pub(super) struct ShorterExpiry {
    pub(super) original: u64,
    pub(super) updated: u64,
    algorithm: Hash,
    request: ZkCommonCredentialRootRequestJoinContext,
    binding: [u8; DIGEST_BYTES],
    signature: Zeroizing<[u8; SIGNATURE_BYTES]>,
}

impl ShorterExpiry {
    pub(super) fn new(
        algorithm: Hash,
        mode: Mode,
        policy: &pb::ZkCommonCredentialRootJoinPolicy,
        attestation: &pb::ZkCommonCredentialRootAttestationInput,
        session: &Input,
    ) -> Result<Self, TestError> {
        let original = attestation.presentation.expiry_unix;
        let updated = original
            .checked_sub(1)
            .filter(|expiry| *expiry > policy.request_time_unix)
            .ok_or(TestError::UnexpectedResponse)?;
        let request = ZkCommonCredentialRootRequestJoinContext {
            challenge: bytes32(&policy.challenge)?,
            audience_hash: bytes32(&policy.audience_hash)?,
            transaction_data_hash: bytes32(&policy.transaction_data_hash)?,
        };
        let persona = match (mode, session) {
            (Mode::PrivatePersona, Input::PrivatePersonaSession(input)) => {
                &input.authorization.persona_public_key
            }
            (Mode::PublicPersona, Input::PublicPersonaSession(input)) => &input.persona_public_key,
            _ => return Err(TestError::UnexpectedResponse),
        };
        let persona = ZkCommonCredentialRootSubjectPublicKey {
            x: bytes32(&persona.x.value)?,
            y: bytes32(&persona.y.value)?,
        };
        let (binding, digest) = match algorithm {
            Hash::Sha256 => (
                common_credential_root_sha256_persona_session_binding(
                    mode, persona, request, updated,
                ),
                common_credential_root_sha256_persona_session_authorization(mode, request, updated),
            ),
            Hash::Poseidon2 => (
                common_credential_root_poseidon2_persona_session_binding(
                    mode, persona, request, updated,
                )
                .map_err(|error| TestError::Domain(error.reason()))?,
                common_credential_root_poseidon2_persona_session_authorization(
                    mode, request, updated,
                )
                .map_err(|error| TestError::Domain(error.reason()))?,
            ),
            _ => return Err(TestError::Domain(ZkErrorReason::UnsupportedCircuit)),
        };
        let mut scalar = Zeroizing::new([0_u8; DIGEST_BYTES]);
        *scalar.last_mut().ok_or(TestError::UnexpectedResponse)? = FIXTURE_PERSONA_SCALAR;
        // The synthetic holder signs the lane's prehash directly. The proof
        // still checks the original persona public key and all issuer evidence.
        let key = SigningKey::from_slice(scalar.as_slice()).map_err(|_| TestError::Decode)?;
        let signature: Signature = key
            .sign_prehash(&digest)
            .map_err(|_| TestError::UnexpectedResponse)?;
        Ok(Self {
            original,
            updated,
            algorithm,
            request,
            binding,
            signature: Zeroizing::new(signature.normalize_s().to_bytes().into()),
        })
    }

    pub(super) fn apply(&self, input: &mut Input) -> Result<(), TestError> {
        match input {
            Input::RootAttestation(input) => {
                self.shorten(&mut required(&mut input.presentation)?.expiry_unix)
            }
            Input::Lineage(input) => {
                let slot = required(&mut input.slot)?;
                self.shorten(&mut required(&mut input.presentation)?.expiry_unix)?;
                self.shorten(&mut slot.expiry_unix)?;
                self.update_credential_binding(
                    &mut slot.credential_binding,
                    &slot.issuer_public_key,
                    &input.witness.envelope_hash,
                    &input.witness.merkle_root,
                )
            }
            Input::PrivatePersonaClaim(input) => self.update_claim(
                required(&mut input.issuer_context)?,
                required(&mut input.disclosure)?,
                &input.proof,
                &mut input.session_binding,
            ),
            Input::PublicPersonaClaim(input) => self.update_claim(
                required(&mut input.issuer_context)?,
                required(&mut input.disclosure)?,
                &input.proof,
                &mut input.session_binding,
            ),
            Input::PrivatePersonaSession(input) => {
                self.update_session(required(&mut input.session_context)?)?;
                self.update_signature(&mut required(&mut input.authorization)?.persona_signature)
            }
            Input::PublicPersonaSession(input) => {
                self.update_session(required(&mut input.session_context)?)?;
                self.update_signature(
                    &mut required(&mut input.authorization)?.persona_fresh_signature,
                )
            }
            Input::IssuerCredentialStatus(input) => {
                self.shorten(&mut required(&mut input.presentation)?.expiry_unix)?;
                self.shorten(&mut input.presentation_expiry)?;
                self.update_credential_binding(
                    &mut input.credential_binding,
                    &input.issuer_public_key,
                    &input.envelope_hash,
                    &input.claims_root,
                )
            }
            _ => Err(TestError::UnexpectedResponse),
        }
    }

    fn shorten(&self, expiry: &mut u64) -> Result<(), TestError> {
        if *expiry != self.original {
            return Err(TestError::UnexpectedResponse);
        }
        *expiry = self.updated;
        Ok(())
    }

    fn update_session(&self, context: &mut pb::ZkInputSessionContext) -> Result<(), TestError> {
        self.shorten(&mut context.expiry_unix)?;
        required(&mut context.session_binding)?.value = self.binding.to_vec();
        Ok(())
    }

    fn update_signature(
        &self,
        field: &mut InlineField<pb::ZkInputBytes64>,
    ) -> Result<(), TestError> {
        let signature: &mut [u8; SIGNATURE_BYTES] = required(field)?
            .value
            .as_mut_slice()
            .try_into()
            .map_err(|_| TestError::Decode)?;
        *signature = *self.signature;
        Ok(())
    }

    fn update_claim(
        &self,
        issuer: &mut pb::ZkInputIssuerContext,
        disclosure: &mut pb::ZkInputClaimDisclosure,
        proof: &pb::ZkInputMerkleClaimProof,
        session: &mut InlineField<pb::ZkInputBytes32>,
    ) -> Result<(), TestError> {
        self.shorten(&mut issuer.expiry_unix)?;
        required(session)?.value = self.binding.to_vec();
        self.update_credential_binding(
            &mut disclosure.credential_binding,
            &issuer.issuer_public_key,
            &proof.envelope_hash,
            &proof.merkle_root,
        )
    }

    fn update_credential_binding(
        &self,
        binding: &mut InlineField<pb::ZkInputBytes32>,
        issuer: &pb::ZkInputP256PublicKey,
        envelope: &pb::ZkInputBytes32,
        root: &pb::ZkInputBytes32,
    ) -> Result<(), TestError> {
        let derive = |expiry_unix| {
            derive_common_credential_root_credential_binding(
                self.algorithm,
                ZkCommonCredentialRootCredentialBindingInputs {
                    issuer_key: ZkIssuerPublicKey {
                        x: bytes32(&issuer.x.value)?,
                        y: bytes32(&issuer.y.value)?,
                    },
                    envelope_hash: bytes32(&envelope.value)?,
                    claims_root: bytes32(&root.value)?,
                    request: self.request,
                    expiry_unix,
                },
            )
            .map_err(|error| TestError::Domain(error.reason()))
        };
        let provided = &mut required(binding)?.value;
        if provided.as_slice() != derive(self.original)? {
            return Err(TestError::UnexpectedResponse);
        }
        *provided = derive(self.updated)?.to_vec();
        Ok(())
    }
}

fn required<T: Default, S: ProtoBox<T>>(
    field: &mut MessageField<T, S>,
) -> Result<&mut T, TestError> {
    field.as_option_mut().ok_or(TestError::Decode)
}

fn bytes32(bytes: &[u8]) -> Result<[u8; DIGEST_BYTES], TestError> {
    bytes.try_into().map_err(|_| TestError::Decode)
}
