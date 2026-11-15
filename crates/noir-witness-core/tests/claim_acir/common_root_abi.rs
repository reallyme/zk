// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{env, path::PathBuf};

use acir::native_types::Witness;
use noirc_abi::{Abi, AbiType, Sign};
use reallyme_zk_api::{
    circuits::{
        ZkCircuitFamily as Family, ZkCircuitRef, ZkCircuitStage as Stage,
        ZkCredentialHashAlgorithm as Lane,
    },
    common_root::ZkCommonCredentialRootRawPublicInputs as RawInputs,
    errors::ZkErrorReason,
    issuer_status::ZkIssuerStatusPurpose,
    proofs::ZkSessionBinding,
};

use super::{
    claim_circuit, load_artifact,
    merkle::{input_guards::InputGuards, HashLane},
    ClaimAcirError, ClaimAcirErrorReason, CIRCUITS_ROOT_ENV,
};

#[path = "common_root_abi/attestation.rs"]
mod attestation;
#[path = "common_root_abi/claim.rs"]
mod claim;
#[path = "common_root_abi/issuer_status.rs"]
mod issuer_status;
#[path = "common_root_abi/lineage.rs"]
mod lineage;
#[path = "common_root_abi/session.rs"]
mod session;

const FIELD_BYTES: usize = 32;
const CLAIM_VALUE_BYTES: usize = 64;
const STATUS_PURPOSE: ZkIssuerStatusPurpose = ZkIssuerStatusPurpose::Suspension;
const REQUEST: &[Field] = &[
    Field::digest("challenge"),
    Field::digest("audience_hash"),
    Field::digest("transaction_data_hash"),
];
const PERSONA: &[Field] = &[Field::digest("pk_persona_x"), Field::digest("pk_persona_y")];
const SESSION_TRAILER: &[Field] = &[Field::u64("expiry_unix"), Field::digest("session_binding")];

#[test]
#[ignore = "requires pinned Noir artifacts; run scripts/check-claim-acir.sh with common-root"]
fn common_root_acir_matches_raw_public_input_layouts() -> Result<(), ClaimAcirError> {
    let root = env::var_os(CIRCUITS_ROOT_ENV)
        .map(PathBuf::from)
        .ok_or(ClaimAcirError(ClaimAcirErrorReason::ArtifactUnavailable))?;
    let mut verified_sources = Vec::new();
    for lane in [Lane::Sha256, Lane::Poseidon2] {
        let lane_dir = lane.source_dir();
        for stage in [
            Stage::RootAttestation,
            Stage::RootStatus,
            Stage::Lineage,
            Stage::IssuerCredentialStatus,
            Stage::PublicPersonaClaim,
            Stage::PrivatePersonaClaim,
            Stage::PublicSession,
            Stage::Session,
        ] {
            let (family, family_dir, stage_dir, package) = match stage {
                Stage::Session => (
                    Family::PrivatePersonaClaimV1,
                    "private_persona_claim_v1",
                    "session",
                    String::from("credential_private_persona_claim_v1_session"),
                ),
                stage => {
                    let family = "common_credential_root_v1";
                    let (dir, package) = match stage {
                        Stage::RootAttestation => (
                            "root_attestation",
                            format!("credential_{family}_attestation_{lane_dir}"),
                        ),
                        Stage::RootStatus => (
                            "root_status",
                            format!("credential_{family}_status_{lane_dir}"),
                        ),
                        Stage::Lineage => {
                            ("lineage", format!("credential_{family}_lineage_{lane_dir}"))
                        }
                        Stage::IssuerCredentialStatus => (
                            "issuer_credential_status",
                            format!("credential_{family}_issuer_credential_status_{lane_dir}"),
                        ),
                        Stage::PublicPersonaClaim => (
                            "public_persona_claim",
                            format!("{family}_{lane_dir}_public_persona_claim"),
                        ),
                        Stage::PrivatePersonaClaim => (
                            "private_persona_claim",
                            format!("{family}_{lane_dir}_private_persona_claim"),
                        ),
                        Stage::PublicSession => (
                            "public_session",
                            format!("credential_{family}_public_session_{lane_dir}"),
                        ),
                        _ => return Err(invalid_abi()),
                    };
                    (Family::CommonCredentialRootV1, family, dir, package)
                }
            };
            let source = ZkCircuitRef::new(lane, family, stage);
            assert!(ZkCircuitRef::ALL.contains(&source));
            let artifact = load_artifact(
                &root
                    .join(lane_dir)
                    .join("families")
                    .join(family_dir)
                    .join(stage_dir)
                    .join("target")
                    .join(format!("{package}.json")),
            )?;
            let spec = layout(stage)?;
            assert!(
                spec.matches(&artifact.abi),
                "{lane:?} {stage:?} public input field names, order, and types"
            );
            let fields = Probe::encode(spec.fields())?;
            let circuit = claim_circuit(&artifact)?;
            let field_count = fields
                .raw
                .len()
                .checked_div(FIELD_BYTES)
                .ok_or(invalid_abi())?;
            let count = u32::try_from(field_count).map_err(|_| invalid_abi())?;
            assert!(circuit.return_values.0.is_empty());
            assert!(circuit
                .public_parameters
                .0
                .iter()
                .copied()
                .eq((0..count).map(Witness)));
            assert!(circuit
                .private_parameters
                .iter()
                .all(|witness| witness.0 >= count));
            let guards = InputGuards::new(&circuit.opcodes);
            if !matches!(stage, Stage::PublicSession | Stage::Session) {
                assert_eq!(
                    guards.check_request(fields.request()?),
                    Ok(()),
                    "{source:?} nonzero request fields"
                );
            }
            if stage == Stage::RootAttestation {
                assert_eq!(
                    attestation::check(&artifact.abi, circuit, count, &fields, &guards),
                    Ok(()),
                    "{source:?} attestation signature and joins"
                );
            }
            if stage == Stage::RootStatus {
                assert_eq!(
                    attestation::check_active_set(&artifact.abi, circuit, count, &fields, &guards),
                    Ok(()),
                    "{source:?} active-set membership and joins"
                );
            }
            if stage == Stage::IssuerCredentialStatus {
                assert_eq!(
                    issuer_status::check(lane, &artifact.abi, circuit, count, &fields, &guards),
                    Ok(()),
                    "{source:?} issuer-status signature, membership, and credential binding"
                );
            }
            if matches!(
                stage,
                Stage::PublicPersonaClaim | Stage::PrivatePersonaClaim
            ) {
                assert_eq!(
                    claim::check(source, &artifact.abi, circuit, count, &fields, &guards),
                    Ok(()),
                    "{source:?} claim membership, joins, and authorization"
                );
            }
            if matches!(stage, Stage::PublicSession | Stage::Session) {
                assert_eq!(
                    session::check(lane, stage, &artifact.abi, circuit, count, &fields),
                    Ok(()),
                    "{source:?} authorized persona session"
                );
            }
            if stage == Stage::Lineage {
                assert_eq!(
                    lineage::check_bindings(lane, &artifact.abi, circuit, count, &fields, &guards),
                    Ok(()),
                    "{source:?} lineage derivation, membership, and bindings"
                );
            }
            fields.check(source)?;
            verified_sources.push(source);
        }
    }
    for source in ZkCircuitRef::ALL.iter().filter(|source| {
        source.family == Family::CommonCredentialRootV1
            || (source.family, source.stage) == (Family::PrivatePersonaClaimV1, Stage::Session)
    }) {
        assert!(
            verified_sources.contains(source),
            "missing layout for {source:?}"
        );
    }
    Ok(())
}

fn invalid_abi() -> ClaimAcirError {
    ClaimAcirError(ClaimAcirErrorReason::InvalidAbi)
}

fn hash_lane(lane: Lane) -> Result<HashLane, ClaimAcirError> {
    match lane {
        Lane::Sha256 => Ok(HashLane::Sha256),
        Lane::Poseidon2 => Ok(HashLane::Poseidon2),
        _ => Err(invalid_abi()),
    }
}

#[derive(Clone, Copy)]
enum Width {
    Bytes(usize),
    Byte,
    U32,
    U64,
}

#[derive(Clone, Copy)]
struct Field {
    name: &'static str,
    width: Width,
}

impl Field {
    const fn digest(name: &'static str) -> Self {
        Self {
            name,
            width: Width::Bytes(FIELD_BYTES),
        }
    }

    const fn u64(name: &'static str) -> Self {
        Self {
            name,
            width: Width::U64,
        }
    }

    fn matches(self, name: &str, typ: &AbiType) -> bool {
        let unsigned = |typ: &AbiType, bits| matches!(typ, AbiType::Integer { sign: Sign::Unsigned, width } if *width == bits);
        self.name == name
            && match self.width {
                Width::Bytes(count) => matches!(typ, AbiType::Array { length, typ }
                if usize::try_from(*length) == Ok(count) && unsigned(typ, u8::BITS)),
                Width::Byte => unsigned(typ, u8::BITS),
                Width::U32 => unsigned(typ, u32::BITS),
                Width::U64 => unsigned(typ, u64::BITS),
            }
    }
}

struct Layout {
    prefix: Vec<Field>,
    slot: Vec<Field>,
}

impl Layout {
    fn fields(&self) -> impl Iterator<Item = Field> + '_ {
        self.prefix.iter().chain(&self.slot).copied()
    }

    fn matches(&self, abi: &Abi) -> bool {
        if abi.return_type.is_some() {
            return false;
        }
        let mut public = abi
            .parameters
            .iter()
            .filter(|argument| argument.is_public());
        for expected in &self.prefix {
            if !public
                .next()
                .is_some_and(|arg| expected.matches(&arg.name, &arg.typ))
            {
                return false;
            }
        }
        if !self.slot.is_empty() {
            let Some(arg) = public.next() else {
                return false;
            };
            let AbiType::Struct { fields, .. } = &arg.typ else {
                return false;
            };
            if arg.name != "slot"
                || fields.len() != self.slot.len()
                || !self
                    .slot
                    .iter()
                    .zip(fields)
                    .all(|(expected, (name, typ))| expected.matches(name, typ))
            {
                return false;
            }
        }
        public.next().is_none()
    }
}

fn layout(stage: Stage) -> Result<Layout, ClaimAcirError> {
    use Field as F;
    let mut prefix = Vec::new();
    let mut slot = Vec::new();
    match stage {
        Stage::RootAttestation => {
            prefix.extend([
                F::digest("reallyme_x"),
                F::digest("reallyme_y"),
                F::digest("assurance_policy_id"),
                F::u64("request_unix"),
                F::u64("presentation_expiry_unix"),
            ]);
            prefix.extend_from_slice(REQUEST);
            prefix.extend([F::digest("root_join"), F::digest("attestation_join")]);
        }
        Stage::RootStatus => {
            prefix.extend_from_slice(REQUEST);
            prefix.extend([
                F::digest("active_status_root"),
                F::digest("root_join"),
                F::digest("attestation_join"),
            ]);
        }
        Stage::Lineage | Stage::IssuerCredentialStatus => {
            prefix.extend_from_slice(REQUEST);
            slot.extend([F::digest("issuer_x"), F::digest("issuer_y")]);
            if stage == Stage::Lineage {
                prefix.push(F::digest("root_join"));
                slot.extend([
                    F::u64("expiry_unix"),
                    F::digest("credential_binding"),
                    F::digest("subject_join"),
                ]);
            } else {
                slot.extend([
                    F::u64("presentation_expiry"),
                    F::digest("credential_binding"),
                    F::digest("status_root"),
                    F::u64("status_length"),
                    F::digest("status_list_id"),
                    F::digest("status_url_hash"),
                    F {
                        name: "status_purpose",
                        width: Width::Byte,
                    },
                    F::u64("verifier_now"),
                ]);
            }
        }
        Stage::PublicPersonaClaim | Stage::PrivatePersonaClaim => {
            prefix.extend([F::digest("pk_issuer_x"), F::digest("pk_issuer_y")]);
            if stage == Stage::PublicPersonaClaim {
                prefix.extend_from_slice(PERSONA);
            }
            prefix.extend_from_slice(REQUEST);
            prefix.extend_from_slice(SESSION_TRAILER);
            prefix.extend([
                F::digest("credential_binding"),
                F::digest("subject_join"),
                F {
                    name: "val_len",
                    width: Width::U32,
                },
                F {
                    name: "val_pub",
                    width: Width::Bytes(CLAIM_VALUE_BYTES),
                },
                F::digest("name_hash"),
            ]);
        }
        Stage::PublicSession | Stage::Session => {
            if stage == Stage::PublicSession {
                prefix.extend_from_slice(PERSONA);
            }
            prefix.extend_from_slice(REQUEST);
            prefix.extend_from_slice(SESSION_TRAILER);
        }
        _ => return Err(invalid_abi()),
    }
    Ok(Layout { prefix, slot })
}

struct Probe {
    raw: Vec<u8>,
    forbidden_bytes: Vec<usize>,
    payloads: Vec<EncodedField>,
}

struct EncodedField {
    name: &'static str,
    start: usize,
    bytes: Vec<u8>,
}

impl Probe {
    fn encode(fields: impl Iterator<Item = Field>) -> Result<Self, ClaimAcirError> {
        let mut probe = Self {
            raw: Vec::new(),
            forbidden_bytes: Vec::new(),
            payloads: Vec::new(),
        };
        for (index, field) in fields.enumerate() {
            let ordinal = u8::try_from(index.checked_add(1).ok_or(invalid_abi())?)
                .map_err(|_| invalid_abi())?;
            let payload = match field.width {
                Width::Bytes(count) => {
                    let count = u8::try_from(count).map_err(|_| invalid_abi())?;
                    (0..count)
                        .map(|position| ordinal.wrapping_add(position))
                        .collect()
                }
                Width::Byte => vec![STATUS_PURPOSE.wire_value()],
                Width::U32 => u32::try_from(CLAIM_VALUE_BYTES)
                    .map_err(|_| invalid_abi())?
                    .to_be_bytes()
                    .to_vec(),
                Width::U64 => [ordinal, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87].to_vec(),
            };
            let start = probe.raw.len();
            match field.width {
                Width::Bytes(_) => {
                    for &byte in &payload {
                        probe.append(&[byte])?;
                    }
                }
                _ => probe.append(&payload)?,
            }
            probe.payloads.push(EncodedField {
                name: field.name,
                start,
                bytes: payload,
            });
        }
        Ok(probe)
    }

    fn append(&mut self, payload: &[u8]) -> Result<(), ClaimAcirError> {
        let padding = FIELD_BYTES
            .checked_sub(payload.len())
            .ok_or(invalid_abi())?;
        let start = self.raw.len().checked_add(padding).ok_or(invalid_abi())?;
        self.forbidden_bytes
            .push(start.checked_sub(1).ok_or(invalid_abi())?);
        self.raw.resize(start, 0);
        self.raw.extend_from_slice(payload);
        Ok(())
    }

    fn field(&self, name: &str) -> Result<&EncodedField, ClaimAcirError> {
        self.payloads
            .iter()
            .find(|field| field.name == name)
            .ok_or(invalid_abi())
    }

    fn payload(&self, name: &str) -> Result<&[u8], ClaimAcirError> {
        Ok(self.field(name)?.bytes.as_slice())
    }

    fn digest(&self, name: &str) -> Result<[u8; FIELD_BYTES], ClaimAcirError> {
        self.payload(name)?.try_into().map_err(|_| invalid_abi())
    }

    fn witness_start(&self, name: &str) -> Result<u32, ClaimAcirError> {
        let start = self
            .field(name)?
            .start
            .checked_div(FIELD_BYTES)
            .ok_or(invalid_abi())?;
        u32::try_from(start).map_err(|_| invalid_abi())
    }

    fn request(&self) -> Result<[u32; 3], ClaimAcirError> {
        Ok([
            self.witness_start("challenge")?,
            self.witness_start("audience_hash")?,
            self.witness_start("transaction_data_hash")?,
        ])
    }

    fn time(&self, name: &str) -> Result<u64, ClaimAcirError> {
        Ok(u64::from_be_bytes(
            self.payload(name)?.try_into().map_err(|_| invalid_abi())?,
        ))
    }

    fn check(mut self, source: ZkCircuitRef) -> Result<(), ClaimAcirError> {
        let parsed = RawInputs::try_copy_from_slice(source, &self.raw)
            .map_err(|_| ClaimAcirError(ClaimAcirErrorReason::PublicInputDecoding))?;
        assert_eq!(parsed.circuit_ref(), source);
        assert_eq!(parsed.as_bytes(), self.raw);
        let request = ZkSessionBinding {
            nonce_hash: self.digest("challenge")?,
            audience_hash: self.digest("audience_hash")?,
            transaction_data_hash: Some(self.digest("transaction_data_hash")?),
        };
        assert!(
            parsed.validate_session_binding(request).is_ok(),
            "{source:?}"
        );
        match source.stage {
            Stage::PublicPersonaClaim | Stage::PrivatePersonaClaim => {
                assert!(parsed
                    .validate_claim_disclosure(&self.digest("name_hash")?, self.payload("val_pub")?)
                    .is_ok());
            }
            Stage::RootStatus => {
                assert!(parsed
                    .validate_active_status_root(&self.digest("active_status_root")?)
                    .is_ok());
            }
            Stage::Lineage => {
                assert_eq!(
                    parsed.lineage_expiry_unix().ok(),
                    Some(self.time("expiry_unix")?)
                );
                assert_eq!(
                    parsed.lineage_credential_binding().ok(),
                    Some(self.digest("credential_binding")?)
                );
            }
            Stage::IssuerCredentialStatus => {
                let status = parsed
                    .issuer_credential_status_statement()
                    .map_err(|_| ClaimAcirError(ClaimAcirErrorReason::PublicInputDecoding))?;
                assert_eq!(status.issuer().x, self.digest("issuer_x")?);
                assert_eq!(status.issuer().y, self.digest("issuer_y")?);
                assert_eq!(
                    *status.credential_binding(),
                    self.digest("credential_binding")?
                );
                let pointer = status.status_pointer();
                assert_eq!(pointer.list_id, self.digest("status_list_id")?);
                assert_eq!(pointer.url_hash, self.digest("status_url_hash")?);
                assert_eq!(pointer.purpose, STATUS_PURPOSE);
                assert_eq!(
                    parsed.issuer_status_validation_time_unix().ok(),
                    Some(self.time("verifier_now")?)
                );
            }
            _ => {}
        }
        let invalid_encoding = |bytes: &[u8]| {
            RawInputs::try_copy_from_slice(source, bytes)
                .err()
                .map(|error| error.reason())
                == Some(ZkErrorReason::InvalidProofEncoding)
        };
        let shorter = self
            .raw
            .len()
            .checked_sub(FIELD_BYTES)
            .ok_or(invalid_abi())?;
        assert!(invalid_encoding(
            self.raw.get(..shorter).ok_or(invalid_abi())?
        ));
        if matches!(
            source.stage,
            Stage::PublicPersonaClaim | Stage::PrivatePersonaClaim
        ) {
            self.check_claim_length(source)?;
        }
        for index in self.forbidden_bytes {
            *self.raw.get_mut(index).ok_or(invalid_abi())? = 1;
            assert!(invalid_encoding(&self.raw), "{source:?} byte {index}");
            *self.raw.get_mut(index).ok_or(invalid_abi())? = 0;
        }
        self.raw.extend([0; FIELD_BYTES]);
        assert!(invalid_encoding(&self.raw));
        Ok(())
    }

    fn check_claim_length(&mut self, source: ZkCircuitRef) -> Result<(), ClaimAcirError> {
        let end = self
            .field("val_len")?
            .start
            .checked_add(FIELD_BYTES)
            .ok_or(invalid_abi())?;
        let start = end.checked_sub(size_of::<u32>()).ok_or(invalid_abi())?;
        let maximum = u32::try_from(CLAIM_VALUE_BYTES).map_err(|_| invalid_abi())?;
        let above = maximum.checked_add(1).ok_or(invalid_abi())?;
        let invalid = Some(ZkErrorReason::InvalidProofEncoding);
        for (length, expected) in [(0, invalid), (1, None), (above, invalid), (maximum, None)] {
            self.raw
                .get_mut(start..end)
                .ok_or(invalid_abi())?
                .copy_from_slice(&length.to_be_bytes());
            assert_eq!(
                RawInputs::try_copy_from_slice(source, &self.raw)
                    .err()
                    .map(|error| error.reason()),
                expected,
                "{source:?} claim length {length}"
            );
        }
        Ok(())
    }
}
