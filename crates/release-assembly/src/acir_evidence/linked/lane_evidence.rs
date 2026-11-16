// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::path::Path;

use reallyme_zk_api::{
    circuits::{ZkCircuitRef, ZkCredentialHashAlgorithm as Lane},
    errors::{ZkError, ZkErrorReason},
};
use zeroize::Zeroizing;

use super::{read_bounded, Digest32, Error, Reason, Record};

pub(super) fn opposite_lane(circuit: ZkCircuitRef) -> Result<Lane, Error> {
    match circuit.credential_hash_algorithm {
        Lane::Sha256 => Ok(Lane::Poseidon2),
        Lane::Poseidon2 => Ok(Lane::Sha256),
        _ => Err(mismatched_evidence()),
    }
}

pub(super) fn record_for(records: &[Record], circuit: ZkCircuitRef) -> Result<&Record, Error> {
    records
        .iter()
        .find(|record| record.circuit == circuit)
        .ok_or_else(mismatched_evidence)
}

pub(super) fn read_checked(
    path: &Path,
    limit: usize,
    digest: Digest32,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let bytes = Zeroizing::new(read_bounded(path, limit)?);
    if !digest.matches_sha256(&bytes) {
        return Err(mismatched_evidence());
    }
    Ok(bytes)
}

pub(super) fn require_rejection<T>(
    circuit: ZkCircuitRef,
    result: Result<T, ZkError>,
    expected: ZkErrorReason,
) -> Result<(), Error> {
    let observed = result.err().map(|error| error.reason());
    if observed != Some(expected) {
        return Err(Error::new(Reason::QualificationCircuitSeparationFailure {
            circuit,
            expected,
            observed,
        }));
    }
    Ok(())
}

pub(super) fn mismatched_evidence() -> Error {
    Error::new(Reason::ConstraintEvidenceMismatch)
}
