// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded file and process adapters for generated qualification records.

use super::{
    codec, covers, registry, scope, storage, valid_digest, validate, Error, MessageField,
    QualificationObligation, Reason, SealedReleaseQualificationReport, FORMAT_VERSION, SCOPES,
};
use buffa::Message;
use std::{ffi::OsString, io::Write, path::Path};

fn digest_arg(value: OsString) -> Result<Vec<u8>, Error> {
    let text = value.to_str().ok_or(Error::new(Reason::Arguments))?;
    let digest =
        reallyme_codec::hex::lower_hex_to_bytes(text).map_err(|_| Error::new(Reason::Digest))?;
    if !valid_digest(&digest) {
        return Err(Reason::Digest.into());
    }
    Ok(digest)
}

pub(crate) fn command(
    mode: &str,
    values: &mut impl Iterator<Item = OsString>,
    output: &mut dyn Write,
) -> Result<(), Error> {
    if mode == "qualification-inspect" {
        let path = values.next().ok_or(Error::new(Reason::Arguments))?;
        let expected = digest_arg(values.next().ok_or(Error::new(Reason::Arguments))?)?;
        if values.next().is_some() {
            return Err(Reason::Arguments.into());
        }
        let record: SealedReleaseQualificationReport =
            codec::binary_decode(&storage::read_file(Path::new(&path))?)?;
        validate(&record)?;
        if record.release_index_sha256 != expected {
            return Err(Reason::Identity.into());
        }
        return output
            .write_all(&codec::encode(&record)?)
            .map_err(|_| Reason::Io.into());
    }
    if mode == "qualification-obligations" {
        if values.next().is_some() {
            return Err(Reason::Arguments.into());
        }
        let mut record = SealedReleaseQualificationReport {
            format_version: FORMAT_VERSION,
            ..Default::default()
        };
        for selected in SCOPES {
            for (domain, wire) in registry()? {
                if covers(selected, domain) {
                    record.required_obligations.push(QualificationObligation {
                        scope: scope(selected)?.into(),
                        circuit_ref: MessageField::some(wire),
                        ..Default::default()
                    });
                }
            }
        }
        return output
            .write_all(&codec::binary_encode(&record)?)
            .map_err(|_| Reason::Io.into());
    }
    if mode == "qualification-merge" {
        let mut record = SealedReleaseQualificationReport {
            format_version: FORMAT_VERSION,
            release_index_sha256: digest_arg(values.next().ok_or(Error::new(Reason::Arguments))?)?,
            nargo_executable_sha256: digest_arg(
                values.next().ok_or(Error::new(Reason::Arguments))?,
            )?,
            barretenberg_executable_sha256: digest_arg(
                values.next().ok_or(Error::new(Reason::Arguments))?,
            )?,
            ..Default::default()
        };
        let mut count = 0usize;
        for path in values {
            count = count.checked_add(1).ok_or(Error::new(Reason::Limit))?;
            if count
                > SCOPES
                    .len()
                    .checked_add(1)
                    .ok_or(Error::new(Reason::Limit))?
            {
                return Err(Reason::Limit.into());
            }
            let fragment: SealedReleaseQualificationReport =
                codec::binary_decode(&storage::read_file(Path::new(&path))?)?;
            if fragment.format_version != FORMAT_VERSION
                || fragment.release_index_sha256 != record.release_index_sha256
                || fragment.nargo_executable_sha256 != record.nargo_executable_sha256
                || (!fragment.barretenberg_executable_sha256.is_empty()
                    && fragment.barretenberg_executable_sha256
                        != record.barretenberg_executable_sha256)
                || ((!fragment.linked_proofs.is_empty()
                    || !fragment.verification_vectors.is_empty())
                    && fragment.barretenberg_executable_sha256
                        != record.barretenberg_executable_sha256)
            {
                return Err(Reason::Identity.into());
            }
            record
                .required_obligations
                .extend(fragment.required_obligations);
            record.constraints.extend(fragment.constraints);
            record.linked_proofs.extend(fragment.linked_proofs);
            record
                .verification_vectors
                .extend(fragment.verification_vectors);
        }
        validate(&record)?;
        // Stable ordering is independent of the directory enumeration and fragment order.
        record
            .required_obligations
            .sort_by_key(|v| v.encode_to_vec());
        record
            .constraints
            .sort_by_key(|v| v.obligation.encode_to_vec());
        record
            .linked_proofs
            .sort_by_key(|v| v.circuit_ref.encode_to_vec());
        record
            .verification_vectors
            .sort_by_key(|v| (v.hash_algorithm.to_i32(), v.bundle_kind.to_i32()));
        output
            .write_all(&codec::binary_encode(&record)?)
            .map_err(|_| Reason::Io.into())
    } else {
        Err(Reason::Arguments.into())
    }
}
