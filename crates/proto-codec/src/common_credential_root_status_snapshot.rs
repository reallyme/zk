// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Canonical protobuf boundary for signed ReallyMe active-root snapshots.

use buffa::{Message, MessageField};
use reallyme_zk_api::{
    common_root::ZkRootStatusSnapshot,
    errors::{ZkError, ZkErrorReason},
    keys::ZkStatusAuthorityPublicKey,
};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;
use zeroize::{Zeroize, Zeroizing};

use crate::canonical;

const SNAPSHOT_FORMAT_VERSION: u32 = 1;
/// Maximum canonical signed active-root snapshot wire size.
pub const MAX_ROOT_STATUS_SNAPSHOT_BYTES: usize = 256;
const RECURSION_LIMIT: u32 = 8;

/// Encode a validated snapshot using the canonical Buffa message shape.
pub fn encode_root_status_snapshot(snapshot: &ZkRootStatusSnapshot) -> Result<Vec<u8>, ZkError> {
    let mut encoded = root_status_snapshot_to_wire(snapshot).encode_to_vec();
    if encoded.len() > MAX_ROOT_STATUS_SNAPSHOT_BYTES {
        encoded.zeroize();
        return Err(invalid());
    }
    Ok(encoded)
}

pub(crate) fn root_status_snapshot_to_wire(
    snapshot: &ZkRootStatusSnapshot,
) -> pb::ZkRootStatusSnapshot {
    let mut wire = pb::ZkRootStatusSnapshot::default();
    wire.format_version = SNAPSHOT_FORMAT_VERSION;
    wire.status_root = snapshot.status_root().to_vec();
    wire.issued_unix = snapshot.issued_unix();
    wire.expires_unix = snapshot.expires_unix();
    wire.sequence = snapshot.sequence();
    wire.signer = MessageField::some(pb::ZkP256PublicKey {
        x: snapshot.signer().x.to_vec(),
        y: snapshot.signer().y.to_vec(),
        ..Default::default()
    });
    wire.signature = snapshot.signature().to_vec();
    wire
}

/// Decode canonical bytes before separately checking the authority signature.
pub fn decode_root_status_snapshot(bytes: &[u8]) -> Result<ZkRootStatusSnapshot, ZkError> {
    if bytes.is_empty() {
        return Err(invalid());
    }
    // The generated owner erases the root and signature on drop. Keep that
    // same owner through canonical comparison and domain conversion.
    let wire = canonical::decode_generated_bounded::<pb::ZkRootStatusSnapshot>(
        bytes,
        MAX_ROOT_STATUS_SNAPSHOT_BYTES,
        RECURSION_LIMIT,
    )
    .map_err(|_| invalid())?;
    root_status_snapshot_from_canonical_wire(&wire)
}

/// Convert an already bounded canonical snapshot, including an exact child
/// of an admitted canonical publication.
pub(crate) fn root_status_snapshot_from_canonical_wire(
    wire: &pb::ZkRootStatusSnapshot,
) -> Result<ZkRootStatusSnapshot, ZkError> {
    SnapshotParts::read(wire)?.into_snapshot()
}

struct SnapshotParts {
    status_root: Zeroizing<[u8; 32]>,
    issued_unix: u64,
    expires_unix: u64,
    sequence: u64,
    signer: ZkStatusAuthorityPublicKey,
    signature: Zeroizing<[u8; 64]>,
}

impl SnapshotParts {
    fn read(wire: &pb::ZkRootStatusSnapshot) -> Result<Self, ZkError> {
        if wire.format_version != SNAPSHOT_FORMAT_VERSION {
            return Err(invalid());
        }
        let signer = wire.signer.as_option().ok_or_else(invalid)?;
        Ok(Self {
            signer: ZkStatusAuthorityPublicKey {
                x: fixed(&signer.x)?,
                y: fixed(&signer.y)?,
            },
            status_root: Zeroizing::new(fixed(&wire.status_root)?),
            issued_unix: wire.issued_unix,
            expires_unix: wire.expires_unix,
            sequence: wire.sequence,
            signature: Zeroizing::new(fixed(&wire.signature)?),
        })
    }

    fn into_snapshot(self) -> Result<ZkRootStatusSnapshot, ZkError> {
        ZkRootStatusSnapshot::try_from_parts(
            *self.status_root,
            self.issued_unix,
            self.expires_unix,
            self.sequence,
            self.signer,
            *self.signature,
        )
        .map_err(|_| invalid())
    }
}

#[cfg(kani)]
#[path = "common_credential_root_status_snapshot/tests/proofs.rs"]
mod proofs;

fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N], ZkError> {
    bytes.try_into().map_err(|_| invalid())
}

fn invalid() -> ZkError {
    ZkError::new(ZkErrorReason::InvalidProofEncoding)
}

#[cfg(test)]
#[path = "common_credential_root_status_snapshot/tests.rs"]
mod tests;
