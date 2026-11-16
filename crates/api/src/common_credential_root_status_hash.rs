// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! SHA-256 commitments for the two common-credential-root status trees.

use crypto_sha2_256::digest as sha256;
use zeroize::Zeroizing;

const DOMAIN_BYTES: usize = 6;
const HASH_BYTES: usize = 32;
const LENGTH_BYTES: usize = core::mem::size_of::<u64>();
type Hash = [u8; HASH_BYTES];

const ACTIVE_LEAF_DOMAIN: &[u8; DOMAIN_BYTES] = b"RMSTL2";
const ACTIVE_NODE_DOMAIN: &[u8; DOMAIN_BYTES] = b"RMSTN1";
const ISSUER_LEAF_DOMAIN: &[u8; DOMAIN_BYTES] = b"RMCSL1";
const ISSUER_NODE_DOMAIN: &[u8; DOMAIN_BYTES] = b"RMCSN1";
const ISSUER_EMPTY_DOMAIN: &[u8; DOMAIN_BYTES] = b"RMCSE1";
const ISSUER_ROOT_DOMAIN: &[u8; DOMAIN_BYTES] = b"RMCSR1";

pub(super) fn active_leaf(id: &Hash) -> Hash {
    hash_leaf(ACTIVE_LEAF_DOMAIN, id)
}

pub(super) fn active_node(left: &Hash, right: &Hash) -> Hash {
    hash_node(ACTIVE_NODE_DOMAIN, left, right)
}

pub(super) fn issuer_leaf(chunk: &Hash) -> Hash {
    hash_leaf(ISSUER_LEAF_DOMAIN, chunk)
}

pub(super) fn issuer_node(left: &Hash, right: &Hash) -> Hash {
    hash_node(ISSUER_NODE_DOMAIN, left, right)
}

pub(super) fn issuer_empty() -> Hash {
    hash_preimage(ISSUER_EMPTY_DOMAIN)
}

pub(super) fn issuer_root(length: u64, top: &Hash) -> Hash {
    const DIGEST_START: usize = DOMAIN_BYTES + LENGTH_BYTES;
    let mut preimage = Zeroizing::new([0_u8; DIGEST_START + HASH_BYTES]);
    preimage[..DOMAIN_BYTES].copy_from_slice(ISSUER_ROOT_DOMAIN);
    preimage[DOMAIN_BYTES..DIGEST_START].copy_from_slice(&length.to_be_bytes());
    preimage[DIGEST_START..].copy_from_slice(top);
    hash_preimage(preimage.as_slice())
}

// The caller supplies the already admitted leaf position. Issuer paths
// use a chunk position and active-set paths use the attestation position.
pub(super) fn fold_status_path(
    leaf: Hash,
    mut position: u64,
    siblings: &[Hash],
    mut node: impl FnMut(&Hash, &Hash) -> Hash,
) -> Zeroizing<Hash> {
    let mut current = Zeroizing::new(leaf);
    for sibling in siblings {
        *current = if position & 1 == 0 {
            node(&current, sibling)
        } else {
            node(sibling, &current)
        };
        position >>= 1;
    }
    current
}

fn hash_leaf(domain: &[u8; DOMAIN_BYTES], value: &Hash) -> Hash {
    let mut preimage = Zeroizing::new([0_u8; DOMAIN_BYTES + HASH_BYTES]);
    preimage[..DOMAIN_BYTES].copy_from_slice(domain);
    preimage[DOMAIN_BYTES..].copy_from_slice(value);
    hash_preimage(preimage.as_slice())
}

fn hash_node(domain: &[u8; DOMAIN_BYTES], left: &Hash, right: &Hash) -> Hash {
    const RIGHT_START: usize = DOMAIN_BYTES + HASH_BYTES;
    let mut preimage = Zeroizing::new([0_u8; RIGHT_START + HASH_BYTES]);
    preimage[..DOMAIN_BYTES].copy_from_slice(domain);
    preimage[DOMAIN_BYTES..RIGHT_START].copy_from_slice(left);
    preimage[RIGHT_START..].copy_from_slice(right);
    hash_preimage(preimage.as_slice())
}

fn hash_preimage(preimage: &[u8]) -> Hash {
    sha256(preimage).into_bytes()
}

#[cfg(kani)]
#[path = "common_credential_root_status_hash/tests/proofs.rs"]
mod proofs;
