// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::sync::atomic::{AtomicBool, AtomicU8, Ordering::Relaxed};

use crate::common_root::COMMON_CREDENTIAL_ROOT_V1_STATUS_DEPTH;

use super::{
    active_leaf, active_node, fold_status_path, issuer_empty, issuer_leaf, issuer_node,
    issuer_root, Hash, ACTIVE_LEAF_DOMAIN, ACTIVE_NODE_DOMAIN, ISSUER_EMPTY_DOMAIN,
    ISSUER_LEAF_DOMAIN, ISSUER_NODE_DOMAIN, ISSUER_ROOT_DOMAIN,
};

const ACTIVE_DEPTH: usize = COMMON_CREDENTIAL_ROOT_V1_STATUS_DEPTH;
const PROBED_TREE_BYTES: usize = ACTIVE_DEPTH * 32;

#[kani::proof]
#[kani::unwind(34)]
fn status_path_follows_each_index_bit_and_returns_the_last_digest() {
    let siblings: [u8; PROBED_TREE_BYTES] = kani::any();
    let parents: [u8; PROBED_TREE_BYTES] = kani::any();
    let (siblings, _) = siblings.as_chunks::<32>();
    let (parents, _) = parents.as_chunks::<32>();
    let depth = usize::from(kani::any::<u8>());
    let byte = usize::from(kani::any::<u8>());
    kani::assume(depth <= ACTIVE_DEPTH && byte < 32);
    let index: u64 = kani::any();
    let leaf: Hash = kani::any();
    let path = &siblings[..depth];
    let mut level = 0;
    let mut expected_current = leaf[byte];

    let reconstructed = fold_status_path(leaf, index, path, |left, right| {
        assert!(level < depth);
        let (current, sibling) = if (index >> level) & 1 == 0 {
            (left, right)
        } else {
            (right, left)
        };
        assert_eq!(current[byte], expected_current);
        assert!(core::ptr::eq(sibling, &path[level]));
        let parent = parents[level];
        expected_current = parent[byte];
        level += 1;
        parent
    });
    assert_eq!(level, depth);
    assert_eq!(reconstructed[byte], expected_current);
    kani::cover!(depth == 0);
    kani::cover!(depth == 12 && index == 0b1010_1010_1010);
    kani::cover!(depth == ACTIVE_DEPTH && index == 0b1010_1010_1010_1010_1010);
}

#[kani::proof]
#[kani::unwind(72)]
#[kani::stub(super::hash_preimage, observe_sha256)]
fn all_status_hashes_receive_the_exact_frames() {
    let choice: u8 = kani::any();
    kani::assume(choice < 6);
    let first: Hash = kani::any();
    let second: Hash = kani::any();
    let bit_length: u64 = kani::any();
    let (domain, length) = match choice {
        0 => (b"RMSTL2", 38),
        1 => (b"RMSTN1", 70),
        2 => (b"RMCSL1", 38),
        3 => (b"RMCSN1", 70),
        4 => (b"RMCSE1", 6),
        5 => (b"RMCSR1", 46),
        _ => unreachable!("the fixture selects an existing frame"),
    };
    let position: u8 = kani::any();
    kani::assume(position < length);
    let expected = match (choice, usize::from(position)) {
        (_, offset @ 0..6) => domain[offset],
        (5, offset @ 6..14) => bit_length.to_be_bytes()[offset - 6],
        (5, offset) => first[offset - 14],
        (_, offset @ 6..38) => first[offset - 6],
        (_, offset) => second[offset - 38],
    };
    let digest_position: u8 = kani::any();
    kani::assume(digest_position < 32);
    EXPECTED_LENGTH.store(length, Relaxed);
    EXPECTED_POSITION.store(position, Relaxed);
    EXPECTED_BYTE.store(expected, Relaxed);
    DIGEST_POSITION.store(digest_position, Relaxed);
    HASH_CALLED.store(false, Relaxed);

    let digest = match choice {
        0 => active_leaf(&first),
        1 => active_node(&first, &second),
        2 => issuer_leaf(&first),
        3 => issuer_node(&first, &second),
        4 => issuer_empty(),
        5 => issuer_root(bit_length, &first),
        _ => unreachable!("the fixture selects an existing frame"),
    };
    assert!(HASH_CALLED.load(Relaxed));
    assert_eq!(
        digest[usize::from(digest_position)],
        DIGEST_BYTE.load(Relaxed)
    );
    kani::cover!(choice == 0 && position == 37);
    kani::cover!(choice == 1 && position == 69);
    kani::cover!(choice == 2 && position == 37);
    kani::cover!(choice == 3 && position == 69);
    kani::cover!(choice == 4 && position == 5);
    kani::cover!(choice == 5 && position == 13 && bit_length == 1_000_000);
}

#[kani::proof]
#[kani::unwind(10)]
fn status_tree_domains_separate_nodes_and_roots_from_signed_statements() {
    let domains: [&[u8]; 10] = [
        ACTIVE_LEAF_DOMAIN,
        ACTIVE_NODE_DOMAIN,
        ISSUER_LEAF_DOMAIN,
        ISSUER_NODE_DOMAIN,
        ISSUER_EMPTY_DOMAIN,
        ISSUER_ROOT_DOMAIN,
        b"RMRSTAT1",
        b"BINDVLD1",
        b"CREDB1",
        b"PRECB2",
    ];
    let (left, right) = kani::any::<(u8, u8)>();
    let (left, right) = (usize::from(left), usize::from(right));
    kani::assume(left < right && right < domains.len());
    assert!(!domains[left].starts_with(domains[right]));
    assert!(!domains[right].starts_with(domains[left]));
    kani::cover!(left == 0 && right == 2);
    kani::cover!(left == 1 && right == 3);
}

static EXPECTED_LENGTH: AtomicU8 = AtomicU8::new(0);
static EXPECTED_POSITION: AtomicU8 = AtomicU8::new(0);
static EXPECTED_BYTE: AtomicU8 = AtomicU8::new(0);
static DIGEST_POSITION: AtomicU8 = AtomicU8::new(0);
static DIGEST_BYTE: AtomicU8 = AtomicU8::new(0);
static HASH_CALLED: AtomicBool = AtomicBool::new(false);

#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
fn observe_sha256(preimage: &[u8]) -> Hash {
    assert!(!HASH_CALLED.swap(true, Relaxed));
    assert_eq!(preimage.len(), usize::from(EXPECTED_LENGTH.load(Relaxed)));
    assert_eq!(
        preimage[usize::from(EXPECTED_POSITION.load(Relaxed))],
        EXPECTED_BYTE.load(Relaxed)
    );
    let digest: Hash = kani::any();
    DIGEST_BYTE.store(digest[usize::from(DIGEST_POSITION.load(Relaxed))], Relaxed);
    digest
}
