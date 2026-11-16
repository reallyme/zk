// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::{cell::Cell, mem::ManuallyDrop, ptr};

use super::{
    invalid, require_opening_fields, verify_opening_with, verify_restored_openings,
    ZkCommonCredentialRootClaimCommitmentReason as Reason, ZkCommonCredentialRootClaimOpening,
    ZkCredentialHashAlgorithm, CLAIM_TREE_DEPTH, HASH_BYTES, MAX_LEAVES, SALT_BYTES,
};

const EMPTY_OPENING: ZkCommonCredentialRootClaimOpening = ZkCommonCredentialRootClaimOpening {
    name_hash: [0; HASH_BYTES],
    value: Vec::new(),
    salt: [0; SALT_BYTES],
    leaf_index: 0,
    siblings: Vec::new(),
};

fn lane() -> ZkCredentialHashAlgorithm {
    if kani::any() {
        ZkCredentialHashAlgorithm::Sha256
    } else {
        ZkCredentialHashAlgorithm::Poseidon2
    }
}

#[kani::proof]
#[kani::unwind(34)]
fn reserved_opening_is_exactly_the_first_slot() {
    let position: u8 = kani::any();
    let position = usize::from(position);
    kani::assume(position < MAX_LEAVES);
    let (index, length): (u32, usize) = kani::any();
    let (name, reserved): ([u8; HASH_BYTES], [u8; HASH_BYTES]) = kani::any();
    let salt: [u8; SALT_BYTES] = kani::any();
    let correct_role = if position == 0 {
        name == reserved && length == 64
    } else {
        name != reserved && length != 0 && length <= 64
    };
    let index_matches = usize::try_from(index) == Ok(position);
    let accepted = correct_role && index_matches && salt != [0; SALT_BYTES];
    let result = require_opening_fields(position, index, &name, &reserved, length, &salt);
    assert_eq!(result.is_ok(), accepted);
    if let Err(error) = result {
        assert_eq!(error, invalid(Reason::InvalidOpening));
    }
    kani::cover!(accepted && position == 0);
    kani::cover!(accepted && position == 63);
    kani::cover!(position == 0 && name == reserved && length == 63);
    kani::cover!(position == 1 && name == reserved && index_matches);
    kani::cover!(correct_role && index_matches && salt == [0; SALT_BYTES]);
}

#[kani::proof]
#[kani::unwind(67)]
fn every_opening_requires_the_original_root_and_lane() {
    const MODEL_CAP: usize = MAX_LEAVES + 1;
    let (count, failed_position): (u8, u8) = kani::any();
    let (count, failed_position) = (usize::from(count), usize::from(failed_position));
    kani::assume(count <= MODEL_CAP);
    let lane = lane();
    let issuer_root: [u8; HASH_BYTES] = kani::any();
    // The step's domain and cryptographic checks have separate proofs. The
    // fixtures here expose every slot while keeping allocation out of the model.
    let storage = ManuallyDrop::new([const { EMPTY_OPENING }; MODEL_CAP]);
    let openings = &storage[..count];
    let mut calls = 0;
    let result = verify_restored_openings(
        lane,
        &issuer_root,
        openings,
        |received_lane, root, prefix, opening, total| {
            assert!(calls < count);
            assert_eq!(total, count);
            assert_eq!(received_lane, lane);
            assert!(ptr::eq(root, &issuer_root));
            assert!(ptr::eq(prefix, &openings[..calls]));
            assert!(ptr::eq(opening, &openings[calls]));
            let rejected = calls == failed_position;
            calls += 1;
            if rejected {
                Err(invalid(Reason::InvalidOpening))
            } else {
                Ok(())
            }
        },
    );
    let (expected_error, expected_calls) = if !(2..=64).contains(&count) {
        (Some(Reason::InvalidClaimCount), 0)
    } else if failed_position < count {
        (Some(Reason::InvalidOpening), failed_position + 1)
    } else {
        (None, count)
    };
    assert_eq!(result.err().map(|error| error.reason()), expected_error);
    assert_eq!(calls, expected_calls);
    kani::cover!(count == 64 && failed_position == 63);
    kani::cover!(count == 64 && failed_position == 64);
    kani::cover!(count == 65);
    kani::cover!(count == 2 && failed_position == 0);
}

#[kani::proof]
#[kani::unwind(35)]
fn path_step_checks_padding_and_order() {
    let (width, index): (u8, u8) = kani::any();
    let (width, index) = (usize::from(width), usize::from(index));
    kani::assume((1..=64).contains(&width) && index < width);
    let lane = lane();
    let (digest, sibling, empty, parent): ([u8; 32], [u8; 32], [u8; 32], [u8; 32]) = kani::any();
    let hash_fails: bool = kani::any();
    let mut position = super::ClaimPathPosition { index, width };
    let is_right = index % 2 == 1;
    let expected_padding = !is_right && index + 1 == width;
    let malformed = expected_padding && sibling != empty;
    let mut calls = 0;
    let result = position.advance(lane, &digest, &sibling, &empty, |selected, left, right| {
        calls += 1;
        assert!(!malformed);
        assert_eq!(selected, lane);
        if is_right {
            assert!(ptr::eq(left, &sibling));
            assert!(ptr::eq(right, &digest));
        } else {
            assert!(ptr::eq(left, &digest));
            assert!(ptr::eq(right, &sibling));
        }
        if hash_fails {
            Err(invalid(Reason::HashFailed))
        } else {
            Ok(parent)
        }
    });
    let expected = if malformed {
        Err(invalid(Reason::InvalidOpening))
    } else if hash_fails {
        Err(invalid(Reason::HashFailed))
    } else {
        Ok(parent)
    };
    assert_eq!(result, expected);
    assert_eq!(calls, usize::from(!malformed));
    if expected.is_ok() {
        assert_eq!(position.index, index >> 1);
        assert_eq!(position.width, (width + 1) >> 1);
    } else {
        assert_eq!(position.index, index);
        assert_eq!(position.width, width);
    }
    kani::cover!(!malformed && !hash_fails && is_right);
    kani::cover!(!malformed && !hash_fails && expected_padding);
    kani::cover!(malformed && width == 63 && index == 62);
    kani::cover!(!malformed && hash_fails);
}

#[kani::proof]
#[kani::unwind(35)]
fn restore_path_links_all_siblings_to_the_issuer_root() {
    const LEVELS: usize = CLAIM_TREE_DEPTH;
    const SIBLING: [u8; HASH_BYTES] = [0x6a; HASH_BYTES];
    let (count, index, supplied, bad_hash, byte, varied_level): (u8, u8, u8, u8, u8, u8) =
        kani::any();
    let (count, index, supplied, bad_hash, byte, varied_level) = (
        usize::from(count),
        usize::from(index),
        usize::from(supplied),
        usize::from(bad_hash),
        usize::from(byte),
        usize::from(varied_level),
    );
    kani::assume((2..=64).contains(&count) && index < count);
    kani::assume(supplied <= LEVELS + 1 && byte < HASH_BYTES && varied_level <= LEVELS);
    let lane = lane();
    let mut nodes = [[0; HASH_BYTES]; LEVELS + 1];
    for (level, digest) in nodes.iter_mut().enumerate() {
        *digest = [u8::try_from(level).unwrap(); HASH_BYTES];
    }
    nodes[varied_level] = kani::any();
    let root: [u8; HASH_BYTES] = kani::any();
    let mut opening = ManuallyDrop::new(EMPTY_OPENING);
    opening.leaf_index = u32::try_from(index).unwrap();
    opening.siblings = Vec::from([SIBLING; LEVELS + 1]);
    opening.siblings.truncate(supplied);
    let stage = Cell::new(0);
    let mut parents = 0;
    let result = verify_opening_with(
        lane,
        &root,
        &opening,
        count,
        |selected, original| {
            assert_eq!(stage.replace(1), 0);
            assert_eq!(selected, lane);
            assert!(ptr::eq(original, &*opening));
            Ok(nodes[0])
        },
        |selected| {
            assert_eq!(stage.replace(2), 1);
            assert_eq!(selected, lane);
            Ok([SIBLING; LEVELS])
        },
        |selected, left, right| {
            assert_eq!(stage.get(), 2);
            assert_eq!(selected, lane);
            assert!(parents < supplied.min(LEVELS));
            let (accumulated, sibling) = if (index >> parents) & 1 == 0 {
                (left, right)
            } else {
                (right, left)
            };
            assert_eq!(accumulated[byte], nodes[parents][byte]);
            assert!(ptr::eq(sibling, &opening.siblings[parents]));
            let failed = parents == bad_hash;
            parents += 1;
            if failed {
                Err(invalid(Reason::HashFailed))
            } else {
                Ok(nodes[parents])
            }
        },
    );
    let limit = supplied.min(LEVELS);
    let (error, expected_parents) = if bad_hash < limit {
        (Some(Reason::HashFailed), bad_hash + 1)
    } else if supplied != LEVELS || root != nodes[LEVELS] {
        (Some(Reason::InvalidOpening), limit)
    } else {
        (None, LEVELS)
    };
    assert_eq!(result.err().map(|error| error.reason()), error);
    assert_eq!(parents, expected_parents);
    assert_eq!(stage.get(), 2);
    kani::cover!(error.is_none() && lane == ZkCredentialHashAlgorithm::Sha256 && index == 63);
    kani::cover!(error.is_none() && lane == ZkCredentialHashAlgorithm::Poseidon2 && count == 2);
    kani::cover!(bad_hash >= LEVELS && supplied == LEVELS - 1);
    kani::cover!(bad_hash >= LEVELS && supplied == LEVELS + 1);
    kani::cover!(bad_hash == 5 && supplied == LEVELS);
    kani::cover!(bad_hash >= LEVELS && supplied == LEVELS && root != nodes[LEVELS]);
}

#[kani::proof]
#[kani::unwind(35)]
fn leaf_or_empty_derivation_failure_prevents_parent_hashing() {
    let lane = lane();
    let leaf_fails: bool = kani::any();
    let opening = ManuallyDrop::new(EMPTY_OPENING);
    let empty_calls = Cell::new(0);
    let result = verify_opening_with(
        lane,
        &[0; HASH_BYTES],
        &opening,
        2,
        |selected, received| {
            assert_eq!(selected, lane);
            assert!(ptr::eq(received, &*opening));
            if leaf_fails {
                Err(invalid(Reason::HashFailed))
            } else {
                Ok([0; HASH_BYTES])
            }
        },
        |selected| {
            assert_eq!(selected, lane);
            assert!(!leaf_fails);
            empty_calls.set(empty_calls.get() + 1);
            Err(invalid(Reason::HashFailed))
        },
        |_, _, _| {
            assert!(false, "parent hashing after a provider error");
            Ok([0; HASH_BYTES])
        },
    );
    assert_eq!(result, Err(invalid(Reason::HashFailed)));
    assert_eq!(empty_calls.get(), usize::from(!leaf_fails));
    kani::cover!(leaf_fails);
    kani::cover!(!leaf_fails);
}
