// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    error, load_matching_anchor, RootStatusAnchorValue, RootStatusFeedId, RootStatusPublisherError,
    RootStatusPublisherReason as Reason, RootStatusSequenceAnchor,
};

const FEED: RootStatusFeedId = RootStatusFeedId([0x31; 32]);

struct PersistedAnchor {
    record: Result<Option<RootStatusAnchorValue>, RootStatusPublisherError>,
}

impl RootStatusSequenceAnchor for PersistedAnchor {
    fn load(
        &self,
        feed_id: RootStatusFeedId,
    ) -> Result<Option<RootStatusAnchorValue>, RootStatusPublisherError> {
        assert!(feed_id == FEED);
        self.record
    }

    fn compare_and_advance(
        &self,
        _feed_id: RootStatusFeedId,
        _expected: Option<RootStatusAnchorValue>,
        _next: RootStatusAnchorValue,
    ) -> Result<(), RootStatusPublisherError> {
        assert!(
            false,
            "confirming an existing record must never change the anchor"
        );
        Err(error(Reason::AnchorConflict))
    }
}

#[kani::proof]
#[kani::unwind(34)]
fn publisher_requires_exact_persisted_sequence_and_digest() {
    let candidate_sequence = kani::any::<u64>();
    let persisted_sequence = kani::any::<u64>();
    let candidate_digest = kani::any::<[u8; 32]>();
    let persisted_digest = kani::any::<[u8; 32]>();
    let candidate = anchor_value(candidate_sequence, candidate_digest);
    let persisted = anchor_value(persisted_sequence, persisted_digest);
    let read_fails = kani::any::<bool>();
    let adapter = PersistedAnchor {
        record: if read_fails {
            Err(error(Reason::AnchorUnavailable))
        } else {
            Ok(persisted)
        },
    };
    let result = load_matching_anchor(&adapter, FEED, candidate);
    let outcome = result.map(|_| ()).map_err(|failure| failure.reason());
    let both_present = candidate.is_some() && persisted.is_some();
    let equal = both_present
        && candidate_sequence == persisted_sequence
        && candidate_digest == persisted_digest;
    let expected = if read_fails {
        Err(Reason::AnchorUnavailable)
    } else if equal || (candidate.is_none() && persisted.is_none()) {
        Ok(())
    } else {
        Err(Reason::AnchorMismatch)
    };
    assert_eq!(outcome, expected);
    if let Ok(record) = result {
        assert!(record == persisted);
    }

    kani::cover!(both_present && outcome.is_ok());
    kani::cover!(
        both_present
            && candidate_sequence < persisted_sequence
            && outcome == Err(Reason::AnchorMismatch)
    );
    kani::cover!(
        both_present
            && candidate_sequence == persisted_sequence
            && outcome == Err(Reason::AnchorMismatch)
    );
    kani::cover!(
        candidate.is_none() && persisted.is_some() && outcome == Err(Reason::AnchorMismatch)
    );
    kani::cover!(read_fails && outcome == Err(Reason::AnchorUnavailable));
}

fn anchor_value(sequence: u64, digest: [u8; 32]) -> Option<RootStatusAnchorValue> {
    RootStatusAnchorValue::try_from_parts(sequence, digest).ok()
}
