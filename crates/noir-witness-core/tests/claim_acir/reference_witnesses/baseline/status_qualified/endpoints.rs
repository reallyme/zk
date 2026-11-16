// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    api_error, check, feed, signed_status_context, solve, status, Claim, ClaimAcirError, HashLane,
    Keys, Outcome, Presentation, Program, Reference, SolvedStatus, StatusOpening,
    VerificationPolicy, ZkErrorReason, ZkIssuerPublicKey, ZkIssuerStatusFeed,
    ZkIssuerStatusPurpose as Purpose, ZkPresentationBoundClaimBundleVerifyRequest, ZkProofSuite,
    CLOCK, EXPIRY, REVOCATION_WIRE, STATUS_INDEX, STATUS_LENGTH,
};

const SUSPENSION_WIRE: u8 = 2;
const LAST_LIVE_TIME: u64 = EXPIRY - 1;
const SIGNED_INTERVAL: status::Session = status::Session {
    valid_from: CLOCK,
    valid_until: EXPIRY + 1,
    verifier_now: CLOCK,
    expiry: EXPIRY,
};

pub(super) struct StatusEndpoints {
    feed: ZkIssuerStatusFeed,
    opposite_purpose: Purpose,
    at_signed_start: SolvedStatus,
    at_last_live_time: SolvedStatus,
    at_presentation_expiry: SolvedStatus,
}

pub(super) fn capture(
    program: &Program,
    lane: HashLane,
    keys: &Keys,
    reference: &Reference,
    opening: &StatusOpening,
) -> Result<[StatusEndpoints; 2], ClaimAcirError> {
    assert_eq!(reference.expiry, SIGNED_INTERVAL.expiry);
    let capture_purpose = |purpose, tag, opposite_purpose| {
        // Wire purpose values come from the circuit statement. Keep the
        // verifier's typed purpose independent of that numeric encoding.
        let list = || status::ListOpening {
            opening,
            length: STATUS_LENGTH,
            index: STATUS_INDEX,
            purpose: tag,
        };
        let solve_session = |session| solve(program, lane, keys, reference, session, list());
        for (session, label) in [
            (
                status::Session {
                    verifier_now: CLOCK - 1,
                    ..SIGNED_INTERVAL
                },
                "status proof one second before signed start",
            ),
            (
                status::Session {
                    valid_until: EXPIRY,
                    ..SIGNED_INTERVAL
                },
                "signed end equals presentation expiry",
            ),
            (
                status::Session {
                    verifier_now: EXPIRY + 1,
                    ..SIGNED_INTERVAL
                },
                "status proof one second after presentation expiry",
            ),
            (
                status::Session {
                    valid_until: CLOCK,
                    ..SIGNED_INTERVAL
                },
                "empty signed interval",
            ),
        ] {
            let (credential, request) = signed_status_context(keys, reference);
            status::reject_presentation_status(
                program,
                lane,
                credential,
                request,
                session,
                list(),
                label,
            )?;
        }
        Ok::<_, ClaimAcirError>(StatusEndpoints {
            feed: feed(opening, purpose),
            opposite_purpose,
            at_signed_start: solve_session(SIGNED_INTERVAL)?,
            at_last_live_time: solve_session(status::Session {
                verifier_now: LAST_LIVE_TIME,
                ..SIGNED_INTERVAL
            })?,
            at_presentation_expiry: solve_session(status::Session {
                verifier_now: EXPIRY,
                ..SIGNED_INTERVAL
            })?,
        })
    };
    Ok([
        capture_purpose(Purpose::Revocation, REVOCATION_WIRE, Purpose::Suspension)?,
        capture_purpose(Purpose::Suspension, SUSPENSION_WIRE, Purpose::Revocation)?,
    ])
}

impl StatusEndpoints {
    pub(super) fn check(
        &self,
        presentation: &Presentation,
        disclosed: &Claim<'_>,
        issuer: ZkIssuerPublicKey,
    ) -> Result<(), ClaimAcirError> {
        let policy = VerificationPolicy {
            issuer,
            feed: &self.feed,
            purpose: self.feed.purpose,
            clock: CLOCK,
        };
        let opposite = ZkIssuerStatusFeed {
            purpose: self.opposite_purpose,
            ..self.feed
        };
        let final_live = VerificationPolicy {
            clock: LAST_LIVE_TIME,
            ..policy
        };
        for (proof, policy, expected) in [
            (&self.at_signed_start, policy, Outcome::Accepted),
            (
                &self.at_signed_start,
                VerificationPolicy {
                    purpose: self.opposite_purpose,
                    feed: &opposite,
                    ..policy
                },
                Outcome::WrongPurpose,
            ),
            (
                &self.at_signed_start,
                VerificationPolicy {
                    feed: &opposite,
                    ..policy
                },
                Outcome::WrongFeed,
            ),
            (&self.at_last_live_time, final_live, Outcome::Accepted),
            (&self.at_presentation_expiry, final_live, Outcome::Expired),
        ] {
            check(presentation, disclosed, proof, policy, expected)?;
        }

        let bundle = presentation
            .bundle(presentation.request, None)
            .map_err(api_error)?;
        let trusted_issuers = [issuer];
        let exact_expiry = ZkPresentationBoundClaimBundleVerifyRequest::try_new(
            &bundle,
            ZkProofSuite::PRODUCTION,
            presentation.request,
            &trusted_issuers,
            EXPIRY,
        );
        assert_eq!(
            exact_expiry.err().map(|error| error.reason()),
            Some(ZkErrorReason::PresentationExpired)
        );
        Ok(())
    }
}
