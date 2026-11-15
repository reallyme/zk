// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{
    io::{self, Write},
    path::PathBuf,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use reallyme_zk_api::{
    common_root::ZkCommonCredentialRootProofSlot,
    errors::{ZkError, ZkErrorReason},
};
use reallyme_zk_proto_codec::result::{
    decode_operation_response, ZkProviderOperationOutcome, ZkProviderOperationResult,
};

use super::{dispatch_operation, linked_common_root_verifier, read, PlatformContext};

const WORKER_COUNTS: [usize; 3] = [1, 2, 4];
const REQUESTS_PER_BURST: usize = 32;
const CASES: [&str; 4] = [
    "sha256-private",
    "sha256-public",
    "poseidon2-private",
    "poseidon2-public",
];

struct Request {
    case: &'static str,
    bytes: Vec<u8>,
}

struct Sample {
    case: &'static str,
    bytes: usize,
    queue: Duration,
    dispatch: Duration,
    total: Duration,
}

#[test]
#[ignore = "profiles linked common-root verification with staged mobile assets"]
fn profile_linked_common_root_dispatch_load() -> Result<(), ZkError> {
    let repository = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let requests = CASES
        .iter()
        .map(|case| {
            let path = repository.join(format!(
                "vectors/common-credential-root-mobile-fixtures-v1/common-credential-root-{case}.pb"
            ));
            Ok(Request {
                case,
                bytes: read(&path)?,
            })
        })
        .collect::<Result<Vec<_>, ZkError>>()?;
    writeln!(
        io::stdout().lock(),
        "workers\tcase\trequest_bytes\tqueue_us\tdispatch_us\ttotal_us"
    )
    .map_err(profile_io_error)?;
    for workers in WORKER_COUNTS {
        let contexts = (0..workers)
            .map(|_| linked_common_root_verifier(&repository))
            .collect::<Result<Vec<_>, ZkError>>()?;
        // Warm each fixture before timing. The measured phase starts with a
        // finite burst already waiting for the test's worker pool.
        let first = contexts
            .first()
            .ok_or(ZkError::new(ZkErrorReason::BackendFailure))?;
        for request in &requests {
            checked_dispatch(first, request, Instant::now())?;
        }
        let samples = run_burst(&contexts, &requests)?;
        assert_eq!(samples.len(), REQUESTS_PER_BURST);
        for case in CASES {
            assert_eq!(
                samples.iter().filter(|sample| sample.case == case).count(),
                REQUESTS_PER_BURST / CASES.len()
            );
        }
        let mut output = io::stdout().lock();
        for sample in samples {
            writeln!(
                output,
                "{workers}\t{}\t{}\t{}\t{}\t{}",
                sample.case,
                sample.bytes,
                sample.queue.as_micros(),
                sample.dispatch.as_micros(),
                sample.total.as_micros(),
            )
            .map_err(profile_io_error)?;
        }
    }
    Ok(())
}

fn run_burst(contexts: &[PlatformContext], requests: &[Request]) -> Result<Vec<Sample>, ZkError> {
    let per_worker = REQUESTS_PER_BURST
        .checked_div(contexts.len())
        .ok_or(ZkError::new(ZkErrorReason::BackendFailure))?;
    thread::scope(|scope| {
        let mut workers = Vec::new();
        for (offset, context) in contexts.iter().enumerate() {
            let (start, ready) = mpsc::channel();
            let worker = thread::Builder::new()
                .spawn_scoped(scope, move || {
                    let queued_at = ready
                        .recv()
                        .map_err(|_| ZkError::new(ZkErrorReason::BackendFailure))?;
                    requests
                        .iter()
                        .cycle()
                        .skip(offset)
                        .take(per_worker)
                        .map(|request| checked_dispatch(context, request, queued_at))
                        .collect::<Result<Vec<_>, ZkError>>()
                })
                .map_err(profile_io_error)?;
            workers.push((start, worker));
        }
        let queued_at = Instant::now();
        for (start, _) in &workers {
            start
                .send(queued_at)
                .map_err(|_| ZkError::new(ZkErrorReason::BackendFailure))?;
        }
        let mut samples = Vec::new();
        for (_, worker) in workers {
            samples.extend(
                worker
                    .join()
                    .map_err(|_| ZkError::new(ZkErrorReason::BackendFailure))??,
            );
        }
        Ok(samples)
    })
}

fn checked_dispatch(
    context: &PlatformContext,
    request: &Request,
    queued_at: Instant,
) -> Result<Sample, ZkError> {
    let started_at = Instant::now();
    let response = dispatch_operation(context, &request.bytes)?;
    let completed_at = Instant::now();
    match decode_operation_response(&response)?.into_outcome() {
        ZkProviderOperationOutcome::Failure(error) => return Err(error),
        ZkProviderOperationOutcome::Success(result) => match *result {
            ZkProviderOperationResult::CommonCredentialRootVerification(report) => {
                let count = usize::from(report.verified_proof_count);
                assert_eq!(count, ZkCommonCredentialRootProofSlot::ALL.len());
            }
            _ => return Err(ZkError::new(ZkErrorReason::BackendFailure)),
        },
    }
    Ok(Sample {
        case: request.case,
        bytes: request.bytes.len(),
        queue: started_at.duration_since(queued_at),
        dispatch: completed_at.duration_since(started_at),
        total: completed_at.duration_since(queued_at),
    })
}

fn profile_io_error(_error: io::Error) -> ZkError {
    ZkError::new(ZkErrorReason::BackendFailure)
}
