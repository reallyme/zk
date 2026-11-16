#!/usr/bin/env node
// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved

// SPDX-License-Identifier: MIT OR Apache-2.0

import { PUBLIC_CRATE_NAMES as PUBLIC_CRATES } from "./public-crates.mjs";

import { createHash } from "node:crypto";
import { appendFileSync, lstatSync, readFileSync } from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { CratePublicationError, validateCratePublicationLedger } from "./verify_crate_publication.mjs";

const FULL_SHA_PATTERN = /^[0-9a-f]{40}$/u;
const POSITIVE_INTEGER_PATTERN = /^[1-9][0-9]*$/u;
const NON_NEGATIVE_INTEGER_PATTERN = /^(?:0|[1-9][0-9]*)$/u;
const REPOSITORY_PATTERN = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/u;
const VERSION_PATTERN = /^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$/u;
const PREFLIGHT_WORKFLOW = "crates-package-preflight.yml";
const PREFLIGHT_PATH = `.github/workflows/${PREFLIGHT_WORKFLOW}`;
const PREFLIGHT_TITLE = "Preflight crates";
const ATTESTATION_SCHEMA = "reallyme.zk.crates_preflight.v4";
const DEFAULT_ATTESTATION_PATH = "release-attestation/crates-preflight.json";
const MAX_COMMAND_OUTPUT_BYTES = 1_048_576;
const MAX_ATTESTATION_BYTES = 16_384;
const MAX_CRATE_ARCHIVE_BYTES = 32 * 1024 * 1024;
const SHA256_PATTERN = /^[0-9a-f]{64}$/u;

const MAX_WAIT_SECONDS = 7_200;
const MAX_POLL_SECONDS = 300;
const DEFAULT_POLL_SECONDS = 20;
const ATTESTATION_KEYS = Object.freeze([
  "crates",
  "release_sha",
  "repository",
  "run_attempt",
  "run_id",
  "schema",
  "version",
  "workflow",
].sort());

export class ReleaseAttestationError extends Error {
  constructor(code) {
    super(code);
    this.name = "ReleaseAttestationError";
    this.code = code;
  }
}

const fail = (code) => {
  throw new ReleaseAttestationError(code);
};

const parsePositiveInteger = (value, code) => {
  if (typeof value !== "string" || !POSITIVE_INTEGER_PATTERN.test(value)) {
    fail(code);
  }
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed)) {
    fail(code);
  }
  return parsed;
};

const parseSeconds = (value, defaultValue, code, maximum) => {
  if (value === undefined || value === "") {
    return defaultValue;
  }
  if (typeof value !== "string" || !NON_NEGATIVE_INTEGER_PATTERN.test(value)) {
    fail(code);
  }
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed > maximum) {
    fail(code);
  }
  return parsed;
};

const sleepSeconds = (seconds) => {
  if (seconds === 0) {
    return;
  }
  const waitBuffer = new SharedArrayBuffer(4);
  Atomics.wait(new Int32Array(waitBuffer), 0, 0, seconds * 1_000);
};

const runJson = (arguments_, code) => {
  const result = spawnSync("gh", arguments_, {
    encoding: "utf8",
    maxBuffer: MAX_COMMAND_OUTPUT_BYTES,
    timeout: 30_000,
    stdio: ["ignore", "pipe", "ignore"],
  });
  if (result.error !== undefined || result.status !== 0 || typeof result.stdout !== "string") {
    fail(code);
  }
  try {
    return JSON.parse(result.stdout);
  } catch {
    fail(code);
  }
};

const readAttestation = (path) => {
  let status;
  let contents;
  try {
    status = lstatSync(path);
    if (
      status.isSymbolicLink() ||
      !status.isFile() ||
      status.size === 0 ||
      status.size > MAX_ATTESTATION_BYTES
    ) {
      fail("invalid-attestation-file");
    }
    contents = readFileSync(path, "utf8");
  } catch (error) {
    if (error instanceof ReleaseAttestationError) {
      throw error;
    }
    fail("invalid-attestation-file");
  }
  try {
    return JSON.parse(contents);
  } catch {
    fail("invalid-attestation-json");
  }
};

const isRecord = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const isRunAttempt = (value) => Number.isSafeInteger(value) && value > 0;

export const verifyAttestationDocument = (value, expected) => {
  if (!isRecord(value)) {
    fail("invalid-attestation-document");
  }
  const keys = Object.keys(value).sort();
  if (keys.length !== ATTESTATION_KEYS.length || keys.some((key, index) => key !== ATTESTATION_KEYS[index])) {
    fail("invalid-attestation-document");
  }
  if (
    value.schema !== ATTESTATION_SCHEMA ||
    value.repository !== expected.repository ||
    value.workflow !== PREFLIGHT_WORKFLOW ||
    value.run_id !== expected.runId ||
    !isRunAttempt(expected.runAttempt) ||
    !isRunAttempt(value.run_attempt) ||
    value.run_attempt > expected.runAttempt ||
    value.release_sha !== expected.releaseSha ||
    value.version !== expected.releaseVersion
  ) {
    fail("attestation-input-mismatch");
  }
  if (
    !Array.isArray(value.crates) ||
    value.crates.length !== PUBLIC_CRATES.length
  ) {
    fail("invalid-package-archive-attestation");
  }
  for (const [index, expectedName] of PUBLIC_CRATES.entries()) {
    const archive = value.crates[index];
    const expectedFile = `${expectedName}-${expected.releaseVersion}.crate`;
    if (
      !isRecord(archive) ||
      Object.keys(archive).sort().join(",") !== "file,sha256,size" ||
      archive.file !== expectedFile ||
      typeof archive.sha256 !== "string" ||
      !SHA256_PATTERN.test(archive.sha256) ||
      !Number.isSafeInteger(archive.size) ||
      archive.size < 1 ||
      archive.size > MAX_CRATE_ARCHIVE_BYTES
    ) {
      fail("invalid-package-archive-attestation");
    }
    if (
      expected.packageArchives !== undefined &&
      (archive.sha256 !== expected.packageArchives[index]?.sha256 ||
        archive.size !== expected.packageArchives[index]?.size ||
        archive.file !== expected.packageArchives[index]?.file)
    ) {
      fail("package-archive-digest-mismatch");
    }
  }
};

export const localPackageArchives = (releaseVersion, env) => {
  const archiveDirectory =
    env.RELEASE_ATTESTATION_CRATE_DIRECTORY ??
    path.join(env.CARGO_TARGET_DIR ?? "target", "package");
  return PUBLIC_CRATES.map((name) => {
    const file = `${name}-${releaseVersion}.crate`;
    const archivePath = path.join(archiveDirectory, file);
    let status;
    let archive;
    try {
      status = lstatSync(archivePath);
      if (
        status.isSymbolicLink() ||
        !status.isFile() ||
        status.size === 0 ||
        status.size > MAX_CRATE_ARCHIVE_BYTES
      ) {
        fail("invalid-local-crate-archive");
      }
      archive = readFileSync(archivePath);
    } catch (error) {
      if (error instanceof ReleaseAttestationError) {
        throw error;
      }
      fail("invalid-local-crate-archive");
    }
    return {
      file,
      sha256: createHash("sha256").update(archive).digest("hex"),
      size: status.size,
    };
  });
};

export const verifyWorkflowRun = (value, expected) => {
  if (!isRecord(value)) {
    fail("invalid-preflight-run");
  }
  if (
    value.workflow_id !== expected.workflowId ||
    value.id !== expected.runId ||
    value.event !== "workflow_dispatch" ||
    value.head_branch !== "main" ||
    value.head_sha !== expected.releaseSha ||
    value.status !== "completed" ||
    value.conclusion !== "success" ||
    !isRunAttempt(expected.runAttempt) ||
    value.run_attempt !== expected.runAttempt ||
    value.path !== PREFLIGHT_PATH
  ) {
    fail("preflight-run-mismatch");
  }
};

const validateListedRun = (value) => {
  if (!isRecord(value)) {
    fail("invalid-preflight-run-list");
  }
  const {
    conclusion,
    display_title: displayTitle,
    event,
    head_branch: headBranch,
    head_sha: headSha,
    id,
    path,
    run_attempt: runAttempt,
    status,
    workflow_id: workflowId,
  } = value;
  if (
    !Number.isSafeInteger(id) ||
    id < 1 ||
    !Number.isSafeInteger(workflowId) ||
    workflowId < 1 ||
    !Number.isSafeInteger(runAttempt) ||
    runAttempt < 1 ||
    typeof displayTitle !== "string" ||
    typeof event !== "string" ||
    typeof headBranch !== "string" ||
    typeof headSha !== "string" ||
    typeof path !== "string" ||
    typeof status !== "string" ||
    (conclusion !== null && typeof conclusion !== "string")
  ) {
    fail("invalid-preflight-run-list");
  }
  return {
    conclusion,
    displayTitle,
    event,
    headBranch,
    headSha,
    id,
    path,
    runAttempt,
    status,
    workflowId,
  };
};

export const selectLatestPreflightRun = (value, expected) => {
  if (!isRecord(value) || !Array.isArray(value.workflow_runs)) {
    fail("invalid-preflight-run-list");
  }
  const candidates = value.workflow_runs
    .map((run) => validateListedRun(run))
    .filter(
      (run) =>
        run.workflowId === expected.workflowId &&
        run.event === "workflow_dispatch" &&
        run.headBranch === "main" &&
        run.headSha === expected.releaseSha &&
        run.path === PREFLIGHT_PATH,
    )
    .sort((left, right) =>
      left.id === right.id ? right.runAttempt - left.runAttempt : right.id - left.id,
    );
  const latest = candidates[0];
  if (latest === undefined) {
    fail("missing-preflight-run");
  }
  const expectedTitle = `${PREFLIGHT_TITLE} ${expected.releaseVersion} ${expected.releaseSha}`;
  if (latest.displayTitle !== expectedTitle) {
    fail("preflight-version-mismatch");
  }
  if (latest.status !== "completed") {
    fail("latest-preflight-run-pending");
  }
  if (latest.conclusion !== "success") {
    fail("latest-preflight-run-not-successful");
  }
  return latest;
};

const resolvePreflightRun = ({ repository, releaseSha, releaseVersion }) => {
  const workflow = runJson(
    ["api", `repos/${repository}/actions/workflows/${PREFLIGHT_WORKFLOW}`],
    "workflow-query-failed",
  );
  if (!isRecord(workflow) || !Number.isSafeInteger(workflow.id) || workflow.id < 1) {
    fail("invalid-workflow-response");
  }
  const runs = runJson(
    [
      "api",
      `repos/${repository}/actions/workflows/${workflow.id}/runs?branch=main&event=workflow_dispatch&head_sha=${releaseSha}&per_page=100`,
    ],
    "preflight-run-list-query-failed",
  );
  const latest = selectLatestPreflightRun(runs, {
    workflowId: workflow.id,
    releaseSha,
    releaseVersion,
  });
  return { runId: latest.id, runAttempt: latest.runAttempt, workflowId: workflow.id };
};

const resolvePreflightRunWithWait = ({
  pollSeconds,
  releaseSha,
  releaseVersion,
  repository,
  waitSeconds,
}) => {
  const deadline = Date.now() + waitSeconds * 1_000;
  for (;;) {
    try {
      return resolvePreflightRun({ repository, releaseSha, releaseVersion });
    } catch (error) {
      const waitable =
        error instanceof ReleaseAttestationError &&
        (error.code === "missing-preflight-run" ||
          error.code === "latest-preflight-run-pending");
      if (!waitable || Date.now() >= deadline) {
        throw error;
      }
      const remainingSeconds = Math.max(1, Math.ceil((deadline - Date.now()) / 1_000));
      sleepSeconds(Math.min(pollSeconds, remainingSeconds));
    }
  }
};

export const verifyReleaseAttestation = ({ env = process.env } = {}) => {
  const repository = env.GITHUB_REPOSITORY;
  const releaseSha = env.RELEASE_SHA;
  const releaseVersion = env.RELEASE_VERSION;
  if (typeof repository !== "string" || !REPOSITORY_PATTERN.test(repository)) {
    fail("invalid-repository");
  }
  if (typeof releaseSha !== "string" || !FULL_SHA_PATTERN.test(releaseSha)) {
    fail("invalid-release-sha");
  }
  if (typeof releaseVersion !== "string" || !VERSION_PATTERN.test(releaseVersion)) {
    fail("invalid-release-version");
  }
  if (typeof env.GH_TOKEN !== "string" || env.GH_TOKEN.length === 0) {
    fail("missing-github-token");
  }
  if (env.GITHUB_SHA !== releaseSha) {
    fail("workflow-head-mismatch");
  }
  const waitSeconds = parseSeconds(
    env.RELEASE_ATTESTATION_WAIT_SECONDS,
    0,
    "invalid-release-attestation-wait-seconds",
    MAX_WAIT_SECONDS,
  );
  const pollSeconds = parseSeconds(
    env.RELEASE_ATTESTATION_POLL_SECONDS,
    DEFAULT_POLL_SECONDS,
    "invalid-release-attestation-poll-seconds",
    MAX_POLL_SECONDS,
  );
  // Waiting with a zero interval would repeatedly query the API without backoff.
  if (waitSeconds > 0 && pollSeconds === 0) {
    fail("invalid-release-attestation-poll-seconds");
  }
  const resolved = resolvePreflightRunWithWait({
    pollSeconds,
    releaseSha,
    releaseVersion,
    repository,
    waitSeconds,
  });
  const suppliedRunId = env.PREFLIGHT_RUN_ID;
  const runId =
    suppliedRunId === undefined || suppliedRunId === ""
      ? resolved.runId
      : parsePositiveInteger(suppliedRunId, "invalid-preflight-run-id");
  if (runId !== resolved.runId) {
    fail("preflight-run-id-changed");
  }
  const suppliedAttempt = env.PREFLIGHT_RUN_ATTEMPT;
  if (suppliedAttempt !== undefined &&
      parsePositiveInteger(suppliedAttempt, "invalid-preflight-run-attempt") !== resolved.runAttempt) {
    fail("preflight-run-attempt-changed");
  }
  const resolvesOnly = env.RELEASE_ATTESTATION_RESOLVE_ONLY === "1";
  if (resolvesOnly) {
    return { releaseSha, releaseVersion, runId, runAttempt: resolved.runAttempt };
  }
  const run = runJson(
    ["api", `repos/${repository}/actions/runs/${runId}`],
    "preflight-run-query-failed",
  );
  verifyWorkflowRun(run, {
    workflowId: resolved.workflowId, runId, runAttempt: resolved.runAttempt, releaseSha,
  });
  const mainRef = runJson(
    ["api", `repos/${repository}/git/ref/heads/main`],
    "main-ref-query-failed",
  );
  if (!isRecord(mainRef) || !isRecord(mainRef.object) || mainRef.object.sha !== releaseSha) {
    fail("release-sha-is-not-current-main");
  }
  const attestationPath = env.RELEASE_ATTESTATION_PATH ?? DEFAULT_ATTESTATION_PATH;
  if (typeof attestationPath !== "string" || attestationPath.length === 0) {
    fail("invalid-attestation-path");
  }
  const documentOnly = env.RELEASE_ATTESTATION_DOCUMENT_ONLY === "1";
  if (
    env.RELEASE_ATTESTATION_DOCUMENT_ONLY !== undefined &&
    env.RELEASE_ATTESTATION_DOCUMENT_ONLY !== "" &&
    !documentOnly
  ) {
    fail("invalid-release-attestation-document-only");
  }
  const ledgerPath = env.RELEASE_PUBLICATION_LEDGER_PATH;
  if (ledgerPath !== undefined && (typeof ledgerPath !== "string" || ledgerPath.length === 0 || documentOnly)) {
    fail("invalid-publication-ledger-path");
  }
  const document = readAttestation(attestationPath);
  verifyAttestationDocument(document, {
    packageArchives: documentOnly ? undefined : localPackageArchives(releaseVersion, env),
    repository,
    runId,
    // Failed-job reruns retain successful package jobs and their signed evidence.
    // The producing attempt may be earlier, but must belong to this same run,
    // source commit, version, and exact archive bytes.
    runAttempt: resolved.runAttempt,
    releaseSha,
    releaseVersion,
  });
  if (ledgerPath !== undefined) {
    validateCratePublicationLedger(readAttestation(ledgerPath), {
      repository, releaseSha, releaseVersion, archives: document.crates,
    });
  }
  return { releaseSha, releaseVersion, runId, runAttempt: resolved.runAttempt };
};

const isMain = process.argv[1] !== undefined && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  try {
    const attestation = verifyReleaseAttestation();
    if (process.env.RELEASE_ATTESTATION_WRITE_GITHUB_OUTPUT === "1") {
      const outputPath = process.env.GITHUB_OUTPUT;
      if (typeof outputPath !== "string" || outputPath.length === 0) {
        fail("missing-github-output");
      }
      appendFileSync(
        outputPath,
        `release_sha=${attestation.releaseSha}\nrelease_version=${attestation.releaseVersion}\npreflight_run_id=${attestation.runId}\npreflight_run_attempt=${attestation.runAttempt}\n`,
        { encoding: "utf8" },
      );
    }
    console.log("reviewed crates package preflight attestation verified");
  } catch (error) {
    const code = error instanceof ReleaseAttestationError || error instanceof CratePublicationError ? error.code : "unexpected-failure";
    console.error(`release attestation verification failed: ${code}`);
    const hints = new Map([
      ["missing-preflight-run", "Run Crates Package Preflight for this main commit before starting release."],
      ["latest-preflight-run-pending", "Wait for Crates Package Preflight to finish, then retry release."],
      ["latest-preflight-run-not-successful", "Repair and rerun the failed preflight before retrying release."],
      ["preflight-run-attempt-changed", "Preflight was rerun during release; restart release to review the latest evidence."],
    ]);
    const hint = hints.get(code);
    if (hint !== undefined) console.error(hint);
    process.exit(1);
  }
}
