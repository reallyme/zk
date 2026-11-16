#!/usr/bin/env node
// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { spawnSync } from "node:child_process";
import { appendFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { PUBLIC_CRATE_NAMES } from "./public-crates.mjs";
import { RequiredCiError, selectRequiredCiRun } from "./verify_required_ci.mjs";

const WORKFLOW = "crates-release.yml";
const WORKFLOW_PATH = `.github/workflows/${WORKFLOW}`;
const SHA = /^[0-9a-f]{40}$/u;
const VERSION = /^(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}$/u;
const REPOSITORY = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/u;
const DIGEST = /^sha256:[0-9a-f]{64}$/u;
const LEDGER_KEYS = "crates,release_version,repository,schema,source_commit,state";
const CRATE_KEYS = "archive_sha256,name,publish_order,state,version";

export class CratePublicationError extends Error {
  constructor(code) {
    super(code);
    this.name = "CratePublicationError";
    this.code = code;
  }
}

const fail = (code) => {
  throw new CratePublicationError(code);
};

const isRecord = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const isId = (id) => Number.isSafeInteger(id) && id > 0;

function queryGitHub(path) {
  const result = spawnSync("gh", ["api", path], {
    encoding: "utf8",
    maxBuffer: 2_097_152,
    timeout: 30_000,
    stdio: ["ignore", "pipe", "ignore"],
  });
  if (result.error !== undefined || result.status !== 0) fail("publication-query-failed");
  try {
    return JSON.parse(result.stdout);
  } catch {
    fail("invalid-publication-response");
  }
}

export function resolveCratePublication({ env = process.env, query = queryGitHub } = {}) {
  const { GITHUB_REPOSITORY: repository, GITHUB_SHA: workflowSha,
    RELEASE_SHA: releaseSha, RELEASE_VERSION: version } = env;
  if (!REPOSITORY.test(repository ?? "") || !SHA.test(releaseSha ?? "") ||
      releaseSha !== workflowSha || !VERSION.test(version ?? "")) {
    fail("invalid-publication-identity");
  }

  const root = `repos/${repository}/actions`;
  const workflow = query(`${root}/workflows/${WORKFLOW}`);
  if (!isId(workflow?.id) || workflow.path !== WORKFLOW_PATH) fail("invalid-publication-workflow");
  const runs = query(`${root}/workflows/${workflow.id}/runs?branch=main&event=workflow_dispatch&head_sha=${releaseSha}&per_page=100`);
  const run = selectRequiredCiRun(runs, {
    workflowFile: WORKFLOW,
    workflowId: workflow.id,
    allowedEvents: ["workflow_dispatch"],
    releaseSha,
  });
  const match = runs.workflow_runs.find((candidate) => candidate.id === run.id && candidate.run_attempt === run.runAttempt);
  if (match?.display_title !== `Publish crates ${version} ${releaseSha}` ||
      match.head_repository?.full_name !== repository ||
      !isId(match.head_repository.id) || match.repository?.id !== match.head_repository.id) {
    fail("publication-run-mismatch");
  }

  const inventory = query(`${root}/runs/${run.id}/artifacts?per_page=100`);
  if (!Array.isArray(inventory?.artifacts) || inventory.total_count !== inventory.artifacts.length) {
    fail("invalid-publication-artifacts");
  }
  const name = `reallyme-zk-publication-ledger-${version}-${releaseSha}`;
  const ledgers = inventory.artifacts.filter((artifact) => artifact?.name === name);
  const ledger = ledgers[0];
  if (ledgers.length !== 1 || ledger.expired !== false || !isId(ledger.id) ||
      !DIGEST.test(ledger.digest ?? "") || ledger.workflow_run?.id !== run.id ||
      ledger.workflow_run.head_branch !== "main" || ledger.workflow_run.head_sha !== releaseSha ||
      ledger.workflow_run.repository_id !== match.repository.id ||
      ledger.workflow_run.head_repository_id !== match.head_repository.id) {
    fail("missing-or-invalid-publication-ledger");
  }
  return { runId: run.id, artifactId: ledger.id };
}

// The attestation verifier has already bound each archive to the preflight
// and compared it with the local bytes. Bind the completed registry ledger
// to those same archives before Swift can create the combined release.
export function validateCratePublicationLedger(ledger, { repository, releaseSha, releaseVersion, archives }) {
  if (!isRecord(ledger) || Object.keys(ledger).sort().join(",") !== LEDGER_KEYS ||
      ledger.schema !== "reallyme.zk.crates-publication-ledger.v1" ||
      ledger.repository !== repository || ledger.source_commit !== releaseSha ||
      ledger.release_version !== releaseVersion || ledger.state !== "completed" ||
      !Array.isArray(ledger.crates) || ledger.crates.length !== PUBLIC_CRATE_NAMES.length) {
    fail("invalid-publication-ledger");
  }
  for (const [index, name] of PUBLIC_CRATE_NAMES.entries()) {
    const crate = ledger.crates[index];
    const archive = archives[index];
    if (!isRecord(crate) || Object.keys(crate).sort().join(",") !== CRATE_KEYS ||
        crate.name !== name || crate.version !== releaseVersion || crate.publish_order !== index ||
        (crate.state !== "published" && crate.state !== "verified_existing") ||
        archive?.file !== `${name}-${releaseVersion}.crate` ||
        typeof crate.archive_sha256 !== "string" || !DIGEST.test(`sha256:${crate.archive_sha256}`) ||
        crate.archive_sha256 !== archive.sha256) {
      fail("publication-archive-mismatch");
    }
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    const { runId, artifactId } = resolveCratePublication();
    const output = process.env.GITHUB_OUTPUT;
    if (typeof output !== "string" || output.length === 0) fail("missing-publication-output");
    appendFileSync(output, `publication_run_id=${runId}\npublication_ledger_id=${artifactId}\n`, "utf8");
  } catch (error) {
    const code = error instanceof CratePublicationError ? error.code
      : error instanceof RequiredCiError ? error.message
      : "unexpected-publication-failure";
    console.error(`Crate publication verification failed: ${code}`);
    process.exitCode = 1;
  }
}
