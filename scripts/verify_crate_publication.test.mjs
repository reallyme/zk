// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";

import { PUBLIC_CRATE_NAMES } from "./public-crates.mjs";
import { resolveCratePublication, validateCratePublicationLedger } from "./verify_crate_publication.mjs";

const repository = "reallyme/zk";
const releaseSha = "a".repeat(40);
const releaseVersion = "0.3.2";
const workflow = "crates-release.yml";
const path = `.github/workflows/${workflow}`;
const root = `repos/${repository}/actions`;
const env = Object.freeze({
  GITHUB_REPOSITORY: repository,
  GITHUB_SHA: releaseSha,
  RELEASE_SHA: releaseSha,
  RELEASE_VERSION: releaseVersion,
});

function publicationFixture() {
  const timestamp = new Date().toISOString();
  const run = {
    id: 57,
    workflow_id: 41,
    run_attempt: 2,
    path,
    event: "workflow_dispatch",
    head_branch: "main",
    head_sha: releaseSha,
    repository: { id: 11, full_name: repository },
    head_repository: { id: 11, full_name: repository },
    status: "completed",
    conclusion: "success",
    created_at: timestamp,
    updated_at: timestamp,
    display_title: `Publish crates ${releaseVersion} ${releaseSha}`,
  };
  const artifact = {
    id: 71,
    name: `reallyme-zk-publication-ledger-${releaseVersion}-${releaseSha}`,
    expired: false,
    digest: `sha256:${"b".repeat(64)}`,
    workflow_run: { id: 57, repository_id: 11, head_repository_id: 11, head_branch: "main", head_sha: releaseSha },
  };
  const runs = { total_count: 1, workflow_runs: [run] };
  const artifacts = { total_count: 1, artifacts: [artifact] };
  const responses = new Map([
    [`${root}/workflows/${workflow}`, { id: 41, path }],
    [`${root}/workflows/41/runs?branch=main&event=workflow_dispatch&head_sha=${releaseSha}&per_page=100`, runs],
    [`${root}/runs/57/artifacts?per_page=100`, artifacts],
  ]);
  const query = (request) => {
    assert.ok(responses.has(request), request);
    return responses.get(request);
  };
  return { run, artifact, runs, artifacts, query };
}

test("selects the digest-bound ledger for the exact successful Rust publication", () => {
  const { query } = publicationFixture();
  assert.deepEqual(resolveCratePublication({ env, query }), { runId: 57, artifactId: 71 });
});

test("rejects wrong publication identities and a retry that has not succeeded", () => {
  for (const [changes, code] of [
    [{ head_sha: "c".repeat(40) }, "missing-required-ci-run"],
    [{ display_title: `Publish crates 0.3.1 ${releaseSha}` }, "publication-run-mismatch"],
    [{ head_repository: { id: 12, full_name: repository } }, "publication-run-mismatch"],
  ]) {
    const { query, run } = publicationFixture();
    Object.assign(run, changes);
    assert.throws(() => resolveCratePublication({ env, query }), new RegExp(code, "u"));
  }
  const { query, runs, run } = publicationFixture();
  runs.workflow_runs.push({ ...run, run_attempt: 3, conclusion: "failure" });
  runs.total_count = 2;
  assert.throws(() => resolveCratePublication({ env, query }), /required-ci-run-failed/u);
  assert.throws(() => resolveCratePublication({ env: { ...env, GITHUB_SHA: "c".repeat(40) }, query }),
    { code: "invalid-publication-identity" });
});

test("rejects incomplete, expired, duplicated, or unrelated ledger artifacts", () => {
  for (const change of [
    ({ artifact }) => { artifact.expired = true; },
    ({ artifact }) => { delete artifact.digest; },
    ({ artifact }) => { artifact.workflow_run.repository_id = 12; },
    ({ artifact }) => { artifact.workflow_run.head_sha = "c".repeat(40); },
    ({ artifact }) => { artifact.workflow_run.id = 58; },
    ({ artifacts }) => { artifacts.artifacts = []; artifacts.total_count = 0; },
    ({ artifact, artifacts }) => { artifacts.artifacts.push({ ...artifact, id: 72 }); artifacts.total_count = 2; },
  ]) {
    const fixture = publicationFixture();
    change(fixture);
    assert.throws(() => resolveCratePublication({ env, query: fixture.query }),
      { code: "missing-or-invalid-publication-ledger" });
  }
  const { artifacts, query } = publicationFixture();
  artifacts.total_count += 1;
  assert.throws(() => resolveCratePublication({ env, query }), { code: "invalid-publication-artifacts" });
});

function ledgerFixture() {
  const archives = PUBLIC_CRATE_NAMES.map((name, index) => ({
    file: `${name}-${releaseVersion}.crate`, sha256: Buffer.from(String(index).repeat(64), "hex").toString("base64"), sizeBytes: "32",
  }));
  const ledger = {
    formatVersion: 1,
    repository,
    sourceCommit: releaseSha,
    releaseVersion: releaseVersion,
    state: "PUBLICATION_STATE_COMPLETED",
    crates: PUBLIC_CRATE_NAMES.map((name, index) => ({
      name, version: releaseVersion, publishOrder: index,
      state: index === 0 ? "CRATE_PUBLICATION_STATE_VERIFIED_EXISTING" : "CRATE_PUBLICATION_STATE_PUBLISHED",
      archiveSha256: archives[index].sha256,
    })),
  };
  return { ledger, expected: { repository, releaseSha, releaseVersion, archives } };
}

test("accepts a completed ledger for the signed archive set, including verified existing uploads", () => {
  const { ledger, expected } = ledgerFixture();
  assert.doesNotThrow(() => validateCratePublicationLedger(ledger, expected));
});

test("rejects partial publications and ledgers for different versions or signed archive bytes", () => {
  for (const changes of [{ state: "publishing" }, { sourceCommit: "c".repeat(40) }, { releaseVersion: "0.3.1" }]) {
    const { ledger, expected } = ledgerFixture();
    assert.throws(() => validateCratePublicationLedger({ ...ledger, ...changes }, expected),
      { code: "invalid-publication-ledger" });
  }
  for (const changes of [
    { state: "attempting" }, { archiveSha256: Buffer.from("f".repeat(64), "hex").toString("base64") }, { publishOrder: 1 }, { name: PUBLIC_CRATE_NAMES[1] },
  ]) {
    const { ledger, expected } = ledgerFixture();
    Object.assign(ledger.crates[0], changes);
    assert.throws(() => validateCratePublicationLedger(ledger, expected), /invalid-publication-ledger|publication-archive-mismatch/u);
  }
});
