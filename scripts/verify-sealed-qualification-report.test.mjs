// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { parseObligations, reconcileEvidence } from "./verify-sealed-qualification-report.mjs";

const index = "1".repeat(64);
const nargo = "2".repeat(64);
const bb = "3".repeat(64);
const program = "4".repeat(64);
const key = "5".repeat(64);
const other = "6".repeat(64);
const scopeScript = fileURLToPath(new URL("./check-sealed-release-acir.sh", import.meta.url));
const selection = execFileSync("bash", [scopeScript, "--list-obligations"], { encoding: "utf8" });
const obligations = parseObligations(selection);
assert.ok(obligations);
const acir = [];
const linked = [];
for (const obligation of obligations) {
  const [scope, circuit] = obligation.split("\t");
  const diagnostic = scope === "bundle" || scope === "bundle-hash";
  acir.push(["acir-v1", scope, circuit, nargo, other, other, program, index,
    diagnostic ? "outside-index" : key].join("\t"));
  if (!diagnostic && scope !== "baseline-paired") {
    linked.push(["linked-v1", circuit, index, other, program, key, other, other, other, bb].join("\t"));
  }
}
for (const lane of ["sha256", "poseidon2"]) {
  for (const family of ["credential_subject_claim_v1", "private_persona_claim_v1"]) {
    linked.push(["vectors-v1", lane, family, index, other, "18"].join("\t"));
  }
}

function check(acirRows, linkedRows) {
  return reconcileEvidence(acirRows.join("\n"), linkedRows.join("\n"), index, nargo, bb, obligations);
}

test("complete evidence joins by check scope, coordinate, index, program, and key", () => {
  assert.equal(obligations.size, 66);
  assert.equal(check([...acir].reverse(), [...linked].reverse()), true);
});

test("the configured scope list rejects malformed and duplicate obligations", () => {
  const first = selection.split("\n")[0];
  assert.equal(parseObligations(`${selection}${first}\n`), null);
  assert.equal(parseObligations("claim\tother:credential_subject_claim_v1:claim:v1"), null);
  assert.equal(parseObligations(""), null);
});

test("sealed scopes cover every source circuit in both lanes", () => {
  const sourceCircuits = ["poseidon2", "sha256"].flatMap((lane) => {
    const families = new URL(`../circuits/${lane}/families/`, import.meta.url);
    return readdirSync(families, { recursive: true })
      .filter((name) => name.endsWith("/Nargo.toml"))
      .map((name) => {
        const [family, stage] = name.split("/");
        return `${lane}:${family}:${stage}:v1`;
      });
  });
  const selectedCircuits = new Set([...obligations].map((row) => row.split("\t")[1]));
  assert.deepEqual([...selectedCircuits].sort(), sourceCircuits.sort());
});

test("matching row counts and linked records cannot substitute for a required raw circuit", () => {
  for (const [, circuit] of [...obligations]
    .filter((row) => /^(prepared|common-root)\t/u.test(row) && !row.endsWith(":session:v1"))
    .map((row) => row.split("\t"))) {
    const foreign = circuit.replace(/:v1$/u, "_other:v1");
    assert.equal(check(
      acir.map((row) => row.replace(`\t${circuit}\t`, `\t${foreign}\t`)),
      linked.map((row) => row.replace(`\t${circuit}\t`, `\t${foreign}\t`)),
    ), false, circuit);
  }
});

test("the exact compiled check is required for each circuit", () => {
  const changedScope = acir.map((row) => row.replace(/^acir-v1\tprepared\t/u, "acir-v1\tcommon-root\t"));
  assert.equal(check(changedScope, linked), false);

  const diagnostic = "sha256:credential_subject_claim_v1:claim_bundle_4:v1";
  const changedFamily = acir.map((row) => row.replace(
    `\t${diagnostic}\t`, "\tsha256:persona_credential_evidence_v1:claim_bundle_4:v1\t",
  ));
  assert.equal(check(changedFamily, linked), false);

  const changedKey = acir.map((row) => row.includes(`\t${diagnostic}\t`)
    ? row.replace(/\toutside-index$/u, `\t${key}`)
    : row);
  assert.equal(check(changedKey, linked), false);
});

test("missing, duplicate, mismatched, and foreign release records fail closed", () => {
  for (const field of [1, 2, 4, 5, 9]) {
    const replacement = linked[0].split("\t");
    replacement[field] = other;
    assert.equal(check(acir, [replacement.join("\t"), ...linked.slice(1)]), false, `field ${field}`);
  }
  assert.equal(check(acir, linked.slice(1)), false);
  assert.equal(check(acir, [linked[1], ...linked.slice(1)]), false);
  assert.equal(check(acir.slice(1), linked), false);
  assert.equal(check([acir[1], ...acir.slice(1)], linked), false);
  assert.equal(check(acir.slice(0, -1), linked), false);
});

test("every independently replayed vector set is required", () => {
  const withoutFirstSet = linked.filter((row) => !row.startsWith("vectors-v1\tsha256\tcredential_subject_claim_v1\t"));
  assert.equal(check(acir, withoutFirstSet), false);
  assert.equal(check(acir, linked.map((row) =>
    row.startsWith("vectors-v1") ? row.replace(/\t18$/u, "\t17") : row)), false);
});

test("paired baseline records require every exact compact circuit and agree with primary evidence", () => {
  const rowIndex = acir.findIndex((row) => row.startsWith("acir-v1\tbaseline-paired\t"));
  const paired = acir[rowIndex].split("\t");
  const remaining = acir.filter((_, index) => index !== rowIndex);
  assert.equal(check(remaining, linked), false);
  assert.equal(check([...acir, paired.join("\t")], linked), false);
  for (const [field, value] of [
    [2, "sha256:fixture_family:stage_0:v1"], [4, key], [5, key], [6, key], [8, program],
  ]) {
    const altered = [...paired];
    altered[field] = value;
    assert.equal(check([...remaining, altered.join("\t")], linked), false, `field ${field}`);
  }
});

test("interrupted streams are rejected at every position before the final record is complete", () => {
  const constraints = acir.join("\n");
  const verification = linked.join("\n");

  // An interruption can leave part of a field, a whole record, or an
  // entire stream present while the other stream is still incomplete.
  for (let end = 0; end < constraints.length; end += 1) {
    assert.equal(
      reconcileEvidence(constraints.slice(0, end), verification, index, nargo, bb, obligations),
      false,
      `constraint stream prefix of ${end} bytes`,
    );
  }
  for (let end = 0; end < verification.length; end += 1) {
    assert.equal(
      reconcileEvidence(constraints, verification.slice(0, end), index, nargo, bb, obligations),
      false,
      `verification stream prefix of ${end} bytes`,
    );
  }
});

test("the report command publishes only complete evidence", () => {
  const verifier = fileURLToPath(new URL("./verify-sealed-qualification-report.mjs", import.meta.url));
  const scratch = mkdtempSync(join(tmpdir(), "reallyme-report-test-"));
  try {
    const [compiledPath, linkedPath, selectionPath] = ["acir", "linked", "scopes"]
      .map((kind) => join(scratch, `${kind}.tsv`));
    const args = [verifier, compiledPath, linkedPath, index, nargo, bb, selectionPath];
    const compiled = acir.join("\n");
    const verification = linked.join("\n");
    writeFileSync(selectionPath, selection);
    writeFileSync(compiledPath, compiled);
    writeFileSync(linkedPath, verification);
    const success = spawnSync(process.execPath, args, { encoding: "utf8" });
    assert.equal(success.status, 0, success.stderr);
    assert.equal(success.stdout, `${compiled}\n${verification}\n`);

    writeFileSync(linkedPath, verification.slice(0, -1));
    const interrupted = spawnSync(process.execPath, args, { encoding: "utf8" });
    assert.equal(interrupted.status, 1, interrupted.stderr);
    assert.equal(interrupted.stdout, "");
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});
