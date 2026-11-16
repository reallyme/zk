// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { parseObligations, reconcileEvidence } from "./verify-sealed-qualification-report.mjs";

const index = "1".repeat(64);
const nargo = "2".repeat(64);
const bb = "3".repeat(64);
const program = "4".repeat(64);
const key = "5".repeat(64);
const other = "6".repeat(64);
const privateClaimKey = "7".repeat(64);
const scopeScript = fileURLToPath(new URL("./check-sealed-release-acir.sh", import.meta.url));
const selection = execFileSync("bash", [scopeScript, "--list-obligations"], { encoding: "utf8" });
const obligations = parseObligations(selection);
assert.ok(obligations);
const acir = [];
const linked = [];
for (const obligation of obligations) {
  const [scope, circuit] = obligation.split("\t");
  const diagnostic = scope === "bundle" || scope === "bundle-hash";
  const circuitKey = circuit.endsWith(":private_claim:v1") && scope === "prepared"
    ? privateClaimKey
    : key;
  acir.push(["acir-v1", scope, circuit, nargo, other, other, program, index,
    diagnostic ? "outside-index" : circuitKey].join("\t"));
  if (!diagnostic && scope !== "baseline-paired" && scope !== "status-qualified-paired") {
    linked.push(["linked-v1", circuit, index, other, program, circuitKey, other, other, other, bb].join("\t"));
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
  assert.equal(obligations.size, 84);
  assert.equal(check([...acir].reverse(), [...linked].reverse()), true);
});

test("the fifth status circuit requires separate paired evidence for the same reviewed artifact", () => {
  for (const lane of ["sha256", "poseidon2"]) {
    const circuit = `${lane}:common_credential_root_v1:issuer_credential_status:v1`;
    const obligation = `status-qualified-paired\t${circuit}`;
    const isPairedStatus = (row) => row.startsWith(`acir-v1\t${obligation}\t`);
    const remaining = new Set(obligations);
    assert.equal(remaining.delete(obligation), true);
    const withoutStatus = acir.filter((row) => !isPairedStatus(row));
    assert.equal(reconcileEvidence(
      withoutStatus.join("\n"), linked.join("\n"), index, nargo, bb, remaining,
    ), false, lane);
    for (const field of [4, 5, 6, 8]) {
      const changed = acir.map((row) => {
        if (!isPairedStatus(row)) return row;
        const fields = row.split("\t");
        fields[field] = privateClaimKey;
        return fields.join("\t");
      });
      assert.equal(check(changed, linked), false, `${lane} field ${field}`);
    }
  }
});

test("linked prepared mode pairs require equal inputs and distinct keys within each lane", () => {
  for (const lane of ["sha256", "poseidon2"]) {
    const circuit = `${lane}:persona_credential_evidence_v1:private_claim:v1`;
    const alteredLinkedField = (field, value) => linked.map((row) => {
      const fields = row.split("\t");
      if (fields[1] === circuit) fields[field] = value;
      return fields.join("\t");
    });
    assert.equal(check(acir, alteredLinkedField(6, program)), false, lane);
    const sharedKey = acir.map((row) => row.includes(`\t${circuit}\t`)
      ? row.replace(new RegExp(`\t${privateClaimKey}$`, "u"), `\t${key}`)
      : row);
    assert.equal(check(sharedKey, alteredLinkedField(5, key)), false, lane);
  }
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

test("interrupted qualification emits no attestation outputs and retry requires reviewed evidence", () => {
  const workflow = readFileSync(new URL("../.github/workflows/sealed-release-attestation.yml", import.meta.url), "utf8");
  const step = workflow.split("\n        id: qualification\n", 2)[1];
  assert.ok(step);
  const command = /^        run: \|\n((?:^ {10}.*\n)+)/mu.exec(step)?.[1];
  assert.ok(command);

  const workspace = mkdtempSync(join(tmpdir(), "reallyme-qualification-retry-"));
  const repo = join(workspace, "zk");
  const scripts = join(repo, "scripts");
  const bin = join(workspace, "bin");
  const scratch = join(workspace, "scratch");
  const fixtures = join(workspace, "fixtures");
  try {
    for (const directory of [scripts, join(repo, "circuits"), bin, scratch, fixtures]) {
      mkdirSync(directory, { recursive: true });
    }
    for (const name of ["check-sealed-release-qualification.sh", "verify-sealed-qualification-report.mjs"]) {
      copyFileSync(new URL(name, import.meta.url), join(scripts, name));
    }
    writeFileSync(join(repo, "circuits", "toolchain-lock.json"), JSON.stringify({
      candidateMatchedPair: { localBinaryIdentities: { linuxX86_64: {
        nargoExecutableSha256: nargo,
        barretenbergExecutableSha256: bb,
      } } },
    }));
    writeFileSync(join(fixtures, "obligations.tsv"), selection);
    writeFileSync(join(fixtures, "acir.tsv"), `${acir.join("\n")}\n`);
    writeFileSync(join(fixtures, "linked.tsv"), `${linked.join("\n")}\n`);

    // Run the real qualification driver and digest publication step. Replace
    // only the work that requires the release toolchain and compiled proofs.
    writeFileSync(join(bin, "uname"), `#!/bin/bash
case "$1" in
  -s) printf 'Linux\\n' ;;
  -m) printf 'x86_64\\n' ;;
  *) exit 1 ;;
esac
`, { mode: 0o755 });
    writeFileSync(join(scripts, "install-modern-ci-toolchain.sh"), "set -eu\n");
    writeFileSync(join(scripts, "check-sealed-release-acir.sh"), `set -eu
if [[ "$1" == --list-obligations ]]; then
  cat "$FIXTURES/obligations.tsv"
  exit 0
fi
if [[ "$FAIL_PHASE" == acir ]]; then
  head -1 "$FIXTURES/acir.tsv"
  kill -TERM "$$"
fi
cat "$FIXTURES/acir.tsv"
`);
    writeFileSync(join(bin, "cargo"), `#!/bin/bash
set -eu
while [[ "$1" != linked ]]; do shift; done
if [[ "$FAIL_PHASE" == linked ]]; then
  head -1 "$FIXTURES/linked.tsv" > "$3/linked.tsv"
  kill -TERM "$$"
fi
if [[ "$FAIL_PHASE" == missing-linked ]]; then exit 0; fi
cp "$FIXTURES/linked.tsv" "$3/linked.tsv"
`, { mode: 0o755 });

    const output = join(workspace, "outputs");
    const report = join(workspace, "qualification.tsv");
    const digest = createHash("sha256").update(
      readFileSync(join(fixtures, "acir.tsv")),
    ).update(readFileSync(join(fixtures, "linked.tsv"))).digest("hex");
    const revision = "7".repeat(40);

    for (const [attempt, phase, review, status] of [
      [1, "", index, 0],
      [2, "acir", index, 143],
      [3, "linked", index, 143],
      [4, "missing-linked", index, 1],
      [5, "", other, 1],
      [6, "", index, 0],
    ]) {
      // Each job attempt receives a fresh output descriptor. Leave any
      // prior report on disk to exercise the step's truncating redirection.
      writeFileSync(output, "");
      const run = spawnSync("bash", ["-c", command], {
        cwd: repo,
        encoding: "utf8",
        timeout: 5000,
        env: {
          ...process.env,
          PATH: [bin, process.env.PATH].join(delimiter),
          TMPDIR: scratch,
          RUNNER_TEMP: workspace,
          GITHUB_OUTPUT: output,
          GITHUB_SHA: revision,
          GITHUB_WORKSPACE: workspace,
          GITHUB_RUN_ATTEMPT: String(attempt),
          RELEASE_VERSION: "0.1.0",
          EXPECTED_INDEX_SHA256: review,
          FIXTURES: fixtures,
          FAIL_PHASE: phase,
        },
      });
      assert.ifError(run.error);
      assert.equal(run.status, status, run.stderr);
      assert.match(run.stderr, /Qualification phase elapsed: \d+\.\d+ seconds/u);
      assert.deepEqual(readdirSync(scratch), []);
      if (status === 0) {
        assert.equal(createHash("sha256").update(readFileSync(report)).digest("hex"), digest);
        assert.equal(readFileSync(output, "utf8"),
          `sha256=${digest}\nartifact=reallyme-zk-release-qualification-${revision}-${attempt}\n`);
      } else {
        assert.equal(readFileSync(report, "utf8"), "");
        assert.equal(readFileSync(output, "utf8"), "");
      }
    }
  } finally {
    rmSync(workspace, { recursive: true, force: true });
  }
});
