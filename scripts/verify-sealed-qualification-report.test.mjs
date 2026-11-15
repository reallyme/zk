// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { reconcileEvidence } from "./verify-sealed-qualification-report.mjs";

const index = "1".repeat(64);
const nargo = "2".repeat(64);
const bb = "3".repeat(64);
const program = "4".repeat(64);
const key = "5".repeat(64);
const other = "6".repeat(64);
const acir = [];
const linked = [];
for (const lane of ["sha256", "poseidon2"]) {
  for (let stage = 0; stage < 21; stage += 1) {
    const circuit = `${lane}:fixture_family:stage_${stage}:v1`;
    acir.push(["acir-v1", "prepared", circuit, nargo, other, other, program, index, key].join("\t"));
    linked.push(["linked-v1", circuit, index, other, program, key, other, other, other, bb].join("\t"));
  }
  for (const family of ["credential_subject_claim_v1", "private_persona_claim_v1"]) {
    linked.push(["vectors-v1", lane, family, index, other, "18"].join("\t"));
    for (const scope of ["bundle", "bundle-hash"]) {
      const circuit = `${lane}:${family}:claim_bundle_4:v1`;
      acir.push(["acir-v1", scope, circuit, nargo, other, other, program, index, "outside-index"].join("\t"));
    }
  }
}

function check(acirRows, linkedRows) {
  return reconcileEvidence(acirRows.join("\n"), linkedRows.join("\n"), index, nargo, bb);
}

test("complete evidence joins by coordinate, index, program, and key", () => {
  assert.equal(check(acir, [...linked].reverse()), true);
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

test("interrupted streams are rejected at every position before the final record is complete", () => {
  const constraints = acir.join("\n");
  const verification = linked.join("\n");

  // An interruption can leave part of a field, a whole record, or an
  // entire stream present while the other stream is still incomplete.
  for (let end = 0; end < constraints.length; end += 1) {
    assert.equal(
      reconcileEvidence(constraints.slice(0, end), verification, index, nargo, bb),
      false,
      `constraint stream prefix of ${end} bytes`,
    );
  }
  for (let end = 0; end < verification.length; end += 1) {
    assert.equal(
      reconcileEvidence(constraints, verification.slice(0, end), index, nargo, bb),
      false,
      `verification stream prefix of ${end} bytes`,
    );
  }
});
