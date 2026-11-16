// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const digest = /^[0-9a-f]{64}$/u;
const coordinate = /^(poseidon2|sha256):[a-z0-9_]+:[a-z0-9_]+:v1$/u;
const packagedCircuits = 42;
const diagnosticRecords = 8;
const vectorSets = 4;
const vectorsPerSet = "18";
const compactProfiles = new Set(["credential_subject_claim_v1", "private_persona_claim_v1"]);
const compactStages = new Set(["session", "credential_envelope", "credential_root", "claim"]);
const lanes = new Set(["poseidon2", "sha256"]);
const baselineCoordinates = new Set([...lanes].flatMap((lane) => [...compactProfiles].flatMap((profile) =>
  [...compactStages].map((stage) => `${lane}:${profile}:${stage}:v1`))));
const statusQualifiedCoordinates = new Set([
  ...baselineCoordinates,
  ...[...lanes].map((lane) => `${lane}:common_credential_root_v1:issuer_credential_status:v1`),
]);

function records(text) {
  return text.trimEnd().split("\n").map((row) => row.split("\t"));
}

export function parseObligations(text) {
  const obligations = new Set();
  for (const row of records(text)) {
    const [scope, circuit] = row;
    const obligation = `${scope}\t${circuit}`;
    if (row.length !== 2 || !/^[a-z]+(?:-[a-z]+)*$/u.test(scope) ||
        !coordinate.test(circuit) || obligations.has(obligation)) {
      return null;
    }
    obligations.add(obligation);
  }
  return obligations;
}

export function reconcileEvidence(acir, linked, indexSha256, nargoSha256, bbSha256, obligations) {
  const constraints = new Map();
  const pairedScopes = new Map([
    ["baseline-paired", { coordinates: baselineCoordinates, evidence: new Map() }],
    ["status-qualified-paired", { coordinates: statusQualifiedCoordinates, evidence: new Map() }],
  ]);
  const diagnostics = new Set();
  const linkedCircuits = new Map();
  const verifiedVectors = new Set();
  if (!obligations || ![indexSha256, nargoSha256, bbSha256].every((value) => digest.test(value))) {
    return false;
  }
  // Every scope and circuit must come from the checked-in compiled test
  // selection. Counting rows alone leaves room for coordinated substitutions.
  const remaining = new Set(obligations);
  for (const row of records(acir)) {
    const [kind, scope, circuit, compiler, closure, dependencies, program, index, key] = row;
    const obligation = `${scope}\t${circuit}`;
    if (row.length !== 9 || kind !== "acir-v1" || compiler !== nargoSha256 ||
        index !== indexSha256 || !remaining.delete(obligation) ||
        ![closure, dependencies, program].every((value) => digest.test(value))) {
      return false;
    }
    if (scope === "bundle" || scope === "bundle-hash") {
      if (key !== "outside-index" || !circuit.endsWith(":claim_bundle_4:v1")) {
        return false;
      }
      diagnostics.add(obligation);
    } else {
      if (!digest.test(key)) return false;
      const paired = pairedScopes.get(scope);
      if (paired && !paired.coordinates.has(circuit)) return false;
      const destination = paired?.evidence ?? constraints;
      if (destination.has(circuit)) return false;
      destination.set(circuit, { closure, dependencies, program, key });
    }
  }
  if (remaining.size !== 0) return false;
  // Every paired run and independent constraint check must identify the
  // same artifact and source closure, including the fifth status circuit.
  for (const { coordinates, evidence } of pairedScopes.values()) {
    if (evidence.size !== coordinates.size) return false;
    for (const [circuit, paired] of evidence) {
      const primary = constraints.get(circuit);
      if (!primary || primary.closure !== paired.closure || primary.dependencies !== paired.dependencies ||
          primary.program !== paired.program || primary.key !== paired.key) return false;
    }
  }
  for (const row of records(linked)) {
    if (row[0] === "vectors-v1") {
      const [, lane, bundle, index, vectorDigest, count] = row;
      const name = `${lane}\t${bundle}`;
      if (row.length !== 6 || index !== indexSha256 || !digest.test(vectorDigest) ||
          count !== vectorsPerSet || !lanes.has(lane) || !compactProfiles.has(bundle) ||
          verifiedVectors.has(name)) {
        return false;
      }
      verifiedVectors.add(name);
      continue;
    }
    const [kind, circuit, index, identity, program, key, inputs, proof, fixture, bb] = row;
    const checked = constraints.get(circuit);
    if (row.length !== 10 || kind !== "linked-v1" || index !== indexSha256 || bb !== bbSha256 ||
        !checked || checked.program !== program || checked.key !== key || linkedCircuits.has(circuit) ||
        ![identity, inputs, proof, fixture].every((value) => digest.test(value))) {
      return false;
    }
    linkedCircuits.set(circuit, { inputs, key });
  }
  // A prepared mode substitution must put the same statement under two
  // distinct verification keys in each hash lane.
  for (const lane of lanes) {
    const prefix = `${lane}:persona_credential_evidence_v1:`;
    const publicClaim = linkedCircuits.get(`${prefix}public_claim:v1`);
    const privateClaim = linkedCircuits.get(`${prefix}private_claim:v1`);
    if (!publicClaim || !privateClaim || publicClaim.inputs !== privateClaim.inputs ||
        publicClaim.key === privateClaim.key) {
      return false;
    }
  }
  return constraints.size === packagedCircuits && linkedCircuits.size === packagedCircuits &&
    diagnostics.size === diagnosticRecords && verifiedVectors.size === vectorSets;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [acirPath, linkedPath, indexSha256, nargoSha256, bbSha256, obligationsPath] = process.argv.slice(2);
  const acir = readFileSync(acirPath, "utf8");
  const linked = readFileSync(linkedPath, "utf8");
  const obligations = parseObligations(readFileSync(obligationsPath, "utf8"));
  if (!reconcileEvidence(acir, linked, indexSha256, nargoSha256, bbSha256, obligations)) {
    process.stderr.write("Compiled and linked evidence disagree for the reviewed release.\n");
    process.exitCode = 1;
  } else {
    process.stdout.write(`${acir.trimEnd()}\n${linked.trimEnd()}\n`);
  }
}
