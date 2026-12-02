#!/usr/bin/env node
// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved

// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import test from "node:test";

const readWorkflow = (name) => readFileSync(`.github/workflows/${name}`, "utf8");

const PUBLIC_CRATES = [
  "reallyme-zk-api",
  "reallyme-zk-artifacts",
  "reallyme-zk-proto",
  "reallyme-zk-proto-codec",
  "reallyme-zk-backend-bb",
];

const workflows = [
  "ci.yml",
  "crates-package-preflight.yml",
  "crates-release.yml",
  "formal-verification.yml",
  "fuzz.yml",
  "fuzz-ci.yml",
  "protobuf-ci.yml",
  "release-readiness.yml",
  "repository-security.yml",
  "rust-ci.yml",
  "secret-scan.yml",
  "sealed-release-attestation-policy.yml",
  "sealed-release-attestation.yml",
  "sealed-release-package-attestation.yml",
  "swift-package-preflight.yml",
  "swift-package-release.yml",
].map((name) => readWorkflow(name)).join("\n");

const count = (source, fragment) => source.split(fragment).length - 1;

const jobSource = (source, jobName) => {
  const marker = `  ${jobName}:\n`;
  const start = source.indexOf(marker);
  assert.notEqual(start, -1, jobName);
  const remainder = source.slice(start + marker.length);
  const nextJob = remainder.search(/^  [a-z0-9][a-z0-9-]*:\n/mu);
  return nextJob === -1 ? source.slice(start) : source.slice(start, start + marker.length + nextJob);
};

test("Linux circuit gates select an executable identity present in the toolchain lock", () => {
  const lock = JSON.parse(readFileSync("circuits/toolchain-lock.json", "utf8"));
  for (const name of [
    "test-modern-production-circuits.sh",
    "test-modern-soundness-regressions.sh",
    "test-modern-linked-cli-cross-verify.sh",
  ]) {
    const source = readFileSync(`scripts/${name}`, "utf8");
    const host = /Linux:x86_64\)\s*(?:echo|printf)\s+["']([^"']+)["']/u.exec(source)?.[1];
    assert.ok(host, name);
    const identity = lock.candidateMatchedPair.localBinaryIdentities[host];
    assert.ok(identity, `${name}: missing executable identity`);
    assert.match(identity.nargoExecutableSha256, /^[0-9a-f]{64}$/u);
    assert.match(identity.barretenbergExecutableSha256, /^[0-9a-f]{64}$/u);
  }
});

test("expensive workspace validation has one CI owner", () => {
  for (const command of [
    "cargo clippy --locked --workspace --all-targets --all-features -- -D warnings",
    "scripts/check-open-stack-boundaries.sh",
    "cargo +1.100.1 deny --locked --workspace --all-features --config deny.toml check advisories licenses sources",
  ]) {
    assert.equal(count(workflows, command), 1, command);
  }
  const protobuf = readWorkflow("protobuf-ci.yml");
  const preflight = readWorkflow("crates-package-preflight.yml");
  assert.equal(count(protobuf, "\n          scripts/check-generated-protos.sh\n"), 1);
  assert.match(protobuf, /buf format --diff --exit-code crates\/proto\/proto/u);
  assert.match(protobuf, /scripts\/check-proto-breaking[.]sh/u);
  assert.match(readFileSync("scripts/check-proto-breaking.sh", "utf8"), /buf breaking --against/u);
  assert.match(protobuf, /scripts\/check-generated-protos[.]sh/u);
  assert.match(
    readFileSync("scripts/check-generated-protos.sh", "utf8"),
    /scripts\/generate-zk-platform-protos[.]sh[\s\S]*diff -r -q/u,
  );
  assert.match(preflight, /scripts\/check-proto-breaking[.]sh/u);
  assert.match(jobSource(preflight, "verify-source-sha"), /name: Check pinned public protobuf baseline\n        run: scripts\/check-proto-breaking[.]sh/u);
});

test("Rust CI tests the public API without backend features", () => {
  const rustCi = readWorkflow("rust-ci.yml");
  assert.equal(
    count(rustCi, "cargo test --locked -p reallyme-zk-api --no-default-features"),
    1,
  );
});

test("release record consumers build their schema codec before first use", () => {
  const build = "cargo build --locked -p reallyme-zk-release-process --bin release-evidence";
  for (const [workflow, job, consumer] of [
    ["rust-ci.yml", "rust-checks", "node --test scripts/*.test.mjs"],
    ["release-readiness.yml", "verify", "node .release-readiness/scripts/run-consumer-check.mjs"],
    ["crates-package-preflight.yml", "packages", "node .release-readiness/scripts/run-consumer-check.mjs"],
    ["swift-package-preflight.yml", "swift-package", "node .release-readiness/scripts/run-consumer-check.mjs"],
    ["sealed-release-attestation-policy.yml", "policy", "node .release-readiness/scripts/run-consumer-check.mjs"],
    ["crates-release.yml", "publish", "node scripts/verify_release_attestation.mjs"],
    ["swift-package-release.yml", "swift-release", "node scripts/verify_release_attestation.mjs"],
  ]) {
    const source = jobSource(readWorkflow(workflow), job).replace(
      "uses: ./zk/.github/actions/prepare-release-tooling",
      readFileSync(".github/actions/prepare-release-tooling/action.yml", "utf8"),
    );
    const buildOffset = source.indexOf(build);
    const useOffset = source.indexOf(consumer);
    assert.ok(buildOffset >= 0 && useOffset > buildOffset, `${workflow}: ${consumer}`);
    assert.equal(count(source, build), 1, workflow);
  }
});

test("formal verification runs every crate's full proof suite under bounded jobs", () => {
  const workflow = readWorkflow("formal-verification.yml");
  const matrix = jobSource(workflow, "kani-crate");
  const rows = [...matrix.matchAll(
    /^          - package: (\S+)\n(?: {12}[^\n]*\n)*? {12}harness_timeout: (\d+)m\n {12}suite_minutes: (\d+)$/gmu,
  )];
  const cratesWithHarnesses = readdirSync("crates").flatMap((directory) => {
    const crate = `crates/${directory}`;
    const source = `${crate}/src`;
    if (!existsSync(source)) return [];
    const hasHarnesses = readdirSync(source, { recursive: true }).some((file) =>
      file.endsWith(".rs")
        && /^\s*#\[kani::proof(?:\]|\()/mu.test(readFileSync(`${source}/${file}`, "utf8")),
    );
    if (!hasHarnesses) return [];
    const manifest = readFileSync(`${crate}/Cargo.toml`, "utf8");
    const name = /^name = "([^"]+)"$/mu.exec(manifest)?.[1];
    assert.ok(name, crate);
    return [name];
  });
  assert.deepEqual([...new Set(rows.map((row) => row[1]))].sort(), cratesWithHarnesses.sort());
  const codecPackage = "reallyme-zk-proto-codec";
  const codecRows = rows.filter((row) => row[1] === codecPackage);
  assert.deepEqual(codecRows.map((row) => /^ {12}shard: (\S+)$/mu.exec(row[0])?.[1]), [
    "holder-auth", "holder-decoder", "prepared-presentation", "other",
  ]);
  assert.ok(codecRows.every((row) => /^ {12}features: native$/mu.test(row[0])));
  assert.ok(codecRows.every((row) => /^ {12}stubbing: true$/mu.test(row[0])));
  const otherRows = rows.filter((row) => row[1] !== codecPackage);
  assert.equal(new Set(otherRows.map((row) => row[1])).size, otherRows.length);
  assert.ok(otherRows.every((row) => !/^ {12}shard:/mu.test(row[0])));
  const setup = /name: Prepare the locked Rust and Kani toolchains and dependencies\n {8}timeout-minutes: (\d+)/u.exec(matrix);
  assert.ok(setup);
  const job = /^ {4}timeout-minutes: (\d+)$/mu.exec(matrix);
  assert.ok(job);
  for (const [, packageName, harness, suite] of rows) {
    assert.ok(Number(harness) > 0 && Number(suite) > Number(harness), packageName);
    assert.ok(Number(job[1]) >= Number(setup[1]) + Number(suite) + 5, packageName);
  }
  assert.match(matrix, /fail-fast: false/u);
  assert.doesNotMatch(matrix, /--harness\s|continue-on-error|--fail-fast/u);
  assert.match(matrix, /KANI_SUITE_MINUTES: \$\{\{ matrix[.]suite_minutes \}\}/u);
  assert.match(matrix, /KANI_SHARD: \$\{\{ matrix[.]shard \}\}/u);
  assert.match(matrix, /bash -e -o pipefail scripts\/run-kani-suite[.]sh/u);
  assert.doesNotMatch(readFileSync("scripts/run-kani-suite.sh", "utf8"), /--harness\s|--fail-fast/u);
  assert.match(matrix, /always\(\) && steps[.]proofs[.]outcome != 'skipped'/u);
  assert.match(matrix, /if-no-files-found: error/u);
  assert.doesNotMatch(workflow, /verified_sha:|^  kani:/mu);
});

test("formal verification is dispatched separately from Required CI", () => {
  const workflow = readWorkflow("formal-verification.yml");
  assert.match(workflow, /on:\n  workflow_dispatch:\n/u);
  assert.doesNotMatch(workflow, /^ {2}(?:pull_request|push|workflow_call):|verified_sha:|^concurrency:/mu);
  const config = JSON.parse(readFileSync(".github/release-readiness.json", "utf8"));
  assert.equal(config.lanes.formal.workflow, "formal-verification.yml");
  assert.equal(config.lanes.formal.mode, "manual");
  for (const crate of readdirSync("crates")) {
    const path = `crates/${crate}/`;
    assert.ok(config.lanes.formal.paths.some((rule) => path.startsWith(rule)), path);
  }
  const ci = readWorkflow("ci.yml");
  assert.doesNotMatch(ci, /^  formal:|uses: [.]\/[.]github\/workflows\/formal-verification[.]yml/u);
  assert.match(jobSource(ci, "required"), /needs: \[scope, policy, code, proto, fuzz\]/u);
  for (const name of ["acir-arithmetic", "kani-crate"]) {
    const source = jobSource(workflow, name);
    const verifySha = 'test "$(git rev-parse --verify HEAD)" = "$GITHUB_SHA"';
    const verifyInputs = 'git diff --no-ext-diff --exit-code "$GITHUB_SHA" --';
    assert.equal(count(source, verifySha), 2, name);
    assert.equal(count(source, verifyInputs), 2, name);
    assert.match(source, /name: Verify proof obligations/u);
    assert.match(source, /working-directory: [.]\n/u);
  }
});

test("manual proof jobs propagate failures without a reusable receipt", () => {
  const workflow = readWorkflow("formal-verification.yml");
  assert.doesNotMatch(workflow, /verified_sha:|workflow_call:|continue-on-error:/u);
  for (const name of ["acir-arithmetic", "kani-crate"]) {
    const source = jobSource(workflow, name);
    assert.doesNotMatch(source, /^ {4}(?:if|needs|outputs):/mu);
    assert.match(source, /shell: bash/u);
    assert.match(source, /ref: \$\{\{ github[.]sha \}\}/u);
    assert.match(source, /if: \$\{\{ always\(\) && steps[.]proofs[.]outcome != 'skipped' \}\}/u);
  }
});

test("codec proof partitions cover the compiled inventory with exact names", () => {
  const directory = mkdtempSync(join(tmpdir(), "kani-codec-partitions-"));
  const names = [
    "persona_credential_evidence_auth::proofs::verified_holder",
    "persona_credential_evidence_auth::proofs::verified_holders",
    "persona_credential_evidence_auth::wire_proofs::composition::holder_parser",
    "persona_credential_evidence_auth::wire_proofs::decoder::holder_field",
    "persona_credential_evidence_auth::wire_proofs::holder_frame::holder_decoder_accepts_exactly_the_canonical_frame_and_preserves_fields",
    "persona_credential_evidence_auth::wire_proofs::merge_step::canonical_field",
    "persona_credential_evidence_auth::wire_proofs::parse_primitives::wire_type",
    "persona_credential_evidence_auth::wire_proofs::request_frame::request_prefix_preserves_all_fields_in_schema_order",
    "persona_credential_evidence_presentation::holder_authentication::proofs::holder_auth_precedes_replay",
    "persona_credential_evidence_presentation::proofs::verify_exchange",
    "persona_credential_evidence_presentation::transport::proofs::equal_lengths_compare_every_request_byte",
    "operation::proofs::strict_wire",
  ];
  try {
    writeFileSync(join(directory, "cargo"), `#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");
const args = process.argv.slice(2);
const crate = "reallyme_zk_proto_codec";
if (args.includes("--only-codegen")) {
  const target = args[args.indexOf("--target-dir") + 1];
  const names = JSON.parse(process.env.TEST_HARNESSES);
  fs.writeFileSync(path.join(target, crate + "-fixture.kani-metadata.json"), JSON.stringify({
    crate_name: crate,
    proof_harnesses: names.map((name) => ({ pretty_name: name })),
  }));
} else {
  if (!args.includes("--exact")) process.exit(1);
  for (let index = 0; index < args.length; index++) {
    if (args[index] === "--harness") console.log("verified " + args[index + 1]);
  }
}
`, { mode: 0o755 });
    const runPartition = (group, inventory = names) => spawnSync("bash", ["scripts/run-kani-suite.sh"], {
      encoding: "utf8",
      timeout: 5000,
      env: {
        ...process.env,
        PATH: [directory, process.env.PATH].join(delimiter),
        RUNNER_TEMP: directory,
        TEST_HARNESSES: JSON.stringify(inventory),
        KANI_PACKAGE: "reallyme-zk-proto-codec",
        KANI_SHARD: group,
        KANI_FEATURES: "native",
        KANI_STUBBING: "true",
        KANI_JOBS: "2",
        KANI_HARNESS_TIMEOUT: "12m",
        KANI_SUITE_MINUTES: "1",
      },
    });
    const selections = ["holder-auth", "holder-decoder", "prepared-presentation", "other"].map((group) => {
      const result = runPartition(group);
      assert.ifError(result.error);
      assert.equal(result.status, 0, result.stdout);
      assert.equal(result.stdout, readFileSync(join(directory, `kani-reallyme-zk-proto-codec-${group}.log`), "utf8"));
      return [...result.stdout.matchAll(/^verified (.+)$/gmu)].map((match) => match[1]);
    });
    assert.deepEqual(selections, [names.slice(0, 2), names.slice(2, 8), names.slice(8, 11), names.slice(11)]);
    const missingDecoder = runPartition("holder-auth", [...names.slice(0, 2), ...names.slice(8)]);
    assert.ifError(missingDecoder.error);
    assert.equal(missingDecoder.status, 1);
    assert.match(missingDecoder.stdout, /each codec proof partition must contain harnesses/u);
    assert.doesNotMatch(missingDecoder.stdout, /^verified /mu);
    const invalid = runPartition("holder-auth", [...names, names[0]]);
    assert.ifError(invalid.error);
    assert.equal(invalid.status, 1);
    assert.match(invalid.stdout, /duplicate codec proof harness name/u);
    assert.doesNotMatch(invalid.stdout, /^verified /mu);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("Kani suite runner retains proof output and propagates verification and timeout failures", () => {
  const directory = mkdtempSync(join(tmpdir(), "kani-suite-policy-"));
  try {
    writeFileSync(join(directory, "cargo"), `#!/usr/bin/env bash
printf '%s\\n' "checking required harness" "$@"
printf '%s\\n' "solver output" >&2
case "$TEST_OUTCOME" in
  success) exit 0 ;;
  failed) exit 1 ;;
  killed) exit 137 ;;
  sleeping) exec sleep 30 ;;
esac
`, { mode: 0o755 });
    for (const [outcome, status] of [
      ["success", 0], ["failed", 1], ["killed", 137], ["sleeping", 124],
    ]) {
      const result = spawnSync("bash", ["scripts/run-kani-suite.sh"], {
        encoding: "utf8",
        timeout: 5000,
        env: {
          ...process.env,
          PATH: [directory, process.env.PATH].join(delimiter),
          RUNNER_TEMP: directory,
          TEST_OUTCOME: outcome,
          KANI_PACKAGE: "verification-fixture",
          KANI_FEATURES: "native",
          KANI_STUBBING: "true",
          KANI_JOBS: "2",
          KANI_HARNESS_TIMEOUT: "12m",
          KANI_SUITE_MINUTES: outcome === "sleeping" ? "0.02" : "1",
        },
      });
      assert.ifError(result.error);
      assert.equal(result.status, status, outcome);
      const log = readFileSync(join(directory, "kani-verification-fixture.log"), "utf8");
      assert.equal(log, result.stdout);
      const expectedOutput = [
        "checking required harness",
        "kani", "-Z", "unstable-options", "--package", "verification-fixture", "--lib",
        "--jobs", "2", "--harness-timeout", "12m", "--output-format", "terse",
        "--features", "native", "-Z", "stubbing",
        "solver output",
      ];
      assert.deepEqual(log.split("\n").slice(0, expectedOutput.length), expectedOutput);
      assert.match(log, /Kani suite elapsed: \d+\.\d+ seconds/u);
      if (status === 124 || status === 137) {
        assert.ok(log.includes(`Kani suite interrupted (exit ${status}, suite limit `));
        assert.ok(log.includes("Any missing proof result is unverified."));
      } else {
        assert.doesNotMatch(log, /Kani suite interrupted/u);
      }
    }
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("SMT suite runner retains output and stops on the first failed check", () => {
  const directory = mkdtempSync(join(tmpdir(), "formal-smt-suite-policy-"));
  const checks = [
    "check-acir-radix-lemma.py", "test-acir-field-lemmas.py",
    "check-prepared-transcript-composition.py", "test-prepared-transcript-composition.py",
    "check-prepared-presentation-observations.py", "test-prepared-presentation-observations.py",
    "check-common-root-observations.py", "test-common-root-observations.py",
    "check-protobuf-payload-copy.py", "test-protobuf-payload-copy.py",
    "check-protobuf-stream-comparison.py", "test-protobuf-stream-comparison.py",
    "check-protobuf-repeated-fields.py", "test-protobuf-repeated-fields.py",
  ].map((name) => `scripts/${name}`);
  try {
    writeFileSync(join(directory, "python3"), `#!/usr/bin/env bash
printf '%s\\n' "$1"
if [[ "$1" == "$TEST_FAIL_SOURCE" ]]; then exit 1; fi
`, { mode: 0o755 });
    for (const failed of [undefined, 0, 6, checks.length - 1]) {
      const result = spawnSync("bash", ["scripts/run-formal-smt.sh"], {
        encoding: "utf8",
        env: {
          ...process.env,
          PATH: [directory, process.env.PATH].join(delimiter),
          RUNNER_TEMP: directory,
          TEST_FAIL_SOURCE: failed === undefined ? "" : checks[failed],
        },
      });
      assert.ifError(result.error);
      assert.equal(result.status, failed === undefined ? 0 : 1);
      const log = readFileSync(join(directory, "formal-smt.log"), "utf8");
      assert.equal(log, result.stdout);
      const executed = log.split("\n").filter((line) => line.startsWith("scripts/"));
      assert.deepEqual(executed, failed === undefined ? checks : checks.slice(0, failed + 1));
      assert.match(log, /SMT suite elapsed: \d+\.\d+ seconds/u);
    }
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("formal verification runs the independent ACIR arithmetic checks", () => {
  const workflow = readWorkflow("formal-verification.yml");
  const lemma = "scripts/check-acir-radix-lemma.py";
  const lemmaTests = "scripts/test-acir-field-lemmas.py";
  const script = readFileSync("scripts/run-formal-smt.sh", "utf8");
  const arithmetic = jobSource(workflow, "acir-arithmetic");
  assert.match(arithmetic, /timeout-minutes: 10/u);
  assert.match(arithmetic, /apt-get install --yes z3/u);
  assert.match(arithmetic, /bash -e -o pipefail scripts\/run-formal-smt[.]sh/u);
  assert.ok(script.includes(`python3 ${lemma}`));
  assert.ok(script.includes(`python3 ${lemmaTests}`));
  assert.match(arithmetic, /formal-smt[.]log/u);
  assert.match(arithmetic, /always\(\) && steps[.]proofs[.]outcome != 'skipped'/u);
  assert.doesNotMatch(arithmetic, /continue-on-error/u);
});

test("formal verification requires the prepared transcript composition checks", () => {
  const workflow = readWorkflow("formal-verification.yml");
  const composition = "scripts/check-prepared-transcript-composition.py";
  const mutants = "scripts/test-prepared-transcript-composition.py";
  const solver = jobSource(workflow, "acir-arithmetic");
  const script = readFileSync("scripts/run-formal-smt.sh", "utf8");
  assert.ok(script.includes(`python3 ${composition}`));
  assert.ok(script.includes(`python3 ${mutants}`));
  assert.doesNotMatch(solver, /continue-on-error/u);
});

test("formal verification requires prepared and common-root observation checks", () => {
  const workflow = readWorkflow("formal-verification.yml");
  const solver = jobSource(workflow, "acir-arithmetic");
  const script = readFileSync("scripts/run-formal-smt.sh", "utf8");
  for (const source of [
    "scripts/check-prepared-presentation-observations.py",
    "scripts/test-prepared-presentation-observations.py",
    "scripts/check-common-root-observations.py",
    "scripts/test-common-root-observations.py",
  ]) {
    assert.ok(script.includes(`python3 ${source}`));
  }
  assert.doesNotMatch(solver, /continue-on-error/u);
});

test("formal verification requires the protobuf wire composition checks", () => {
  const workflow = readWorkflow("formal-verification.yml");
  const solver = jobSource(workflow, "acir-arithmetic");
  const script = readFileSync("scripts/run-formal-smt.sh", "utf8");
  for (const source of [
    "scripts/check-protobuf-payload-copy.py",
    "scripts/test-protobuf-payload-copy.py",
    "scripts/check-protobuf-stream-comparison.py",
    "scripts/test-protobuf-stream-comparison.py",
    "scripts/check-protobuf-repeated-fields.py",
    "scripts/test-protobuf-repeated-fields.py",
  ]) {
    assert.ok(script.includes(`python3 ${source}`));
  }
  assert.doesNotMatch(solver, /continue-on-error/u);
});

test("package preflight owns package checks without waiting for unrelated workflows", () => {
  const preflight = readWorkflow("crates-package-preflight.yml");
  assert.doesNotMatch(preflight, /verify_required_ci|REQUIRED_CI|steps[.]required-ci|FUZZ_RUN_ID|RUST_CI_RUN_ID|PROTOBUF_CI_RUN_ID/u);
  assert.match(preflight, /node scripts\/verify_release_source[.]mjs/u);
  assert.match(preflight, /node scripts\/check-public-crate-baselines[.]mjs/u);
  assert.match(preflight, /node scripts\/publish-crates-in-order[.]mjs preflight/u);
  for (const duplicate of [
    "cargo fmt",
    "cargo clippy",
    "cargo test",
    "cargo nextest",
    "buf lint",
    "check-generated-protos",
    "check-open-stack-boundaries",
    "cargo deny",
  ]) {
    assert.doesNotMatch(preflight, new RegExp(duplicate, "u"));
  }
  assert.match(preflight, /scripts\/run-gitleaks[.]sh/u);
  assert.match(preflight, /scripts\/audit_committed_lockfiles[.]sh/u);
  assert.match(preflight, /[.]release-readiness\/scripts\/run-consumer-check[.]mjs/u);
});

test("release workflows require the same explicit candidate identity and public gate", () => {
  for (const [file, ecosystem, phase, title] of [
    ["crates-package-preflight.yml", "crates", "preflight", "Preflight"],
    ["crates-release.yml", "crates", "publish", "Publish"],
    ["swift-package-preflight.yml", "swift", "preflight", "Preflight"],
    ["swift-package-release.yml", "swift", "publish", "Publish"],
  ]) {
    const source = readWorkflow(file);
    assert.ok(source.includes(`run-name: ${title} ${ecosystem} \u0024{{ inputs.version }} \u0024{{ inputs.source_sha }}`));
    assert.match(source, /version:\n +description: [^\n]+\n +required: true\n +type: string/u);
    assert.match(source, /source_sha:\n +description: [^\n]+\n +required: true\n +type: string/u);
    assert.doesNotMatch(source, /\n +default:|scripts\/verify_required_ci[.]mjs/u);
    assert.ok(source.includes(`--check-release ${ecosystem} ${phase}`));
    assert.match(source, /node scripts\/verify_release_source[.]mjs[\s\S]*node scripts\/verify_sdk_release_version[.]mjs/u);
    if (phase === "preflight") assert.match(source, /name: Record verified CI/u);
  }
});

test("public CI calls bounded fuzzing and scheduled campaigns remain separate", () => {
  const config = JSON.parse(readFileSync(".github/release-readiness.json", "utf8"));
  assert.equal(config.lanes.fuzz.workflow, "fuzz-ci.yml");
  for (const path of ["crates/", "fuzz/", "packages/kotlin/", "packages/swift/"]) {
    assert.ok(config.lanes.fuzz.paths.includes(path));
  }
  assert.ok(readWorkflow("ci.yml").includes("uses: ./.github/workflows/fuzz-ci.yml"));
  assert.match(readWorkflow("fuzz-ci.yml"), /workflow_call:[\s\S]*Verify fuzz lockfile is current/u);
  const fuzz = readWorkflow("fuzz.yml");
  assert.doesNotMatch(fuzz, /^  (?:push|pull_request):/mu);
  assert.match(fuzz, /workflow_dispatch:/u);
  assert.match(fuzz, /schedule:/u);
});

test("credentialed release consumes reviewed archives without rerunning package preflight", () => {
  const release = readWorkflow("crates-release.yml");
  assert.doesNotMatch(release, /publish-crates-in-order[.]mjs preflight/u);
  assert.match(release, /REVIEWED_CRATE_DIRECTORY: reviewed-crates/u);
  assert.match(release, /PUBLICATION_LEDGER_PATH:/u);
  assert.match(release, /bash scripts\/verify_crate_provenance[.]sh/u);
  assert.match(release, /name: Download verified package/u);
});

test("crates release retries preserve evidence identity without polling failed preflights", () => {
  const preflight = readWorkflow("crates-package-preflight.yml");
  for (const label of ["Upload reviewed package attestation", "Upload reviewed crate archives"]) {
    const step = preflight.slice(preflight.indexOf(`      - name: ${label}\n`)).split(/\n      - name: /u)[0];
    assert.match(step, /overwrite: true/u);
  }
  const release = readWorkflow("crates-release.yml");
  assert.doesNotMatch(release, /RELEASE_ATTESTATION_WAIT_SECONDS: "[1-9]/u);
  assert.match(release, /preflight_run_attempt: \$\{\{ steps[.]resolve-attestation[.]outputs[.]preflight_run_attempt \}\}/u);
  assert.match(jobSource(release, "verify-preflight"), /RELEASE_ATTESTATION_RESOLVE_ONLY: "1"/u);
  const publish = jobSource(release, "publish");
  assert.match(publish, /PREFLIGHT_RUN_ATTEMPT:/u);
  assert.match(publish, /verify_release_attestation[.]mjs/u);
  assert.match(publish, /"\$PREFLIGHT_RUN_ID" != "\$REVIEWED_PREFLIGHT_RUN_ID"/u);
  assert.match(publish, /test -s "\$PUBLICATION_LEDGER_PATH"/u);
  const ledgerUpload = publish.slice(publish.indexOf("      - name: Preserve machine-readable publication ledger\n"))
    .split(/\n      - name: /u)[0];
  assert.doesNotMatch(ledgerUpload, /\n\s+if:/u);
  assert.match(publish, /id: publish_crates\n\s+continue-on-error: true/u);
  assert.match(publish, /name: Propagate registry publication failure[\s\S]*steps[.]publish_crates[.]outcome != 'success'/u);
  assert.match(ledgerUpload, /if-no-files-found: error/u);
});

test("maintainer and release jobs use Rust 1.100.1 while one narrow job proves the public MSRV", () => {
  const repositoryToolchain = readFileSync("rust-toolchain.toml", "utf8");
  const workspaceManifest = readFileSync("Cargo.toml", "utf8");
  const rustCi = readWorkflow("rust-ci.yml");

  assert.match(repositoryToolchain, /channel = "1[.]100[.]1"/u);
  assert.match(workspaceManifest, /rust-version = "1[.]100"/u);

  for (const workflow of [
    "crates-package-preflight.yml",
    "crates-release.yml",
    "protobuf-ci.yml",
    "rust-ci.yml",
  ]) {
    assert.match(readWorkflow(workflow), /toolchain: 1[.]100[.]1/u, workflow);
  }

  const msrvJob = jobSource(rustCi, "public-crate-msrv");
  assert.match(msrvJob, /toolchain: 1[.]100[.]0/u);
  assert.doesNotMatch(msrvJob, /--workspace/u);
  assert.deepEqual(
    [...msrvJob.matchAll(/cargo [+]1[.]100[.]0 test --locked --package ([a-z0-9-]+) --all-features/gu)]
      .map((match) => match[1]),
    PUBLIC_CRATES,
  );
});

test("the release lane verifies the current stable Rust patch once", () => {
  const workspace = jobSource(readWorkflow("rust-ci.yml"), "release-tests");
  assert.match(workspace, /toolchain: 1[.]100[.]1/u);
  assert.match(workspace, /cargo [+]1[.]100[.]1 test --locked --workspace --all-features/u);
  assert.doesNotMatch(workspace, /cargo [+]1[.]100[.]0 test --locked --workspace --all-features/u);
  assert.equal(count(workspace, "cargo +1.100.1 test --locked --workspace --all-features"), 1);
});

test("native CI admits only the HTTP-fixed source packages", () => {
  const rustCi = readWorkflow("rust-ci.yml");
  for (const name of ["release-tests", "public-crate-msrv"]) {
    const job = jobSource(rustCi, name);
    assert.match(job, /python3 scripts\/install_barretenberg_native[.]py/u);
    assert.doesNotMatch(job, /python3 zk\/scripts\/install_barretenberg_native[.]py/u);
  }
  let checked = 0;
  for (const workflow of ["rust-ci.yml", "crates-package-preflight.yml"]) {
    const source = readWorkflow(workflow);
    assert.doesNotMatch(source, /AztecProtocol\/aztec-packages\/releases\/download\/[^\s]+\/barretenberg-static-/u);
    for (const step of source.split(/^      - name:/mu)) {
      if (!step.includes("install_barretenberg_native.py")) continue;
      assert.match(step, /--target (?:linuxAmd64|iosArm64) --destination/u);
      assert.match(step, /REALLYME_BARRETENBERG_LIB_DIR=/u);
      if (step.includes("for iOS")) assert.match(step, /--target iosArm64/u);
      checked += 1;
    }
  }
  assert.equal(checked, 9);
  const admission = readFileSync("scripts/install_barretenberg_native.py", "utf8");
  assert.match(admission, /verify\(archive, package\)/u);
  assert.match(admission, /verify_directory\(destination, package\)/u);
  assert.match(admission, /httplibVersion/u);
});

test("crates.io release uses the protected token environment without OIDC", () => {
  const release = readWorkflow("crates-release.yml");
  const publish = jobSource(release, "publish");
  assert.match(publish, /environment: crates-io/u);
  assert.match(publish, /CARGO_REGISTRY_TOKEN: [$][{][{] secrets[.]CARGO_REGISTRY_TOKEN [}][}]/u);
  assert.doesNotMatch(release, /id-token: write|contents: write|environment: crates-release/u);
});

test("the reusable Rust lane checks the full candidate and always reports an aggregate", () => {
  const rustCi = readWorkflow("rust-ci.yml");
  const triggers = rustCi.slice(rustCi.indexOf("on:"), rustCi.indexOf("permissions:"));
  assert.doesNotMatch(triggers, /paths(?:-ignore)?:/u);
  assert.match(jobSource(rustCi, "changes"), /node scripts\/select-ci-scope[.]mjs --all/u);
  for (const job of ["rust-checks", "workspace-tests", "package-archives", "semver", "security-mutations"]) {
    assert.ok(jobSource(rustCi, job).includes("if: needs.changes.outputs.source == 'true'"));
  }
});

test("Rust CI checks fuzz contracts and documentation misuse guards", () => {
  const rustCi = readWorkflow("rust-ci.yml");
  const audit = jobSource(rustCi, "rust-checks");
  assert.match(rustCi, /cargo check --locked --manifest-path fuzz\/Cargo[.]toml --bins/u);
  assert.match(rustCi, /cargo test --locked --workspace --all-features --doc/u);
  assert.match(rustCi, /cargo nextest run --locked -p reallyme-zk-cli --no-default-features/u);
  assert.match(readWorkflow("release-readiness.yml"), /node [.]release-readiness\/scripts\/run-consumer-check[.]mjs/u);
  assert.match(readFileSync("scripts/check_release_readiness.mjs", "utf8"), /scripts\/check-release-readiness-policy-lock[.]mjs/u);
  assert.match(rustCi, /--exclude reallyme-zk-noir-witness-core[\s\S]*--target wasm32-unknown-unknown/u);
  assert.match(audit, /repository: reallyme\/ssi[\s\S]*ref: ce51deafded15b527dc69a47f3a7dae4f84bfd74/u);
  assert.match(audit, /repository: reallyme\/openid4vci[\s\S]*ref: 34e0759d642b2c6a43cb291d963c457d6172d991/u);
  assert.match(audit, /repository: reallyme\/openid4vp[\s\S]*ref: bf6582d89b87fdf545ad9bef433af90b81dd7200/u);
  assert.match(audit, /REALLYME_ZK_REQUIRED_OPEN_STACK_CHECKOUTS: ssi,openid4vci,openid4vp/u);
});

test("workspace test lanes bound debug output without reducing coverage", () => {
  const tests = jobSource(readWorkflow("rust-ci.yml"), "workspace-tests");
  assert.match(tests, /lane: \[native, default\]/u);
  assert.match(tests, /CARGO_PROFILE_DEV_DEBUG: "0"/u);
  assert.match(tests, /CARGO_PROFILE_TEST_DEBUG: "0"/u);
  assert.match(tests, /CARGO_INCREMENTAL: "0"/u);
  assert.match(tests, /node scripts\/run_bounded_nextest[.]mjs "\$TEST_LANE"/u);
});

test("circuit CI hydrates offline tests before proving and retains complete advisory ancestry", () => {
  const production = jobSource(readWorkflow("rust-ci.yml"), "production-circuits");
  const fetch = "cargo fetch --locked --target x86_64-unknown-linux-gnu";
  assert.ok(production.includes(fetch));
  assert.ok(production.indexOf(fetch) < production.indexOf("scripts/test-modern-production-circuits.sh"));
  const compile = "cargo test --locked --offline --no-run -p reallyme-zk-noir-witness-core";
  assert.ok(production.includes(compile));
  assert.ok(production.indexOf(compile) < production.indexOf("scripts/test-modern-production-circuits.sh"));
  assert.match(production, /RUSTFLAGS: -Dwarnings/u);
  assert.match(production, /CARGO_PROFILE_DEV_DEBUG: "0"/u);
  assert.match(production, /CARGO_PROFILE_TEST_DEBUG: "0"/u);
  assert.match(production, /path: noir\n\s+fetch-depth: 0\n[\s\S]*?filter: blob:none/u);
  const witnessTests = readFileSync("scripts/test-persona-credential-evidence-linked-proofs.py", "utf8");
  assert.ok(witnessTests.includes('"--offline"'));
  assert.ok(witnessTests.includes('"--locked"'));
});

test("canonical witness parity runs before joined gates reuse Nargo witness paths", () => {
  const production = jobSource(readWorkflow("rust-ci.yml"), "production-circuits");
  const prove = production.indexOf("scripts/test-modern-production-circuits.sh");
  const parity = production.indexOf("execution::tests::opt_in_all_circuits_v1_fixture_witness_parity");
  const joined = production.indexOf("scripts/test-common-credential-root-production-circuits.sh");
  assert.ok(prove !== -1 && parity !== -1 && joined !== -1);
  assert.ok(prove < parity && parity < joined);
});

test("platform source tests run on their own capable runners", () => {
  const rustCi = readWorkflow("rust-ci.yml");
  const swift = jobSource(rustCi, "swift-package");
  const kotlin = jobSource(rustCi, "kotlin-package");
  assert.match(swift, /runs-on: xcode-27/u);
  assert.match(swift, /scripts\/build_swift_xcframework[.]sh/u);
  assert.match(swift, /prepare_swift_binary_manifest[.]mjs/u);
  assert.match(swift, /--local-artifact-path build\/native\/apple-platform-ffi\/ReallyMeZKPlatformFFI[.]xcframework/u);
  assert.match(swift, /check-apple-platform-ffi-freshness[.]sh/u);
  assert.doesNotMatch(swift, /--hydrate --swift-only/u);
  assert.match(swift, /swift build -Xswiftc -warnings-as-errors/u);
  assert.match(swift, /swift test -Xswiftc -warnings-as-errors/u);
  assert.match(kotlin, /needs: \[changes, public-artifacts, android-target\]/u);
  assert.match(kotlin, /android-native-source-\$\{\{ github[.]sha \}\}/u);
  assert.match(kotlin, /--check --mobile-only --unpack-mobile-public-artifacts/u);
  assert.match(kotlin, /:android-native:check/u);
  assert.match(kotlin, /scripts\/maven-central-bundle[.]local[.]sh --unsigned/u);
  assert.match(kotlin, /scripts\/prepare_android_native_manifest[.]mjs/u);
  assert.match(kotlin, /java-version: \|[\s\S]*\n\s+17[\s\S]*\n\s+21/u);
  assert.match(kotlin, /:demo-android:testDebugUnitTest/u);
  assert.match(kotlin, /ANDROID_PACKAGING_NDK_VERSION: 30[.]0[.]16248370/u);
  assert.match(kotlin, /sdkmanager" --install "ndk;\$\{ANDROID_PACKAGING_NDK_VERSION\}"/u);
  assert.match(kotlin, /test -x .*llvm-strip/u);
  assert.match(
    readFileSync("packages/kotlin/android-native/build.gradle.kts", "utf8"),
    /ndkVersion = "30[.]0[.]16248370"/u,
  );
});

test("Kotlin prepares its Rust integrity checker before offline demo asset staging", () => {
  const kotlin = jobSource(readWorkflow("rust-ci.yml"), "kotlin-package");
  const fetch = "cargo fetch --locked --target x86_64-unknown-linux-gnu";
  const build = "cargo build --locked --offline -p reallyme-zk-artifact-package --bin check-mobile-runtime";
  const gradle = "./packages/kotlin/gradlew";
  assert.match(kotlin, /name: Install Rust for offline mobile artifact validation[\s\S]*toolchain: 1[.]100[.]1/u);
  assert.match(kotlin, /shared-key: mobile-artifact-checker/u);
  assert.ok(kotlin.includes(fetch));
  assert.ok(kotlin.includes(build));
  assert.ok(kotlin.indexOf(fetch) < kotlin.indexOf(build));
  assert.ok(kotlin.indexOf(build) < kotlin.indexOf(gradle));
  assert.match(
    readFileSync("scripts/stage-demo-mobile-assets.mjs", "utf8"),
    /"cargo",[\s\S]*"run", "--quiet", "--locked", "--offline"/u,
  );
});

test("Android native CI reuses verified upstream libraries and builds only on a cache miss", () => {
  const rust = readWorkflow("rust-ci.yml");
  const mobile = jobSource(rust, "android-target");
  assert.match(mobile, /aarch64-linux-android/u);
  assert.match(mobile, /actions\/cache\/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9/u);
  assert.doesNotMatch(mobile, /actions\/cache\/save@/u);
  assert.match(mobile, /hashFiles\('zk\/circuits\/toolchain-lock[.]json', 'zk\/scripts\/build_android_barretenberg_static_archive[.]sh', 'zk\/scripts\/install-android-native-ci-toolchain[.]sh'\)/u);
  assert.doesNotMatch(mobile, /restore-keys:/u);
  const tools = mobile.slice(mobile.indexOf("- name: Install pinned Android native build tools"), mobile.indexOf("- name: Build pinned Android Barretenberg static archive"));
  assert.doesNotMatch(tools, /cache-hit/u);
  assert.match(mobile, /name: Build pinned Android Barretenberg static archive\n\s+if: steps[.]android-libraries[.]outputs[.]cache-hit != 'true'/u);
  assert.match(mobile, /scripts\/build_android_barretenberg_static_archive[.]sh --verify-only/u);
  assert.ok(mobile.indexOf("--verify-only") < mobile.indexOf("name: Check Android native platform FFI"));
  assert.doesNotMatch(mobile, /name: Cache verified Android upstream libraries/u);
  assert.doesNotMatch(rust, /--android-libraries-only|native\/android-arm64/u);
  assert.match(mobile, /public-ci-artifacts-\$\{\{ github[.]sha \}\}/u);
  assert.match(
    mobile,
    /ANDROID_ARM64_BB_LIB_DIR=.*build\/native\/android-barretenberg-static\/arm64-v8a/u,
  );
  assert.match(mobile, /reallyme-zk-platform-ffi --features native --target/u);
  assert.match(mobile, /scripts\/build_android_platform_ffi_static[.]sh/u);
  const androidFfiBuild = readFileSync("scripts/build_android_platform_ffi_static.sh", "utf8");
  assert.match(androidFfiBuild, /CARGO_PROFILE="\$\{CARGO_PROFILE:-mobile-release\}"/u);
  assert.match(androidFfiBuild, /cargo build\s+\\\n\s+--locked\s+\\\n\s+--profile "\$\{CARGO_PROFILE\}"/u);
  assert.match(mobile, /--workspace --no-default-features --target/u);
  const androidBuilder = readFileSync("scripts/build_android_barretenberg_static_archive.sh", "utf8");
  assert.match(androidBuilder, /install_barretenberg_native[.]py/u);
  assert.match(androidBuilder, /--target androidArm64/u);
  assert.match(androidBuilder, /--verify-only/u);
  const sourceBuilder = readFileSync("scripts/build_barretenberg_source.py", "utf8");
  assert.match(sourceBuilder, /FETCHCONTENT_SOURCE_DIR_HTTPLIB/u);
  assert.match(sourceBuilder, /headerSha256/u);
  assert.match(sourceBuilder, /--remove-section=[.]comment/u);
  assert.doesNotMatch(androidFfiBuild, /linuxSourceBuild/u);
  const android = JSON.parse(readFileSync("circuits/toolchain-lock.json", "utf8"))
    .candidateMatchedPair.barretenberg.linkableStaticLibraries.androidArm64;
  assert.equal(android.httplibVersion, "0.67.0");
  assert.equal(android.httplibCommit, "7800c3dc5b33285cbb18baa5998de4ff7ef63515");
  assert.match(android.sha256, /^[0-9a-f]{64}$/u);
  assert.equal(android.linuxSourceBuild, undefined);
});

test("Swift binary release promotes the pinned XCFramework verified by preflight", () => {
  const preflight = readWorkflow("swift-package-preflight.yml");
  const release = readWorkflow("swift-package-release.yml");
  assert.match(preflight, /runs-on: xcode-27/u);
  assert.match(
    preflight,
    /uses: dtolnay\/rust-toolchain@683b588c487a69d01f6c6ddf40f036ff682cc2c8[^\n]*\n +with:\n +toolchain: 1[.]100[.]1\n +components: llvm-tools-preview[\s\S]*?name: Verify SwiftPM manifest and pinned release archive/u,
  );
  assert.doesNotMatch(preflight, /scripts\/build_swift_xcframework[.]sh/u);
  assert.match(preflight, /REALLYME_ZK_ARTIFACT_TRANSPORT: r2/u);
  assert.match(preflight, /release-artifact-cache[.]mjs --hydrate --distribution-only --swift-only/u);
  assert.match(preflight, /packages\/swift\/ReallyMeZKPlatformFFI[.]xcframework[.]build[.]binpb/u);
  assert.match(preflight, /scripts\/check-apple-platform-ffi-freshness[.]sh/u);
  assert.match(preflight, /--check-release swift preflight/u);
  assert.match(
    preflight,
    /swift-xcframework-\$\{\{ inputs[.]version \}\}-\$\{\{ needs[.]verify-source-sha[.]outputs[.]release_sha \}\}/u,
  );
  assert.match(preflight, /scripts\/verify_swift_release_artifact[.]mjs/u);
  assert.match(
    preflight,
    /--local-artifact-path build\/native\/apple-platform-ffi\/ReallyMeZKPlatformFFI[.]xcframework/u,
  );
  assert.match(preflight, /swift test -Xswiftc -warnings-as-errors[\s\S]*?name: Upload verified Swift release candidate/u);
  assert.match(preflight, /[.]release-readiness\/scripts\/run-consumer-check[.]mjs\s*$/mu);
  assert.match(preflight, /scripts\/verify_swift_release_preflight[.]test[.]mjs/u);
  assert.match(release, /node scripts\/verify_swift_release_preflight[.]mjs/u);
  assert.doesNotMatch(release, /prepare_swift_binary_manifest[.]mjs/u);
  assert.match(
    release,
    /actions\/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333/u,
  );
  assert.match(release, /scripts\/verify_swift_release_artifact[.]mjs/u);
  assert.match(release, /node scripts\/publish_github_release[.]mjs --publish --swift/u);
  assert.doesNotMatch(release, /gh release create|git tag|git push/u);
});

test("package publication shares one manual canonical release writer", () => {
  for (const workflow of ["crates-release.yml", "swift-package-release.yml"]) {
    const source = readWorkflow(workflow);
    const triggers = source.slice(source.indexOf("on:"), source.indexOf("permissions:"));
    assert.match(triggers, /workflow_dispatch:/u);
    assert.doesNotMatch(triggers, /^  (?:push|pull_request|release|workflow_run|schedule):/mu);
    assert.match(source, /cancel-in-progress: false/u);
    assert.doesNotMatch(source, /gh release (?:create|upload|edit)|git (?:tag|push)/u);
  }
  const crates = readWorkflow("crates-release.yml");
  assert.match(crates, /publish_github_release[.]mjs --check --swift/u);
  assert.doesNotMatch(crates, /publish_github_release[.]mjs --(?:prepare|publish)/u);
  const swift = jobSource(readWorkflow("swift-package-release.yml"), "swift-release");
  assert.match(swift, /contents: write/u);
  assert.match(swift, /verify_crate_provenance[.]sh[\s\S]*verify_release_attestation[.]mjs[\s\S]*publish_github_release[.]mjs --publish --swift/u);
  for (const evidence of ["crates-preflight.json", "crates-publication-ledger.json", "reviewed-crates/*.crate"]) {
    assert.ok(swift.includes(evidence));
  }
  for (const workflow of ["rust-ci.yml", "protobuf-ci.yml", "fuzz.yml", "crates-package-preflight.yml", "swift-package-preflight.yml"]) {
    assert.doesNotMatch(readWorkflow(workflow), /publish_github_release[.]mjs (?:--prepare|--publish)|gh release (?:create|upload|edit)/u);
  }
});

test("release gates use admitted inputs without probing public SDK download compatibility", () => {
  const crates = readWorkflow("crates-package-preflight.yml");
  const swift = readWorkflow("swift-package-release.yml");
  const manifest = readFileSync("Package.swift", "utf8");
  const cache = readFileSync("scripts/release-artifact-cache.mjs", "utf8");
  const rust = readWorkflow("rust-ci.yml");
  assert.doesNotMatch(crates, /--verify-remote/u);
  assert.doesNotMatch(swift, /--verify-remote/u);
  assert.ok(manifest.includes("https://static.reallyme.net/zk/swift/"));
  assert.ok(cache.includes('const defaultArtifactBaseUrl = "https://static.reallyme.net/zk";'));
  const artifactBases = [...rust.matchAll(/REALLYME_ZK_RELEASE_ARTIFACT_BASE_URL: (\S+)/gu)];
  assert.ok(artifactBases.length > 0);
  for (const [, base] of artifactBases) {
    assert.equal(base, "https://static.reallyme.net/zk");
  }
  assert.doesNotMatch(manifest, /github[.]com\/reallyme\/zk\/releases\/download/u);
  const inputs = jobSource(rust, "public-artifacts");
  assert.match(inputs, /uses: [.]\/zk\/[.]github\/actions\/prepare-release-tooling/u);
  assert.ok(inputs.indexOf("name: Prepare release tooling and public inputs") < inputs.indexOf("--hydrate --mobile-only"));
  assert.match(inputs, /REALLYME_ZK_ARTIFACT_TRANSPORT: cdn/u);
  assert.doesNotMatch(inputs, /secrets[.]R2_/u);
  assert.doesNotMatch(workflows, /pull_request_target:/u);
});

test("preflight evidence and reviewed archives receive GitHub provenance attestations", () => {
  const preflight = readWorkflow("crates-package-preflight.yml");
  assert.match(preflight, /attestations: write/u);
  assert.match(preflight, /id-token: write/u);
  assert.equal(count(preflight, "actions/attest-build-provenance@"), 2);
  assert.match(preflight, /subject-path: release-attestation\/crates-preflight[.]json/u);
  assert.match(preflight, /subject-path: reviewed-crates\/[*][.]crate/u);
});

test("repository security workflows scan history and enforce private reporting", () => {
  const secretScan = readWorkflow("secret-scan.yml");
  const repositorySecurity = readWorkflow("repository-security.yml");
  assert.match(secretScan, /fetch-depth: 0/u);
  assert.match(secretScan, /scripts\/run-gitleaks[.]sh/u);
  assert.match(readFileSync("scripts/run-gitleaks.sh", "utf8"), /node scripts\/check-gitleaks-policy[.]mjs/u);
  assert.match(repositorySecurity, /private-vulnerability-reporting/u);
  assert.match(repositorySecurity, /grep -qx true/u);
});

test("native CI selects the pinned NDK and the matching Linux C++ runtime", () => {
  const rust = readWorkflow("rust-ci.yml");
  assert.match(jobSource(rust, "rust-checks"),
    /env:\n\s+CXX: clang[+][+]-20\n\s+REALLYME_ZK_REQUIRED_OPEN_STACK_CHECKOUTS: ssi,openid4vci,openid4vp/u);
  assert.match(rust, /ANDROID_PROVIDER_NDK_VERSION: 30[.]0[.]16248370/u);
  for (const tool of ["CC_aarch64_linux_android", "CXX_aarch64_linux_android", "AR_aarch64_linux_android",
    "CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER", "LLVM_READELF"]) {
    assert.ok(rust.includes(`echo "${tool}=\${ndk_bin}/`));
  }
  for (const job of ["rust-checks", "workspace-tests", "production-circuits"]) {
    const source = jobSource(rust, job);
    assert.match(source, /CXX: clang[+][+]-20/u);
    assert.match(source, /apt-get install --yes --no-install-recommends clang-20 libc[+][+]-20-dev libc[+][+]abi-20-dev/u);
  }
  const mutation = jobSource(rust, "security-mutations");
  assert.match(mutation, /cargo mutants --gitignore true/u);
  assert.doesNotMatch(mutation, /--copy-target/u);
});

test("npm package declarations and publication hooks run in required source CI", () => {
  const source = jobSource(readWorkflow("rust-ci.yml"), "rust-checks");
  assert.match(source, /npm --prefix packages\/bbjs-provider ci --ignore-scripts/u);
  assert.match(source, /npm --prefix packages\/bbjs-provider run typecheck/u);
  assert.match(source, /working-directory: zk\/packages\/bbjs-provider\n\s+run: npm pack --dry-run/u);
});

test("circuit fixtures use an explicit Python environment and verified binary dependencies", () => {
  const production = jobSource(readWorkflow("rust-ci.yml"), "production-circuits");
  assert.match(production, /actions\/setup-python@[0-9a-f]{40}/u);
  assert.match(production, /python-version: "3[.]15[.]2"/u);
  assert.match(production, /pip install --require-hashes --only-binary=:all: -r requirements-circuits-ci[.]txt/u);
});

test("release policy validates documentation-only changes", () => {
  const policy = readWorkflow("sealed-release-attestation-policy.yml");
  for (const governedPath of [
    '- "release-readiness-policy.lock.json"',
    '- "scripts/check-release-readiness-policy-lock.mjs"',
    '- "scripts/check-release-readiness-policy-lock.test.mjs"',
    '- "README.md"',
    '- "**/*.md"',
    '- "docs/**"',
    '- "provider_manifest.json"',
  ]) {
    assert.equal(count(policy, governedPath), 2, governedPath);
  }
  assert.match(policy, /[.]release-readiness\/scripts\/run-consumer-check[.]mjs/u);
});

test("fuzz lanes build once and reuse bounded executables for every configured target", () => {
  const fuzz = readWorkflow("fuzz.yml");
  const runner = readFileSync("scripts/run-fuzz-smoke.sh", "utf8");
  const build = jobSource(fuzz, "build");
  const scheduled = jobSource(fuzz, "scheduled");
  assert.equal(count(build, 'cargo "+$FUZZ_TOOLCHAIN" fuzz build'), 1);
  assert.doesNotMatch(scheduled, /cargo .*fuzz (?:build|run)/u);
  assert.match(scheduled, /needs: build/u);
  assert.match(readWorkflow("fuzz-ci.yml"), /REALLYME_ZK_FUZZ_MAX_TOTAL_TIME: "20"/u);
  assert.match(fuzz, /REALLYME_ZK_FUZZ_MAX_TOTAL_TIME: "300"/u);
  assert.match(runner, /FUZZ_MAX_LEN=.*2097152/u);
  assert.match(runner, /FUZZ_RSS_LIMIT_MB=.*4096/u);
  assert.match(fuzz, /Retain evolved fuzz corpora/u);
  const targets = [...readFileSync("fuzz/Cargo.toml", "utf8").matchAll(/\[\[bin\]\]\s+name = "([a-z0-9_]+)"/gu)]
    .map((match) => match[1]).sort();
  const matrixTargets = [...scheduled.matchAll(/^          - ([a-z0-9_]+)$/gmu)]
    .map((match) => match[1]).sort();
  assert.deepEqual(matrixTargets, targets);
  for (const target of targets) assert.ok(runner.includes(`"${target}"`), target);
});

test("reusable sealed-release attestation admits only the main release caller", () => {
  const attestation = readWorkflow("sealed-release-attestation.yml");
  const caller = readWorkflow("sealed-release-package-attestation.yml");
  const admit = jobSource(attestation, "admit");
  const attest = jobSource(attestation, "attest");
  assert.doesNotMatch(attestation, /github[.]event_name == 'workflow_call'/u);
  assert.match(attestation, /github[.]ref == 'refs\/heads\/main'/u);
  assert.match(
    attestation,
    /github[.]workflow_ref == 'reallyme\/zk\/[.]github\/workflows\/sealed-release-package-attestation[.]yml@refs\/heads\/main'/u,
  );
  assert.match(caller, /require-attestation:/u);
  assert.match(caller, /needs: attest/u);
  assert.match(caller, /if: always\(\)/u);
  assert.match(caller, /ATTESTATION_RESULT: \$\{\{ needs[.]attest[.]result \}\}/u);
  assert.match(caller, /test "\$\{ATTESTATION_RESULT\}" = "success"/u);
  assert.doesNotMatch(caller, /file_count/u);
  assert.doesNotMatch(caller, /wc -l/u);
  assert.match(caller, /check-release-index-attestation/u);
  assert.match(caller, /check-release-source-attestation/u);
  assert.match(attestation, /check-release-source-attestation/u);
  assert.match(admit, /cargo run --locked -p reallyme-zk-artifact-package/u);
  assert.match(admit, /cargo run --locked -p reallyme-zk-release-assembly/u);
  assert.doesNotMatch(admit, /id-token: write/u);
  assert.match(attest, /needs: admit/u);
  assert.match(attest, /id-token: write/u);
  assert.doesNotMatch(attest, /cargo run/u);
  assert.match(attest, /sha256sum --check --strict/u);
  const qualification = admit.indexOf("bash scripts/check-sealed-release-qualification.sh");
  assert.ok(qualification > admit.indexOf("--bin check-release-source-attestation"));
  assert.ok(qualification < admit.indexOf("Retain admitted canonical index"));
  assert.match(admit, /qualification_sha256: \$\{\{ steps[.]qualification[.]outputs[.]sha256 \}\}/u);
  assert.match(attest, /QUALIFICATION_SHA256: \$\{\{ needs[.]admit[.]outputs[.]qualification_sha256 \}\}/u);
  assert.match(attest, /"\$\{QUALIFICATION_SHA256\}" admitted-qualification\/qualification[.]binpb/u);
  assert.ok(attest.indexOf("Attest sealed-release qualification evidence") <
    attest.indexOf("Attest canonical release index"));
  assert.doesNotMatch(attest, /check-sealed-release-qualification|setup-node|install-modern-ci-toolchain/u);
});

test("Rust CI proves the hash-pinned toolchain and Noir regressions", () => {
  const rustCi = readWorkflow("rust-ci.yml");
  const production = jobSource(rustCi, "production-circuits");
  const download = production.indexOf("- name: Download admitted public mobile artifacts before proving");
  const toolchain = production.indexOf("- name: Install hash-pinned release binaries and full-prover CRS");
  assert.ok(download >= 0 && download < toolchain, "public download access is required before expensive proving");
  assert.equal(count(production, "--hydrate"), 0);
  const admission = jobSource(rustCi, "public-artifacts");
  assert.equal(count(admission, "--hydrate --mobile-only --unpack-mobile-public-artifacts"), 1);
  assert.match(production, /needs: \[changes, public-artifacts\]/u);
  assert.match(rustCi, /production-circuits:/u);
  assert.match(rustCi, /scripts\/install-modern-ci-toolchain[.]sh/u);
  assert.match(rustCi, /scripts\/check-noir-advisory-ancestry[.]sh/u);
  for (const suffix of ["", " split-authorization", " private-claim", " baseline-paired", " status-qualified-paired", " bundle", " bundle-hash", " prepared", " common-root"]) {
    assert.equal(count(production, `\n        run: scripts/check-claim-acir.sh "$NARGO"${suffix}\n`), 1);
  }
  assert.match(rustCi, /scripts\/test-modern-production-circuits[.]sh/u);
  assert.match(rustCi, /REALLYME_ZK_ALL_CIRCUITS_V1_ROOT:.*\/zk\/circuits/u);
  assert.match(
    rustCi,
    /cargo test --locked -p reallyme-zk-noir-witness-core[\s\S]*execution::tests::opt_in_all_circuits_v1_fixture_witness_parity[\s\S]*-- --ignored --exact --nocapture/u,
  );
  assert.match(rustCi, /scripts\/check-poseidon2-crypto-contract[.]sh/u);
  assert.match(rustCi, /RUNS: "1"/u);
  assert.match(rustCi, /scripts\/test-modern-soundness-regressions[.]sh/u);
  assert.match(rustCi, /scripts\/test-modern-linked-all30-matrix[.]sh/u);
  assert.match(rustCi, /scripts\/test-modern-linked-cli-cross-verify[.]sh/u);
  assert.match(rustCi, /REALLYME_BN254_G1_PATH:.*modern-zk-tools\/crs\/bn254_g1[.]dat/u);
  assert.match(rustCi, /REALLYME_BN254_G2_PATH:.*modern-zk-tools\/crs\/bn254_g2[.]dat/u);
  assert.match(rustCi, /python3 scripts\/test-persona-credential-evidence-linked-proofs[.]py/u);
  const preparedPackStep = rustCi.indexOf("- name: Admit and stage sealed prepared mobile circuit pack");
  const preparedProofStep = rustCi.indexOf("- name: Prove and verify persona credential evidence claim and status circuits");
  assert.notEqual(preparedPackStep, -1);
  assert.notEqual(preparedProofStep, -1);
  assert.ok(
    preparedPackStep < preparedProofStep,
    "prepared FFI proofs require the admitted mobile artifact pack first",
  );
  assert.match(rustCi, /REALLYME_VERIFY_PERSONA_CREDENTIAL_EVIDENCE_NATIVE: '1'/u);
  assert.match(
    rustCi,
    /REALLYME_BARRETENBERG_LIB_DIR=\$\{RUNNER_TEMP\}\/modern-zk-tools\/lib\/linuxX86_64/u,
  );
  const preparedProofScript = readFileSync("scripts/test-persona-credential-evidence-linked-proofs.py", "utf8");
  assert.match(preparedProofScript, /mobile_package_verifies_prepared_proofs_from_exact_candidate/u);
  assert.match(preparedProofScript, /"--features", "native", "--lib"/u);
  assert.match(preparedProofScript, /"running 1 test"/u);
  assert.match(preparedProofScript, /run_exact_rust_test\([\s\S]*compiled_prepared_status_witness_matches_noir_in_both_lanes/u);
  assert.match(preparedProofScript, /run_exact_rust_test\([\s\S]*compiled_prepared_claim_witness_matches_noir_in_both_lanes/u);
  assert.match(preparedProofScript, /run_exact_rust_test\([\s\S]*fresh_prepared_proofs_verify_through_linked_library/u);
  assert.match(rustCi, /python3 scripts\/test-persona-credential-evidence-joined-circuits[.]py/u);
  assert.match(
    rustCi,
    /python3 scripts\/test-persona-credential-evidence-current-state-circuits[.]py/u,
  );
  assert.match(
    rustCi,
    /local_artifact_root="\$\{PWD\}\/build\/native"/u,
  );
  assert.match(
    rustCi,
    /demo_fixture="\$\{local_artifact_root\}\/ios-demo-resources\/zk_demo"/u,
  );
  assert.match(rustCi, /node scripts\/stage-demo-mobile-assets[.]mjs "\$\{demo_fixture\}"/u);
  assert.match(
    rustCi,
    /node scripts\/release-artifact-cache[.]mjs --check --mobile-only --unpack-mobile-public-artifacts/u,
  );
  assert.match(rustCi, /mobile-demo-artifacts-persona-credential-evidence-v1-candidate/u);
  assert.match(
    rustCi,
    /check-mobile-runtime -- \\\s*"\$\{persona_credential_evidence_artifacts\}" v1/u,
  );
  assert.match(rustCi, /generate-demo-flow-inputs -- check "\$\{PWD\}"/u);
  assert.match(rustCi, /REALLYME_ZK_PLATFORM_DEMO_FIXTURES_REQUIRED: "1"/u);
  assert.match(rustCi, /--test demo_fixture_witness_tests/u);
  assert.match(rustCi, /grep -Fq "running 0 tests"/u);
  assert.match(
    rustCi,
    /demo_stage_fixtures_dispatch_witness_release_prove_and_verify_through_platform_provider/u,
  );
  assert.match(
    rustCi,
    /test demo_stage_fixtures_dispatch_witness_release_prove_and_verify_through_platform_provider [.]{3} ok/u,
  );
  assert.match(rustCi, /mobile_package_verifies_both_hashes_and_persona_modes/u);
  assert.match(rustCi, /test mobile_package_verifies_both_hashes_and_persona_modes [.]{3} ok/u);
  assert.match(rustCi, /mobile_package_proves_every_common_credential_root_stage/u);
  assert.match(rustCi, /test mobile_package_proves_every_common_credential_root_stage [.]{3} ok/u);
  assert.match(rustCi, /repository: noir-lang\/noir/u);
  assert.match(rustCi, /ref: 275d3ab1a5c916c6ea73e8d6b943f685f574500c/u);
  assert.doesNotMatch(rustCi, /repository: reallyme\/crypto/u);
  assert.doesNotMatch(rustCi, /REALLYME_CRYPTO_REPO/u);
  assert.doesNotMatch(rustCi, /repository: reallyme\/noir(?:\n|\r)/u);
  assert.doesNotMatch(rustCi, /scripts\/test-production-circuits[.]sh/u);
});

test("CI schedules compiled constraint checks for every Noir circuit in both hash lanes", () => {
  const production = jobSource(readWorkflow("rust-ci.yml"), "production-circuits");
  assert.match(production, /REALLYME_ZK_ACIR_EVIDENCE: "1"/u);
  const commands = [...production.matchAll(/^        run: scripts\/check-claim-acir[.]sh "\$NARGO"(?: ([a-z-]+))?$/gmu)];
  const covered = new Set();
  for (const [, scope] of commands) {
    const args = ["scripts/check-claim-acir.sh", "--list-circuits"];
    if (scope !== undefined) args.push(scope);
    const paths = execFileSync("bash", args, { encoding: "utf8" }).trim().split("\n");
    for (const path of paths) covered.add(path);
  }

  const packages = ["poseidon2", "sha256"].flatMap((lane) => {
    const directory = `${lane}/families`;
    return readdirSync(`circuits/${directory}`, { recursive: true })
      .filter((path) => path.endsWith("/Nargo.toml"))
      .map((path) => `${directory}/${path.slice(0, -"/Nargo.toml".length)}`);
  });
  assert.ok(packages.length > 0);
  assert.deepEqual([...covered].sort(), packages.sort());
});

test("pinned toolchain lock matches CI installer and proving gates", () => {
  const lock = JSON.parse(readFileSync("circuits/toolchain-lock.json", "utf8"));
  const rustCi = readWorkflow("rust-ci.yml");
  const installer = readFileSync("scripts/install-modern-ci-toolchain.sh", "utf8");
  const circuitTests = readFileSync("scripts/test-modern-production-circuits.sh", "utf8");
  const commonCredentialRootCircuitTests = readFileSync("scripts/test-common-credential-root-production-circuits.sh", "utf8");
  const soundnessTests = readFileSync("scripts/test-modern-soundness-regressions.sh", "utf8");
  assert.equal(lock.schemaVersion, 2);
  assert.equal(lock.candidateMatchedPair.status, "TOOLCHAIN_ADMISSION_STATUS_PROMOTED");
  assert.equal(lock.candidateMatchedPair.expectedCircuitCount, 20);
  assert.match(rustCi, new RegExp(lock.candidateMatchedPair.noir.revision, "u"));
  assert.match(installer, /noir-x86_64-unknown-linux-gnu[.]tar[.]gz/u);
  assert.match(installer, /noir-aarch64-apple-darwin[.]tar[.]gz/u);
  assert.match(installer, /install_barretenberg_native[.]py/u);
  assert.match(installer, /linkableStaticLibraries/u);
  assert.match(installer, /darwinArm64/u);
  assert.match(installer, /linuxX86_64/u);
  assert.match(installer, /shasum -a 256/u);
  assert.match(installer, /crs[.]aztec-cdn[.]foundation\/g1[.]dat/u);
  assert.match(installer, /crs\/download-receipt[.]binpb/u);
  assert.match(installer, /--proto-redir '=https'/u);
  assert.match(rustCi, /name: Retain verified CRS download receipt/u);
  assert.match(rustCi, /modern-zk-tools\/crs\/download-receipt[.]binpb/u);
  assert.match(rustCi, /if-no-files-found: error/u);
  assert.match(circuitTests, /expected_g1_sha256/u);
  assert.match(circuitTests, /run_bb prove/u);
  assert.match(circuitTests, /run_bb verify/u);
  assert.match(rustCi, /scripts\/test-common-credential-root-production-circuits[.]sh/u);
  assert.match(rustCi, /scripts\/test-persona-credential-evidence-linked-proofs[.]py/u);
  assert.match(commonCredentialRootCircuitTests, /test-common-credential-root-joined-claims[.]sh/u);
  assert.match(commonCredentialRootCircuitTests, /generate-common-credential-root-stage-requests[.]py/u);
  assert.match(commonCredentialRootCircuitTests, /command -v protoc/u);
  assert.match(rustCi, /protoc-36[.]2-linux-x86_64[.]zip/u);
  assert.match(rustCi, /121f6c7afe1d4d0e3ea6aab9432038599250134cbf4474cb1167d2c7decd4278/u);
  assert.match(rustCi, /libprotoc 36[.]2/u);
  assert.match(commonCredentialRootCircuitTests, /check-common-credential-root-ci-artifacts[.]mjs exact-artifacts/u);
  assert.doesNotMatch(commonCredentialRootCircuitTests, /write-exact-artifacts/u);
  assert.doesNotMatch(commonCredentialRootCircuitTests, /ISOLATED_HOME/u);
  assert.doesNotMatch(rustCi, /--bin generate-common-credential-root-mobile-fixtures/u);
  assert.match(rustCi, /check-common-credential-root-ci-artifacts[.]mjs mobile-fixtures/u);
  assert.match(soundnessTests, /expected_g1_sha256/u);
  assert.match(soundnessTests, /tampered-verify/u);
});

test("dependency policy evaluates the all-features graph", () => {
  const policy = readFileSync("deny.toml", "utf8");
  const rustCi = readWorkflow("rust-ci.yml");
  assert.match(policy, /^all-features = true$/mu);
  const release = jobSource(rustCi, "release-tests");
  assert.match(release, /cargo [+]1[.]100[.]1 test --locked --workspace --all-features/u);
  assert.match(release, /--workspace --all-features --config deny[.]toml check advisories licenses sources/u);
  assert.match(release, /--workspace --all-features --config deny[.]toml check bans/u);
  for (const job of [release, jobSource(rustCi, "public-crate-msrv")]) {
    assert.doesNotMatch(job, /^    if:/mu);
  }
});

test("package preflight enforces pinned public API compatibility", () => {
  const preflight = readWorkflow("crates-package-preflight.yml");
  assert.match(
    preflight,
    /tool: cargo-semver-checks@0[.]52[.]0/u,
  );
  assert.match(preflight, /node scripts\/check-public-crate-baselines[.]mjs/u);
});


test("required Rust check fails unless every validation owner succeeds", () => {
  const rustCi = readWorkflow("rust-ci.yml");
  const aggregate = jobSource(rustCi, "audit");
  assert.match(aggregate, /if: \$\{\{ always\(\) \}\}/u);
  for (const owner of ["rust-checks", "workspace-tests", "release-tests", "package-archives", "semver", "security-mutations",
    "public-crate-msrv", "swift-package", "kotlin-package", "android-target", "ios-target", "production-circuits", "public-artifacts"]) {
    assert.ok(aggregate.includes(`needs.${owner}.result`), owner);
  }
  assert.match(aggregate, /node scripts\/require-ci-results[.]mjs/u);
  for (const lane of ["source", "swift", "android", "ios", "circuits"]) {
    assert.ok(aggregate.includes(`needs.changes.outputs.${lane}`));
  }
});
