#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
nargo="${1:-}"
scope="${2:-claim}"
fail() {
  printf 'claim ACIR check failed: %s\n' "$1" >&2
  exit 2
}

[[ "$#" -ge 1 && "$#" -le 2 && "$nargo" == /* && -f "$nargo" && -x "$nargo" ]] ||
  fail 'pass the absolute path to the pinned Nargo executable'

case "$scope" in
  claim)
    circuits=(credential_subject_claim_v1/claim)
    test_filter=credential_subject_claim_v1_acir_enforces_
    ;;
  prepared)
    circuits=(
      persona_credential_evidence_v1/issuer_envelope
      persona_credential_evidence_v1/claim_root
      persona_credential_evidence_v1/signed_validity
      persona_credential_evidence_v1/public_claim
      persona_credential_evidence_v1/private_claim
      persona_credential_evidence_v1/current_state
    )
    test_filter=prepared_evidence_acir_matches_public_inputs_and_credential_binding
    ;;
  *) fail 'scope must be claim or prepared' ;;
esac

case "$(uname -s):$(uname -m)" in
  Darwin:arm64) platform=darwinArm64 ;;
  Linux:x86_64) platform=linuxX86_64 ;;
  *) fail 'no pinned Nargo executable for this platform' ;;
esac

expected_digest="$(node -e '
const fs = require("node:fs");
const lock = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
const expected =
  lock.candidateMatchedPair?.localBinaryIdentities?.[process.argv[2]]?.nargoExecutableSha256;
if (typeof expected !== "string" || !/^[a-f0-9]{64}$/u.test(expected)) process.exit(1);
process.stdout.write(expected);
' "$root/circuits/toolchain-lock.json" "$platform")" || fail 'invalid Nargo digest lock'
actual_digest="$(shasum -a 256 < "$nargo")" || fail 'cannot hash Nargo'
[[ "${actual_digest%% *}" == "$expected_digest" ]] || fail 'Nargo hash differs from lock'

scratch="$(mktemp -d "${TMPDIR:-/tmp}/reallyme-claim-acir.XXXXXXXX")"
trap 'rm -rf -- "$scratch"' EXIT
mkdir -p "$scratch/home" "$scratch/cache" "$scratch/circuits/vendor"
cp -R "$root/circuits/vendor/poseidon-v0.2.0" "$scratch/circuits/vendor/"

# Compile only the checked-in program and vendored dependencies. A private
# output directory prevents stale artifacts and concurrent builds from
# supplying a different constraint system to the test.
for lane in poseidon2 sha256; do
  for circuit in "${circuits[@]}"; do
    relative="$lane/families/$circuit"
    destination="$scratch/circuits/$relative"
    mkdir -p "$destination"
    cp "$root/circuits/$relative/Nargo.toml" "$destination/"
    cp -R "$root/circuits/$relative/src" "$destination/"
    (
      cd "$destination"
      HOME="$scratch/home" XDG_CACHE_HOME="$scratch/cache" "$nargo" compile --force --deny-warnings
    )
  done
done

cd "$root"
REALLYME_ZK_CLAIM_ACIR_CIRCUITS_ROOT="$scratch/circuits" \
  cargo test --locked --offline -p reallyme-zk-noir-witness-core --test claim_acir \
  -- --ignored "$test_filter"
