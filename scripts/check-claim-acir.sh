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

[[ "$#" -ge 1 && "$#" -le 2 ]] || fail 'pass a pinned Nargo executable or --list-circuits, and an optional scope'

case "$scope" in
  claim)
    circuits=(credential_subject_claim_v1/claim)
    test_filter=credential_subject_claim_v1_acir_
    expected_tests=3
    ;;
  split-authorization)
    circuits=(
      credential_subject_claim_v1/session
      credential_subject_claim_v1/credential_envelope
      credential_subject_claim_v1/credential_root
      private_persona_claim_v1/credential_envelope
      private_persona_claim_v1/credential_root
    )
    test_filter=split_credentials_acir_requires_stage_authorization
    expected_tests=1
    ;;
  private-claim)
    circuits=(private_persona_claim_v1/claim)
    test_filter=private_persona_acir_
    expected_tests=2
    ;;
  baseline-paired|status-qualified-paired)
    circuits=(
      credential_subject_claim_v1/session
      credential_subject_claim_v1/credential_envelope
      credential_subject_claim_v1/credential_root
      credential_subject_claim_v1/claim
      private_persona_claim_v1/session
      private_persona_claim_v1/credential_envelope
      private_persona_claim_v1/credential_root
      private_persona_claim_v1/claim
    )
    if [[ "$scope" == status-qualified-paired ]]; then
      circuits+=(common_credential_root_v1/issuer_credential_status)
      test_filter=status_qualified_paired_acir_
    else
      test_filter=baseline_paired_acir_
    fi
    expected_tests=1
    ;;
  bundle|bundle-hash)
    circuits=(
      credential_subject_claim_v1/claim_bundle_4
      private_persona_claim_v1/claim_bundle_4
    )
    if [[ "$scope" == bundle ]]; then
      test_filter=four_claim_bundle_acir_
      expected_tests=3
    else
      test_filter=four_claim_bundle_hash_
      expected_tests=2
    fi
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
    test_filter=prepared_evidence_acir_
    expected_tests=4
    ;;
  common-root)
    circuits=(
      common_credential_root_v1/root_attestation
      common_credential_root_v1/root_status
      common_credential_root_v1/lineage
      common_credential_root_v1/issuer_credential_status
      common_credential_root_v1/public_persona_claim
      common_credential_root_v1/private_persona_claim
      common_credential_root_v1/public_session
      private_persona_claim_v1/session
    )
    test_filter=common_root_acir_
    expected_tests=3
    ;;
  *) fail 'scope must be claim, split-authorization, private-claim, baseline-paired, status-qualified-paired, bundle, bundle-hash, prepared, or common-root' ;;
esac

if [[ "$nargo" == --list-circuits ]]; then
  for lane in poseidon2 sha256; do
    for circuit in "${circuits[@]}"; do
      printf '%s/families/%s\n' "$lane" "$circuit"
    done
  done
  exit 0
fi

[[ "$nargo" == /* && -f "$nargo" && -x "$nargo" ]] ||
  fail 'pass the absolute path to the pinned Nargo executable'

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

mode=compiled
if [[ -n "${REALLYME_ZK_ACIR_RELEASE_ROOT:-}${REALLYME_ZK_ACIR_RELEASE_VERSION:-}${REALLYME_ZK_ACIR_INDEX_SHA256:-}" ]]; then
  [[ -n "${REALLYME_ZK_ACIR_RELEASE_ROOT:-}" && -n "${REALLYME_ZK_ACIR_RELEASE_VERSION:-}" &&
    -n "${REALLYME_ZK_ACIR_INDEX_SHA256:-}" ]] || fail 'provide the complete reviewed release tuple'
  mode=sealed
fi

scratch="$(mktemp -d "${TMPDIR:-/tmp}/reallyme-claim-acir.XXXXXXXX")"
trap 'rm -rf -- "$scratch"' EXIT
mkdir -p "$scratch/home" "$scratch/cache" "$scratch/circuits/vendor"
cp -R "$root/circuits/vendor/." "$scratch/circuits/vendor/"
cp "$root/circuits/modern-circuit-source-lock.tsv" "$scratch/circuits/"
source_paths=()
circuit_refs=()

# Compile only the checked-in program and vendored dependencies. A private
# output directory prevents stale artifacts and concurrent builds from
# supplying a different constraint system to the test.
for lane in poseidon2 sha256; do
  for circuit in "${circuits[@]}"; do
    relative="$lane/families/$circuit"
    source_paths+=("$relative")
    circuit_refs+=("$lane:${circuit/\//:}:v1")
    destination="$scratch/circuits/$relative"
    mkdir -p "$destination"
    cp "$root/circuits/$relative/Nargo.toml" "$destination/"
    cp -R "$root/circuits/$relative/src" "$destination/"
    if [[ "$scope" == claim || "$scope" == private-claim || "$scope" == bundle ]]; then
      cp "$root/circuits/$relative/Prover.toml" "$destination/"
    fi
    (
      cd "$destination"
      HOME="$scratch/home" XDG_CACHE_HOME="$scratch/cache" "$nargo" compile --force --deny-warnings
    )
  done
done

cd "$root"
if [[ "$mode" == sealed || "${REALLYME_ZK_ACIR_EVIDENCE:-}" == 1 ]]; then
  node scripts/check-modern-circuit-source-lock.mjs --scope "$scratch/circuits" "${source_paths[@]}"
  evidence_args=("$mode" "$scratch" "$scope" "$expected_digest")
  if [[ "$mode" == sealed ]]; then
    evidence_args+=("$REALLYME_ZK_ACIR_RELEASE_ROOT" "$REALLYME_ZK_ACIR_RELEASE_VERSION" "$REALLYME_ZK_ACIR_INDEX_SHA256")
  fi
  cargo run --quiet --locked --offline -p reallyme-zk-release-assembly --bin prepare-acir-evidence -- \
    "${evidence_args[@]}" "${circuit_refs[@]}" \
    > "$scratch/acir-evidence.tsv"
  observed_rows="$(awk -F '\t' -v scope="$scope" '$1 == "acir-staged-v1" && $2 == scope && NF == 9 { count++ } END { print count + 0 }' "$scratch/acir-evidence.tsv")"
  [[ "$observed_rows" == "${#circuit_refs[@]}" ]] || fail 'compiled evidence does not cover every selected circuit'
fi
REALLYME_ZK_CLAIM_ACIR_CIRCUITS_ROOT="$scratch/circuits" \
  cargo test --locked --offline -p reallyme-zk-noir-witness-core --test claim_acir \
  -- --ignored "$test_filter" | tee "$scratch/test.log"

# libtest can succeed with zero matches when a selected test is renamed.
grep -Fq "test result: ok. ${expected_tests} passed; 0 failed;" "$scratch/test.log" ||
  fail "expected ${expected_tests} compiled constraint tests for ${scope}"

# Prepare records before checking the exact normalized program bytes, then
# expose them only if the complete scope actually passed.
if [[ -f "$scratch/acir-evidence.tsv" ]]; then
  sed 's/^acir-staged-v1/acir-v1/' "$scratch/acir-evidence.tsv"
fi
