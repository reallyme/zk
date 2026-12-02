// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Idiomatic SDK wrappers may adapt generated types. Wire discriminants,
// persisted catalog layouts and shared exchange validation have one owner.
export function platformContractFailures(sources) {
  const failures = [];
  const require = (path, text) => {
    if (!sources.get(path)?.replace(/\s+/gu, " ").includes(text)) failures.push(`${path}: missing schema-owned platform contract`);
  };
  require("crates/proto/proto/reallyme/zk/v1/manifest.proto", "message ZkPlatformContextConfiguration");
  require("crates/proto/proto/reallyme/zk/v1/adapter.proto", "ZkErrorReason adapter_error_reason");
  require("crates/proto/proto/reallyme/zk/toolchain/v1/catalog.proto", "message ToolchainAdmissionCatalog");
  require("crates/backend-bb/build_support/catalog.rs", "ToolchainAdmissionCatalog = serde_json::from_slice");
  require("crates/backend-bb/build.rs", "catalog::decode(&bytes)");
  require("crates/proto-codec/src/platform_abi.rs", "crate::exchange::validate_operation_request(request)");
  require("crates/proto-codec/src/exchange/admission.rs", "ZkPresentationBoundClaimBundleVerifyRequest::try_new(");
  require("packages/bbjs-provider/src/index.mjs", 'from "./generated/failures.mjs"');
  require("packages/bbjs-provider/src/index.mjs", "errorReason: BbjsCanonicalErrorReason[reason]");
  require("packages/swift/Sources/ReallyMeZK/ReallyMeZKNativeProvider.swift", "reallyme_zk_platform_validate_request(");
  require("packages/swift/Sources/ReallyMeZK/ReallyMeZKNativeProvider.swift", "reallyme_zk_platform_validate_exchange(");
  require("packages/kotlin/src/main/kotlin/me/really/zk/ReallyMeZkNativeTransport.kt", "JniReallyMeZkPlatformNativeBridge.validateRequest(");
  require("packages/kotlin/src/main/kotlin/me/really/zk/ReallyMeZkNativeTransport.kt", "JniReallyMeZkPlatformNativeBridge.validateExchange(");
  for (const path of [
    "packages/swift/Sources/ReallyMeZKPlatformNative/ReallyMeZKPlatformNative.swift",
    "packages/kotlin/src/main/kotlin/me/really/zk/ReallyMeZkNativeBridge.kt",
  ]) require(path, "ZkPlatformContextConfiguration");
  for (const [path, source] of sources) {
    if (/packages\/(?:swift\/Sources\/ReallyMeZK\/|kotlin\/src\/main\/kotlin\/me\/really\/zk\/)/u.test(path)
        && /\b(?:CryptoKit|MessageDigest)\b/u.test(source)) {
      failures.push(`${path}: shared protocol cryptography must use Rust`);
    }
    if (/packages\/(?:swift\/Sources\/ReallyMeZK\/|kotlin\/src\/main\/kotlin\/me\/really\/zk\/)/u.test(path)
        && /\b(?:validateResponseHash|requireFreshPresentation|validateStageVerificationReport|validatePresentationLifetime)\s*\(/u.test(source)) {
      failures.push(`${path}: shared protocol policy must use Rust`);
    }
    if (/\.(?:swift|kt|cc|h|rs)$/u.test(path)
        && /(?:CRS_MODE_(?:VERIFIER_ONLY|FULL_PROVER)\s*(?:=\s*)?[12](?:u|;)|(?:case|VERIFIER_ONLY|FULL_PROVER)\s*(?:verifierOnly|fullProver)?\s*(?:=\s*[12]|\([12]\)))/u.test(source)
        && !path.includes("generated") && !path.endsWith("reallyme_zk_platform_abi.h")) {
      failures.push(`${path}: CRS wire values must come from protobuf`);
    }
    if (path === "packages/bbjs-provider/src/index.mjs" && /export const ReallyMeZkBbjsErrorReason\s*=/u.test(source)) {
      failures.push(`${path}: adapter failures must come from protobuf`);
    }
    if (path.endsWith("build.rs") && /serde_json::Value|fn read_json\(/u.test(source)) {
      failures.push(`${path}: native admission must decode generated catalog types`);
    }
    if (/^scripts\/.*\.py$/u.test(path) && source.includes('circuits/toolchain-lock.json')
        && /json\.loads\([^\n]*toolchain-lock/u.test(source)) {
      failures.push(`${path}: toolchain data must use shared catalog admission`);
    }
  }
  return failures;
}
