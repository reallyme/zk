// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { resolve, join } from "node:path";
import { fileURLToPath } from "node:url";

export const repositoryRoot = resolve(fileURLToPath(new URL("..", import.meta.url)));
export const artifactRoot = resolve(process.env.REALLYME_ZK_LOCAL_ARTIFACT_ROOT ?? join(repositoryRoot, "build/native"));
export const mirrorRoot = resolve(process.env.REALLYME_ZK_R2_MIRROR_ROOT ?? join(repositoryRoot, "build/r2"));

export const artifacts = [
  {
    path: "swiftpm/ReallyMeZKPlatformFFI.xcframework.zip",
    remotePath: "swift/545dbafb8121f153a49dd206694e7d2f1faf2fc983b89aa484e89ef358a2285a/ReallyMeZKPlatformFFI.xcframework.zip",
    sha256: "545dbafb8121f153a49dd206694e7d2f1faf2fc983b89aa484e89ef358a2285a",
    distribution: true,
    label: "SwiftPM binary target XCFramework",
  },
  {
    path: "rust-cli/darwin-arm64/reallyme-zk",
    remotePath: "cli/macos-arm64/9b776433975a1d354ffb6a2157e041a687c6ef9f7940db64faa9a03278270a4d/reallyme-zk",
    sha256: "9b776433975a1d354ffb6a2157e041a687c6ef9f7940db64faa9a03278270a4d",
    distribution: true,
    label: "Rust CLI darwin arm64 binary",
  },
  {
    path: "mobile-circuit-artifacts-persona-credential-evidence-v1.tar",
    remotePath: "circuits/74990876329b137dc0bc073360423d64d08b8f0a50872639c4ed0dbfcffe89a9/mobile-circuits.tar",
    sha256: "74990876329b137dc0bc073360423d64d08b8f0a50872639c4ed0dbfcffe89a9",
    distribution: true,
    label: "Mobile circuit runtime artifact package",
  },
  {
    path: "cdn/crs/bn254_g1.prover",
    remotePath: "crs/2aefa0bc53704a61d887ff316d56b6f8bed968859b8b894c3677f11797779dac/bn254_g1.prover",
    sha256: "2aefa0bc53704a61d887ff316d56b6f8bed968859b8b894c3677f11797779dac",
    distribution: true,
    label: "BN254 prover CRS",
  },
  {
    path: "cdn/crs/bn254_g2.dat",
    remotePath: "crs/01797bfc4de5a96f0e516a9ea4537d18786dc30cb991aca4274c95822b69c32f/bn254_g2.dat",
    sha256: "01797bfc4de5a96f0e516a9ea4537d18786dc30cb991aca4274c95822b69c32f",
    distribution: true,
    label: "BN254 verifier G2 CRS",
  },
  {
    path: "android-platform-jni/arm64-v8a/libreallyme_zk_platform_jni.so",
    sha256: "a475692775c968ee5c4c15052711f33ba042a72610a120a2a447919c6a354b53",
    distribution: false,
    label: "Android JNI library before AAR packaging",
  },
  {
    path: "android-platform-jni/arm64-v8a/libc++_shared.so",
    sha256: "7466ed097631a564ed6bff0b47768caa76bf03270d2047b5a65c03f497b824df",
    distribution: false,
    label: "Android C++ runtime before AAR packaging",
  },
];

// These archives are pinned by the manifests at the published release tags.
export const publishedArtifacts = [
  {
    path: "swiftpm/0.3.0/ReallyMeZKPlatformFFI.xcframework.zip",
    remotePath: "swift/da09e0d12c29c9173867374a74af93edf7ce1c16037e34ca6efd43aa9a42471b/ReallyMeZKPlatformFFI.xcframework.zip",
    sha256: "da09e0d12c29c9173867374a74af93edf7ce1c16037e34ca6efd43aa9a42471b",
    distribution: true,
    label: "Published Swift 0.3.0 XCFramework",
  },
  {
    path: "swiftpm/0.3.1/ReallyMeZKPlatformFFI.xcframework.zip",
    remotePath: "swift/60505f149fcf345a3c6132478aeed05dbc8ee8a7b245d96a7fedeeee4d27d341/ReallyMeZKPlatformFFI.xcframework.zip",
    sha256: "60505f149fcf345a3c6132478aeed05dbc8ee8a7b245d96a7fedeeee4d27d341",
    distribution: true,
    label: "Published Swift 0.3.1 XCFramework",
  },
  {
    path: "swiftpm/0.4.0/ReallyMeZKPlatformFFI.xcframework.zip",
    remotePath: "swift/4f54f547bb19034468e0860d0e0e24132b0579e02cfdc37a0b9a4ebb283a9f99/ReallyMeZKPlatformFFI.xcframework.zip",
    sha256: "4f54f547bb19034468e0860d0e0e24132b0579e02cfdc37a0b9a4ebb283a9f99",
    distribution: true,
    label: "Published Swift 0.4.0 XCFramework",
  },
  {
    path: "swiftpm/0.4.1/ReallyMeZKPlatformFFI.xcframework.zip",
    remotePath: "swift/a32ef8ab17ccc6ef2b8f37a02922e5ae0f7609cbb50cb5ba97d33167f2768001/ReallyMeZKPlatformFFI.xcframework.zip",
    sha256: "a32ef8ab17ccc6ef2b8f37a02922e5ae0f7609cbb50cb5ba97d33167f2768001",
    distribution: true,
    label: "Published Swift 0.4.1 XCFramework",
  },
];

export const nativeArtifacts = [
  {
    "path": "native-backend/androidArm64/barretenberg-native.tar.gz",
    "remotePath": "native/androidArm64/d23187a00ff2975fbb302df1cd8ff98c65baafbc62bc25ae9d7548fd6afe6aeb/barretenberg-native.tar.gz",
    "sha256": "d23187a00ff2975fbb302df1cd8ff98c65baafbc62bc25ae9d7548fd6afe6aeb",
    "distribution": true,
    "label": "Qualified Barretenberg native backend androidArm64"
  },
  {
    "path": "native-backend/androidX86_64/barretenberg-native.tar.gz",
    "remotePath": "native/androidX86_64/2237f46d63936adef73417add1756102a725f83dc3a20c2595d03b39f1ccccf5/barretenberg-native.tar.gz",
    "sha256": "2237f46d63936adef73417add1756102a725f83dc3a20c2595d03b39f1ccccf5",
    "distribution": true,
    "label": "Qualified Barretenberg native backend androidX86_64"
  },
  {
    "path": "native-backend/darwinArm64/barretenberg-native.tar.gz",
    "remotePath": "native/darwinArm64/a52f3e9a254aa15017c6cc537e982ec99741a5bdd36a27ebb37ff297683b1413/barretenberg-native.tar.gz",
    "sha256": "a52f3e9a254aa15017c6cc537e982ec99741a5bdd36a27ebb37ff297683b1413",
    "distribution": true,
    "label": "Qualified Barretenberg native backend darwinArm64"
  },
  {
    "path": "native-backend/darwinX86_64/barretenberg-native.tar.gz",
    "remotePath": "native/darwinX86_64/10f7d4150a8665824812bc9df0e6ed04890ab1403d9e567bcf6768ea24d4d641/barretenberg-native.tar.gz",
    "sha256": "10f7d4150a8665824812bc9df0e6ed04890ab1403d9e567bcf6768ea24d4d641",
    "distribution": true,
    "label": "Qualified Barretenberg native backend darwinX86_64"
  },
  {
    "path": "native-backend/iosArm64/barretenberg-native.tar.gz",
    "remotePath": "native/iosArm64/4142dd09d97084dc7fae20c44f342a92faa2883899290aa8677fea1c8402c183/barretenberg-native.tar.gz",
    "sha256": "4142dd09d97084dc7fae20c44f342a92faa2883899290aa8677fea1c8402c183",
    "distribution": true,
    "label": "Qualified Barretenberg native backend iosArm64"
  },
  {
    "path": "native-backend/iosSimulatorArm64/barretenberg-native.tar.gz",
    "remotePath": "native/iosSimulatorArm64/0228e55b8ec103543a53a98800670f1735bf9f4fc8ea75511c231a6558a91e9c/barretenberg-native.tar.gz",
    "sha256": "0228e55b8ec103543a53a98800670f1735bf9f4fc8ea75511c231a6558a91e9c",
    "distribution": true,
    "label": "Qualified Barretenberg native backend iosSimulatorArm64"
  },
  {
    "path": "native-backend/linuxAmd64/barretenberg-native.tar.gz",
    "remotePath": "native/linuxAmd64/fedc6ffd2e2b75872373e6169da1d432d7aeb1c8706b4ce5066414094db2e3d3/barretenberg-native.tar.gz",
    "sha256": "fedc6ffd2e2b75872373e6169da1d432d7aeb1c8706b4ce5066414094db2e3d3",
    "distribution": true,
    "label": "Qualified Barretenberg native backend linuxAmd64"
  }
];
export const mirrorArtifacts = [...artifacts.filter((artifact) => artifact.distribution), ...publishedArtifacts, ...nativeArtifacts];
const knownArtifacts = [...artifacts, ...publishedArtifacts, ...nativeArtifacts];
for (const artifact of knownArtifacts) Object.freeze(artifact);
Object.freeze(artifacts);
Object.freeze(publishedArtifacts);
Object.freeze(nativeArtifacts);
Object.freeze(mirrorArtifacts);

export class ReleaseArtifactPathError extends Error {
  constructor(code) {
    super(code);
    this.name = "ReleaseArtifactPathError";
    this.code = code;
  }
}

export function artifactByPath(path) {
  const artifact = knownArtifacts.find((candidate) => candidate.path === path);
  if (artifact === undefined) throw new ReleaseArtifactPathError("unknown-artifact");
  return artifact;
}

export function localPath(path, digest) {
  if (typeof path !== "string" || !/^[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*$/u.test(path) ||
      path.split("/").some((part) => part === "." || part === "..")) {
    throw new ReleaseArtifactPathError("invalid-artifact-path");
  }
  const artifact = knownArtifacts.find((candidate) => candidate.path === path);
  if (artifact?.distribution === true) {
    if (digest !== undefined && (typeof digest !== "string" || !/^[0-9a-f]{64}$/u.test(digest))) {
      throw new ReleaseArtifactPathError("invalid-artifact-digest");
    }
    const key = digest === undefined ? artifact.remotePath : artifact.remotePath.replace(artifact.sha256, digest);
    return join(mirrorRoot, "zk", key);
  }
  if (digest !== undefined || path.split("/").some((part) => part === "..") || path.startsWith("/")) {
    throw new ReleaseArtifactPathError("invalid-artifact-path");
  }
  return join(artifactRoot, path);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [, , path, digest, extra] = process.argv;
  try {
    if (path === undefined || extra !== undefined) throw new ReleaseArtifactPathError("invalid-arguments");
    artifactByPath(path);
    console.log(localPath(path, digest));
  } catch (error) {
    if (!(error instanceof ReleaseArtifactPathError)) throw error;
    console.error(`release artifact path failed: ${error.code}`);
    process.exitCode = 1;
  }
}
