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
    remotePath: "swift/3fb524fc3936da5eaa99da2fe89b7c5f49aecf83c505a2d58ea1cf689a1e6273/ReallyMeZKPlatformFFI.xcframework.zip",
    sha256: "3fb524fc3936da5eaa99da2fe89b7c5f49aecf83c505a2d58ea1cf689a1e6273",
    distribution: true,
    label: "SwiftPM binary target XCFramework",
  },
  {
    path: "rust-cli/darwin-arm64/reallyme-zk",
    remotePath: "cli/macos-arm64/1d317c6fb9b6ab242f9dccb976c3988cc30b12affce324b0fbfb0b0bcf607164/reallyme-zk",
    sha256: "1d317c6fb9b6ab242f9dccb976c3988cc30b12affce324b0fbfb0b0bcf607164",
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
    path: "cdn/crs/bn254_g1.dat",
    remotePath: "crs/ea6069e3563ad79f186d1c0088499309cbdaeb54254346760ffec7fe15ae49cd/bn254_g1.dat",
    sha256: "ea6069e3563ad79f186d1c0088499309cbdaeb54254346760ffec7fe15ae49cd",
    distribution: true,
    label: "BN254 full G1 source CRS",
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
    sha256: "3130f605dbb06f842b1d6e13002defb816d03b5c97cf4fb239a3cc2093e3d01f",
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

// Published SDK versions keep their immutable binary target available.
export const retainedArtifacts = [{
  "path": "swiftpm/53ca85c47881ab98d507a157a9800ed4104dc4ff38059c8d96f8d52678d63df2/ReallyMeZKPlatformFFI.xcframework.zip",
  "remotePath": "swift/53ca85c47881ab98d507a157a9800ed4104dc4ff38059c8d96f8d52678d63df2/ReallyMeZKPlatformFFI.xcframework.zip",
  "sha256": "53ca85c47881ab98d507a157a9800ed4104dc4ff38059c8d96f8d52678d63df2",
  "distribution": true,
  "label": "Retained SwiftPM binary target"
}, {
  "path": "rust-cli/darwin-arm64/637cab2a23b232a70cd0b3151bedb44f5766fcee637ac2a1dc29bc62adb120fe/reallyme-zk",
  "remotePath": "cli/macos-arm64/637cab2a23b232a70cd0b3151bedb44f5766fcee637ac2a1dc29bc62adb120fe/reallyme-zk",
  "sha256": "637cab2a23b232a70cd0b3151bedb44f5766fcee637ac2a1dc29bc62adb120fe",
  "distribution": true,
  "label": "Retained macOS arm64 CLI"
}, {
  path: "swiftpm/48e13ddc059ed7dc057a164fa79498b55aaeb9e7e7f4c08be93576470038e8de/ReallyMeZKPlatformFFI.xcframework.zip",
  remotePath: "swift/48e13ddc059ed7dc057a164fa79498b55aaeb9e7e7f4c08be93576470038e8de/ReallyMeZKPlatformFFI.xcframework.zip",
  sha256: "48e13ddc059ed7dc057a164fa79498b55aaeb9e7e7f4c08be93576470038e8de",
  distribution: true,
  label: "Retained SwiftPM binary target",
}, {
  path: "rust-cli/darwin-arm64/73392b1a35d08426e4e122ba2af84ece30a22e36ff1806ee80ce2aa9da66af0d/reallyme-zk",
  remotePath: "cli/macos-arm64/73392b1a35d08426e4e122ba2af84ece30a22e36ff1806ee80ce2aa9da66af0d/reallyme-zk",
  sha256: "73392b1a35d08426e4e122ba2af84ece30a22e36ff1806ee80ce2aa9da66af0d",
  distribution: true,
  label: "Retained macOS arm64 CLI",
}, {
  path: "swiftpm/5271d7e06547b2b1fab8b1f59be69ef089724c6e041eb679f618a71f808d6ae9/ReallyMeZKPlatformFFI.xcframework.zip",
  remotePath: "swift/5271d7e06547b2b1fab8b1f59be69ef089724c6e041eb679f618a71f808d6ae9/ReallyMeZKPlatformFFI.xcframework.zip",
  sha256: "5271d7e06547b2b1fab8b1f59be69ef089724c6e041eb679f618a71f808d6ae9",
  distribution: true,
  label: "Retained SwiftPM binary target",
}, {
  path: "rust-cli/darwin-arm64/feaa63a58b28b7ba4bcad528100bcf9915d1886182dcea5da41435fc9599a0b2/reallyme-zk",
  remotePath: "cli/macos-arm64/feaa63a58b28b7ba4bcad528100bcf9915d1886182dcea5da41435fc9599a0b2/reallyme-zk",
  sha256: "feaa63a58b28b7ba4bcad528100bcf9915d1886182dcea5da41435fc9599a0b2",
  distribution: true,
  label: "Retained macOS arm64 CLI",
}, {
  path: "swiftpm/46075d9acef17bece45d55d9c818f5c08c8ec3eb31a76bec11a05be05f71ad3e/ReallyMeZKPlatformFFI.xcframework.zip",
  remotePath: "swift/46075d9acef17bece45d55d9c818f5c08c8ec3eb31a76bec11a05be05f71ad3e/ReallyMeZKPlatformFFI.xcframework.zip",
  sha256: "46075d9acef17bece45d55d9c818f5c08c8ec3eb31a76bec11a05be05f71ad3e",
  distribution: true,
  label: "Retained SwiftPM binary target",
}, {
  path: "rust-cli/darwin-arm64/9696dd24dd06059e1a3bab1e89d68cac9cf28b965bd56d27f92e483dd36e7e56/reallyme-zk",
  remotePath: "cli/macos-arm64/9696dd24dd06059e1a3bab1e89d68cac9cf28b965bd56d27f92e483dd36e7e56/reallyme-zk",
  sha256: "9696dd24dd06059e1a3bab1e89d68cac9cf28b965bd56d27f92e483dd36e7e56",
  distribution: true,
  label: "Retained macOS arm64 CLI",
}, {
  path: "swiftpm/c03b9d375cf3776bbef5c256754007fd8815fc8f8281fd3463a9198e71cd4dc4/ReallyMeZKPlatformFFI.xcframework.zip",
  remotePath: "swift/c03b9d375cf3776bbef5c256754007fd8815fc8f8281fd3463a9198e71cd4dc4/ReallyMeZKPlatformFFI.xcframework.zip",
  sha256: "c03b9d375cf3776bbef5c256754007fd8815fc8f8281fd3463a9198e71cd4dc4",
  distribution: true,
  label: "Retained SwiftPM binary target",
}, {
  path: "rust-cli/darwin-arm64/2b3256666dd9b4fe6a3b95a619afab5279b30c47e5e7f4085e9788038bbc7538/reallyme-zk",
  remotePath: "cli/macos-arm64/2b3256666dd9b4fe6a3b95a619afab5279b30c47e5e7f4085e9788038bbc7538/reallyme-zk",
  sha256: "2b3256666dd9b4fe6a3b95a619afab5279b30c47e5e7f4085e9788038bbc7538",
  distribution: true,
  label: "Retained macOS arm64 CLI",
}, {
  path: "cdn/crs/bn254_g1-1048577.prover",
  remotePath: "crs/0f238856e55722f15a4d64ef0de12b4260e218245590bd3a6c900aee188de8e5/bn254_g1.prover",
  sha256: "0f238856e55722f15a4d64ef0de12b4260e218245590bd3a6c900aee188de8e5",
  distribution: true,
  label: "Published SDK legacy BN254 prover CRS",
}, {
  path: "swiftpm/0.3.1/ReallyMeZKPlatformFFI.xcframework.zip",
  remotePath: "swift/60505f149fcf345a3c6132478aeed05dbc8ee8a7b245d96a7fedeeee4d27d341/ReallyMeZKPlatformFFI.xcframework.zip",
  sha256: "60505f149fcf345a3c6132478aeed05dbc8ee8a7b245d96a7fedeeee4d27d341",
  distribution: true,
  label: "Published Swift 0.3.1 XCFramework",
}, {
  path: "swiftpm/0.3.0/ReallyMeZKPlatformFFI.xcframework.zip",
  remotePath: "swift/da09e0d12c29c9173867374a74af93edf7ce1c16037e34ca6efd43aa9a42471b/ReallyMeZKPlatformFFI.xcframework.zip",
  sha256: "da09e0d12c29c9173867374a74af93edf7ce1c16037e34ca6efd43aa9a42471b",
  distribution: true,
  label: "Published Swift 0.3.0 XCFramework",
}];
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
export const mirrorArtifacts = [...artifacts.filter((artifact) => artifact.distribution), ...retainedArtifacts, ...nativeArtifacts];
const knownArtifacts = [...artifacts, ...retainedArtifacts, ...nativeArtifacts];
for (const artifact of knownArtifacts) Object.freeze(artifact);
Object.freeze(artifacts);
Object.freeze(retainedArtifacts);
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
