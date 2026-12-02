// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { join } from "node:path";
import test from "node:test";
import { artifactByPath, artifacts, localPath, mirrorArtifacts, mirrorRoot, repositoryRoot, retainedArtifacts, nativeArtifacts, ReleaseArtifactPathError } from "./release-artifact-manifest.mjs";

const swiftId = "swiftpm/ReallyMeZKPlatformFFI.xcframework.zip";
const swiftDigest = "3fb524fc3936da5eaa99da2fe89b7c5f49aecf83c505a2d58ea1cf689a1e6273";

test("the Swift archive has exactly its checksum-addressed R2 key", () => {
  assert.equal(localPath(swiftId), join(mirrorRoot, "zk/swift", swiftDigest, "ReallyMeZKPlatformFFI.xcframework.zip"));
  assert.equal(artifactByPath(swiftId).sha256, swiftDigest);
});

test("built candidates use the same key scheme with their computed checksum", () => {
  const digest = "a".repeat(64);
  assert.equal(localPath(swiftId, digest), join(mirrorRoot, "zk/swift", digest, "ReallyMeZKPlatformFFI.xcframework.zip"));
  assert.equal(artifactByPath(swiftId).sha256, swiftDigest);
});

test("every mirror object preserves its remote key and fixed payload identity", () => {
  assert.equal(mirrorArtifacts.length, 26);
  assert.equal(nativeArtifacts.length, 7);
  for (const artifact of mirrorArtifacts) {
    assert.equal(localPath(artifact.path), join(mirrorRoot, "zk", artifact.remotePath));
    assert.ok(artifact.remotePath.split("/").includes(artifact.sha256));
  }
  assert.equal(retainedArtifacts.length, 13);
  assert.deepEqual(retainedArtifacts.map(({ sha256 }) => sha256).sort(), [
    "53ca85c47881ab98d507a157a9800ed4104dc4ff38059c8d96f8d52678d63df2",
    "637cab2a23b232a70cd0b3151bedb44f5766fcee637ac2a1dc29bc62adb120fe",
    "48e13ddc059ed7dc057a164fa79498b55aaeb9e7e7f4c08be93576470038e8de",
    "73392b1a35d08426e4e122ba2af84ece30a22e36ff1806ee80ce2aa9da66af0d",
    "5271d7e06547b2b1fab8b1f59be69ef089724c6e041eb679f618a71f808d6ae9",
    "feaa63a58b28b7ba4bcad528100bcf9915d1886182dcea5da41435fc9599a0b2",
    "0f238856e55722f15a4d64ef0de12b4260e218245590bd3a6c900aee188de8e5",
    "46075d9acef17bece45d55d9c818f5c08c8ec3eb31a76bec11a05be05f71ad3e",
    "9696dd24dd06059e1a3bab1e89d68cac9cf28b965bd56d27f92e483dd36e7e56",
    "2b3256666dd9b4fe6a3b95a619afab5279b30c47e5e7f4085e9788038bbc7538",
    "60505f149fcf345a3c6132478aeed05dbc8ee8a7b245d96a7fedeeee4d27d341",
    "c03b9d375cf3776bbef5c256754007fd8815fc8f8281fd3463a9198e71cd4dc4",
    "da09e0d12c29c9173867374a74af93edf7ce1c16037e34ca6efd43aa9a42471b",
  ].sort());
  assert.ok(Object.isFrozen(artifacts));
  assert.ok(Object.isFrozen(mirrorArtifacts));
  assert.ok(artifacts.every(Object.isFrozen));
});

test("native working files resolve separately under the common build root", () => {
  assert.equal(localPath("apple-platform-ffi"), join(repositoryRoot, "build/native/apple-platform-ffi"));
});

test("invalid identifiers and digest overrides have typed path failures", () => {
  for (const path of [null, undefined, "", "../outside", "/outside", "a/../outside", "a\\outside"]) {
    assert.throws(() => localPath(path), (error) => error instanceof ReleaseArtifactPathError && error.code === "invalid-artifact-path");
  }
  for (const digest of ["a".repeat(63), "../outside", "G".repeat(64)]) {
    assert.throws(() => localPath(swiftId, digest), (error) => error instanceof ReleaseArtifactPathError && error.code === "invalid-artifact-digest");
  }
  assert.throws(() => artifactByPath("unknown"), (error) => error instanceof ReleaseArtifactPathError && error.code === "unknown-artifact");
});
