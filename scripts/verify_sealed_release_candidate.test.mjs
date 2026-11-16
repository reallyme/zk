#!/usr/bin/env node
// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  SealedReleaseCandidateError,
  extractCandidateArchive,
  inspectCandidateRelease,
} from "./verify_sealed_release_candidate.mjs";

const BLOCK_BYTES = 512;
const releaseSha = "a".repeat(40);
const releaseVersion = "0.1.0";
const archiveSha256 = "c".repeat(64);
const temporaryRoots = [];

test.after(() => {
  for (const root of temporaryRoots) {
    rmSync(root, { force: true, recursive: true });
  }
});

const temporaryRoot = () => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "reallyme-zk-candidate-test-")));
  temporaryRoots.push(root);
  return root;
};

const writeAscii = (buffer, offset, length, value) => {
  const encoded = Buffer.from(value, "ascii");
  if (encoded.length > length) {
    throw new RangeError("test fixture field is too long");
  }
  encoded.copy(buffer, offset);
};

const writeOctal = (buffer, offset, length, value) => {
  const encoded = value.toString(8).padStart(length - 1, "0");
  writeAscii(buffer, offset, length - 1, encoded);
  buffer[offset + length - 1] = 0;
};

const tarHeader = ({ name, size, type = "0" }) => {
  const header = Buffer.alloc(BLOCK_BYTES);
  writeAscii(header, 0, 100, name);
  writeOctal(header, 100, 8, type === "5" ? 0o700 : 0o600);
  writeOctal(header, 108, 8, 0);
  writeOctal(header, 116, 8, 0);
  writeOctal(header, 124, 12, size);
  writeOctal(header, 136, 12, 0);
  header.fill(0x20, 148, 156);
  header[156] = type.charCodeAt(0);
  writeAscii(header, 257, 6, "ustar");
  writeAscii(header, 263, 2, "00");
  const checksum = header.reduce((sum, byte) => sum + byte, 0);
  writeAscii(header, 148, 6, checksum.toString(8).padStart(6, "0"));
  header[154] = 0;
  header[155] = 0x20;
  return header;
};

const createTar = (entries) => {
  const chunks = [];
  for (const entry of entries) {
    const data = entry.data ?? Buffer.alloc(0);
    chunks.push(tarHeader({ name: entry.name, size: data.length, type: entry.type }));
    if (data.length > 0) {
      chunks.push(data);
      const padding = (BLOCK_BYTES - (data.length % BLOCK_BYTES)) % BLOCK_BYTES;
      if (padding > 0) {
        chunks.push(Buffer.alloc(padding));
      }
    }
  }
  chunks.push(Buffer.alloc(BLOCK_BYTES * 2));
  return Buffer.concat(chunks);
};

const writeArchive = (root, bytes) => {
  const path = join(root, "candidate.tar");
  writeFileSync(path, bytes, { flag: "wx", mode: 0o600 });
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  return { path, sha256 };
};

test("candidate release metadata selects one exact draft asset", () => {
  const root = temporaryRoot();
  const metadataPath = join(root, "release.json");
  const outputPath = join(root, "github-output");
  writeFileSync(
    metadataPath,
    JSON.stringify({
      assets: [
        {
          id: 41,
          digest: `sha256:${archiveSha256}`,
          name: "reallyme-zk-sealed-release-0.1.0.tar",
          size: 2048,
          state: "uploaded",
        },
      ],
      draft: true,
      prerelease: false,
      tag_name: "zk-candidate-v0.1.0",
      target_commitish: releaseSha,
    }),
  );

  const result = inspectCandidateRelease({
    archiveSha256,
    metadataPath,
    outputPath,
    releaseSha,
    releaseVersion,
  });

  assert.deepEqual(result, {
    assetId: 41,
    assetName: "reallyme-zk-sealed-release-0.1.0.tar",
  });
  assert.equal(
    readFileSync(outputPath, "utf8"),
    "asset_id=41\nasset_name=reallyme-zk-sealed-release-0.1.0.tar\n",
  );
});

test("published or wrong-source candidate metadata fails closed", () => {
  const root = temporaryRoot();
  const metadataPath = join(root, "release.json");
  writeFileSync(
    metadataPath,
    JSON.stringify({
      assets: [
        {
          id: 41,
          digest: `sha256:${archiveSha256}`,
          name: "reallyme-zk-sealed-release-0.1.0.tar",
          size: 2048,
          state: "uploaded",
        },
      ],
      draft: false,
      prerelease: false,
      tag_name: "zk-candidate-v0.1.0",
      target_commitish: "b".repeat(40),
    }),
  );

  assert.throws(
    () =>
      inspectCandidateRelease({
        archiveSha256,
        metadataPath,
        outputPath: join(root, "github-output"),
        releaseSha,
        releaseVersion,
      }),
    (error) =>
      error instanceof SealedReleaseCandidateError &&
      error.code === "candidate-release-identity-mismatch",
  );
});

test("bounded ustar extraction admits all sealed release artifact families", () => {
  const root = temporaryRoot();
  const files = [
    { name: "v1/0.1.0/index.pb", data: Buffer.from([1]) },
    { name: "v1/sha256/credential_subject_claim_v1/claim/program.json", data: Buffer.from([2]) },
    { name: "common-credential-root-v1/poseidon2/root_status/program.json", data: Buffer.from([3]) },
    { name: "common-credential-root-v1/sha256/root_status/verification-key.bin", data: Buffer.from([4]) },
    { name: "persona-credential-evidence-v1/poseidon2/public_claim/program.json", data: Buffer.from([5]) },
    { name: "persona-credential-evidence-v1/sha256/public_claim/verification-key.bin", data: Buffer.from([6]) },
    { name: "common-credential-root-v1/modern-circuit-source-lock.tsv", data: Buffer.from([7]) },
    { name: "persona-credential-evidence-v1/modern-circuit-source-lock.tsv", data: Buffer.from([8]) },
  ];
  const directories = [
    "v1",
    "v1/0.1.0",
    "common-credential-root-v1",
    "common-credential-root-v1/poseidon2",
    "persona-credential-evidence-v1",
    "persona-credential-evidence-v1/sha256",
  ];
  const archive = writeArchive(
    root,
    createTar([
      ...directories.map((name) => ({ name: `${name}/`, type: "5" })),
      ...files,
    ]),
  );
  const outputPath = join(root, "extracted");

  const result = extractCandidateArchive({
    archivePath: archive.path,
    expectedSha256: archive.sha256,
    outputPath,
    releaseVersion,
  });

  assert.equal(result.entryCount, directories.length + files.length);
  assert.equal(result.extractedBytes, files.length);
  for (const { name, data } of files) {
    assert.deepEqual(readFileSync(join(outputPath, name)), data);
  }
});

test("raw artifact families admit only directories and members of the supported lanes", () => {
  for (const [entry, expected] of [
    [{ name: "common-credential-root-v1/other/root_status/program.json" }, "archive-path-outside-release"],
    [{ name: "persona-credential-evidence-v1/sha256-extra/public_claim/program.json" }, "archive-path-outside-release"],
    [{ name: "common-credential-root-v1-extra/sha256/root_status/program.json" }, "archive-path-outside-release"],
    [{ name: "common-credential-root-v1" }, "archive-path-outside-release"],
    [{ name: "persona-credential-evidence-v1/poseidon2" }, "archive-path-outside-release"],
    [{ name: "persona-credential-evidence-v1/modern-circuit-source-lock.tsv/extra" }, "archive-path-outside-release"],
    [{ name: "v1/modern-circuit-source-lock.tsv" }, "archive-path-outside-release"],
    [{ name: "common-credential-root-v1/sha256/../outside" }, "invalid-archive-path"],
    [{ name: "persona-credential-evidence-v1/sha256/link", type: "2" }, "unsupported-tar-entry-type"],
  ]) {
    const root = temporaryRoot();
    const archive = writeArchive(root, createTar([
      { name: "v1/0.1.0/index.pb", data: Buffer.from([1]) },
      { ...entry, data: Buffer.from([2]) },
    ]));
    assert.throws(
      () => extractCandidateArchive({
        archivePath: archive.path,
        expectedSha256: archive.sha256,
        outputPath: join(root, "extracted"),
        releaseVersion,
      }),
      (error) => error instanceof SealedReleaseCandidateError && error.code === expected,
    );
  }
});

test("candidate extraction rejects non-POSIX tar magic and version", () => {
  for (const mutateHeader of [
    (header) => { header[262] = 0x20; }, // GNU tar uses a space after ustar.
    (header) => { header[263] = 0x20; }, // The version must be exactly 00.
  ]) {
    const root = temporaryRoot();
    const bytes = createTar([{ name: "v1/0.1.0/index.pb", data: Buffer.from([1]) }]);
    const header = bytes.subarray(0, BLOCK_BYTES);
    mutateHeader(header);
    header.fill(0x20, 148, 156);
    const checksum = header.reduce((sum, byte) => sum + byte, 0);
    writeAscii(header, 148, 6, checksum.toString(8).padStart(6, "0"));
    header[154] = 0;
    header[155] = 0x20;
    const archive = writeArchive(root, bytes);
    assert.throws(
      () => extractCandidateArchive({
        archivePath: archive.path,
        expectedSha256: archive.sha256,
        outputPath: join(root, "extracted"),
        releaseVersion,
      }),
      (error) => error instanceof SealedReleaseCandidateError && error.code === "invalid-tar-format",
    );
  }
});

test("path traversal and link entries are rejected", () => {
  for (const entries of [
    [
      { name: "v1/0.1.0/index.pb", data: Buffer.from([1]) },
      { name: "v1/0.1.0/../../../escape", data: Buffer.from([2]) },
    ],
    [
      { name: "v1/0.1.0/index.pb", data: Buffer.from([1]) },
      { name: "v1/0.1.0/link", type: "2" },
    ],
  ]) {
    const root = temporaryRoot();
    const archive = writeArchive(root, createTar(entries));
    assert.throws(
      () =>
        extractCandidateArchive({
          archivePath: archive.path,
          expectedSha256: archive.sha256,
          outputPath: join(root, "extracted"),
          releaseVersion,
        }),
      SealedReleaseCandidateError,
    );
  }
});

test("digest mismatch and duplicate entries are rejected", () => {
  const digestRoot = temporaryRoot();
  const digestArchive = writeArchive(
    digestRoot,
    createTar([{ name: "v1/0.1.0/index.pb", data: Buffer.from([1]) }]),
  );
  assert.throws(
    () =>
      extractCandidateArchive({
        archivePath: digestArchive.path,
        expectedSha256: "0".repeat(64),
        outputPath: join(digestRoot, "extracted"),
        releaseVersion,
      }),
    (error) =>
      error instanceof SealedReleaseCandidateError && error.code === "archive-digest-mismatch",
  );

  const duplicateRoot = temporaryRoot();
  const duplicateArchive = writeArchive(
    duplicateRoot,
    createTar([
      { name: "v1/0.1.0/index.pb", data: Buffer.from([1]) },
      { name: "v1/0.1.0/index.pb", data: Buffer.from([2]) },
    ]),
  );
  assert.throws(
    () =>
      extractCandidateArchive({
        archivePath: duplicateArchive.path,
        expectedSha256: duplicateArchive.sha256,
        outputPath: join(duplicateRoot, "extracted"),
        releaseVersion,
      }),
    (error) =>
      error instanceof SealedReleaseCandidateError && error.code === "duplicate-archive-path",
  );
});
