#!/usr/bin/env node
// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";

const root = resolve(import.meta.dirname, "..");
const descriptor = spawnSync("buf", ["build", "--as-file-descriptor-set", "-o", "-#format=json"],
  { cwd: root, encoding: "utf8", maxBuffer: 16 * 1024 * 1024 });
if (descriptor.status !== 0) throw new Error("protobuf descriptor generation failed");
const files = JSON.parse(descriptor.stdout).file;
const manifest = files.find((file) => file.name === "reallyme/zk/v1/manifest.proto");
const adapter = files.find((file) => file.name === "reallyme/zk/v1/adapter.proto");
const core = manifest.enumType.find((type) => type.name === "ZkErrorReason").value;
const modes = manifest.enumType.find((type) => type.name === "ZkPlatformCrsMode").value;
const statuses = manifest.enumType.find((type) => type.name === "ZkPlatformAbiFailure").value;
const details = adapter.enumType.find((type) => type.name === "ZkBbjsErrorReason").value.filter((value) => value.number !== 0);
const names = details.map((value) => {
  const suffix = value.name.replace(/^ZK_BBJS_ERROR_REASON_/u, "");
  const name = suffix.toLowerCase().split("_").map((part) => part[0].toUpperCase() + part.slice(1)).join("");
  const reason = core.find((candidate) => candidate.name === value.options?.["[reallyme.zk.v1.adapter_error_reason]"]);
  if (reason === undefined || reason.number === 0) throw new Error("missing canonical adapter failure reason");
  return { name, detail: suffix.toLowerCase(), reason: reason.number };
});
const notice = "// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved\n//\n// SPDX-License-Identifier: MIT OR Apache-2.0\n\n// Generated from the canonical protobuf descriptor. DO NOT EDIT.\n";
const outputs = new Map();
outputs.set("packages/bbjs-provider/src/generated/failures.mjs", notice
  + "export const ReallyMeZkBbjsErrorReason = Object.freeze({\n"
  + names.map((value) => `  ${value.name}: ${JSON.stringify(value.detail)},`).join("\n") + "\n});\n"
  + "export const BbjsCanonicalErrorReason = Object.freeze({\n"
  + names.map((value) => `  ${JSON.stringify(value.detail)}: ${value.reason},`).join("\n") + "\n});\n");
outputs.set("packages/bbjs-provider/src/generated/failures.d.mts", notice
  + "export declare const ReallyMeZkBbjsErrorReason: Readonly<{\n"
  + names.map((value) => `  ${value.name}: ${JSON.stringify(value.detail)};`).join("\n") + "\n}>;\n"
  + "export type ReallyMeZkBbjsErrorReason = (typeof ReallyMeZkBbjsErrorReason)[keyof typeof ReallyMeZkBbjsErrorReason];\n"
  + `export type ZkCanonicalErrorReason = ${[...new Set(names.map((value) => value.reason))].sort((a,b) => a-b).join(" | ")};\n`);
const abiStatuses = statuses.map((value) => ({
  ...value, name: value.name.replace("ZK_PLATFORM_ABI_FAILURE_", "REALLYME_ZK_PLATFORM_STATUS_")
    .replace("_UNSPECIFIED", "_OK"),
}));
outputs.set("crates/proto-codec/src/platform_abi/status_codes.rs", notice
  + abiStatuses.map((value) => `/// Protobuf-defined ABI failure code.\npub const ${value.name}: u32 = ${value.number};`).join("\n") + "\n");
const abiPath = "crates/proto-codec/include/reallyme_zk_platform_abi.h";
const abiSource = readFileSync(resolve(root, abiPath), "utf8");
const start = "// BEGIN PROTOBUF CONTRACT";
const end = "// END PROTOBUF CONTRACT";
const block = `${start}\n// Generated from the canonical protobuf descriptor. DO NOT EDIT.\n`
  + [...core, ...modes].map((value) => `#define REALLYME_${value.name} ${value.number}u`).join("\n")
  + "\n" + abiStatuses.map((value) => `#define ${value.name} ${value.number}u`).join("\n")
  + `\n${end}`;
if (abiSource.split(start).length !== 2 || abiSource.split(end).length !== 2) {
  throw new Error("invalid protobuf ABI projection markers");
}
outputs.set(abiPath, abiSource.replace(/\/\/ BEGIN PROTOBUF CONTRACT[\s\S]*?\/\/ END PROTOBUF CONTRACT/u, block));
for (const [path, output] of outputs) {
  const target = resolve(root, path);
  if (process.argv.includes("--check")) {
    if (readFileSync(target, "utf8") !== output) throw new Error("stale protobuf platform projection");
  } else {
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, output);
  }
}
