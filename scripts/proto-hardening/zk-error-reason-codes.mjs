// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

const UNSPECIFIED = "ZK_ERROR_REASON_UNSPECIFIED";
const ENUM_VALUE = /^(ZK_ERROR_REASON_[A-Z][A-Z0-9_]*) = (0|[1-9][0-9]*);$/u;

export class ZkErrorReasonSchemaError extends Error {
  constructor(code) {
    super(code);
    this.name = "ZkErrorReasonSchemaError";
    this.code = code;
  }
}

// The API crate needs stable numbers but has no transport dependency. Generate
// its constants from the same schema that Buffa, SwiftProtobuf, and protoc use.
export function renderZkErrorReasonCodes(schema) {
  const definitions = [...schema.matchAll(/^enum ZkErrorReason \{\n([\s\S]*?)^\}/gmu)];
  if (definitions.length !== 1) throw new ZkErrorReasonSchemaError("invalid-error-enum");

  const values = new Map();
  const numbers = new Set();
  for (const line of definitions[0][1].split("\n")) {
    const declaration = line.split("//", 1)[0].trim();
    if (declaration === "") continue;
    const match = ENUM_VALUE.exec(declaration);
    if (match === null) throw new ZkErrorReasonSchemaError("invalid-error-declaration");
    const [, name, literal] = match;
    const number = Number(literal);
    if (!Number.isSafeInteger(number) || number > 2_147_483_647 || values.has(name) || numbers.has(number)) {
      throw new ZkErrorReasonSchemaError("invalid-error-number");
    }
    values.set(name, number);
    numbers.add(number);
  }
  if (values.get(UNSPECIFIED) !== 0 || values.size < 2) {
    throw new ZkErrorReasonSchemaError("invalid-error-default");
  }

  const declarations = [...values].map(([name, number]) => name === UNSPECIFIED
    ? [
      "/// Protobuf default value for the shared ZK error reason.",
      "pub const " + name + "_CODE: u32 = " + number + ";",
    ].join("\n")
    : "const " + name + "_CODE: u32 = " + number + ";");

  return [
    "// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved",
    "//",
    "// SPDX-License-Identifier: MIT OR Apache-2.0",
    "",
    "// Generated from ZkErrorReason in manifest.proto by scripts/harden-zk-generated.mjs.",
    "",
    ...declarations,
    "",
  ].join("\n");
}

export function syncZkErrorReasonCodes({ manifestPath, outputPath, checkIdempotent }) {
  const errorCodes = renderZkErrorReasonCodes(readFileSync(manifestPath, "utf8"));
  if (checkIdempotent) {
    if (readFileSync(outputPath, "utf8") !== errorCodes) {
      throw new ZkErrorReasonSchemaError("generated-error-codes-differ-from-schema");
    }
    return;
  }
  mkdirSync(dirname(outputPath), { recursive: true });
  writeFileSync(outputPath, errorCodes);
}
