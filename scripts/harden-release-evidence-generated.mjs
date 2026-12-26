#!/usr/bin/env node
// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

if (process.argv.length > 3 || process.argv.slice(2).some((argument) => argument !== "--check")) {
  console.error("release evidence generation failed: invalid arguments");
  process.exit(2);
}

// Preserve the independent presence mask for release records even when
// the generated visitor already rejects duplicate fields. Both spellings
// of an aliased field must enter the same arm before reading its value.
function hardenManualDecoders(source, messages, emptyMessages) {
  let output = source;
  for (const name of messages) {
    const start = output.indexOf(`impl<'de> ::serde::Deserialize<'de> for ${name} {`);
    if (start === -1) continue;
    const end = output.indexOf(`impl ::buffa::json_helpers::ProtoElemJson for ${name} {`, start);
    if (end === -1) return null;
    let decoder = output.slice(start, end);
    decoder = decoder.replace(/^[ \t]*let mut __release_seen_fields: u64 = 0;\n/gmu, "");
    decoder = decoder.replace(/^[ \t]*if __release_seen_fields & (0x[0-9a-f]+u64) != 0 \{\s*return Err\(\s*::serde::de::Error::custom\(\s*"duplicate release evidence field"\s*,?\s*\)\s*,?\s*\);\s*\}\s*__release_seen_fields \|= \1;[ \t]*\n/gmu, "");
    if (decoder.includes("__release_seen_fields")) return null;
    if (emptyMessages.has(name)) {
      // An empty message rejects the first key. There is no field to mark
      // and the visitor must never advance to an untrusted value.
      const guard = /(?:while|if) let ::core::option::Option::Some\(key\) =\s*map\s*\.next_key_seed\(::buffa::json_helpers::StringKeySeed\)\?/gu;
      if ([...decoder.matchAll(guard)].length !== 1 || !decoder.includes("let _ = key;") ||
          !decoder.includes('"unknown release evidence field"')) return null;
      decoder = decoder.replace(guard, match => match.replace(/^while/u, "if"));
      output = output.slice(0, start) + decoder + output.slice(end);
      continue;
    }
    let loops = 0;
    decoder = decoder.replace(/^([ \t]*)while let (?:::core::option::Option::)?Some\(key\) =\s*map\s*\.next_key_seed\(::buffa::json_helpers::StringKeySeed\)\?\s*\{/gmu, (line, indent) => {
      loops += 1;
      return `${indent}let mut __release_seen_fields: u64 = 0;\n${line}`;
    });
    let fields = 0;
    decoder = decoder.replace(/^([ \t]*)("[^"\n]+"(?:\s*\|\s*"[^"\n]+")*\s*=>\s*\{)\n/gmu, (line, indent) => {
      const mask = `0x${(1n << BigInt(fields)).toString(16)}u64`;
      fields += 1;
      return `${line}${indent}    if __release_seen_fields & ${mask} != 0 {\n`
        + `${indent}        return Err(::serde::de::Error::custom(\n`
        + `${indent}            "duplicate release evidence field",\n`
        + `${indent}        ));\n`
        + `${indent}    }\n${indent}    __release_seen_fields |= ${mask};\n`;
    });
    const arms = [...decoder.matchAll(/^[ \t]*("[a-zA-Z0-9_]+"\s*\|\s*)?"[a-zA-Z0-9_]+"\s*=>/gmu)].length;
    if (loops !== 1 || fields === 0 || fields > 64 || arms !== fields) return null;
    output = output.slice(0, start) + decoder + output.slice(end);
  }
  return output;
}

const root = new URL("../", import.meta.url);
const contracts = [
  {
    schema: "crates/proto/proto/reallyme/zk/toolchain/v1/catalog.proto",
    target: "crates/backend-bb/build_support/generated/reallyme.zk.toolchain.v1.catalog.rs",
  },
  ...["evidence", "qualification", "native_build"].map((name) => ({
    schema: `crates/proto/proto/reallyme/zk/release/v1/${name}.proto`,
    target: `crates/release-process/src/release_evidence/generated/reallyme.zk.release.v1.${name}.rs`,
  })),
  {
    schema: "crates/proto/proto/reallyme/zk/fixture/v1/inventory.proto",
    target: "crates/release-process/src/release_evidence/generated/fixture/reallyme.zk.fixture.v1.inventory.rs",
  },
];
for (const contract of contracts) {
  const schema = readFileSync(new URL(contract.schema, root), "utf8");
  const target = fileURLToPath(new URL(contract.target, root));
  const source = readFileSync(target, "utf8");
  const messageCount = [...schema.matchAll(/^message \w+ \{/gmu)].length;
  // rustfmt can merge adjacent derive attributes. Match either generated form
  // without changing any schema-defined field or Serde mapping.
  const derive = /^(#\[derive\([^\n]*::serde::Serialize[^\n]*::serde::Deserialize[^\n]*\)\]\n)(?:#\[serde\(deny_unknown_fields\)\]\n)?/gmu;
  let hardenedMessages = 0;
  let output = source.replace(derive, (_match, attributes) => {
    hardenedMessages += 1;
    return `${attributes}#[serde(deny_unknown_fields)]\n`;
  });
  const messages = new Set([...schema.matchAll(/^message (\w+) \{/gmu)].map((m) => m[1]));
  const manualDecoders = [...source.matchAll(/^impl<'de> ::serde::Deserialize<'de> for (\w+) \{/gmu)]
    .filter((m) => messages.has(m[1])).length;
  const ignored = /map\.next_value::<::serde::de::IgnoredAny>\(\)\?;/gu;
  const unknownBranches = [...source.matchAll(ignored)].length;
  const hardenedBranches = [...source.matchAll(/return\s+Err\(\s*::serde::de::Error::custom\(\s*"unknown release evidence field"\s*,?\s*\)\s*,?\s*\);/gu)].length;
  output = output.replace(ignored, 'return Err(::serde::de::Error::custom("unknown release evidence field"));');
  const emptyMessages = new Set([...schema.matchAll(/^message (\w+) \{\}$/gmu)].map(m => m[1]));
  const strictOutput = hardenManualDecoders(output, messages, emptyMessages);
  if (strictOutput === null || messageCount === 0 || hardenedMessages + manualDecoders !== messageCount
      || unknownBranches + hardenedBranches !== manualDecoders) {
    console.error("release evidence generation failed: review the generated JSON ownership shape");
    process.exitCode = 1;
  } else {
    if (process.argv.includes("--check")) {
      if (strictOutput !== source) process.exitCode = 1;
    } else {
      writeFileSync(target, strictOutput);
    }
  }
}

// Public generated build support retains the schema owner's license notice.
const catalogHeader = "// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved\n//\n// SPDX-License-Identifier: MIT OR Apache-2.0\n\n";
for (const name of ["catalog.rs", "catalog.__view.rs", "mod.rs"]) {
  const target = new URL(`crates/backend-bb/build_support/generated/reallyme.zk.toolchain.v1.${name}`, root);
  const source = readFileSync(target, "utf8");
  const output = source.startsWith(catalogHeader) ? source : catalogHeader + source;
  if (process.argv.includes("--check")) {
    if (source !== output) process.exitCode = 1;
  } else if (source !== output) {
    writeFileSync(target, output);
  }
}
