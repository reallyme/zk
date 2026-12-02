// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

const linker = fileURLToPath(new URL("./apple-platform-ffi-linker.py", import.meta.url));
const exports = ["buffer_destroy", "context_create", "context_create_from_configuration",
  "context_create_with_crs_files", "context_destroy", "dispatch", "encode_failure_response",
  "validate_exchange", "validate_request"].map((name) => `_reallyme_zk_platform_${name}`);

function fixture(run) {
  const root = mkdtempSync(join(tmpdir(), "zk-apple-linker-test-"));
  try {
    const tools = join(root, "tools");
    const capture = join(root, "driver-record");
    const input = join(root, "rust-exports");
    mkdirSync(tools);
    writeFileSync(input, "_rust_eh_personality\n_blake3_compress_in_place_portable\n");
    writeFileSync(join(tools, "xcrun"), `#!/usr/bin/env python3
import os, pathlib, sys
if sys.argv[1] != "clang":
    sys.exit(1)
arguments = sys.argv[2:]
export_list = arguments[arguments.index("-Wl,-exported_symbols_list") + 1][4:]
pathlib.Path(os.environ["FIXTURE_CAPTURE"]).write_text(pathlib.Path(export_list).read_text() + "ARGS\\n" + "\\n".join(arguments))
sys.exit(int(os.environ.get("FIXTURE_DRIVER_EXIT", "0")))
`, { mode: 0o700 });
    const argumentsForLink = ["-Wl,-exported_symbols_list", `-Wl,${input}`,
      "object.o", "-dynamiclib", "-arch", "arm64", "-o", join(root, "libreallyme_zk_platform_ffi.dylib")];
    const invoke = (argumentsToUse = argumentsForLink, exit = "0") => spawnSync("python3", [linker, ...argumentsToUse], {
      cwd: root, encoding: "utf8", env: { ...process.env,
        PATH: `${tools}${delimiter}${process.env.PATH ?? ""}`, FIXTURE_CAPTURE: capture, FIXTURE_DRIVER_EXIT: exit },
    });
    run({ root, capture, input, argumentsForLink, invoke });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

test("Apple linking exports the canonical ABI and preserves compiler options and input files", () => {
  fixture(({ capture, input, invoke }) => {
    const result = invoke();
    assert.equal(result.status, 0, result.stderr);
    const [publicSymbols, argumentsRecord] = readFileSync(capture, "utf8").split("ARGS\n");
    assert.deepEqual(publicSymbols.trim().split("\n"), exports);
    assert.match(argumentsRecord, /object[.]o\n-dynamiclib\n-arch\narm64\n-o\n/u);
    assert.equal(readFileSync(input, "utf8"), "_rust_eh_personality\n_blake3_compress_in_place_portable\n");
    const temporaryExports = argumentsRecord.split("\n")[1].slice(4);
    assert.equal(existsSync(temporaryExports), false);
  });
});

test("Apple linking propagates driver failure and removes its temporary export list", () => {
  fixture(({ capture, invoke }) => {
    assert.equal(invoke(undefined, "7").status, 7);
    const temporaryExports = readFileSync(capture, "utf8").split("ARGS\n")[1].split("\n")[1].slice(4);
    assert.equal(existsSync(temporaryExports), false);
  });
});

test("unexpected link scopes and conflicting export policies fail before invoking the driver", () => {
  fixture(({ capture, argumentsForLink, invoke }) => {
    for (const argumentsToUse of [
      [],
      argumentsForLink.filter((argument) => argument !== "-dynamiclib"),
      argumentsForLink.slice(2),
      [...argumentsForLink.slice(0, -1), "/tmp/another-provider.dylib"],
      [...argumentsForLink, "-Wl,-unexported_symbol,_rust_eh_personality"],
      [...argumentsForLink, "-Wl,-exported_symbols_list", "-Wl,/tmp/second"],
    ]) {
      const result = invoke(argumentsToUse);
      assert.equal(result.status, 70);
      assert.equal(result.stderr.trim(), "Apple provider link failed: invalid-link-arguments");
      assert.equal(existsSync(capture), false);
    }
  });
});

test("malformed, oversized, duplicate and comment-only header declarations are rejected", () => {
  const source = `import importlib.util, sys
spec = importlib.util.spec_from_file_location("apple_linker", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
for header in [b"", b"x" * (module.MAX_HEADER_BYTES + 1), b"\\xff",
    b"void reallyme_zk_platform_dispatch(void); void reallyme_zk_platform_dispatch(void);",
    b"// void reallyme_zk_platform_dispatch(void);\\n/* void reallyme_zk_platform_dispatch(void); */"]:
    try:
        module.provider_exports(header)
    except module.LinkerError as error:
        assert error.reason == module.LinkerReason.HEADER
    else:
        sys.exit(1)
`;
  const result = spawnSync("python3", ["-c", source, linker], { encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
});
