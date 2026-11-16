// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";

const THREADS = 2;
const PER_CASE_TIMEOUT_MS = 120_000;

export async function openBrowserWorker(suite, executablePath, peerRoot, crs) {
  const { build, stop } = await import("esbuild");
  const { launch } = await import("puppeteer-core");
  const entry = join(peerRoot, "dest/browser");
  const { outputFiles } = await build({
    // The published runtime resolves these worker entry points beside its
    // bundle using import.meta.url. Each worker needs its own bundled imports.
    entryPoints: {
      runtime: join(entry, "index.js"),
      "main.worker": join(entry, "barretenberg_wasm/barretenberg_wasm_main/factory/browser/main.worker.js"),
      "thread.worker": join(entry, "barretenberg_wasm/barretenberg_wasm_thread/factory/browser/thread.worker.js"),
      verification: fileURLToPath(new URL("./sealed-release-verification.mjs", import.meta.url)),
    },
    bundle: true,
    platform: "browser",
    format: "esm",
    target: "es2022",
    outdir: "browser-test",
    write: false,
  }).finally(stop);
  const assets = new Map(outputFiles.map((file) => [
    `/${basename(file.path)}`, { mime: "text/javascript", bytes: file.contents },
  ]));
  assets.set("/", { mime: "text/html", bytes: "<!doctype html><meta charset=utf-8><title>Sealed proof verification</title>" });
  assets.set("/g1", { mime: "application/octet-stream", bytes: crs.pointsBuf });
  assets.set("/g2", { mime: "application/octet-stream", bytes: crs.g2Point });

  const server = createServer((request, response) => {
    const asset = request.method === "GET" && assets.get(request.url);
    if (!asset) {
      response.writeHead(404).end();
      return;
    }
    response.writeHead(200, {
      "Content-Type": asset.mime,
      "Cross-Origin-Opener-Policy": "same-origin",
      "Cross-Origin-Embedder-Policy": "require-corp",
      "Cache-Control": "no-store",
    }).end(asset.bytes);
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject).listen(0, "127.0.0.1", resolve);
  });
  let browser;
  suite.after(async () => {
    try {
      await browser?.close();
    } finally {
      await new Promise((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
        // A failed browser run can leave a partial fixture transfer open.
        server.closeAllConnections();
      });
    }
  });

  const origin = `http://127.0.0.1:${server.address().port}`;
  browser = await launch({ executablePath, headless: true, protocolTimeout: PER_CASE_TIMEOUT_MS });
  suite.diagnostic(await browser.version());
  const page = await browser.newPage();
  await page.setRequestInterception(true);
  page.on("request", (request) => {
    const url = new URL(request.url());
    return url.origin === origin || url.protocol === "data:" ? request.continue() : request.abort();
  });
  const workers = new Set();
  page.on("workercreated", (worker) => workers.add(new URL(worker.url()).pathname));
  await page.goto(origin);

  const ready = await page.evaluate(async ({ numPoints, g1, g2, threads }) => {
    if (!crossOriginIsolated || typeof SharedArrayBuffer !== "function") {
      return false;
    }
    const runtime = await import("/runtime.js");
    const { digest, verifySealedCircuit } = await import("/verification.js");
    const [pointsBuf, g2Point] = await Promise.all(["/g1", "/g2"].map(async (url) => {
      const response = await fetch(url);
      return response.ok ? new Uint8Array(await response.arrayBuffer()) : new Uint8Array();
    }));
    if (await digest(pointsBuf) !== g1 || await digest(g2Point) !== g2) {
      return false;
    }
    globalThis.verifyReleasedCircuit = ({ bytecode, bytecodeSha256, inputs, changedInputs, proof }) =>
      verifySealedCircuit(runtime, runtime.BackendType.WasmWorker, { numPoints, pointsBuf, g2Point }, {
        bytecode,
        bytecodeSha256,
        inputs: Uint8Array.fromHex(inputs),
        changedInputs: Uint8Array.fromHex(changedInputs),
        proof: Uint8Array.fromHex(proof),
      }, threads);
    return true;
  }, {
    numPoints: crs.numPoints,
    g1: sha256(crs.pointsBuf),
    g2: sha256(crs.g2Point),
    threads: THREADS,
  });
  assert.equal(ready, true, "the isolated page must admit the exact pinned CRS");

  return async (fixture) => {
    workers.clear();
    const result = await page.evaluate((data) => globalThis.verifyReleasedCircuit(data), {
      ...fixture,
      inputs: fixture.inputs.toString("hex"),
      changedInputs: fixture.changedInputs.toString("hex"),
      proof: fixture.proof.toString("hex"),
    });
    assert.ok(workers.has("/main.worker.js"));
    assert.ok(workers.has("/thread.worker.js"));
    return result;
  };
}

function sha256(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}
