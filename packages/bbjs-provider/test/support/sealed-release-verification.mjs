// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { createReallyMeZkBbjsVerifier } from "../../src/index.mjs";

export const FIELD_BYTES = 32;
const BN254_MODULUS = "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001";

export async function verifySealedCircuit(runtime, backend, crs, fixture, threads) {
  const commands = [];
  const open = await createReallyMeZkBbjsVerifier({
    acirBytecode: fixture.bytecode,
    acirBytecodeSha256: fixture.bytecodeSha256,
    publicInputCount: fixture.inputs.length / FIELD_BYTES,
    threads,
    loadBbjs: async () => observeVerification(runtime, backend, crs, commands),
  });
  if (!open.success) {
    return { open };
  }

  const publicInputs = fieldStrings(fixture.inputs);
  const malformedInputs = [...publicInputs];
  malformedInputs[0] = BN254_MODULUS;
  let original;
  let changed;
  let malformed;
  let destroy;
  try {
    original = await open.value.verify({ proof: fixture.proof, publicInputs });
    changed = await open.value.verify({
      proof: fixture.proof,
      publicInputs: fieldStrings(fixture.changedInputs),
    });
    malformed = await open.value.verify({ proof: fixture.proof, publicInputs: malformedInputs });
  } finally {
    destroy = await open.value.destroy();
  }
  return { open: { success: true }, original, changed, malformed, commands, destroy };
}

function observeVerification(runtime, backend, crs, commands) {
  class ObservedWasm {
    static async new(options) {
      const api = await runtime.Barretenberg.new({ ...options, backend, skipSrsInit: true });
      try {
        await api.srsInitSrs(crs);
        const verify = api.circuitVerify.bind(api);
        api.circuitVerify = async (request) => {
          commands.push({
            key: await digest(request.verificationKey),
            inputs: await digestFields(request.publicInputs),
            proof: await digestFields(request.proof),
          });
          return verify(request);
        };
        return api;
      } catch (error) {
        await api.destroy();
        throw error;
      }
    }
  }
  return { Barretenberg: ObservedWasm, UltraHonkBackend: runtime.UltraHonkBackend };
}

function fieldStrings(bytes) {
  const fields = [];
  for (let offset = 0; offset < bytes.length; offset += FIELD_BYTES) {
    fields.push(`0x${bytes.subarray(offset, offset + FIELD_BYTES).toHex()}`);
  }
  return fields;
}

async function digestFields(fields) {
  const bytes = new Uint8Array(fields.length * FIELD_BYTES);
  for (const [index, field] of fields.entries()) {
    if (field.length !== FIELD_BYTES) {
      return null;
    }
    bytes.set(field, index * FIELD_BYTES);
  }
  return digest(bytes);
}

export async function digest(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)).toHex();
}
