#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Audit the effective native source graph rather than historical binary inputs."""

import json
from toolchain_catalog import read_toolchain_catalog
from pathlib import Path
import re
import subprocess
import sys


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    backend = read_toolchain_catalog(root / "circuits/toolchain-lock.json")["candidateMatchedPair"]["barretenberg"]
    source = backend["sourceBuild"]
    pins = source["fetchContentPins"]
    targets = {"darwinArm64", "darwinX86_64", "iosArm64", "iosSimulatorArm64",
               "linuxAmd64", "androidArm64", "androidX86_64"}
    libraries = backend["linkableStaticLibraries"]
    notices = {"licenses/" + name + ".txt" for name in
               ("barretenberg", "cpp-httplib", "libdeflate", "msgpack", "nlohmann-json", "tracy")}
    if (set(libraries) != targets or source["httplib"]["version"] != "0.67.0"
            or any(library.get("httplibVersion") != source["httplib"]["version"]
                   or library.get("httplibCommit") != source["httplib"]["commit"]
                   or "package" not in library or "linuxSourceBuild" in library
                   or not notices <= {entry["fileName"] for entry in library["package"]["files"]}
                   for library in libraries.values())):
        print("native_dependency_audit: incomplete_platform_migration", file=sys.stderr)
        return 2
    if (len({pin["name"] for pin in pins}) != len(pins)
            or not all(re.fullmatch(r"[0-9a-f]{40}", pin["commit"]) for pin in pins)
            or next(pin["commit"] for pin in pins if pin["name"] == "httplib") != source["httplib"]["commit"]):
        print("native_dependency_audit: invalid_source_pins", file=sys.stderr)
        return 2
    # OSV owns this external API schema. No local JSON record is persisted.
    queries = [{"commit": pin["commit"]} for pin in pins]
    response = subprocess.run(["curl", "--proto", "=https", "--tlsv1.2", "--fail",
                               "--silent", "--show-error", "--retry", "3", "--max-time", "90",
                               "--header", "Content-Type: application/json", "--data-binary", "@-",
                               "https://api.osv.dev/v1/querybatch"],
                              input=json.dumps({"queries": queries}), text=True,
                              stdout=subprocess.PIPE, check=True)
    result = json.loads(response.stdout)
    if not isinstance(result, dict) or not isinstance(result.get("results"), list) or len(result["results"]) != len(pins):
        print("native_dependency_audit: invalid_advisory_response", file=sys.stderr)
        return 2
    vulnerable = False
    for item in result["results"]:
        if not isinstance(item, dict) or not isinstance(item.get("vulns", []), list):
            return 2
        for advisory in item.get("vulns", []):
            vulnerable = True
            identifier = advisory.get("id") if isinstance(advisory, dict) else None
            if not isinstance(identifier, str) or not re.fullmatch(r"[A-Za-z0-9-]{1,80}", identifier):
                return 2
            print("native_dependency_audit: " + identifier, file=sys.stderr)
    if vulnerable:
        return 1
    print("Native dependency audit passed")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, StopIteration, subprocess.CalledProcessError):
        print("native_dependency_audit: audit_unavailable", file=sys.stderr)
        sys.exit(2)
