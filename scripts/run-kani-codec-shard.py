#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Verify one partition of the proof harnesses discovered by pinned Kani."""

import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

CODEC_CRATE = "reallyme_zk_proto_codec"
AUTH_PREFIX = "persona_credential_evidence_auth::"
GROUPS = ("holder-auth", "other")


def codec_harnesses(target: Path) -> list[str]:
    candidates = []
    for path in target.rglob(f"{CODEC_CRATE}-*.kani-metadata.json"):
        metadata = json.loads(path.read_text(encoding="utf-8"))
        if metadata["crate_name"] == CODEC_CRATE and metadata["proof_harnesses"]:
            candidates.append(metadata["proof_harnesses"])
    if len(candidates) != 1:
        raise ValueError("expected one compiled codec proof inventory")

    names = [harness["pretty_name"] for harness in candidates[0]]
    if any(not isinstance(name, str) or not name or name.startswith("-") for name in names):
        raise ValueError("invalid codec proof harness name")
    if len(set(names)) != len(names):
        raise ValueError("duplicate codec proof harness name")
    return sorted(names)


def main(group: str, scratch: str, options: list[str]) -> int:
    if group not in GROUPS:
        raise ValueError("unsupported codec proof partition")
    # A fresh target prevents a different feature set or prior checkout from
    # contributing metadata. Compile once, then verify using the same target.
    with TemporaryDirectory(prefix="kani-codec-", dir=scratch) as target_directory:
        command = ["cargo", "kani", *options, "--target-dir", target_directory]
        subprocess.run([*command, "--only-codegen"], check=True)
        names = codec_harnesses(Path(target_directory))
        holder_auth = [name for name in names if name.startswith(AUTH_PREFIX)]
        other = [name for name in names if not name.startswith(AUTH_PREFIX)]
        if not holder_auth or not other:
            raise ValueError("each codec proof partition must contain harnesses")
        selected = holder_auth if group == "holder-auth" else other
        print(f"Codec proof partition {group}: {len(selected)} of {len(names)} harnesses", flush=True)
        filters = [argument for name in selected for argument in ("--harness", name)]
        return subprocess.run([*command, "--exact", *filters], check=False).returncode


if __name__ == "__main__":
    if len(sys.argv) < 4:
        sys.exit("Kani codec proof partition requires a group, scratch directory, and Kani options")
    try:
        sys.exit(main(sys.argv[1], sys.argv[2], sys.argv[3:]))
    except subprocess.CalledProcessError as error:
        sys.exit(error.returncode)
    except (OSError, KeyError, TypeError, ValueError) as error:
        sys.exit(f"Kani codec proof inventory: {error}")
