#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Install only the reviewed, HTTP-fixed native backend package."""

from __future__ import annotations

import argparse
import hashlib
import json
from toolchain_catalog import ToolchainCatalogError, read_toolchain_catalog
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parent.parent
MAX_PACKAGE_BYTES = 512 * 1024 * 1024
ALLOWED_NAMES = frozenset(("libbb-external.a", "libdeflate.a", "bb", "build.binpb",
                           "licenses/barretenberg.txt", "licenses/cpp-httplib.txt",
                           "licenses/libdeflate.txt", "licenses/msgpack.txt",
                           "licenses/nlohmann-json.txt", "licenses/tracy.txt"))


class AdmissionFailure(Exception):
    """An admission reason without filesystem or network input in its text."""


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise AdmissionFailure(reason)


def verify(path: Path, identity: dict) -> None:
    require(path.is_file() and not path.is_symlink(), "missing_regular_file")
    require(path.stat().st_size == identity["size"], "size_mismatch")
    with path.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == identity["sha256"], "digest_mismatch")


def verify_directory(directory: Path, package: dict) -> None:
    require(directory.is_dir() and not directory.is_symlink(), "invalid_directory")
    expected = {entry["fileName"] for entry in package["files"]}
    actual = set()
    expected_directories = {parent.as_posix() for name in expected
                            for parent in PurePosixPath(name).parents if parent != PurePosixPath(".")}
    def walk_error(_error: OSError) -> None:
        raise AdmissionFailure("unreadable_package_directory")
    for parent, directories, files in os.walk(directory, followlinks=False, onerror=walk_error):
        for name in directories + files:
            require(not (Path(parent) / name).is_symlink(), "link_rejected")
        for name in files:
            actual.add((Path(parent) / name).relative_to(directory).as_posix())
        for name in directories:
            require((Path(parent) / name).relative_to(directory).as_posix() in expected_directories,
                    "unexpected_package_directory")
    require(actual == expected, "unexpected_package_contents")
    for identity in package["files"]:
        verify(directory / identity["fileName"], identity)


def extract(archive: Path, destination: Path, package: dict) -> None:
    expected = {identity["fileName"] for identity in package["files"]}
    total = 0
    seen = set()
    with tarfile.open(archive, "r:gz") as stream:
        for entry in stream:
            path = PurePosixPath(entry.name)
            require(entry.name in expected and entry.name not in seen and entry.isfile()
                    and not path.is_absolute() and ".." not in path.parts, "invalid_archive_member")
            seen.add(entry.name)
            total += entry.size
            require(total <= MAX_PACKAGE_BYTES, "archive_limit")
        require(seen == expected, "incomplete_package")
        stream.extractall(destination, filter="data")
    verify_directory(destination, package)


def install(args: argparse.Namespace) -> None:
    backend = read_toolchain_catalog(ROOT / "circuits/toolchain-lock.json")["candidateMatchedPair"]["barretenberg"]
    identity = backend["linkableStaticLibraries"][args.target]
    package = identity["package"]
    names = [entry["fileName"] for entry in package["files"]]
    require(len(names) == len(set(names)) and set(names) <= ALLOWED_NAMES
            and {"libbb-external.a", "build.binpb"} <= set(names), "invalid_package_inventory")
    library = next(entry for entry in package["files"] if entry["fileName"] == "libbb-external.a")
    require(library["sha256"] == identity["sha256"] and library["size"] == identity["size"],
            "package_library_identity_mismatch")
    require(identity["httplibVersion"] == "0.67.0" and
            identity["httplibCommit"] == backend["sourceBuild"]["httplib"]["commit"], "http_fix_not_admitted")
    destination = Path(os.path.abspath(args.destination))
    require(not destination.is_symlink(), "link_rejected")
    if destination.exists():
        verify_directory(destination, package)
        return
    require(not args.verify_only, "installed_package_unavailable")
    # CI restores public, immutable packages from a cache seeded through R2.
    # A present cache entry must pass the same admission as a fresh download;
    # corrupted cached bytes must never trigger a silent transport fallback.
    local = args.archive
    if local is None:
        key = f"zk/native/{args.target}/{package['sha256']}/barretenberg-native.tar.gz"
        require(package["url"] == "https://static.reallyme.net/" + key, "invalid_download_origin")
        mirrored = ROOT / "build/r2" / key
        if mirrored.exists() or mirrored.is_symlink():
            local = mirrored
    destination.parent.mkdir(parents=True, exist_ok=True)
    # Keeping the staging directory beside the output makes rename atomic.
    with tempfile.TemporaryDirectory(prefix=".native-install-", dir=destination.parent) as temporary:
        staging = Path(temporary)
        archive = staging / "package.tar.gz"
        if local is not None:
            verify(local, package)
            archive = local
        else:
            require(package["url"].startswith("https://static.reallyme.net/zk/native/"), "invalid_download_origin")
            subprocess.run(["curl", "--proto", "=https", "--proto-redir", "=https", "--tlsv1.2",
                            "--fail", "--silent", "--show-error", "--location", "--retry", "3",
                            "--output", str(archive), package["url"]], check=True)
            verify(archive, package)
        contents = staging / "contents"
        contents.mkdir()
        extract(archive, contents, package)
        contents.rename(destination)
    verify_directory(destination, package)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--destination", type=Path, required=True)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--verify-only", action="store_true")
    try:
        install(parser.parse_args())
        print("native_backend_admitted")
        return 0
    except (ToolchainCatalogError, AdmissionFailure, OSError, ValueError, KeyError, subprocess.CalledProcessError, tarfile.TarError) as error:
        reason = str(error) if isinstance(error, AdmissionFailure) else "invalid_native_package"
        print("native_backend_admission: " + reason, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
