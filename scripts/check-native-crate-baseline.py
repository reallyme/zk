#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare native APIs using each version's independently admitted library."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from enum import Enum
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

from toolchain_catalog import ToolchainCatalogError, read_toolchain_catalog

PACKAGE = "reallyme-zk-backend-bb"
LIBRARY = "libbb-external.a"
NATIVE_ENV = "REALLYME_BARRETENBERG_LIB_DIR"
MAX_BYTES = 512 * 1024 * 1024
MAX_RECORD_BYTES = 128 * 1024
LEGACY_CATALOG_VERSIONS = frozenset(("0.3.1", "0.3.2"))
TIMEOUT_SECONDS = 600
VERSION = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")


class Reason(Enum):
    INPUT = "invalid_native_baseline_input"
    IDENTITY = "invalid_native_baseline_identity"
    FILE = "native_baseline_file_mismatch"
    ARCHIVE = "invalid_native_baseline_archive"
    PROCESS = "native_baseline_process_failed"


class BaselineFailure(Exception):
    def __init__(self, reason: Reason):
        super().__init__(reason.value)
        self.reason = reason


def require(condition: bool, reason: Reason) -> None:
    if not condition:
        raise BaselineFailure(reason)


@dataclass(frozen=True)
class Identity:
    size: int
    sha256: str

    @staticmethod
    def read(value: dict) -> Identity:
        size, digest = value["size"], value["sha256"]
        require(type(size) is int and 0 < size <= MAX_BYTES
                and isinstance(digest, str) and DIGEST.fullmatch(digest) is not None, Reason.IDENTITY)
        return Identity(size, digest)


def verify(path: Path, expected: Identity) -> None:
    require(path.is_file() and not path.is_symlink()
            and path.stat().st_size == expected.size, Reason.FILE)
    with path.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == expected.sha256, Reason.FILE)


def host_target(system: str, machine: str) -> tuple[str, str]:
    targets = {
        ("Darwin", "arm64"): ("darwinArm64", "barretenberg-static-arm64-darwin.tar.gz"),
        ("Darwin", "x86_64"): ("darwinX86_64", "barretenberg-static-amd64-darwin.tar.gz"),
        ("Linux", "x86_64"): ("linuxAmd64", "barretenberg-static-amd64-linux.tar.gz"),
    }
    require((system, machine) in targets, Reason.INPUT)
    return targets[(system, machine)]


def legacy_library(archive: Path, destination: Path, expected: Identity) -> None:
    # Only the selected member is written; upstream directory layouts never
    # become local paths, and links or duplicate library members fail closed.
    found = False
    total = 0
    with tarfile.open(archive, "r:gz") as stream:
        for count, member in enumerate(stream, start=1):
            require(count <= 4096, Reason.ARCHIVE)
            path = PurePosixPath(member.name)
            require(not path.is_absolute() and ".." not in path.parts, Reason.ARCHIVE)
            total += member.size
            require(0 <= member.size <= MAX_BYTES and total <= MAX_BYTES, Reason.ARCHIVE)
            if path.name != LIBRARY:
                continue
            require(not found and member.isfile() and member.size == expected.size, Reason.ARCHIVE)
            found = True
            source = stream.extractfile(member)
            require(source is not None, Reason.ARCHIVE)
            with source, destination.open("xb") as output:
                remaining = expected.size
                while remaining:
                    chunk = source.read(min(remaining, 64 * 1024))
                    require(bool(chunk), Reason.ARCHIVE)
                    output.write(chunk)
                    remaining -= len(chunk)
                require(source.read(1) == b"", Reason.ARCHIVE)
    require(found, Reason.ARCHIVE)
    verify(destination, expected)


def run(command: list[str], **kwargs) -> subprocess.CompletedProcess:
    result = subprocess.run(command, check=False, timeout=TIMEOUT_SECONDS, **kwargs)
    require(result.returncode == 0, Reason.PROCESS)
    return result


def published_root(version: str, temporary: Path) -> Path:
    require(VERSION.fullmatch(version) is not None, Reason.INPUT)
    resolver = temporary / "resolver"
    resolver.mkdir()
    manifest = resolver / "Cargo.toml"
    manifest.write_text('[package]\nname = "native-baseline-input"\nversion = "0.0.0"\n'
                        'edition = "2024"\npublish = false\n[workspace]\n[lib]\npath = "lib.rs"\n'
                        f'[dependencies]\n{PACKAGE} = {{ version = "={version}", default-features = false }}\n',
                        encoding="utf-8")
    (resolver / "lib.rs").write_text("", encoding="utf-8")
    result = run(["cargo", "metadata", "--manifest-path", str(manifest), "--format-version", "1"],
                 capture_output=True)
    require(len(result.stdout) <= 16 * 1024 * 1024, Reason.INPUT)
    matches = [package for package in json.loads(result.stdout)["packages"]
               if package["name"] == PACKAGE and package["version"] == version
               and package["source"] == "registry+https://github.com/rust-lang/crates.io-index"]
    require(len(matches) == 1, Reason.INPUT)
    return Path(matches[0]["manifest_path"]).parent


def prepare_baseline(source: Path, destination: Path, current_library: Path,
                     current_identity: Identity, target: str, archive_name: str,
                     temporary: Path, version: str) -> None:
    catalog_path = source / "toolchain-lock.json"
    require(catalog_path.is_file() and not catalog_path.is_symlink()
            and catalog_path.stat().st_size <= MAX_RECORD_BYTES, Reason.INPUT)
    # Published 0.3.x packages own this historical JSON format. New packages
    # use the generated protobuf catalog decoder; no current contract is redefined.
    if version not in LEGACY_CATALOG_VERSIONS:
        backend = read_toolchain_catalog(catalog_path)["candidateMatchedPair"]["barretenberg"]
        identity = Identity.read(backend["linkableStaticLibraries"][target])
        require(backend["linkableStaticLibraries"][target]["fileName"] == LIBRARY
                and identity == current_identity, Reason.IDENTITY)
        shutil.copyfile(current_library, destination)
        verify(destination, identity)
        return
    historical = json.loads(catalog_path.read_bytes())
    backend = historical["candidateMatchedPair"]["barretenberg"]
    require(backend["aztecPackagesVersion"] == "6.0.0", Reason.IDENTITY)
    identity = Identity.read(backend["extractedStaticLibraries"][target])
    require(backend["extractedStaticLibraries"][target]["fileName"] == LIBRARY, Reason.IDENTITY)
    archive_identity = Identity.read(backend["archives"][archive_name])
    base = "https://github.com/AztecProtocol/aztec-packages/releases/download/v6.0.0/"
    require(backend["downloadBaseUrl"] == base, Reason.IDENTITY)
    archive = temporary / "baseline-native.tar.gz"
    run(["curl", "--proto", "=https", "--proto-redir", "=https", "--tlsv1.2", "--fail",
         "--silent", "--show-error", "--location", "--max-filesize", str(archive_identity.size),
         "--max-time", "300", "--retry", "3", "--output", str(archive), base + archive_name])
    verify(archive, archive_identity)
    legacy_library(archive, destination, identity)


def check(manifest: Path, version: str) -> None:
    root = manifest.resolve(strict=True).parent
    current_library = Path(os.environ[NATIVE_ENV]).resolve(strict=True) / LIBRARY
    target, archive_name = host_target(platform.system(), platform.machine())
    backend = read_toolchain_catalog(root / "toolchain-lock.json")["candidateMatchedPair"]["barretenberg"]
    require(backend["linkableStaticLibraries"][target]["fileName"] == LIBRARY, Reason.IDENTITY)
    current_identity = Identity.read(backend["linkableStaticLibraries"][target])
    verify(current_library, current_identity)
    local = root / ".local"
    require(not local.is_symlink(), Reason.INPUT)
    local.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="semver-", dir=local) as wave, \
            tempfile.TemporaryDirectory(prefix="native-baseline-") as temporary_name:
        temporary = Path(temporary_name)
        source = published_root(version, temporary)
        baseline = temporary / "baseline"
        shutil.copytree(source, baseline, symlinks=False)
        relative = Path(wave).relative_to(root) / "native"
        current_directory, baseline_directory = root / relative, baseline / relative
        current_directory.mkdir()
        baseline_directory.mkdir(parents=True)
        shutil.copyfile(current_library, current_directory / LIBRARY)
        verify(current_directory / LIBRARY, current_identity)
        prepare_baseline(baseline, baseline_directory / LIBRARY, current_library,
                         current_identity, target, archive_name, temporary, version)
        # Cargo runs each build script in its manifest directory. A relative
        # input selects that version's verified library without altering either
        # build script or weakening its own size and digest admission checks.
        environment = {**os.environ, NATIVE_ENV: str(relative)}
        run(["cargo", "semver-checks", "--manifest-path", str(manifest),
             "--baseline-root", str(baseline), "--all-features"], env=environment)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest-path", required=True, type=Path)
    parser.add_argument("--baseline-version", required=True)
    try:
        args = parser.parse_args()
        check(args.manifest_path, args.baseline_version)
        return 0
    except (BaselineFailure, ToolchainCatalogError, OSError, ValueError, KeyError, TypeError,
            subprocess.TimeoutExpired, tarfile.TarError) as error:
        reason = error.reason.value if isinstance(error, BaselineFailure) else Reason.INPUT.value
        print(reason, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
