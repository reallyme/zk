# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check candidate Git snapshots and publication inputs without opening private files.

Git evaluates its own ignore syntax in an isolated repository. In particular,
staged ignore rules must not be replaced by unstaged edits or global developer
configuration. No repository content is checked out or archive content extracted.
"""

from __future__ import annotations

import glob
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile
import tempfile
import zipfile
from dataclasses import dataclass
from enum import Enum
from typing import BinaryIO


MAX_COMMAND_BYTES = 64 * 1024 * 1024
MAX_POLICY_BYTES = 1024 * 1024
MAX_ARCHIVE_ENTRIES = 100_000
MAX_ARCHIVE_BYTES = 2 * 1024 * 1024 * 1024
MAX_NESTED_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_DEPTH = 4
MAX_PUBLICATION_FILES = 100_000
OBJECT_ID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
# These local owners cannot be re-included through a nested ignore exception.
PRIVATE_NAMES = frozenset(("agents.md", ".agents", ".claude", ".codex", ".local", ".build"))
MANDATORY_RULE_PROBES = ("AGENTS.md", ".agents/private", ".claude/private",
                         ".codex/private", ".local/private", ".build/private")

# Git keeps all build products local. Publication may inspect declared generated
# outputs, but every other repository-specific exclusion remains in force.
# In particular, .build/ and all local owners are deliberately absent here.
GENERATED_PUBLICATION_RULES = frozenset(rule.encode("ascii") for rule in (
    "/target", "target/", "**/target/", "build/", "**/build/", "dist/",
    "/coverage/", "coverage/", "/tarpaulin-report.html", "/zk-lane-logs/",
    "*.log", "*.xcframework/", "*.xcframework.zip", "*.ipa",
    "*.apk", "*.apks", "*.aab", "*.aar", "*.jar", "*.crate", "*.a",
    "*.so", "*.dylib", "*.wasm", "reallyme-maven-central-*.zip",
    "artifacts/uploads/", "**/vk", "**/*.acir", "**/*.brillig",
    "**/generated", "**/generated/", "**/generated/**",
    "**/src/generated", "**/src/generated/", "**/src/generated/**",
    "**/src/pb", "**/src/pb/**", "**/src/prost", "**/src/prost/**",
    "**/*_grpc.rs", "**/*.grpc.rs", "**/*_pb.rs", "**/*.pb.rs", "**/*_tonic.rs",
    "**/*.tonic.rs", "**/*_prost.rs", "**/*.prost.rs", "**/*_generated.rs",
    "**/*.generated.rs", "**/*.gen.rs", "**/*.protos.rs", "**/*.capnp.rs",
))
# These generated fuzz outputs are uploaded by the existing fuzz workflows.
# Scope the exception to its reviewed policy owner: an unrelated artifacts/
# exclusion can still represent private repository data.
GENERATED_PUBLICATION_LOCAL_RULES = frozenset((
    ("fuzz/.gitignore", b"artifacts/"),
    ("fuzz/.gitignore", b"corpus/*/*"),
))
PRIVATE_PUBLICATION_NAMES = frozenset((
    ".secrets", ".aws", ".ssh", ".gnupg", ".netrc", ".npmrc", ".pypirc",
    ".git-credentials", "credentials.toml", ".xcode.env.local", "key.properties",
    "keystore.properties", "signing.properties", "local.properties", "llms.txt",
))
PRIVATE_PUBLICATION_SUFFIXES = (".key", ".p8", ".p12", ".pfx", ".jks", ".keystore",
                                ".mobileprovision", ".provisionprofile")


class PrivacyReason(Enum):
    GIT_FAILED = "git-command-failed"
    INVALID_PATH = "invalid-path"
    INVALID_SNAPSHOT = "invalid-git-snapshot"
    INCOMPLETE_HISTORY = "incomplete-git-history"
    INVALID_POLICY = "invalid-ignore-policy"
    EXCLUDED_PATH = "excluded-path"
    MISSING_POLICY = "missing-repository-wide-exclusions"
    UNSUPPORTED_SUBMODULE = "submodule-cannot-be-inspected"
    INVALID_PUSH = "invalid-push-input"
    INVALID_EVENT = "invalid-ci-event"
    INVALID_PUBLICATION = "invalid-publication-input"
    PUBLICATION_LIMIT = "publication-limit-exceeded"
    INVALID_ARCHIVE = "invalid-archive"
    ARCHIVE_LIMIT = "archive-limit-exceeded"


class PrivacyError(Exception):
    def __init__(self, reason: PrivacyReason):
        super().__init__(reason.value)
        self.reason = reason


@dataclass(frozen=True)
class Entry:
    mode: str
    oid: str
    path: str


@dataclass(frozen=True)
class Snapshot:
    entries: tuple[Entry, ...]
    rules: tuple[tuple[str, bytes], ...]


def git(root: Path, *args: str, input_bytes: bytes | None = None,
        allowed_statuses: tuple[int, ...] = (0,)) -> bytes:
    try:
        result = subprocess.run(("git", "--no-replace-objects", "-C", str(root), *args), input=input_bytes,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise PrivacyError(PrivacyReason.GIT_FAILED) from error
    if result.returncode not in allowed_statuses or len(result.stdout) > MAX_COMMAND_BYTES:
        raise PrivacyError(PrivacyReason.GIT_FAILED)
    return result.stdout


def validate_path(path: str) -> None:
    if (not isinstance(path, str) or not path or len(path) > 16_384
            or "\\" in path or path.startswith("/") or re.match(r"^[A-Za-z]:", path)
            or any(ord(char) < 32 for char in path)
            or any(part.casefold() in ("", ".", "..", ".git") for part in path.split("/"))
            or any(0xD800 <= ord(char) <= 0xDFFF for char in path)):
        raise PrivacyError(PrivacyReason.INVALID_PATH)


def private_path(path: str) -> bool:
    validate_path(path)
    return any(part.casefold() in PRIVATE_NAMES for part in path.split("/"))


def private_publication_path(path: str) -> bool:
    if private_path(path):
        return True
    for part in path.split("/"):
        name = part.casefold()
        if (name in PRIVATE_PUBLICATION_NAMES or name.endswith(PRIVATE_PUBLICATION_SUFFIXES)
                or name == ".env" or (name.startswith(".env.") and name != ".env.example")):
            return True
    return False


def generated_publication_policy(policy: Snapshot) -> Snapshot:
    rules = tuple((name, b"\n".join(line for line in content.splitlines()
                                   if not (name == ".gitignore" and line in GENERATED_PUBLICATION_RULES)
                                   and (name, line) not in GENERATED_PUBLICATION_LOCAL_RULES) + b"\n")
                  for name, content in policy.rules)
    return Snapshot(policy.entries, rules)


def snapshot(root: Path, revision: str | None = None, *,
             rule_cache: dict[str, bytes] | None = None) -> Snapshot:
    if revision is None:
        records = git(root, "ls-files", "--stage", "-z")
    else:
        if revision != "HEAD" and OBJECT_ID.fullmatch(revision) is None:
            raise PrivacyError(PrivacyReason.INVALID_SNAPSHOT)
        records = git(root, "ls-tree", "-rz", revision)
    entries = []
    rules = []
    try:
        for record in records.split(b"\0"):
            if not record:
                continue
            metadata, raw_path = record.split(b"\t", 1)
            path = raw_path.decode("utf-8", errors="strict")
            validate_path(path)
            fields = metadata.decode("ascii").split(" ")
            if len(fields) != 3:
                raise PrivacyError(PrivacyReason.INVALID_SNAPSHOT)
            if revision is None:
                mode, oid, stage = fields
                if stage != "0":
                    raise PrivacyError(PrivacyReason.INVALID_SNAPSHOT)
            else:
                mode, _kind, oid = fields
            if OBJECT_ID.fullmatch(oid) is None:
                raise PrivacyError(PrivacyReason.INVALID_SNAPSHOT)
            if mode == "160000":
                raise PrivacyError(PrivacyReason.UNSUPPORTED_SUBMODULE)
            entries.append(Entry(mode, oid, path))
            if PurePosixPath(path).name == ".gitignore":
                if mode not in ("100644", "100755"):
                    raise PrivacyError(PrivacyReason.INVALID_POLICY)
                content = None if rule_cache is None else rule_cache.get(oid)
                if content is None:
                    size = int(git(root, "cat-file", "-s", oid))
                    if size > MAX_POLICY_BYTES:
                        raise PrivacyError(PrivacyReason.INVALID_POLICY)
                    content = git(root, "cat-file", "blob", oid)
                    if rule_cache is not None:
                        rule_cache[oid] = content
                if b"\0" in content:
                    raise PrivacyError(PrivacyReason.INVALID_POLICY)
                rules.append((path, content))
    except (UnicodeError, ValueError) as error:
        raise PrivacyError(PrivacyReason.INVALID_SNAPSHOT) from error
    return Snapshot(tuple(entries), tuple(rules))


def ignored_paths(paths: list[str], rules: tuple[tuple[str, bytes], ...]) -> list[str]:
    if not paths:
        return []
    for path in paths:
        validate_path(path)
    # A fresh Git directory also excludes info/exclude, templates, attributes,
    # caller-supplied index state and machine-wide ignore files from the result.
    environment = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    environment.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    try:
        with tempfile.TemporaryDirectory(prefix="repository-privacy-") as directory:
            root = Path(directory)
            result = subprocess.run(("git", "init", "--quiet", "--template=", directory),
                                    env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    timeout=30, check=False)
            if result.returncode != 0:
                raise PrivacyError(PrivacyReason.GIT_FAILED)
            for path, content in rules:
                validate_path(path)
                destination = root / path
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(content)
            result = subprocess.run(("git", "-C", directory, "-c", "core.excludesFile=" + os.devnull,
                                     "check-ignore", "--no-index", "--stdin", "-z"),
                                    input=("\0".join(paths) + "\0").encode("utf-8"),
                                    env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    timeout=60, check=False)
            if result.returncode not in (0, 1) or len(result.stdout) > MAX_COMMAND_BYTES:
                raise PrivacyError(PrivacyReason.GIT_FAILED)
            return [path.decode("utf-8") for path in result.stdout.split(b"\0") if path]
    except (OSError, UnicodeError, subprocess.TimeoutExpired) as error:
        raise PrivacyError(PrivacyReason.INVALID_POLICY) from error


def worktree_policy(root: Path) -> Snapshot:
    records = git(root, "ls-files", "--cached", "--others", "--exclude-standard", "-z", "--",
                  ".gitignore", ":(glob)**/.gitignore")
    rules = []
    for raw in sorted(set(records.split(b"\0")) - {b""}):
        try:
            path = raw.decode("utf-8", errors="strict")
            validate_path(path)
            source = root / path
            if source.is_symlink():
                raise PrivacyError(PrivacyReason.INVALID_POLICY)
            if not source.exists():
                continue
            with source.open("rb") as stream:
                content = stream.read(MAX_POLICY_BYTES + 1)
            if len(content) > MAX_POLICY_BYTES or b"\0" in content:
                raise PrivacyError(PrivacyReason.INVALID_POLICY)
            rules.append((path, content))
        except (OSError, UnicodeError) as error:
            raise PrivacyError(PrivacyReason.INVALID_POLICY) from error
    return Snapshot((), tuple(rules))


def violations(candidate: Snapshot, policy: Snapshot | None = None) -> list[str]:
    paths = [entry.path for entry in candidate.entries]
    excluded = set(ignored_paths(paths, candidate.rules))
    if policy is not None and policy.rules != candidate.rules:
        excluded.update(ignored_paths(paths, policy.rules))
    excluded.update(path for path in paths if private_path(path))
    return sorted(excluded)


def require_clean(candidate: Snapshot, policy: Snapshot | None = None) -> None:
    if violations(candidate, policy):
        raise PrivacyError(PrivacyReason.EXCLUDED_PATH)


def require_mandatory_rules(candidate: Snapshot) -> None:
    probes = [prefix + path for prefix in ("", "nested/project/") for path in MANDATORY_RULE_PROBES]
    if set(ignored_paths(probes, candidate.rules)) != set(probes):
        raise PrivacyError(PrivacyReason.MISSING_POLICY)


def inspect_history(root: Path, revisions: list[str], policy: Snapshot) -> int:
    if not revisions or any(OBJECT_ID.fullmatch(rev) is None for rev in revisions):
        raise PrivacyError(PrivacyReason.INVALID_SNAPSHOT)
    if git(root, "rev-parse", "--is-shallow-repository").strip() != b"false":
        raise PrivacyError(PrivacyReason.INCOMPLETE_HISTORY)
    grafts = Path(git(root, "rev-parse", "--git-path", "info/grafts").decode().strip())
    if not grafts.is_absolute():
        grafts = root / grafts
    if grafts.exists():
        raise PrivacyError(PrivacyReason.INCOMPLETE_HISTORY)
    # Inspect every ancestor, including files added and removed before the tip.
    # A clean final diff does not make the history safe to upload.
    resolved = []
    rule_cache: dict[str, bytes] = {}
    completed_checks = set()

    def verify(candidate: Snapshot) -> None:
        paths = tuple(entry.path for entry in candidate.entries)
        # Most commits change contents without changing paths or ignore rules.
        # Reuse only complete policy evaluations; every tree is still enumerated.
        for rules in (candidate.rules, policy.rules):
            key = (paths, rules)
            if key in completed_checks:
                continue
            if any(private_path(path) for path in paths) or ignored_paths(list(paths), rules):
                raise PrivacyError(PrivacyReason.EXCLUDED_PATH)
            completed_checks.add(key)

    for revision in revisions:
        target = git(root, "rev-parse", "--verify", "--end-of-options", revision + "^{}")
        oid = target.decode("ascii").strip()
        kind = git(root, "cat-file", "-t", oid).decode("ascii").strip()
        if kind == "tree":
            verify(snapshot(root, oid, rule_cache=rule_cache))
        elif kind == "commit":
            resolved.append(oid)
        else:
            # A bare blob has no path against which to apply the policy.
            raise PrivacyError(PrivacyReason.INVALID_SNAPSHOT)
    if not resolved:
        return 0
    commits = git(root, "rev-list", "--format=%H %T", "--no-commit-header", *resolved).decode("ascii").splitlines()
    seen = set()
    for commit in commits:
        _oid, tree = commit.split(" ")
        if tree not in seen:
            verify(snapshot(root, tree, rule_cache=rule_cache))
            seen.add(tree)
    return len(commits)


def inspect_push(root: Path, lines: str) -> int:
    revisions = []
    for line in lines.splitlines():
        fields = line.split()
        if (len(fields) != 4 or OBJECT_ID.fullmatch(fields[1]) is None
                or OBJECT_ID.fullmatch(fields[3]) is None):
            raise PrivacyError(PrivacyReason.INVALID_PUSH)
        if set(fields[1]) != {"0"}:
            revisions.append(fields[1])
    if not revisions:
        return 0
    # Do not trust remote-tracking refs as a clean boundary. New tags, branches,
    # forced updates and stale tracking refs all require the complete ancestry.
    policy = snapshot(root, "HEAD")
    require_mandatory_rules(policy)
    count = inspect_history(root, revisions, policy)
    working = worktree_policy(root)
    if working.rules != policy.rules:
        inspect_history(root, revisions, working)
    return count


def archive_kind(name: str) -> str | None:
    value = name.casefold()
    if value.endswith((".zip", ".jar", ".aar")):
        return "zip"
    if value.endswith((".tar", ".tar.gz", ".tgz", ".crate", ".tar.xz", ".tar.bz2")):
        return "tar"
    return None


@dataclass
class ArchiveBudget:
    entries: int = 0
    bytes: int = 0

    def consume(self, size: int) -> None:
        self.entries += 1
        self.bytes += size
        if (size < 0 or self.entries > MAX_ARCHIVE_ENTRIES or self.bytes > MAX_ARCHIVE_BYTES):
            raise PrivacyError(PrivacyReason.ARCHIVE_LIMIT)


def inspect_archive(stream: BinaryIO, kind: str, policy: Snapshot, *, depth: int = 0,
                    budget: ArchiveBudget | None = None) -> None:
    if depth > MAX_ARCHIVE_DEPTH:
        raise PrivacyError(PrivacyReason.ARCHIVE_LIMIT)
    if budget is None:
        budget = ArchiveBudget()
    names = []
    seen = set()

    def member(name: str, size: int, is_directory: bool, reader) -> None:
        while name.startswith("./"):
            name = name[2:]
        if is_directory and name in ("", "."):
            budget.consume(size)
            return
        path = name.rstrip("/")
        validate_path(path)
        budget.consume(size)
        if private_publication_path(path):
            raise PrivacyError(PrivacyReason.EXCLUDED_PATH)
        if not is_directory and path in seen:
            raise PrivacyError(PrivacyReason.INVALID_ARCHIVE)
        seen.add(path)
        names.append(path)
        nested_kind = None if is_directory else archive_kind(path)
        if nested_kind is not None:
            if size > MAX_NESTED_ARCHIVE_BYTES:
                raise PrivacyError(PrivacyReason.ARCHIVE_LIMIT)
            with reader() as source:
                data = source.read(MAX_NESTED_ARCHIVE_BYTES + 1)
            if len(data) > MAX_NESTED_ARCHIVE_BYTES:
                raise PrivacyError(PrivacyReason.ARCHIVE_LIMIT)
            inspect_archive(io.BytesIO(data), nested_kind, policy, depth=depth + 1, budget=budget)

    try:
        if kind == "zip":
            with zipfile.ZipFile(stream) as archive:
                for entry in archive.infolist():
                    # Links can otherwise point at ignored local content during
                    # later extraction or repackaging by downstream tooling.
                    if ((entry.external_attr >> 16) & 0o170000) == 0o120000:
                        raise PrivacyError(PrivacyReason.INVALID_ARCHIVE)
                    member(entry.filename, entry.file_size, entry.is_dir(),
                           lambda entry=entry: archive.open(entry))
        elif kind == "tar":
            with tarfile.open(fileobj=stream, mode="r:*") as archive:
                for entry in archive:
                    if not (entry.isfile() or entry.isdir()):
                        raise PrivacyError(PrivacyReason.INVALID_ARCHIVE)
                    member(entry.name, entry.size, entry.isdir(),
                           lambda entry=entry: archive.extractfile(entry))
        else:
            raise PrivacyError(PrivacyReason.INVALID_ARCHIVE)
    except (OSError, ValueError, EOFError, RuntimeError, NotImplementedError,
            zipfile.BadZipFile, tarfile.TarError) as error:
        raise PrivacyError(PrivacyReason.INVALID_ARCHIVE) from error
    if ignored_paths(names, policy.rules):
        raise PrivacyError(PrivacyReason.EXCLUDED_PATH)


def publication_relative_path(root: Path, path: Path) -> str:
    try:
        lexical = Path(os.path.abspath(path))
        relative = lexical.relative_to(root).as_posix()
        lexical.resolve(strict=True).relative_to(root)
        cursor = root
        for component in PurePosixPath(relative).parts:
            cursor /= component
            if cursor.is_symlink():
                raise PrivacyError(PrivacyReason.INVALID_PUBLICATION)
    except (ValueError, OSError) as error:
        raise PrivacyError(PrivacyReason.INVALID_PUBLICATION) from error
    if private_path(relative):
        raise PrivacyError(PrivacyReason.EXCLUDED_PATH)
    return relative


def generated_publication_path(root: Path, path: Path) -> str:
    lexical = Path(os.path.abspath(path))
    # Check lexical owners before resolving or traversing any input directory.
    if private_publication_path(lexical.as_posix().lstrip("/")):
        raise PrivacyError(PrivacyReason.EXCLUDED_PATH)
    try:
        resolved = lexical.resolve(strict=True)
        if private_publication_path(resolved.as_posix().lstrip("/")):
            raise PrivacyError(PrivacyReason.EXCLUDED_PATH)
        if lexical.is_symlink():
            raise PrivacyError(PrivacyReason.INVALID_PUBLICATION)
        if resolved.is_relative_to(root):
            return publication_relative_path(root, lexical)
        staging_roots = [Path(tempfile.gettempdir())]
        runner_temp = os.environ.get("RUNNER_TEMP")
        if runner_temp:
            staging_roots.append(Path(runner_temp))
        for staging_root in staging_roots:
            staging = staging_root.resolve(strict=True)
            if resolved != staging and resolved.is_relative_to(staging):
                # A staging directory may itself have a system alias (for
                # example /tmp on macOS). Below that resolved root, every
                # selected component must remain a regular path.
                staging_lexical = Path(os.path.abspath(staging_root))
                try:
                    components = lexical.relative_to(staging_lexical).parts
                except ValueError:
                    components = resolved.relative_to(staging).parts
                    if lexical != resolved:
                        raise PrivacyError(PrivacyReason.INVALID_PUBLICATION)
                cursor = staging
                for component in components:
                    cursor /= component
                    if cursor.is_symlink():
                        raise PrivacyError(PrivacyReason.INVALID_PUBLICATION)
                relative = resolved.relative_to(staging).as_posix()
                validate_path(relative)
                return relative
    except (ValueError, OSError) as error:
        raise PrivacyError(PrivacyReason.INVALID_PUBLICATION) from error
    raise PrivacyError(PrivacyReason.INVALID_PUBLICATION)


def reject_publication_walk_error(_error: OSError) -> None:
    raise PrivacyError(PrivacyReason.INVALID_PUBLICATION)


def inspect_publication(root: Path, specs: list[str], *, cwd: Path | None = None,
                        generated: bool = False) -> int:
    root = root.resolve()
    policy = snapshot(root)
    working = worktree_policy(root)
    require_mandatory_rules(policy)
    require_clean(policy, working)
    # The source snapshot always uses the complete ignore policy above. Only
    # inspected publication inputs get the narrow generated-artifact exception.
    relative_path = generated_publication_path if generated else publication_relative_path
    if generated:
        policy = generated_publication_policy(policy)
        working = generated_publication_policy(working)
    base = root if cwd is None else cwd.resolve()
    if not specs or any(not spec or spec.startswith("!") for spec in specs):
        raise PrivacyError(PrivacyReason.INVALID_PUBLICATION)
    if generated and any(re.search(r"[*?\[\]{}]", spec) for spec in specs):
        raise PrivacyError(PrivacyReason.INVALID_PUBLICATION)
    files = set()
    for spec in specs:
        found = False
        for raw in glob.iglob(str(base / spec), recursive=True, include_hidden=True):
            found = True
            path = Path(raw)
            # Reject paths outside the repository before walking directories.
            relative_path(root, path)
            if path.is_dir():
                for parent, directories, names in os.walk(path, followlinks=False,
                                                         onerror=reject_publication_walk_error):
                    for name in directories + names:
                        child = Path(parent) / name
                        if child.is_symlink():
                            raise PrivacyError(PrivacyReason.INVALID_PUBLICATION)
                        relative = relative_path(root, child)
                        if private_publication_path(relative):
                            raise PrivacyError(PrivacyReason.EXCLUDED_PATH)
                    files.update(Path(parent) / name for name in names)
                    if len(files) > MAX_PUBLICATION_FILES:
                        raise PrivacyError(PrivacyReason.PUBLICATION_LIMIT)
            else:
                files.add(path)
            if len(files) > MAX_PUBLICATION_FILES:
                raise PrivacyError(PrivacyReason.PUBLICATION_LIMIT)
        if not found:
            raise PrivacyError(PrivacyReason.INVALID_PUBLICATION)
    if not files:
        raise PrivacyError(PrivacyReason.INVALID_PUBLICATION)
    names = []
    for path in sorted(files):
        relative = relative_path(root, path)
        # Check both the original repository location and the public filename.
        # Moving an ignored archive out of target/ must not admit publication.
        names.extend((relative, path.name))
        if private_publication_path(relative) or not path.is_file():
            raise PrivacyError(PrivacyReason.EXCLUDED_PATH)
    if ignored_paths(names, policy.rules) or ignored_paths(names, working.rules):
        raise PrivacyError(PrivacyReason.EXCLUDED_PATH)
    for path in sorted(files):
        kind = archive_kind(path.name)
        if kind is not None:
            with path.open("rb") as stream:
                inspect_archive(stream, kind, policy)
                if working.rules != policy.rules:
                    stream.seek(0)
                    inspect_archive(stream, kind, working)
    return len(files)


def npm_inventory_paths(root: Path, package: Path, inventory: object) -> list[str]:
    if (not isinstance(inventory, list) or len(inventory) != 1
            or not isinstance(inventory[0], dict)):
        raise PrivacyError(PrivacyReason.INVALID_PUBLICATION)
    files = inventory[0].get("files")
    if not isinstance(files, list) or not files or len(files) > MAX_ARCHIVE_ENTRIES:
        raise PrivacyError(PrivacyReason.INVALID_PUBLICATION)
    try:
        package.resolve().relative_to(root.resolve())
    except (OSError, ValueError) as error:
        raise PrivacyError(PrivacyReason.INVALID_PUBLICATION) from error
    paths = []
    seen = set()
    for entry in files:
        if (not isinstance(entry, dict) or not isinstance(entry.get("path"), str)
                or type(entry.get("size")) is not int
                or not 0 <= entry["size"] <= MAX_ARCHIVE_BYTES):
            raise PrivacyError(PrivacyReason.INVALID_PUBLICATION)
        validate_path(entry["path"])
        if entry["path"] in seen:
            raise PrivacyError(PrivacyReason.INVALID_PUBLICATION)
        seen.add(entry["path"])
        paths.append(str(package.resolve() / entry["path"]))
    return paths


def inspect_npm_package(root: Path, package: Path) -> int:
    try:
        # Suppress lifecycle scripts to avoid invoking this prepack hook again.
        # The dry run lists npm's real package members and creates no tarball.
        result = subprocess.run(("npm", "pack", "--dry-run", "--ignore-scripts", "--offline", "--json"),
                                cwd=package, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=60, check=False)
        if result.returncode != 0 or len(result.stdout) > MAX_POLICY_BYTES:
            raise PrivacyError(PrivacyReason.INVALID_PUBLICATION)
        inventory = json.loads(result.stdout)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        raise PrivacyError(PrivacyReason.INVALID_PUBLICATION) from error
    return inspect_publication(root, npm_inventory_paths(root, package, inventory))
