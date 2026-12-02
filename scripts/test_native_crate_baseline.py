# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise baseline admission without contacting registries or running builds."""

import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("native_baseline", Path(__file__).with_name("check-native-crate-baseline.py"))
BASELINE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = BASELINE
SPEC.loader.exec_module(BASELINE)


def identity(content):
    return BASELINE.Identity(len(content), hashlib.sha256(content).hexdigest())


class NativeBaselineTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="native-baseline-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.content = b"synthetic published native library"
        self.expected = identity(self.content)

    def archive(self, entries):
        path = self.root / "archive.tar.gz"
        with tarfile.open(path, "w:gz") as stream:
            for name, content, kind in entries:
                member = tarfile.TarInfo(name)
                member.size = len(content)
                member.type = kind
                member.linkname = "outside"
                stream.addfile(member, io.BytesIO(content) if kind == tarfile.REGTYPE else None)
        return path

    def test_archive_admits_exact_regular_library_in_upstream_subdirectory(self):
        archive = self.archive([("lib/libbb-external.a", self.content, tarfile.REGTYPE)])
        destination = self.root / "library.a"
        BASELINE.legacy_library(archive, destination, self.expected)
        self.assertEqual(destination.read_bytes(), self.content)
        destination.write_bytes(b"x" * len(self.content))
        with self.assertRaises(BASELINE.BaselineFailure):
            BASELINE.verify(destination, self.expected)

    def test_missing_duplicate_traversal_absolute_link_oversize_and_wrong_digest_fail(self):
        regular = ("libbb-external.a", self.content, tarfile.REGTYPE)
        variants = [[], [regular, regular], [("../libbb-external.a", self.content, tarfile.REGTYPE)],
                    [("/libbb-external.a", self.content, tarfile.REGTYPE)],
                    [("libbb-external.a", self.content, tarfile.SYMTYPE)],
                    [("libbb-external.a", self.content, tarfile.LNKTYPE)],
                    [("libbb-external.a", self.content + b"x", tarfile.REGTYPE)],
                    [("libbb-external.a", b"x" * len(self.content), tarfile.REGTYPE)]]
        for index, entries in enumerate(variants):
            with self.subTest(index=index), self.assertRaises(BASELINE.BaselineFailure):
                BASELINE.legacy_library(self.archive(entries), self.root / str(index), self.expected)

    def test_identity_and_host_validation_fail_closed(self):
        for size, digest in [(True, "a" * 64), (0, "a" * 64), (BASELINE.MAX_BYTES + 1, "a" * 64),
                             (1, "A" * 64), (1, "a" * 63), (1, 0)]:
            with self.assertRaises(BASELINE.BaselineFailure):
                BASELINE.Identity.read({"size": size, "sha256": digest})
        self.assertEqual(BASELINE.host_target("Linux", "x86_64")[0], "linuxAmd64")
        self.assertEqual(BASELINE.host_target("Darwin", "arm64")[0], "darwinArm64")
        with self.assertRaises(BASELINE.BaselineFailure):
            BASELINE.host_target("Linux", "unsupported")

    def test_cached_symlink_library_is_rejected(self):
        original = self.root / "original.a"
        original.write_bytes(self.content)
        link = self.root / "linked.a"
        link.symlink_to(original)
        with self.assertRaises(BASELINE.BaselineFailure):
            BASELINE.verify(link, self.expected)

    def test_current_catalog_baseline_reuses_only_identical_verified_library(self):
        current = self.root / "current.a"
        current.write_bytes(self.content)
        (self.root / "toolchain-lock.json").write_text(json.dumps({"candidateMatchedPair": {
            "barretenberg": {"aztecPackagesVersion": "6.1.0"}}}))
        record = {"candidateMatchedPair": {"barretenberg": {"linkableStaticLibraries": {
            "darwinArm64": {"fileName": BASELINE.LIBRARY, "size": self.expected.size, "sha256": self.expected.sha256}}}}}
        with patch.object(BASELINE, "read_toolchain_catalog", return_value=record):
            output = self.root / "output.a"
            BASELINE.prepare_baseline(self.root, output, current, self.expected, "darwinArm64", "unused", self.root, "0.4.0")
            BASELINE.verify(output, self.expected)
            with self.assertRaises(BASELINE.BaselineFailure):
                BASELINE.prepare_baseline(self.root, self.root / "other.a", current,
                                          identity(b"different"), "darwinArm64", "unused", self.root, "0.4.0")

    def test_invalid_versions_never_reach_cargo(self):
        for version in ["latest", "0.3.2\n", "0.3.2;command", "../0.3.2"]:
            with patch.object(BASELINE, "run") as run, self.assertRaises(BASELINE.BaselineFailure):
                BASELINE.published_root(version, self.root)
            run.assert_not_called()

    def test_legacy_download_origin_and_archive_digest_are_enforced(self):
        current = self.root / "current.a"
        current.write_bytes(self.content)
        archive = self.archive([("libbb-external.a", self.content, tarfile.REGTYPE)])
        archive_identity = identity(archive.read_bytes())
        backend = {
            "aztecPackagesVersion": "6.0.0",
            "downloadBaseUrl": "https://untrusted.invalid/",
            "extractedStaticLibraries": {"darwinArm64": {"fileName": BASELINE.LIBRARY,
                "size": self.expected.size, "sha256": self.expected.sha256}},
            "archives": {"archive.tar.gz": {"size": archive_identity.size, "sha256": archive_identity.sha256}},
        }

        def record():
            (self.root / "toolchain-lock.json").write_text(json.dumps({"candidateMatchedPair": {"barretenberg": backend}}))

        record()
        arguments = (self.root, self.root / "output.a", current, self.expected,
                     "darwinArm64", "archive.tar.gz", self.root, "0.3.2")
        with patch.object(BASELINE, "run") as run, self.assertRaises(BASELINE.BaselineFailure):
            BASELINE.prepare_baseline(*arguments)
        run.assert_not_called()
        backend["downloadBaseUrl"] = "https://github.com/AztecProtocol/aztec-packages/releases/download/v6.0.0/"
        record()

        def download(command):
            output = Path(command[command.index("--output") + 1])
            output.write_bytes(b"x" * archive_identity.size)

        with patch.object(BASELINE, "run", side_effect=download), self.assertRaises(BASELINE.BaselineFailure):
            BASELINE.prepare_baseline(*arguments)
        self.assertFalse((self.root / "output.a").exists())

    def test_registry_resolution_requires_the_exact_crates_io_package(self):
        for index, packages in enumerate([[], [{"name": BASELINE.PACKAGE, "version": "0.3.2",
                "source": "git+https://untrusted.invalid", "manifest_path": "/unused/Cargo.toml"}]]):
            temporary = self.root / str(index)
            temporary.mkdir()
            result = type("Result", (), {"stdout": json.dumps({"packages": packages}).encode()})()
            with patch.object(BASELINE, "run", return_value=result), self.assertRaises(BASELINE.BaselineFailure):
                BASELINE.published_root("0.3.2", temporary)

    def test_versions_receive_separate_libraries_without_changing_sources(self):
        current = self.root / "current"
        current.mkdir()
        manifest = current / "Cargo.toml"
        manifest.write_text("synthetic manifest")
        library = self.root / "libbb-external.a"
        library.write_bytes(self.content)
        source = self.root / "published"
        source.mkdir()
        (source / "Cargo.toml").write_text("synthetic published manifest")
        record = {"candidateMatchedPair": {"barretenberg": {"linkableStaticLibraries": {
            "darwinArm64": {"fileName": BASELINE.LIBRARY, "size": self.expected.size, "sha256": self.expected.sha256}}}}}
        calls = []

        def prepare(_root, destination, *_args):
            destination.write_bytes(b"different historical version")

        def run(command, *, env):
            relative = Path(env[BASELINE.NATIVE_ENV])
            self.assertFalse(relative.is_absolute())
            baseline = Path(command[command.index("--baseline-root") + 1])
            self.assertEqual((current / relative / BASELINE.LIBRARY).read_bytes(), self.content)
            self.assertEqual((baseline / relative / BASELINE.LIBRARY).read_bytes(), b"different historical version")
            self.assertEqual((baseline / "Cargo.toml").read_text(), "synthetic published manifest")
            self.assertIn("--all-features", command)
            calls.append(command)

        with patch.dict(os.environ, {BASELINE.NATIVE_ENV: str(self.root)}), \
                patch.object(BASELINE, "read_toolchain_catalog", return_value=record), \
                patch.object(BASELINE, "host_target", return_value=("darwinArm64", "unused")), \
                patch.object(BASELINE, "published_root", return_value=source), \
                patch.object(BASELINE, "prepare_baseline", side_effect=prepare), \
                patch.object(BASELINE, "run", side_effect=run):
            BASELINE.check(manifest, "0.3.2")
        self.assertEqual(len(calls), 1)
        self.assertEqual(list((current / ".local").iterdir()), [])
        self.assertEqual(list(source.iterdir()), [source / "Cargo.toml"])


if __name__ == "__main__":
    unittest.main()
