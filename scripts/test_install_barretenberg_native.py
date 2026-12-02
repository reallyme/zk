# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise native cache admission without a network or Rust toolchain."""

import argparse
import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import install_barretenberg_native as native


class NativeCacheAdmissionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="zk-native-cache-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        archive = self.root / "package.tar.gz"
        files = {"libbb-external.a": b"public-library-fixture", "build.binpb": b"public-receipt-fixture"}
        with tarfile.open(archive, "w:gz") as stream:
            for name, data in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                stream.addfile(info, io.BytesIO(data))
        package = {
            "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
            "size": archive.stat().st_size,
            "files": [{"fileName": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                      for name, data in files.items()],
        }
        key = f"zk/native/linuxAmd64/{package['sha256']}/barretenberg-native.tar.gz"
        package["url"] = "https://static.reallyme.net/" + key
        self.mirrored = self.root / "build/r2" / key
        self.mirrored.parent.mkdir(parents=True)
        archive.rename(self.mirrored)
        library = next(row for row in package["files"] if row["fileName"] == "libbb-external.a")
        backend = {
            "linkableStaticLibraries": {"linuxAmd64": {
                "sha256": library["sha256"], "size": library["size"], "package": package,
                "httplibVersion": "0.67.0", "httplibCommit": "reviewed-http-commit",
            }},
            "sourceBuild": {"httplib": {"commit": "reviewed-http-commit"}},
        }
        self.catalog = {"candidateMatchedPair": {"barretenberg": backend}}
        self.arguments = argparse.Namespace(target="linuxAmd64", destination=self.root / "installed",
                                            archive=None, verify_only=False)

    def install(self) -> None:
        with patch.object(native, "ROOT", self.root), \
                patch.object(native, "read_toolchain_catalog", return_value=self.catalog), \
                patch.object(native.subprocess, "run") as download:
            native.install(self.arguments)
            download.assert_not_called()

    def test_verified_cache_installs_without_network(self) -> None:
        self.install()
        self.assertEqual((self.arguments.destination / "libbb-external.a").read_bytes(), b"public-library-fixture")
        self.install()

    def test_changed_cache_fails_without_fallback(self) -> None:
        self.mirrored.write_bytes(b"tampered-public-package")
        with self.assertRaisesRegex(native.AdmissionFailure, "size_mismatch"):
            self.install()
        self.assertFalse(self.arguments.destination.exists())

    def test_same_size_cache_tampering_fails_digest_admission(self) -> None:
        payload = bytearray(self.mirrored.read_bytes())
        payload[0] ^= 1
        self.mirrored.write_bytes(payload)
        with self.assertRaisesRegex(native.AdmissionFailure, "digest_mismatch"):
            self.install()
        self.assertFalse(self.arguments.destination.exists())

    def test_cache_link_is_rejected_without_following_it(self) -> None:
        target = self.root / "unrelated"
        self.mirrored.rename(target)
        self.mirrored.symlink_to(target)
        with self.assertRaisesRegex(native.AdmissionFailure, "missing_regular_file"):
            self.install()
        self.assertTrue(target.is_file())

    def test_invalid_origin_is_rejected_before_cache_access(self) -> None:
        package = self.catalog["candidateMatchedPair"]["barretenberg"]["linkableStaticLibraries"]["linuxAmd64"]["package"]
        package["url"] = "https://invalid.example/package.tar.gz"
        with self.assertRaisesRegex(native.AdmissionFailure, "invalid_download_origin"):
            self.install()


if __name__ == "__main__":
    unittest.main()
