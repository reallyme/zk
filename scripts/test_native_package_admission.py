# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Native artifact admission tests use synthetic public data only."""

import hashlib
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest


SPEC = importlib.util.spec_from_file_location("native_install", Path(__file__).with_name("install_barretenberg_native.py"))
INSTALL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(INSTALL)


def identity(name, content):
    return {"fileName": name, "size": len(content), "sha256": hashlib.sha256(content).hexdigest()}


class NativePackageAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="native-admission-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.contents = {"libbb-external.a": b"public native library", "build.binpb": b"public build receipt"}
        self.package = {"files": [identity(name, content) for name, content in self.contents.items()]}

    def archive(self, entries=None, *, link=False):
        path = self.root / "package.tar.gz"
        with tarfile.open(path, "w:gz") as archive:
            for name, content in self.contents.items() if entries is None else entries:
                item = tarfile.TarInfo(name)
                item.size = len(content)
                if link:
                    item.type = tarfile.SYMTYPE
                    item.linkname = "outside"
                archive.addfile(item, None if link else io.BytesIO(content))
        return path

    def test_exact_archive_is_admitted_and_cached_files_are_rechecked(self):
        destination = self.root / "installed"
        destination.mkdir()
        INSTALL.extract(self.archive(), destination, self.package)
        INSTALL.verify_directory(destination, self.package)
        (destination / "libbb-external.a").write_bytes(b"changed public bytes")
        with self.assertRaises(INSTALL.AdmissionFailure):
            INSTALL.verify_directory(destination, self.package)

    def test_private_extra_duplicate_traversal_and_link_members_are_rejected(self):
        variants = [list(self.contents.items()) + [("AGENTS.md", b"synthetic private name")],
                    list(self.contents.items()) * 2, [("../libbb-external.a", b"invalid")],
                    [("libbb-external.a", b"incomplete")]]
        for index, entries in enumerate(variants):
            destination = self.root / str(index)
            destination.mkdir()
            with self.assertRaises(INSTALL.AdmissionFailure):
                INSTALL.extract(self.archive(entries), destination, self.package)
        with self.assertRaises(INSTALL.AdmissionFailure):
            INSTALL.extract(self.archive(link=True), self.root, self.package)
        self.assertFalse((self.root / "AGENTS.md").exists())

    def test_cache_links_and_unlisted_local_files_fail_admission(self):
        for name, content in self.contents.items():
            (self.root / name).write_bytes(content)
        private = self.root / "AGENTS.md"
        private.write_bytes(b"synthetic local fixture")
        with self.assertRaises(INSTALL.AdmissionFailure):
            INSTALL.verify_directory(self.root, self.package)
        private.unlink()
        library = self.root / "libbb-external.a"
        library.rename(self.root / "elsewhere")
        library.symlink_to("elsewhere")
        with self.assertRaises(INSTALL.AdmissionFailure):
            INSTALL.verify(library, self.package["files"][0])


if __name__ == "__main__":
    unittest.main()
