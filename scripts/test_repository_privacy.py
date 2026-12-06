# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise actual Git ignore, index, hook and archive boundaries."""

import io
import os
import re
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest
import zipfile
from unittest.mock import patch

from repository_privacy import (ArchiveBudget, Entry, MAX_ARCHIVE_DEPTH, PrivacyError,
                                PrivacyReason, Snapshot, git, ignored_paths, inspect_archive,
                                inspect_history, inspect_publication, inspect_push,
                                require_clean, require_mandatory_rules, snapshot, violations,
                                worktree_policy, npm_inventory_paths)


ROOT = Path(__file__).resolve().parents[1]
POLICY = b"AGENTS.md\n.agents/\n.claude/\n.codex/\n.local/\n.build/\nbuild/\n*.crate\n*.log\n"


class PrivacyTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="repository-privacy-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        git(self.root, "init", "--quiet", "--template=", "--initial-branch=main")
        self.write(".gitignore", POLICY)
        self.stage(".gitignore")

    def write(self, path, data=b"local fixture"):
        destination = self.root / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)
        return destination

    def stage(self, path, force=False):
        git(self.root, "add", *("-f",) if force else (), "--", path)

    def commit(self):
        # Test repositories contain only synthetic data. Use the repository's
        # configured identity when available; CI supplies an organization fixture.
        name = git(ROOT, "config", "user.name", allowed_statuses=(0, 1)).decode().strip()
        email = git(ROOT, "config", "user.email", allowed_statuses=(0, 1)).decode().strip()
        git(self.root, "-c", "core.hooksPath=" + os.devnull, "-c", "commit.gpgsign=false",
            "-c", "user.name=" + (name or "ReallyMe Technologies Limited"),
            "-c", "user.email=" + (email or "security@example.invalid"),
            "commit", "--quiet", "-m", "Privacy test fixture")
        return git(self.root, "rev-parse", "HEAD").decode().strip()

    def assertReason(self, reason, fn, *args, **kwargs):
        with self.assertRaises(PrivacyError) as result:
            fn(*args, **kwargs)
        self.assertEqual(result.exception.reason, reason)

    def test_clean_source_and_mandatory_exclusions(self):
        self.write("src/main.rs")
        self.stage("src/main.rs")
        require_mandatory_rules(snapshot(self.root))
        require_clean(snapshot(self.root))

    def test_force_added_private_and_ignored_files_are_rejected_without_deleting(self):
        names = ["AGENTS.md", "nested/AGENTS.md", ".claude/settings.json", ".codex/state",
                 "nested/.local/input", "nested/.build/output", "nested/.agents/policy",
                 "build/output.bin", "nested/debug.log"]
        for name in names:
            self.write(name)
            self.stage(name, force=True)
        self.assertEqual(violations(snapshot(self.root)), sorted(names))
        self.assertTrue(all((self.root / name).read_bytes() == b"local fixture" for name in names))

    def test_case_variants_cannot_bypass_private_owners(self):
        for name in ["Agents.MD", ".CODEX/state", "nested/.Claude/settings", ".LOCAL/input"]:
            self.write(name)
            self.stage(name, force=True)
        self.assertEqual(len(violations(snapshot(self.root))), 4)

    def test_staged_ignore_rules_are_not_replaced_by_unstaged_edits(self):
        self.write("private.log")
        self.stage("private.log", force=True)
        self.write(".gitignore", b"!private.log\n")
        self.assertEqual(violations(snapshot(self.root)), ["private.log"])

    def test_new_working_ignore_rules_also_protect_previously_staged_files(self):
        self.write("new.bin")
        self.stage("new.bin")
        self.write(".gitignore", POLICY + b"*.bin\n")
        self.assertEqual(violations(snapshot(self.root), worktree_policy(self.root)), ["new.bin"])

    def test_nested_ignore_negation_and_anchored_rules_use_git_semantics(self):
        self.write(".gitignore", POLICY + b"/root-only\ncache/*\n!cache/public\n")
        self.write("nested/.gitignore", b"private.txt\n")
        self.stage(".gitignore")
        self.stage("nested/.gitignore")
        rules = snapshot(self.root).rules
        names = ["root-only", "nested/root-only", "cache/private", "cache/public", "nested/private.txt"]
        self.assertEqual(ignored_paths(names, rules), ["root-only", "cache/private", "nested/private.txt"])

    def test_private_owner_cannot_be_unignored(self):
        self.write("nested/.gitignore", b"!AGENTS.md\n")
        self.stage("nested/.gitignore")
        self.write("nested/AGENTS.md")
        self.stage("nested/AGENTS.md", force=True)
        self.assertEqual(violations(snapshot(self.root)), ["nested/AGENTS.md"])

    def test_global_and_info_excludes_do_not_change_repository_policy(self):
        self.write(".git/info/exclude", b"src/public.rs\n")
        self.write("src/public.rs")
        self.stage("src/public.rs", force=True)
        require_clean(snapshot(self.root))

    def test_missing_mandatory_rules_fail_closed(self):
        self.write(".gitignore", b"/AGENTS.md\n")
        self.stage(".gitignore")
        self.assertReason(PrivacyReason.MISSING_POLICY, require_mandatory_rules, snapshot(self.root))

    def test_symlinked_ignore_policy_is_rejected(self):
        self.write("policy")
        (self.root / ".gitignore").unlink()
        (self.root / ".gitignore").symlink_to("policy")
        self.stage(".gitignore")
        self.assertReason(PrivacyReason.INVALID_POLICY, snapshot, self.root)

    def test_unmerged_index_is_rejected(self):
        oid = git(self.root, "hash-object", "-w", "--stdin", input_bytes=b"fixture").decode().strip()
        git(self.root, "update-index", "--index-info",
            input_bytes=("100644 " + oid + " 1\tunmerged\n").encode())
        self.assertReason(PrivacyReason.INVALID_SNAPSHOT, snapshot, self.root)

    def test_submodule_cannot_hide_an_uninspected_repository(self):
        commit = self.commit()
        git(self.root, "update-index", "--add", "--cacheinfo", "160000," + commit + ",nested")
        self.assertReason(PrivacyReason.UNSUPPORTED_SUBMODULE, snapshot, self.root)

    def test_history_rejects_secret_added_then_deleted_before_tip(self):
        self.commit()
        self.write("AGENTS.md")
        self.stage("AGENTS.md", force=True)
        self.commit()
        git(self.root, "rm", "--cached", "AGENTS.md")
        tip = self.commit()
        require_clean(snapshot(self.root, tip))
        self.assertReason(PrivacyReason.EXCLUDED_PATH, inspect_history, self.root, [tip], snapshot(self.root))
        self.assertTrue((self.root / "AGENTS.md").exists())

    def test_current_policy_also_protects_older_commits(self):
        self.write(".gitignore", b"# earlier policy\n")
        self.stage(".gitignore")
        self.write("private.log")
        self.stage("private.log")
        old = self.commit()
        self.write(".gitignore", POLICY)
        self.stage(".gitignore")
        self.assertReason(PrivacyReason.EXCLUDED_PATH, inspect_history, self.root, [old], snapshot(self.root))

    def test_history_cache_does_not_reuse_a_different_ignore_policy(self):
        self.write("new.bin")
        self.stage("new.bin")
        self.commit()
        self.write(".gitignore", POLICY + b"*.bin\n")
        self.stage(".gitignore")
        tip = self.commit()
        self.assertReason(PrivacyReason.EXCLUDED_PATH, inspect_history,
                          self.root, [tip], snapshot(self.root))

    def test_push_validates_new_branches_tags_and_deletions(self):
        tip = self.commit()
        for ref in ["refs/heads/main", "refs/tags/v1"]:
            self.assertEqual(inspect_push(self.root, ref + " " + tip + " " + ref + " " + "0" * 40), 1)
        self.assertEqual(inspect_push(self.root, "(delete) " + "0" * 40 + " refs/heads/old " + tip), 0)
        self.assertReason(PrivacyReason.INVALID_PUSH, inspect_push, self.root, "truncated")

    def test_push_rejects_non_commit_object_tags(self):
        self.commit()
        oid = git(self.root, "hash-object", "-w", "--stdin", input_bytes=b"private fixture").decode().strip()
        self.assertReason(PrivacyReason.INVALID_SNAPSHOT, inspect_push, self.root,
                          "refs/tags/raw " + oid + " refs/tags/raw " + "0" * 40)

    def test_tree_refs_are_inspected_without_rewriting_them(self):
        clean = git(self.root, "write-tree").decode().strip()
        self.assertEqual(inspect_history(self.root, [clean], snapshot(self.root)), 0)
        self.write("AGENTS.md")
        self.stage("AGENTS.md", force=True)
        private = git(self.root, "write-tree").decode().strip()
        self.assertReason(PrivacyReason.EXCLUDED_PATH, inspect_history,
                          self.root, [private], snapshot(self.root))

    def test_shallow_history_cannot_claim_complete_inspection(self):
        tip = self.commit()
        self.write(".git/shallow", (tip + "\n").encode())
        self.assertReason(PrivacyReason.INCOMPLETE_HISTORY, inspect_history,
                          self.root, [tip], snapshot(self.root))

    def test_replace_refs_cannot_hide_a_private_historical_tree(self):
        clean = self.commit()
        self.write("AGENTS.md")
        self.stage("AGENTS.md", force=True)
        private = self.commit()
        git(self.root, "replace", private, clean)
        self.assertReason(PrivacyReason.EXCLUDED_PATH, inspect_history,
                          self.root, [private], snapshot(self.root))

    def test_publication_rejects_ignored_generated_outputs(self):
        for name in ["build/output.bin", "release.crate", ".local/input"]:
            self.write(name)
            self.assertReason(PrivacyReason.EXCLUDED_PATH, inspect_publication, self.root, [name])

    def test_publication_rejects_external_paths_and_parent_symlinks(self):
        self.assertReason(PrivacyReason.INVALID_PUBLICATION, inspect_publication, self.root, [str(ROOT / "README.md")])
        self.write("source/public.txt")
        (self.root / "alias").symlink_to("source", target_is_directory=True)
        self.assertReason(PrivacyReason.INVALID_PUBLICATION, inspect_publication, self.root, ["alias/public.txt"])

    def test_publication_does_not_walk_external_directories(self):
        with patch("repository_privacy.os.walk") as walk:
            self.assertReason(PrivacyReason.INVALID_PUBLICATION, inspect_publication, self.root, [str(ROOT)])
            walk.assert_not_called()

    def test_publication_inventory_is_bounded(self):
        self.write("public/first.txt")
        self.write("public/second.txt")
        with patch("repository_privacy.MAX_PUBLICATION_FILES", 1):
            self.assertReason(PrivacyReason.PUBLICATION_LIMIT, inspect_publication, self.root, ["public"])

    def test_publication_does_not_silently_accept_empty_or_excluded_globs(self):
        for specs in [[], ["missing*"], ["!source"], ["empty"]]:
            (self.root / "empty").mkdir(exist_ok=True)
            self.assertReason(PrivacyReason.INVALID_PUBLICATION, inspect_publication, self.root, specs)

    def zip(self, name, content=b"fixture"):
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as archive:
            archive.writestr(name, content)
        data.seek(0)
        return data

    def test_archive_private_paths_and_malformed_paths_are_rejected(self):
        for path in ["AGENTS.md", "nested/.claude/config", ".local/claims", "debug.log"]:
            self.assertReason(PrivacyReason.EXCLUDED_PATH, inspect_archive,
                              self.zip(path), "zip", snapshot(self.root))
        for path in ["../escape", "/absolute", "nested/../escape", "C:/drive", "a\\b", ".GIT/config"]:
            self.assertReason(PrivacyReason.INVALID_PATH, inspect_archive,
                              self.zip(path), "zip", snapshot(self.root))

    def test_nested_archives_are_inspected(self):
        inner = self.zip("nested/AGENTS.md").getvalue()
        self.assertReason(PrivacyReason.EXCLUDED_PATH, inspect_archive,
                          self.zip("bundle.zip", inner), "zip", snapshot(self.root))

    def test_tar_links_are_rejected(self):
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode="w") as archive:
            entry = tarfile.TarInfo("public")
            entry.type = tarfile.SYMTYPE
            entry.linkname = ".local/private"
            archive.addfile(entry)
        data.seek(0)
        self.assertReason(PrivacyReason.INVALID_ARCHIVE, inspect_archive, data, "tar", snapshot(self.root))

    def test_malformed_and_oversized_archives_fail_closed(self):
        self.assertReason(PrivacyReason.INVALID_ARCHIVE, inspect_archive, io.BytesIO(b"malformed"), "zip", snapshot(self.root))
        self.assertReason(PrivacyReason.ARCHIVE_LIMIT, inspect_archive,
                          self.zip("public.txt"), "zip", snapshot(self.root), depth=MAX_ARCHIVE_DEPTH + 1)
        budget = ArchiveBudget(entries=100_000)
        self.assertReason(PrivacyReason.ARCHIVE_LIMIT, inspect_archive,
                          self.zip("public.txt"), "zip", snapshot(self.root), budget=budget)

    def test_allowed_publication_archive_is_admitted(self):
        self.write("release.zip", self.zip("src/public.rs").getvalue())
        self.assertEqual(inspect_publication(self.root, ["release.zip"]), 1)

    def test_generated_sdk_outputs_are_inspected_without_changing_git_exclusions(self):
        archive = self.zip("SDK.xcframework/macos-arm64/libprovider.a").getvalue()
        self.write("build/SDK.xcframework.zip", archive)
        self.assertReason(PrivacyReason.EXCLUDED_PATH, inspect_publication,
                          self.root, ["build/SDK.xcframework.zip"])
        self.assertEqual(inspect_publication(self.root, ["build/SDK.xcframework.zip"], generated=True), 1)
        self.stage("build/SDK.xcframework.zip", force=True)
        self.assertReason(PrivacyReason.EXCLUDED_PATH, inspect_publication,
                          self.root, ["build/SDK.xcframework.zip"], generated=True)
        self.assertTrue((self.root / "build/SDK.xcframework.zip").is_file())

    def test_generated_outputs_admit_runner_temporary_files(self):
        with tempfile.TemporaryDirectory(prefix="publication-staging-") as directory:
            path = Path(directory) / "formal.log"
            path.write_bytes(b"verification passed")
            self.assertEqual(inspect_publication(self.root, [str(path)], generated=True), 1)
            self.assertReason(PrivacyReason.INVALID_PUBLICATION, inspect_publication,
                              self.root, [str(path)])
            with patch("repository_privacy.tempfile.gettempdir", return_value=str(self.root)):
                with patch.dict(os.environ, {"RUNNER_TEMP": str(self.root)}):
                    self.assertReason(PrivacyReason.INVALID_PUBLICATION, inspect_publication,
                                      self.root, [str(path)], generated=True)

    def test_generated_outputs_never_admit_local_owners_or_credentials(self):
        names = ["AGENTS.md", "nested/Agents.MD", ".local/output.a", ".build/SDK.zip",
                 ".claude/state", ".codex/state", ".agents/policy", ".env", ".ENV.production",
                 "private.P12", "nested/signing.properties", "local.properties", "LLMS.txt"]
        for name in names:
            self.write(name)
            with patch("repository_privacy.os.walk") as walk:
                self.assertReason(PrivacyReason.EXCLUDED_PATH, inspect_publication,
                                  self.root, [name], generated=True)
                walk.assert_not_called()

    def test_generated_archives_retain_private_rules_at_every_nesting_depth(self):
        for name in ["AGENTS.md", "nested/.codex/state", "nested/.build/cache", "private.key",
                     ".env.production", "credentials.toml"]:
            inner = self.zip(name).getvalue()
            self.write("build/bundle.zip", self.zip("package.jar", inner).getvalue())
            self.assertReason(PrivacyReason.EXCLUDED_PATH, inspect_publication,
                              self.root, ["build/bundle.zip"], generated=True)

    def test_generated_outputs_preserve_custom_private_ignore_rules(self):
        self.write(".gitignore", POLICY + b"private-artifacts/\nsecret-*.log\n")
        self.stage(".gitignore")
        self.write("build/package.zip", self.zip("private-artifacts/record.bin").getvalue())
        self.assertReason(PrivacyReason.EXCLUDED_PATH, inspect_publication,
                          self.root, ["build/package.zip"], generated=True)
        self.write("build/package.zip", self.zip("secret-owner.log").getvalue())
        self.assertReason(PrivacyReason.EXCLUDED_PATH, inspect_publication,
                          self.root, ["build/package.zip"], generated=True)

    def test_fuzz_generated_outputs_keep_source_and_other_artifacts_private(self):
        self.write("fuzz/.gitignore", b"artifacts/\ncorpus/*/*\n")
        self.stage("fuzz/.gitignore")
        self.write("fuzz/artifacts/parser/crash-synthetic")
        self.write("fuzz/corpus/parser/synthetic")
        self.assertEqual(inspect_publication(self.root, ["fuzz/artifacts", "fuzz/corpus"], generated=True), 2)
        self.assertReason(PrivacyReason.EXCLUDED_PATH, inspect_publication,
                          self.root, ["fuzz/artifacts"])
        self.write("other/.gitignore", b"artifacts/\n")
        self.stage("other/.gitignore")
        self.write("other/artifacts/private-record")
        self.assertReason(PrivacyReason.EXCLUDED_PATH, inspect_publication,
                          self.root, ["other/artifacts"], generated=True)

    def test_generated_exceptions_preserve_rule_owners_and_meaningful_spaces(self):
        self.write(".gitignore", POLICY + b" private.log\n")
        self.stage(".gitignore")
        self.write(" private.log")
        self.assertReason(PrivacyReason.EXCLUDED_PATH, inspect_publication,
                          self.root, [" private.log"], generated=True)
        self.write("other/.gitignore", b"build/\n")
        self.stage("other/.gitignore")
        self.write("other/build/private-record")
        self.assertReason(PrivacyReason.EXCLUDED_PATH, inspect_publication,
                          self.root, ["other/build"], generated=True)

    def test_generated_outputs_reject_links_and_ambiguous_selection(self):
        self.write("build/public.txt")
        (self.root / "build/link").symlink_to(self.root / "build/public.txt")
        self.assertReason(PrivacyReason.INVALID_PUBLICATION, inspect_publication,
                          self.root, ["build/link"], generated=True)
        for spec in ["build/*", "build/[ab]", "build/{public.txt}"]:
            self.assertReason(PrivacyReason.INVALID_PUBLICATION, inspect_publication,
                              self.root, [spec], generated=True)

    def test_runner_staging_rejects_symlinks_in_parent_components(self):
        with tempfile.TemporaryDirectory(prefix="publication-staging-") as directory:
            staging = Path(directory)
            (staging / "public").mkdir()
            (staging / "public/report.log").write_bytes(b"public report")
            (staging / "alias").symlink_to("public", target_is_directory=True)
            with patch.dict(os.environ, {"RUNNER_TEMP": directory}):
                self.assertReason(PrivacyReason.INVALID_PUBLICATION, inspect_publication,
                                  self.root, [str(staging / "alias/report.log")], generated=True)

    def test_generated_crates_can_include_schema_generated_bindings(self):
        self.write(".gitignore", POLICY + b"**/src/generated/\n**/src/generated/**\n")
        self.stage(".gitignore")
        self.write("build/package.crate", self.tar("package-1.0/src/generated/message.rs"))
        self.assertEqual(inspect_publication(self.root, ["build/package.crate"], generated=True), 1)

    def tar(self, name, content=b"public fixture"):
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode="w:gz") as archive:
            entry = tarfile.TarInfo(name)
            entry.size = len(content)
            archive.addfile(entry, io.BytesIO(content))
        return data.getvalue()

    def test_real_precommit_hook_blocks_force_add(self):
        scripts = self.root / "scripts"
        scripts.mkdir()
        for name in ["repository_privacy.py", "check-repository-privacy.py"]:
            shutil.copyfile(ROOT / "scripts" / name, scripts / name)
        shutil.copytree(ROOT / ".githooks", self.root / ".githooks")
        git(self.root, "config", "core.hooksPath", str(self.root / ".githooks"))
        self.write("AGENTS.md")
        self.stage("AGENTS.md", force=True)
        result = subprocess.run((str(self.root / ".githooks/pre-commit"),), cwd=self.root,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"excluded-path", result.stderr)
        self.assertTrue((self.root / "AGENTS.md").is_file())

    def test_artifact_uploads_require_their_matching_guard_to_succeed(self):
        metadata_checks = {
            "crates-package-preflight.yml": 'crates "$PUBLICATION_PATH"',
            "swift-package-preflight.yml": "swift Package.swift",
        }
        uploads = 0
        for path in (ROOT / ".github/workflows").iterdir():
            if path.suffix not in (".yml", ".yaml"):
                continue
            steps = re.split(r"(?=^      - name:)", path.read_text(), flags=re.MULTILINE)
            for index, step in enumerate(steps):
                if not re.search(r"^        uses: actions/upload-artifact@", step, re.MULTILINE):
                    continue
                uploads += 1
                guard = steps[index - 1]
                if guard.startswith("      - name: Verify publication privacy\n"):
                    self.assertIn('node .release-readiness/scripts/repository-privacy.mjs --artifact "$PUBLICATION_PATH"', guard)
                    self.assertNotRegex(step, r"(?m)^        if:")
                    self.assertNotRegex(guard, r"(?m)^        if:")
                    guard_index = index - 2
                    metadata = metadata_checks.get(path.name)
                    # Release Readiness requires this read-only package check immediately before its privacy guard.
                    if metadata is not None and (
                        f"\n        run: node .release-readiness/scripts/run-consumer-check.mjs "
                        f"--check-package-dependencies {metadata}\n"
                    ) in steps[guard_index]:
                        self.assertNotRegex(steps[guard_index], r"(?m)^        (?:if|uses|continue-on-error):")
                        guard_index -= 1
                    guard = steps[guard_index]
                    self.assertNotRegex(guard, r"(?m)^        if:")
                else:
                    self.assertIn("steps.", step)
                self.assertTrue(guard.startswith("      - name: Enforce repository privacy before artifact upload\n"))
                identifier = re.search(r"^        id: (privacy_upload_[0-9]+)$", guard, re.MULTILINE)
                self.assertIsNotNone(identifier)
                if "      - name: Verify publication privacy\n" not in steps[index - 1]:
                    self.assertIn("steps." + identifier.group(1) + ".outcome == 'success'", step)
                self.assertIn("scripts/check-repository-privacy.py --upload-artifact", guard)
                paths = re.search(r"^          path: (.*)(?:\n((?:^            .*\n)*))", step, re.MULTILINE)
                expected = paths.group(2) if paths.group(1) == "|" else "            " + paths.group(1) + "\n"
                actual = re.search(r"^          PRIVACY_UPLOAD_PATHS: \|\n((?:^            .*\n)+)", guard, re.MULTILINE)
                self.assertEqual(actual.group(1), expected)
        self.assertGreater(uploads, 0)

    def test_hook_installer_preserves_existing_hook_configuration(self):
        existing = self.write("existing-hooks/pre-commit")
        git(self.root, "config", "core.hooksPath", str(existing.parent))
        result = subprocess.run(("sh", str(ROOT / "scripts/install-repository-hooks.sh")), cwd=self.root,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(git(self.root, "config", "core.hooksPath").decode().strip(), str(existing.parent))
        self.assertEqual(existing.read_bytes(), b"local fixture")

    def test_ci_caches_cannot_upload_ignored_build_or_developer_state(self):
        for path in (ROOT / ".github/workflows").iterdir():
            if path.suffix not in (".yml", ".yaml"):
                continue
            steps = re.split(r"(?=^      - name:)", path.read_text(), flags=re.MULTILINE)
            for index, step in enumerate(steps):
                if path.name == "prepare-ci-artifacts.yml" and re.search(
                        r"^        uses: actions/cache/save@", step, re.MULTILINE):
                    # Only the exact admitted public input inventory may be
                    # shared. General build and dependency caches stay local.
                    self.assertIn("        if: steps.privacy_upload_1.outcome == 'success'\n", step)
                    self.assertIn("          path: build/r2\n", step)
                    self.assertIn("          key: zk-public-inputs-v2-", step)
                    guard = steps[index - 1]
                    self.assertIn("        id: privacy_upload_1\n", guard)
                    self.assertIn("          PRIVACY_UPLOAD_PATHS: |\n            build/r2\n", guard)
                    self.assertIn("scripts/check-repository-privacy.py --upload-artifact", guard)
                    self.assertIn("--hydrate --check --ci-inputs-only", steps[index - 2])
                    self.assertIn("github.ref == 'refs/heads/main'", path.read_text())
                    continue
                self.assertNotRegex(step, r"(?m)^        uses: actions/cache(?:/save)?@")
                if re.search(r"^        uses: Swatinem/rust-cache@", step, re.MULTILINE):
                    self.assertIn('          save-if: "false"\n', step)
                if re.search(r"^        uses: actions/setup-(?:java|python|node)@", step, re.MULTILINE):
                    self.assertNotRegex(step, r"(?m)^          cache:")

    def test_npm_inventory_uses_original_repository_paths(self):
        package = self.root / "packages/provider"
        package.mkdir(parents=True)
        record = [{"files": [{"path": "src/index.mjs", "size": 10}]}]
        self.assertEqual(npm_inventory_paths(self.root, package, record),
                         [str(package.resolve() / "src/index.mjs")])

    def test_npm_inventory_rejects_unvalidated_and_traversal_records(self):
        records = [None, [], [{}], [{"files": []}], [{"files": [None]}],
                   [{"files": [{"path": "src/index.mjs", "size": True}]}],
                   [{"files": [{"path": "src/index.mjs", "size": -1}]}],
                   [{"files": [{"path": "src/index.mjs", "size": 2 ** 40}]}]]
        for record in records:
            self.assertReason(PrivacyReason.INVALID_PUBLICATION, npm_inventory_paths,
                              self.root, self.root, record)
        for path in ["../AGENTS.md", "/private", "nested/../file", "C:/private"]:
            self.assertReason(PrivacyReason.INVALID_PATH, npm_inventory_paths,
                              self.root, self.root, [{"files": [{"path": path, "size": 1}]}])

    def test_npm_inventory_rejects_duplicate_members(self):
        record = [{"files": [{"path": "package.json", "size": 1}] * 2}]
        self.assertReason(PrivacyReason.INVALID_PUBLICATION, npm_inventory_paths,
                          self.root, self.root, record)


if __name__ == "__main__":
    unittest.main()
