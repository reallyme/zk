#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Fail closed before committing, pushing or uploading excluded repository data."""

import json
import os
from pathlib import Path
import sys

from repository_privacy import (OBJECT_ID, PrivacyError, PrivacyReason, git, inspect_history, inspect_npm_package,
                                inspect_publication, inspect_push, require_clean,
                                require_mandatory_rules, snapshot, violations, worktree_policy)


def main() -> None:
    root = Path(git(Path(__file__).resolve().parent, "rev-parse", "--show-toplevel").decode().strip())
    args = sys.argv[1:]
    if args == ["--index"]:
        candidate = snapshot(root)
        require_mandatory_rules(candidate)
        paths = violations(candidate, worktree_policy(root))
        if paths:
            # JSON quoting prevents a hostile filename from controlling logs.
            for path in paths:
                print("excluded tracked path " + json.dumps(path), file=sys.stderr)
            raise PrivacyError(PrivacyReason.EXCLUDED_PATH)
    elif args == ["--pre-push"]:
        updates = sys.stdin.read(1024 * 1024 + 1)
        if len(updates) > 1024 * 1024:
            raise PrivacyError(PrivacyReason.INVALID_PUSH)
        inspect_push(root, updates)
    elif args == ["--history"]:
        policy = snapshot(root)
        require_mandatory_rules(policy)
        revisions = git(root, "rev-list", "--all", "--max-count=1").decode().splitlines()
        # All ref tips are passed separately so disconnected tags are included.
        refs = git(root, "for-each-ref", "--format=%(objectname)").decode().splitlines()
        inspect_history(root, list(dict.fromkeys(revisions + refs)), policy)
        working = worktree_policy(root)
        if working.rules != policy.rules:
            inspect_history(root, list(dict.fromkeys(revisions + refs)), working)
    elif args == ["--ci"]:
        policy = snapshot(root)
        require_mandatory_rules(policy)
        require_clean(policy)
        sha = os.environ.get("GITHUB_SHA", "")
        if OBJECT_ID.fullmatch(sha) is None:
            raise PrivacyError(PrivacyReason.INVALID_EVENT)
        inspect_history(root, [sha], policy)
    elif len(args) > 1 and args[0] == "--publication":
        inspect_publication(root, args[1:], cwd=Path.cwd())
    elif len(args) > 1 and args[0] == "--generated-publication":
        inspect_publication(root, args[1:], cwd=Path.cwd(), generated=True)
    elif args == ["--upload-artifact"]:
        specs = [line.strip() for line in os.environ.get("PRIVACY_UPLOAD_PATHS", "").splitlines()
                 if line.strip()]
        inspect_publication(root, specs, cwd=Path.cwd(), generated=True)
    elif args == ["--npm-package"]:
        inspect_npm_package(root, Path.cwd())
    else:
        raise PrivacyError(PrivacyReason.INVALID_EVENT)
    print("Repository privacy check passed")


if __name__ == "__main__":
    try:
        main()
    except PrivacyError as error:
        print("Repository privacy check failed " + error.reason.value, file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError):
        print("Repository privacy check failed invalid-io", file=sys.stderr)
        sys.exit(1)
