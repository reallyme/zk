# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Read schema-owned toolchain records through the shared Rust admission codec."""

import json
from pathlib import Path
import subprocess


class ToolchainCatalogError(Exception):
    """The generated catalog decoder rejected the input."""


def read_toolchain_catalog(path: Path) -> dict:
    if path.stat().st_size > 128 * 1024:
        raise ToolchainCatalogError()
    try:
        result = subprocess.run(
            [str(Path(__file__).with_name("release-evidence.sh")), "toolchain-catalog-validate"],
            input=path.read_bytes(), capture_output=True, check=False, timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ToolchainCatalogError() from error
    if result.returncode != 0 or len(result.stdout) > 128 * 1024:
        raise ToolchainCatalogError()
    # The generated Rust decoder owns names, types and nested record layouts.
    return json.loads(result.stdout)
