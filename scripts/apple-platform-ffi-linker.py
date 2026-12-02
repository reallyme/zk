#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Link the Apple provider with exports restricted to its canonical C header."""

from enum import Enum
from pathlib import Path
import re
import subprocess
import sys
import tempfile

MAX_HEADER_BYTES = 65_536
MAX_EXPORTS = 64
MAX_LINK_ARGUMENTS = 4096
EXPORT_FLAG = "-Wl,-exported_symbols_list"
PROVIDER_LIBRARY = "libreallyme_zk_platform_ffi.dylib"


class LinkerReason(Enum):
    ARGUMENTS = "invalid-link-arguments"
    HEADER = "invalid-provider-header"
    IO = "linker-io-failed"


class LinkerError(Exception):
    def __init__(self, reason: LinkerReason) -> None:
        self.reason = reason
        super().__init__(reason.value)


def provider_exports(header: bytes) -> tuple[str, ...]:
    if not 0 < len(header) <= MAX_HEADER_BYTES:
        raise LinkerError(LinkerReason.HEADER)
    try:
        source = header.decode("utf-8")
    except UnicodeDecodeError as error:
        raise LinkerError(LinkerReason.HEADER) from error
    source = re.sub(r"/\*.*?\*/|//[^\n]*", "", source, flags=re.DOTALL)
    names = re.findall(r"\b(reallyme_zk_platform_[a-z0-9_]+)\s*\(", source)
    if not 0 < len(names) <= MAX_EXPORTS or len(set(names)) != len(names):
        raise LinkerError(LinkerReason.HEADER)
    return tuple("_" + name for name in sorted(names))


def scoped_arguments(arguments: list[str], exports: Path) -> list[str]:
    if not 0 < len(arguments) <= MAX_LINK_ARGUMENTS or "-dynamiclib" not in arguments:
        raise LinkerError(LinkerReason.ARGUMENTS)
    if arguments.count("-o") != 1 or arguments.count(EXPORT_FLAG) != 1:
        raise LinkerError(LinkerReason.ARGUMENTS)
    output = arguments.index("-o") + 1
    export_list = arguments.index(EXPORT_FLAG) + 1
    if output >= len(arguments) or export_list >= len(arguments):
        raise LinkerError(LinkerReason.ARGUMENTS)
    if Path(arguments[output]).name != PROVIDER_LIBRARY:
        raise LinkerError(LinkerReason.ARGUMENTS)
    if not arguments[export_list].startswith("-Wl,/") or "," in arguments[export_list][4:]:
        raise LinkerError(LinkerReason.ARGUMENTS)
    if not exports.is_absolute() or "," in str(exports):
        raise LinkerError(LinkerReason.ARGUMENTS)
    for index, argument in enumerate(arguments):
        if index != export_list - 1 and (
            argument.startswith("-Wl,-exported_symbol")
            or argument.startswith("-Wl,-unexported_symbol")
        ):
            raise LinkerError(LinkerReason.ARGUMENTS)
    result = list(arguments)
    # Rust includes dependency no_mangle functions in its generated export list.
    # Apple ld cannot combine that list with an unexported-symbol policy. Replace
    # the list argument, keeping every other compiler-selected link option.
    result[export_list] = "-Wl," + str(exports)
    return result


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    header = root / "crates/proto-codec/include/reallyme_zk_platform_abi.h"
    try:
        with header.open("rb") as source:
            exports = provider_exports(source.read(MAX_HEADER_BYTES + 1))
        with tempfile.TemporaryDirectory(prefix="zk-apple-exports-") as temporary:
            export_list = Path(temporary) / "symbols"
            export_list.write_text("\n".join(exports) + "\n", encoding="ascii")
            arguments = scoped_arguments(sys.argv[1:], export_list)
            result = subprocess.run(["xcrun", "clang", *arguments], check=False)
            return result.returncode if 0 <= result.returncode <= 255 else 70
    except LinkerError as error:
        print("Apple provider link failed: " + error.reason.value, file=sys.stderr)
    except OSError:
        print("Apple provider link failed: " + LinkerReason.IO.value, file=sys.stderr)
    return 70


if __name__ == "__main__":
    sys.exit(main())
