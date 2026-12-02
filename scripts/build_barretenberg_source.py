#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Reproduce the pinned native backend with the fixed HTTP dependency.

Qualification output stays outside the repository and is never admitted for
linking automatically. Normal builds require the complete reviewed identities.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
from toolchain_catalog import read_toolchain_catalog
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parent.parent
CMAKE = os.environ.get("CMAKE_BIN", "cmake")
NINJA = os.environ.get("NINJA_BIN", "ninja")
TARGETS = ("darwinArm64", "darwinX86_64", "iosArm64", "iosSimulatorArm64",
           "androidArm64", "androidX86_64", "linuxAmd64")
CLI_TARGETS = ("darwinArm64", "linuxAmd64")


class BuildFailure(Exception):
    """A fixed diagnostic code; build logs are kept separately from receipts."""


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise BuildFailure(reason)


def run(arguments: list[str], *, capture: bool = False) -> str:
    result = subprocess.run(arguments, check=True, text=True,
                            stdout=subprocess.PIPE if capture else None)
    return result.stdout.strip() if capture else ""


def sha(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify(path: Path, digest: str, size: int | None = None) -> None:
    require(path.is_file() and not path.is_symlink(), "missing_regular_input")
    require(size is None or path.stat().st_size == size, "input_size_mismatch")
    require(sha(path) == digest, "input_digest_mismatch")


def download(pin: dict, directory: Path) -> Path:
    path = directory / pin["sourceArchiveName"]
    if not path.exists():
        staging = path.with_suffix(path.suffix + ".download")
        run(["curl", "--proto", "=https", "--proto-redir", "=https", "--tlsv1.2",
             "--fail", "--silent", "--show-error", "--location", "--retry", "3",
             "--output", str(staging), pin["sourceArchiveUrl"]])
        verify(staging, pin["sourceArchiveSha256"], pin["sourceArchiveSize"])
        staging.rename(path)
    verify(path, pin["sourceArchiveSha256"], pin["sourceArchiveSize"])
    return path


def replace_once(path: Path, before: str, after: str) -> None:
    source = path.read_text()
    require(source.count(before) == 1, "upstream_source_shape_changed")
    path.write_text(source.replace(before, after))


def configure_target(target: str, pin: dict) -> tuple[list[str], Path, str, str, str]:
    cmake: list[str] = []
    if target.startswith("android"):
        sdk = Path(os.environ.get("ANDROID_HOME", os.environ.get(
            "ANDROID_SDK_ROOT", str(Path.home() / "Library/Android/sdk"))))
        ndk = Path(os.environ.get("ANDROID_NDK_ROOT", str(sdk / "ndk" / pin["androidNdkVersion"])))
        require(ndk.name == pin["androidNdkVersion"], "ndk_version_mismatch")
        host = "darwin-x86_64" if platform.system() == "Darwin" else "linux-x86_64"
        tools = ndk / "toolchains/llvm/prebuilt" / host / "bin"
        abi, triple = (("arm64-v8a", "aarch64-linux-android") if target == "androidArm64"
                       else ("x86_64", "x86_64-linux-android"))
        cc = tools / f"{triple}{pin['androidApiLevel']}-clang"
        cxx = Path(str(cc) + "++")
        require(cc.is_file() and cxx.is_file(), "ndk_compiler_unavailable")
        cmake += [f"-DCMAKE_TOOLCHAIN_FILE={ndk}/build/cmake/android.toolchain.cmake",
                  f"-DANDROID_ABI={abi}", f"-DANDROID_PLATFORM=android-{pin['androidApiLevel']}",
                  f"-DANDROID_STL={pin['androidStl']}", f"-DCMAKE_C_COMPILER={cc}",
                  f"-DCMAKE_CXX_COMPILER={cxx}"]
        sdk_identity = (ndk / "source.properties").read_bytes()
        return cmake, tools, str(cxx), hashlib.sha256(sdk_identity).hexdigest(), "26"
    if target == "linuxAmd64":
        require(platform.system() == "Linux" and platform.machine() == "x86_64", "linux_host_required")
        cc, cxx = os.environ.get("CC", "clang-20"), os.environ.get("CXX", "clang++-20")
        cmake += [f"-DCMAKE_C_COMPILER={cc}", f"-DCMAKE_CXX_COMPILER={cxx}"]
        sdk_identity = run([cxx, "-dumpmachine"], capture=True).encode()
        return cmake, Path("/usr/bin"), cxx, hashlib.sha256(sdk_identity).hexdigest(), "native"
    require(platform.system() == "Darwin", "apple_host_required")
    sdk_name = ("iphoneos" if target == "iosArm64" else "iphonesimulator"
                if target == "iosSimulatorArm64" else "macosx")
    sdk = run(["xcrun", "--sdk", sdk_name, "--show-sdk-path"], capture=True)
    sdk_version = run(["xcrun", "--sdk", sdk_name, "--show-sdk-version"], capture=True)
    arch = "x86_64" if target == "darwinX86_64" else "arm64"
    deployment = "14.0" if target.startswith("darwin") else "18.0"
    cmake += [f"-DCMAKE_OSX_SYSROOT={sdk}", f"-DCMAKE_OSX_ARCHITECTURES={arch}",
              f"-DCMAKE_OSX_DEPLOYMENT_TARGET={deployment}", f"-DCMAKE_SYSTEM_PROCESSOR={arch}"]
    if target.startswith("ios"):
        cmake += ["-DCMAKE_SYSTEM_NAME=iOS"]
    elif target == "darwinX86_64":
        cmake += ["-DCMAKE_SYSTEM_NAME=Darwin"]
    return cmake, Path("/usr/bin"), "/usr/bin/clang++", hashlib.sha256(
        (sdk_name + ":" + sdk_version).encode()).hexdigest(), deployment


def receipt_arguments(target: str, pin: dict, compiler: str, sdk: str, deployment: str) -> list[str]:
    # Only the compiler's public version line is retained. InstalledDir and
    # other host paths never enter an exported build receipt.
    compiler_version = run([compiler, "--version"], capture=True).splitlines()[0]
    compiler_hash = hashlib.sha256(compiler_version.encode()).hexdigest()
    http = pin["httplib"]
    return [target, "6.1.0", pin["sourceArchiveSha256"], pin["generatedConstantsSha256"],
            http["version"], http["sourceArchiveSha256"], http["headerSha256"],
            pin["cmakeVersion"], pin["ninjaVersion"], compiler_hash, sdk, deployment]


def archive(directory: Path, destination: Path) -> None:
    with destination.open("wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as zipped:
        with tarfile.open(fileobj=zipped, mode="w", format=tarfile.USTAR_FORMAT) as output:
            for path in sorted(directory.rglob("*")):
                require(not path.is_symlink(), "output_link_rejected")
                if not path.is_file():
                    continue
                item = output.gettarinfo(str(path), arcname=path.relative_to(directory).as_posix())
                item.uid = item.gid = item.mtime = 0
                item.uname = item.gname = ""
                item.mode = 0o755 if path.name == "bb" else 0o644
                with path.open("rb") as content:
                    output.addfile(item, content)


def build(args: argparse.Namespace) -> None:
    lock = read_toolchain_catalog(ROOT / "circuits/toolchain-lock.json")
    backend = lock["candidateMatchedPair"]["barretenberg"]
    pin = backend["sourceBuild"]
    output = args.output.resolve()
    require(not args.output.is_symlink() and not output.exists(), "output_must_be_absent")
    if args.qualify:
        temporary_roots = (Path(tempfile.gettempdir()).resolve(), Path("/tmp").resolve())
        require(any(output.is_relative_to(root) and output != root for root in temporary_roots) and
                not output.is_relative_to(ROOT), "qualification_requires_private_temporary_output")
    require(run([CMAKE, "--version"], capture=True).splitlines()[0] ==
            "cmake version " + pin["cmakeVersion"], "cmake_version_mismatch")
    require(run([NINJA, "--version"], capture=True) == pin["ninjaVersion"], "ninja_version_mismatch")
    args.work_dir.mkdir(parents=True, exist_ok=True)
    work = args.work_dir.resolve()
    downloads = work / "downloads"
    downloads.mkdir(exist_ok=True)
    cmake_target, tools, compiler, sdk, deployment = configure_target(args.target, pin)
    recipe_args = receipt_arguments(args.target, pin, compiler, sdk, deployment)
    source_archive, http_archive = download(pin, downloads), download(pin["httplib"], downloads)
    source = work / "source"
    require(not source.exists(), "fresh_source_directory_required")
    source.mkdir()
    with tarfile.open(source_archive, "r:gz") as content:
        content.extractall(source, filter="data")
    mono = source / pin["sourceArchiveRootDirectory"]
    upstream = mono / pin["sourceSubdirectory"]
    constants = upstream / "src/barretenberg/aztec/aztec_constants.hpp"
    run(["node", str(mono / "protocol/constants-codegen/src/cli.ts"),
         "--input", str(mono / "noir-projects/fnd/noir-protocol-circuits/crates/types/src/constants.nr"),
         "--cpp", str(constants), "--selection", str(upstream / "scripts/constants-codegen/cpp.json")])
    verify(constants, pin["generatedConstantsSha256"])
    cpp = work / "cpp"
    shutil.copytree(upstream, cpp)
    # Use upstream's documented version stamp before compilation, preserving
    # its fixed-width buffer and avoiding post-link signature modification.
    sentinel = "00000000.00000000.00000000"
    replace_once(cpp / "src/barretenberg/common/version.cpp",
                 "BARRETENBERG_VERSION_SENTINEL" + sentinel,
                 "BARRETENBERG_VERSION_SENTINEL6.1.0" + r"\0" * (len(sentinel) - len("6.1.0")))
    if args.target in CLI_TARGETS:
        # Upstream's lite CLI references its existing IPC implementation but
        # omits that library from the link. Include it only for host tools;
        # mobile and linked-library consumers retain the lite object set.
        with (cpp / "src/CMakeLists.txt").open("a") as cmake:
            cmake.write("\nadd_subdirectory(barretenberg/ipc)\ntarget_link_libraries(bb PRIVATE ipc)\n")
        # The acquire operation is needed as a barrier. Explicitly discard its
        # value so current compilers retain upstream's warnings-as-errors.
        replace_once(cpp / "src/barretenberg/ipc/shm/spsc_shm.cpp",
                     "    ctrl_->head.load(std::memory_order_acquire);",
                     "    (void)ctrl_->head.load(std::memory_order_acquire);")
    build_dir = work / "build"
    http_source = build_dir / "_deps/httplib-src"
    http_staging = work / "http"
    http_staging.mkdir()
    with tarfile.open(http_archive, "r:gz") as content:
        content.extractall(http_staging, filter="data")
    http_source.parent.mkdir(parents=True)
    shutil.move(str(http_staging / pin["httplib"]["sourceArchiveRootDirectory"]), http_source)
    verify(http_source / "httplib.h", pin["httplib"]["headerSha256"])
    flags = " ".join(f"-{kind}-prefix-map={work}=." for kind in ("ffile", "fmacro", "fdebug"))
    cxx_flags = flags + (" -stdlib=libc++" if args.target == "linuxAmd64" else "")
    run([CMAKE, "-S", str(cpp), "-B", str(build_dir), "-G", "Ninja",
         f"-DCMAKE_MAKE_PROGRAM={shutil.which(NINJA) or NINJA}",
         "-DCMAKE_BUILD_TYPE=Release", "-DAVM=OFF", "-DBB_LITE=ON", "-DENABLE_PIC=ON",
         f"-DCMAKE_C_FLAGS={flags}", f"-DCMAKE_CXX_FLAGS={cxx_flags}",
         f"-DFETCHCONTENT_SOURCE_DIR_HTTPLIB={http_source}", *cmake_target])
    run([CMAKE, "--build", str(build_dir), "--target", "msgpack-c", "--parallel", str(args.jobs)])
    paths = {"googletest": build_dir / "_deps/gtest-src",
             "msgpack-c": build_dir / "_deps/msgpack-c/src/msgpack-c"}
    for dependency in pin["fetchContentPins"]:
        if dependency["name"] == "httplib":
            continue
        checkout = paths.get(dependency["name"], build_dir / "_deps" / (dependency["name"] + "-src"))
        require(run(["git", "-C", str(checkout), "rev-parse", "HEAD"], capture=True) ==
                dependency["commit"], "dependency_checkout_mismatch")
    targets = ["bb-external", "libdeflate_static", "bb"] if args.target in CLI_TARGETS else ["bb-external", "libdeflate_static"]
    run([CMAKE, "--build", str(build_dir), "--target", *targets, "--parallel", str(args.jobs)])
    finish(args, pin, backend, lock, work, mono, http_source, tools, recipe_args)


def finish(args: argparse.Namespace, pin: dict, backend: dict, lock: dict,
           work: Path, mono: Path, http_source: Path, tools: Path, recipe_args: list[str]) -> None:
    build_dir = work / "build"
    output = args.output.resolve()
    staged = work / "package"
    staged.mkdir()
    raw, deflate = build_dir / "lib/libbb-external.a", build_dir / "_deps/libdeflate-build/libdeflate.a"
    if args.target.startswith("android"):
        for original in (raw, deflate):
            destination = staged / original.name
            shutil.copyfile(original, destination)
            run([str(tools / "llvm-strip"), "--strip-debug", str(destination)])
            run([str(tools / "llvm-objcopy"), "--remove-section=.comment", str(destination)])
        symbols = run([str(tools / "llvm-nm"), "--undefined-only", "--demangle",
                       str(staged / "libbb-external.a")], capture=True)
        require("std::__ndk1::" in symbols and "std::__1::" not in symbols,
                "android_libcxx_namespace_mismatch")
    elif args.target == "linuxAmd64":
        # bb-external deliberately omits its compression companion. Merge the
        # reviewed static companion so existing consumers keep one archive.
        command = f"CREATE {staged}/libbb-external.a\nADDLIB {raw}\nADDLIB {deflate}\nSAVE\nEND\n"
        subprocess.run(["llvm-ar-20", "-M"], input=command, text=True, check=True)
        run(["llvm-strip-20", "--strip-debug", str(staged / "libbb-external.a")])
        run(["llvm-objcopy-20", "--remove-section=.comment", str(staged / "libbb-external.a")])
    else:
        run(["/usr/bin/libtool", "-static", "-D", "-o", str(staged / "libbb-external.a"), str(raw), str(deflate)])
    if args.target in CLI_TARGETS:
        shutil.copyfile(build_dir / "bin/bb", staged / "bb")
        (staged / "bb").chmod(0o755)
        executor = []
        if args.runner is not None:
            require(args.runner.is_file() and not args.runner.is_symlink(), "invalid_cross_runner")
            executor = [str(args.runner)]
        require(run([*executor, str(staged / "bb"), "--version"], capture=True) == "6.1.0", "cli_version_mismatch")
    receipt = ["native-build-create", "barretenberg-source", *recipe_args,
               sha(staged / "libbb-external.a"), str((staged / "libbb-external.a").stat().st_size)]
    for name in ("libdeflate.a", "bb"):
        item = staged / name
        receipt += [sha(item), str(item.stat().st_size)] if item.exists() else ["none"]
    with (staged / "build.binpb").open("wb") as stream:
        subprocess.run([str(ROOT / "scripts/release-evidence.sh"), *receipt], stdout=stream, check=True)
    licenses = staged / "licenses"
    licenses.mkdir()
    for name, path in [("barretenberg", mono / "barretenberg/LICENSE"),
                       ("cpp-httplib", http_source / "LICENSE"),
                       ("libdeflate", build_dir / "_deps/libdeflate-src/COPYING"),
                       ("msgpack", build_dir / "_deps/msgpack-c/src/msgpack-c/LICENSE_1_0.txt"),
                       ("nlohmann-json", build_dir / "_deps/nlohmann_json-src/LICENSE.MIT"),
                       ("tracy", build_dir / "_deps/tracy-src/LICENSE")]:
        require(path.is_file(), "dependency_license_missing")
        shutil.copyfile(path, licenses / (name + ".txt"))
    if not args.qualify:
        identity = backend["linkableStaticLibraries"][args.target]
        verify(staged / "libbb-external.a", identity["sha256"], identity["size"])
        for companion in identity.get("companionStaticLibraries", []):
            verify(staged / companion["fileName"], companion["sha256"], companion["size"])
        if args.target in CLI_TARGETS:
            key = "linuxX86_64" if args.target == "linuxAmd64" else args.target
            verify(staged / "bb", lock["candidateMatchedPair"]["localBinaryIdentities"][key]["barretenbergExecutableSha256"])
    package_archive = work / "barretenberg-native.tar.gz"
    archive(staged, package_archive)
    if not args.qualify:
        # Source reproduction must match the complete distributable, including
        # its schema-owned receipt and third-party notices.
        expected = backend["linkableStaticLibraries"][args.target]["package"]
        verify(package_archive, expected["sha256"], expected["size"])
    output.mkdir(parents=True)
    shutil.copytree(staged, output / "files")
    shutil.copyfile(package_archive, output / "barretenberg-native.tar.gz")
    print("native_source_build_qualified" if args.qualify else "native_source_build_verified")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, choices=TARGETS)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=2, choices=range(1, 33))
    parser.add_argument("--qualify", action="store_true")
    parser.add_argument("--runner", type=Path, help="Explicit executable wrapper for cross-host CLI qualification")
    try:
        build(parser.parse_args())
        return 0
    except (BuildFailure, OSError, ValueError, KeyError, subprocess.CalledProcessError, tarfile.TarError) as error:
        reason = str(error) if isinstance(error, BuildFailure) else "native_source_build_failed"
        print("native_source_build: " + reason, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
