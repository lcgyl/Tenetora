#!/usr/bin/env python3
"""Build an unpublished native runtime candidate; never install or publish it."""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform as build_host
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
TARGETS = tuple(f"{os_name}/{arch}" for os_name in ("darwin", "linux", "windows")
                for arch in ("amd64", "arm64"))


def validated_index_base(value: str) -> str:
    if len(value) > 4096:
        raise ValueError("Native release index exceeds its size bound.")
    parsed = urlsplit(value)
    if (parsed.scheme != "https" or parsed.username is not None or not parsed.hostname or parsed.query or parsed.fragment
            or not re.fullmatch(r"https://[A-Za-z0-9.-]+(?::[0-9]+)?(?:/[A-Za-z0-9._~-]+)*/?", value)
            or any(part in {".", ".."} for part in parsed.path.split("/"))
            or parsed.port == 0):
        raise ValueError("Select an HTTPS native release index with a canonical path.")
    return value.rstrip("/")


class PublicationChangedError(ValueError):
    """An unverified scene must be preserved, including on failure cleanup."""


def _publication_identity(info):
    # Windows reports different permission bits through lstat and an opened
    # handle for the same file. File identity is the type underneath those
    # ACL-derived bits; size/mtime/ctime are bound separately by callers.
    mode = stat.S_IFMT(info.st_mode) if os.name == "nt" else info.st_mode
    return (info.st_dev, info.st_ino, mode, getattr(info, "st_uid", 0), getattr(info, "st_gid", 0))


def publication_directory(path: Path, selected=None):
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400
            or selected is not None and _publication_identity(info) != _publication_identity(selected)):
        raise PublicationChangedError(f"Native publication scene changed; preserve {path}")
    return ("directory", *_publication_identity(info))


def _publication_signature(info):
    # Windows updates ctime metadata when a file is opened, so lstat and the
    # opened handle can disagree without any content or identity change.
    parts = (*_publication_identity(info), info.st_size, info.st_mtime_ns)
    return parts if os.name == "nt" else (*parts, info.st_ctime_ns)


def _publication_file(path: Path):
    """Read and bind the file at its validation boundary, not at final rename."""
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise PublicationChangedError(f"Native publication file changed; preserve {path}")
    signature = lambda item: _publication_signature(item)
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(descriptor, "rb") as stream:
        if signature(os.fstat(stream.fileno())) != signature(info):
            raise PublicationChangedError(f"Native publication file changed; preserve {path}")
        raw = stream.read(64 * 1024 * 1024 + 1)
        if len(raw) > 64 * 1024 * 1024 or signature(os.fstat(stream.fileno())) != signature(info):
            raise PublicationChangedError(f"Native publication file changed; preserve {path}")
    if signature(path.lstat()) != signature(info):
        raise PublicationChangedError(f"Native publication file changed; preserve {path}")
    return raw, ("file", *signature(info), hashlib.sha256(raw).hexdigest())


def publication_file(path: Path):
    try:
        return _publication_file(path)
    except OSError as error:
        raise PublicationChangedError(f"Native publication file changed; preserve {path}: {error}") from error


def publication_snapshot(stage: Path, selected, file_hashes: dict[str, str]):
    expected = {".": publication_directory(stage, selected)}
    for name, digest in sorted(file_hashes.items()):
        parts = Path(name).parts
        if Path(name).is_absolute() or ".." in parts:
            raise ValueError("Native publication requires relative inventory keys.")
        for parent in reversed(Path(name).parents):
            if parent.as_posix() != "." and parent.as_posix() not in expected:
                expected[parent.as_posix()] = publication_directory(stage / parent)
        raw, fact = publication_file(stage / name)
        if hashlib.sha256(raw).hexdigest() != digest:
            raise PublicationChangedError(f"Native publication contents changed; preserve {stage}")
        expected[name] = fact
    return expected


def check_publication(stage: Path, expected):
    try:
        observed = {}
        pending = [(stage, ".")]
        while pending:
            path, name = pending.pop()
            observed[name] = publication_directory(path)
            for child in path.iterdir():
                relative = child.relative_to(stage).as_posix()
                info = child.lstat()
                if relative not in expected or getattr(info, "st_file_attributes", 0) & 0x400:
                    raise PublicationChangedError(f"Native publication inventory changed; preserve {stage}")
                if stat.S_ISDIR(info.st_mode):
                    pending.append((child, relative))
                else:
                    observed[relative] = publication_file(child)[1]
        if observed != expected:
            raise PublicationChangedError(f"Native publication identity or contents changed; preserve {stage}")
    except OSError as error:
        raise PublicationChangedError(f"Native publication scene changed; preserve {stage}: {error}") from error


def cleanup_publication(stage: Path, expected) -> None:
    """Remove only the exact selected scene; a normal error is no clearance."""
    try:
        stage.lstat()
    except FileNotFoundError:
        return
    try:
        check_publication(stage, expected)
    except (OSError, ValueError):
        print(f"Native publication scene changed; retained for inspection: {stage}", file=sys.stderr)
        return
    shutil.rmtree(stage)


def publish_new_directory(stage: Path, output: Path, *, expected=None) -> None:
    """Publish a complete directory without replacing a late output."""
    if expected is None:
        # Empty-directory callers are useful for direct host API checks only.
        expected = {".": publication_directory(stage)}
    check_publication(stage, expected)
    if os.name == "nt":
        # Real-time scanning can briefly retain a handle to the newly built
        # executable after the compiler closes it. MoveFileEx then returns
        # ERROR_ACCESS_DENIED/SHARING_VIOLATION without creating the output.
        for attempt in range(20):
            try:
                stage.rename(output)
                break
            except OSError as error:
                if error.winerror not in (5, 32) or output.exists() or attempt == 19:
                    raise
                time.sleep(0.1)
        check_publication(output, expected)
        return
    libc = ctypes.CDLL(None, use_errno=True)
    source, target = os.fsencode(stage), os.fsencode(output)
    if sys.platform == "darwin":
        # RENAME_EXCL
        try:
            publish = libc.renamex_np
        except AttributeError as error:
            raise ValueError("This build host lacks the required atomic directory publication API renamex_np.") from error
        publish.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint)
        result = publish(source, target, 4)
    elif sys.platform == "linux":
        # AT_FDCWD and RENAME_NOREPLACE
        try:
            publish = libc.renameat2
        except AttributeError:
            number = {"x86_64": 316, "amd64": 316, "aarch64": 276, "arm64": 276}.get(build_host.machine().lower())
            if number is None:
                raise ValueError("Atomic directory publication requires renameat2 or a supported Linux host syscall ABI.") from None
            try:
                publish = libc.syscall
            except AttributeError as error:
                raise ValueError("This build host lacks the required atomic directory publication API renameat2/syscall.") from error
            publish.argtypes = (ctypes.c_long, ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
            publish.restype = ctypes.c_long
            result = publish(number, -100, source, -100, target, 1)
        else:
            publish.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
            result = publish(-100, source, -100, target, 1)
    else:
        raise ValueError("This build host cannot safely publish a new directory.")
    if result != 0:
        failure = ctypes.get_errno()
        raise OSError(failure, os.strerror(failure), str(output))
    check_publication(output, expected)


def verify_binary_target(binary: bytes, os_name: str, arch: str) -> None:
    """Reject a mislabeled linker output before creating its manifest."""
    match = False
    if os_name == "linux" and binary.startswith(b"\x7fELF\x02\x01") and len(binary) >= 64:
        match = struct.unpack_from("<H", binary, 18)[0] == {"amd64": 62, "arm64": 183}[arch]
    elif os_name == "darwin" and binary.startswith(b"\xcf\xfa\xed\xfe") and len(binary) >= 32:
        match = struct.unpack_from("<I", binary, 4)[0] == {"amd64": 0x01000007, "arm64": 0x0100000C}[arch]
    elif os_name == "windows" and binary.startswith(b"MZ") and len(binary) >= 64:
        header = struct.unpack_from("<I", binary, 60)[0]
        if 64 <= header <= len(binary) - 26 and binary[header:header + 4] == b"PE\0\0":
            machine = struct.unpack_from("<H", binary, header + 4)[0]
            optional_magic = struct.unpack_from("<H", binary, header + 24)[0]
            match = optional_magic == 0x20B and machine == {"amd64": 0x8664, "arm64": 0xAA64}[arch]
    if not match:
        raise ValueError(f"Go executable format or architecture does not match {os_name}/{arch}.")


def pin_windows_publication_directory(path: Path, selected):
    if os.name != "nt":
        return None
    import msvcrt
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32,
                       ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
    create.restype = ctypes.c_void_p
    handle = create(str(path), 0x80, 0x1 | 0x2, None, 3, 0x02000000 | 0x00200000, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        descriptor = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        close = kernel.CloseHandle
        close.argtypes = [ctypes.c_void_p]
        close.restype = ctypes.c_int
        close(handle)
        raise
    try:
        actual = os.fstat(descriptor)
        if _publication_identity(actual) != _publication_identity(selected):
            raise PublicationChangedError(f"Native publication directory changed; preserve {path}")
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def build(go: Path, output: Path, platform: str | None = None,
          version: str = "0.0.0-go-dev", commit: str = "unknown", *,
          source_root: Path | None = None, cache_dir: Path | None = None,
          include_inputs: bool = False, index_base: str = "") -> dict:
    if index_base:
        index_base = validated_index_base(index_base)
    if not re.fullmatch(r"[0-9][0-9A-Za-z.-]{0,149}", version) or not re.fullmatch(r"[a-f0-9]{40}|unknown", commit):
        raise ValueError("Candidate version or source commit is invalid.")
    if version != "0.0.0-go-dev" and commit == "unknown":
        raise ValueError("An explicit release build requires its full source commit.")
    output = output.absolute()
    if output.exists() or output.is_symlink():
        raise ValueError("Candidate output must be a new directory.")
    if not output.parent.is_dir():
        raise ValueError("Candidate output parent must exist.")
    try:
        go = go.expanduser().resolve(strict=True)
    except FileNotFoundError as error:
        raise ValueError("Go toolchain executable is missing; supply --go with the installed Go 1.27.4 executable. No toolchain was downloaded.") from error
    if not go.is_file() or not os.access(go, os.X_OK):
        raise ValueError("Go toolchain must be an executable file; supply --go with the installed Go 1.27.4 executable.")
    root = (source_root or ROOT).resolve(strict=True)
    cache = cache_dir or ROOT / ".tenetora/.cache/go-migration"
    cache.mkdir(parents=True, exist_ok=True)
    inherited = ("PATH", "SystemRoot", "WINDIR", "COMSPEC", "ComSpec", "PATHEXT", "TMPDIR", "TMP", "TEMP")
    environment = {key: os.environ[key] for key in inherited if key in os.environ}
    environment.update({"GOMAXPROCS": "2", "GOTELEMETRY": "off", "GOTOOLCHAIN": "local", "GOENV": "off", "GOWORK": "off",
        "CGO_ENABLED": "0", "GOPROXY": "off", "GOCACHE": str(cache / "go-cache"),
        "GOPATH": str(cache / "go-path"), "GOMODCACHE": str(cache / "go-path/pkg/mod")})
    if platform is not None:
        if platform not in TARGETS:
            raise ValueError("Use a declared native candidate platform.")
        environment["GOOS"], environment["GOARCH"] = platform.split("/")

    def invoke(*arguments, cwd=root):
        phase = {"env": "Go toolchain identification", "list": "Go source/dependency inspection",
            "build": "Go compile"}[arguments[0]]
        try:
            return subprocess.run([str(go), *arguments], cwd=cwd, env=environment, capture_output=True,
                encoding="utf-8", timeout=180, check=True).stdout
        except subprocess.CalledProcessError as error:
            details = (error.stderr or error.stdout or "No compiler diagnostic was returned.").strip()
            raise ValueError(f"{phase} failed (exit {error.returncode}); no candidate was published.\n{details[:4000]}") from error
        except subprocess.TimeoutExpired as error:
            raise ValueError(f"{phase} exceeded the 180-second limit; no candidate was published.") from error
        except OSError as error:
            raise ValueError(f"{phase} could not start; check the explicit --go executable and source checkout: {error.strerror}") from error

    identity = json.loads(invoke("env", "-json", "GOOS", "GOARCH", "GOVERSION"))
    if identity["GOVERSION"] != "go1.27.4":
        raise ValueError("Use the frozen Go 1.27.4 SDK for this candidate.")
    actual_platform = f'{identity["GOOS"]}/{identity["GOARCH"]}'
    if actual_platform not in TARGETS or (platform is not None and actual_platform != platform):
        raise ValueError("Go toolchain selected an unsupported or unexpected platform.")
    def discover():
        raw_packages = invoke("list", "-deps", "-json", "./cmd/tenetora")
        decoder = json.JSONDecoder()
        files = {root / "go.mod"}
        if (root / "go.sum").is_file():
            files.add(root / "go.sum")
        while raw_packages.strip():
            package, consumed = decoder.raw_decode(raw_packages.lstrip())
            raw_packages = raw_packages.lstrip()[consumed:]
            if package.get("Module", {}).get("Path") != "github.com/lcgyl/tenetora":
                continue
            directory = Path(package["Dir"]).resolve()
            directory.relative_to(root)
            for group in ("GoFiles", "CgoFiles", "CFiles", "CXXFiles", "HFiles", "SFiles", "SysoFiles", "EmbedFiles"):
                for name in package.get(group, []):
                    path = directory / name
                    path.resolve().relative_to(root)
                    if path.is_symlink() or not path.is_file():
                        raise ValueError("Candidate inputs must be regular source files.")
                    files.add(path)
        return files

    def snapshot(files):
        contents = {path.relative_to(root).as_posix(): path.read_bytes() for path in sorted(files)}
        values = {name: hashlib.sha256(data).hexdigest() for name, data in contents.items()}
        data = json.dumps(values, sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(data).hexdigest(), values, contents

    before, inputs, contents = snapshot(discover())
    stage = Path(tempfile.mkdtemp(prefix=".native-candidate-", dir=output.parent))
    stage_info = stage.lstat()
    frozen = Path(tempfile.mkdtemp(prefix=".native-source-", dir=output.parent))
    frozen_info = frozen.lstat()
    activated = False
    preserve_stage = False
    expected = {".": publication_directory(stage, stage_info)}
    pinned_directories = []
    windows_reserved = False
    created_binary_info = None

    def remove_owned(path, created):
        try:
            current = path.lstat()
        except FileNotFoundError:
            return
        if (current.st_dev, current.st_ino) == (created.st_dev, created.st_ino):
            shutil.rmtree(path)

    try:
        for name, content in contents.items():
            destination = frozen / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(content)
        (stage / "bin").mkdir(mode=0o700)
        bin_info = (stage / "bin").lstat()
        expected["bin"] = publication_directory(stage / "bin", bin_info)
        relative = "bin/tenetora.exe" if identity["GOOS"] == "windows" else "bin/tenetora"
        executable = stage / relative
        resources = inputs.get("cli/tenetora/platform-contracts.json", "")
        stamp = f"TENETORA_NATIVE_BUILD_V2|{version}|{commit}|{before}|{resources}|{index_base}|"
        # Keep the distributed image small. Local Go builds retain debugger
        # symbols, and the packaged CLI still embeds its full build identity.
        ldflags = "-s -w -X github.com/lcgyl/tenetora/internal/buildinfo.Stamp=" + stamp
        # The compiler writes only in the unpublished original source scene.
        # Public candidate leaves are created exclusively after sealed readback.
        compiled = frozen / (".candidate-build.exe" if os.name == "nt" else ".candidate-build")
        compiler_output = compiled if os.name == "nt" else executable
        invoke("build", "-trimpath", "-buildvcs=false", "-ldflags", ldflags,
            "-o", str(compiler_output), "./cmd/tenetora", cwd=frozen)
        if snapshot(discover())[0] != before:
            raise ValueError("Native source inputs changed while building the candidate.")
        if not resources:
            raise ValueError("Native build did not include the canonical platform contracts.")
        if os.name == "nt":
            # The compiler and source-input checks have completed while the
            # candidate tree is still private and contains only empty dirs.
            publish_new_directory(stage, output, expected=expected)
            stage = output
            windows_reserved = True
            executable = stage / relative
            pinned_directories.append(pin_windows_publication_directory(stage, stage_info))
            pinned_directories.append(pin_windows_publication_directory(stage / "bin", bin_info))
            compiled_bytes, _ = publication_file(compiled)
            verify_binary_target(compiled_bytes, identity["GOOS"], identity["GOARCH"])
            if publication_directory(stage) != expected["."] or publication_directory(stage / "bin") != expected["bin"]:
                raise PublicationChangedError(f"Native publication directory changed; preserve {stage}")
            with executable.open("xb") as destination:
                destination.write(compiled_bytes)
                destination.flush()
                os.fsync(destination.fileno())
                created_binary_info = os.fstat(destination.fileno())
        if publication_directory(stage) != expected["."] or publication_directory(stage / "bin") != expected["bin"]:
            raise PublicationChangedError(f"Native publication directory changed; preserve {stage}")
        if not stat.S_ISREG(executable.lstat().st_mode):
            raise PublicationChangedError(f"Native publication executable changed; preserve {stage}")
        executable.chmod(0o700)
        binary, expected[relative] = publication_file(executable)
        if os.name == "nt" and (binary != compiled_bytes or
                _publication_identity(executable.lstat()) != _publication_identity(created_binary_info)):
            raise PublicationChangedError(f"Native compiler output changed; preserve {stage}")
        verify_binary_target(binary, identity["GOOS"], identity["GOARCH"])
        # Development identity is explicit; no commit/tag is inferred from a
        # dirty checkout or substituted for the actual source-input digest.
        manifest = {"format": "tenetora-native-runtime-v1", "version": version,
            "os": identity["GOOS"], "arch": identity["GOARCH"], "source_sha256": before,
            "platform_resource_sha256": resources,
            "files": {relative: {"sha256": hashlib.sha256(binary).hexdigest(), "size": len(binary), "mode": 0o700}}}
        raw = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode()
        if publication_directory(stage) != expected["."]:
            raise PublicationChangedError(f"Native publication directory changed; preserve {stage}")
        with (stage / "manifest.json").open("xb") as destination:
            destination.write(raw)
            destination.flush()
            os.fsync(destination.fileno())
        selected, expected["manifest.json"] = publication_file(stage / "manifest.json")
        if selected != raw:
            raise PublicationChangedError(f"Native publication manifest changed; preserve {stage}")
        if os.name == "nt":
            check_publication(stage, expected)
        else:
            publish_new_directory(stage, output, expected=expected)
        activated = True
        result = {"format": manifest["format"], "version": manifest["version"], "os": identity["GOOS"],
            "arch": identity["GOARCH"], "manifest_sha256": hashlib.sha256(raw).hexdigest(), "source_sha256": before}
        if include_inputs:
            result["source_inputs"] = inputs
        return result
    except PublicationChangedError:
        preserve_stage = True
        raise
    finally:
        for descriptor in reversed(pinned_directories):
            if descriptor is not None:
                os.close(descriptor)
        if not activated and not preserve_stage:
            if os.name == "nt" and windows_reserved:
                # Public final-name scenes are retained on failure. Do not
                # release original handles and recurse by a mutable path.
                print(f"Native candidate incomplete; original output retained: {stage}", file=sys.stderr)
            else:
                cleanup_publication(stage, expected)
        remove_owned(frozen, frozen_info)


def native_contract(binary: Path, *args: str) -> dict:
    program = binary.expanduser().resolve(strict=True)
    result = subprocess.run(
        [str(program), "__release-contract", *args], capture_output=True,
        text=True, timeout=90, check=False,
    )
    if result.returncode != 0:
        raise ValueError(result.stderr.strip()[:3000] or "Native release contract rejected the input.")
    value = json.loads(result.stdout)
    if not isinstance(value, dict):
        raise ValueError("Native release contract returned an invalid result.")
    return value


def pack_bundle(bundle: Path, pin: str, platform: str, version: str, cli: Path, output: Path) -> dict:
    if platform not in TARGETS:
        raise ValueError("Use a declared native candidate platform.")
    bundle = bundle.resolve(strict=True)
    output = output.absolute()
    if output.exists() or output.is_symlink() or not output.parent.is_dir():
        raise ValueError("Native release output requires a new directory and an existing parent.")
    os_name, arch = platform.split("/")
    identity = native_contract(cli, "version", version)
    channel = identity["channel"]
    facts = native_contract(cli, "bundle", "--source-dir", str(bundle), "--sha256", pin,
                            "--os", os_name, "--arch", arch, "--version", version)
    if (identity["version"] != version or channel not in ("stable", "preview")
            or facts["manifest_sha256"] != pin or facts["os"] != os_name or facts["arch"] != arch
            or facts["version"] != version):
        raise ValueError("Native release verification and selected package differ.")
    artifact = f"tenetora-{version}-{os_name}-{arch}.zip"
    binary_name = "bin/tenetora.exe" if os_name == "windows" else "bin/tenetora"
    stage = Path(tempfile.mkdtemp(prefix=".native-release-", dir=output.parent))
    original = stage.lstat()
    preserve_stage = False
    try:
        expected = {".": publication_directory(stage, original)}
        target = stage / artifact
        with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
            for name, mode in (("manifest.json", 0o600), (binary_name, 0o700)):
                with (bundle / name).open("rb") as stream:
                    data = stream.read(64 * 1024 * 1024 + 1)
                if len(data) > 64 * 1024 * 1024:
                    raise ValueError("Native bundle member exceeds packaging size bound.")
                info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                info.create_system = 3
                info.external_attr = (0o100000 | mode) << 16
                archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
        zip_raw, expected[artifact] = publication_file(target)
        zip_sha = hashlib.sha256(zip_raw).hexdigest()
        descriptor = {
            "format": "tenetora-native-release-v1", "channel": channel, "version": version,
            "os": os_name, "arch": arch, "manifest_sha256": pin, "zip_sha256": zip_sha,
            "zip_size": target.stat().st_size, "zip_key": artifact,
        }
        descriptor_path = stage / f"{os_name}-{arch}.json"
        descriptor_raw = (json.dumps(descriptor, sort_keys=True, indent=2) + "\n").encode()
        descriptor_path.write_bytes(descriptor_raw)
        selected, expected[descriptor_path.name] = publication_file(descriptor_path)
        if selected != descriptor_raw:
            raise PublicationChangedError(f"Native publication descriptor changed; preserve {stage}")
        verified = native_contract(cli, "archive", "--zip-file", str(target), "--sha256", zip_sha,
                                   "--release-descriptor-file", str(descriptor_path),
                                   "--channel", channel, "--os", os_name, "--arch", arch)
        if (verified["source_sha256"] != facts["source_sha256"] or verified["binary_sha256"] != facts["binary_sha256"]
                or verified.get("release_index_base") != facts.get("release_index_base")):
            raise ValueError("ZIP consumes different native source or executable bytes.")
        publish_new_directory(stage, output, expected=expected)
        return descriptor | {"source_sha256": verified["source_sha256"], "commit": verified["commit"]}
    except PublicationChangedError:
        preserve_stage = True
        raise
    finally:
        try:
            current = stage.lstat()
        except FileNotFoundError:
            current = None
        if not preserve_stage and current is not None:
            cleanup_publication(stage, expected)


def main_pack(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Package a verified native artifact for offline review.")
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--platform", choices=TARGETS, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--native-cli", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        result = pack_bundle(args.bundle, args.manifest_sha256, args.platform, args.version, args.native_cli, args.output_dir)
    except (ValueError, OSError, subprocess.TimeoutExpired) as error:
        print(f"Native release package rejected: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


def main() -> int:
    if sys.argv[1:2] == ["archive"]:
        return main_pack(sys.argv[2:])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--platform", choices=TARGETS, help="Explicit OS/CPU target. Defaults to the SDK's native platform.")
    parser.add_argument("--version", default="0.0.0-go-dev", help="Explicit candidate version.")
    parser.add_argument("--commit", default="unknown", help="Full frozen source commit for a release build.")
    parser.add_argument("--index-base", default="", help="Optional default HTTPS index for subsequent Go upgrades.")
    args = parser.parse_args()
    try:
        result = build(args.go, args.output, args.platform, args.version, args.commit, index_base=args.index_base)
    except (ValueError, OSError) as error:
        print(f"Native candidate build failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
