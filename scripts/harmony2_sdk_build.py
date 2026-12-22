#!/usr/bin/env python3
"""Owner-authorized six-target native build driver for the Harmony2 embedded SDK.

Consumes:
  - Encrypted private Harmony2 source bundle (assembled from repo secrets into
    an ephemeral 0600 file and authenticated with AES-256-GCM).
  - Pinned upstream vlang/v source tag built natively on the runner.

Produces ONLY:
  - AES-256-GCM encrypted SDK envelope (.aesgcm + .manifest.json)
  - Bounded public build receipt (harmony2-build-<target>.json)
  - On failure, AES-256-GCM encrypted diagnostics (failure-<target>.{aesgcm,manifest.json})

Never emits secrets, private source, or raw compiler logs to stdout/stderr or
public artifacts.
"""

import argparse
import base64
from datetime import datetime, timezone
import gzip
import hashlib
import io
import json
import lzma
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import probe  # noqa: E402
from sdk_artifacts import ArtifactError, canonical, digest  # noqa: E402

V_REPO_URL = "https://github.com/vlang/v.git"
MAX_SOURCE_ARCHIVE = 8 * 1024 * 1024
MAX_SOURCE_EXPANDED = 64 * 1024 * 1024
MAX_SDK_ARCHIVE = 64 * 1024 * 1024
MAX_SDK_EXPANDED = 256 * 1024 * 1024
MAX_FAILURE_LOG = 8 * 1024 * 1024
MAX_CHUNKS = 32
MAX_CHUNK_CHARS = 30000
HEADER_REL = "include/harmony2/harmony2_embedded.h"
MANIFEST_REL = "harmony2-sdk-manifest.json"
SEMVER_RE = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
V_TAG_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z._-]{0,63}")


class BuildFailure(Exception):
    def __init__(self, phase, code, message, log_text=""):
        self.phase = phase
        self.code = code
        self.log_text = log_text
        super().__init__(message)


def sha256_file(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def harmony2_key():
    try:
        key = base64.b64decode(os.environ.get("HARMONY2_ARTIFACT_KEY", ""), validate=True)
    except ValueError:
        raise ArtifactError("Harmony2 artifact key is invalid") from None
    if len(key) != 32:
        raise ArtifactError("Harmony2 artifact key must contain 32 bytes")
    return key


def validate_revision(value):
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{40}", value) is None:
        raise BuildFailure("validate_inputs", "invalid_revision", "Source revision must be 40 lowercase hex chars")
    return value


def validate_semver(value):
    match = SEMVER_RE.fullmatch(value) if isinstance(value, str) and len(value) <= 128 else None
    if not match or (
        match[4] and any(p.isdigit() and len(p) > 1 and p.startswith("0") for p in match[4].split("."))
    ):
        raise BuildFailure("validate_inputs", "invalid_version", "SDK version must be exact SemVer")
    return value


def validate_v_tag(value):
    if not isinstance(value, str) or V_TAG_RE.fullmatch(value) is None or ".." in value:
        raise BuildFailure("validate_inputs", "invalid_v_tag", "V compiler tag is invalid")
    return value


def clean_child_env(base_env):
    drop_exact = {
        "HARMONY2_ARTIFACT_KEY",
        "HARMONY2_INPUT_CHUNK",
        "BLOOM_ARTIFACT_KEY",
        "STARBOUND_ARTIFACT_KEY",
        "GH_TOKEN",
        "GITHUB_TOKEN",
    }
    return {
        k: v
        for k, v in base_env.items()
        if k not in drop_exact
        and not k.startswith("HARMONY2_SRC_")
        and not k.startswith("BLOOM_SDK_")
        and not k.startswith("STARBOUND_SRC_")
    }


def append_source_chunk(path, index, chunk, count):
    if not (1 <= count <= MAX_CHUNKS and 1 <= index <= MAX_CHUNKS):
        raise ArtifactError("Harmony2 source chunk index or count is invalid")
    if index > count:
        if chunk:
            raise ArtifactError("Unexpected extra Harmony2 source chunk")
        return
    if (
        not isinstance(chunk, str)
        or not chunk
        or len(chunk) > MAX_CHUNK_CHARS
        or re.fullmatch(r"[A-Za-z0-9+/=]+", chunk) is None
    ):
        raise ArtifactError("Harmony2 source chunk is invalid")
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise ArtifactError("Harmony2 source assembly path must not be a symlink")
    if index == 1:
        path.write_text("", encoding="ascii")
        if os.name != "nt":
            path.chmod(0o600)
    if not path.is_file():
        raise ArtifactError("Harmony2 source assembly file missing")
    with path.open("a", encoding="ascii") as handle:
        handle.write(chunk)
    if path.stat().st_size > (MAX_SOURCE_ARCHIVE + 28) * 2:
        raise ArtifactError("Harmony2 source assembly exceeds bound")


def encrypt_blob(payload, metadata_dict, key=None):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    metadata = canonical(metadata_dict)
    nonce = os.urandom(12)
    ciphertext = nonce + AESGCM(harmony2_key() if key is None else key).encrypt(nonce, payload, metadata)
    return ciphertext, metadata


def pack_source_archive(repo_path, source_revision, sdk_version, out_dir, chunk_size=28000):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    repo_path = Path(repo_path).resolve()
    source_revision = validate_revision(source_revision)
    sdk_version = validate_semver(sdk_version)
    if not (1024 <= chunk_size <= MAX_CHUNK_CHARS):
        raise ArtifactError("chunk-size must be between 1024 and 30000 characters")
    key = harmony2_key()

    head = subprocess.run(
        ["git", "-C", str(repo_path), "cat-file", "-t", source_revision],
        capture_output=True,
        text=True,
        check=False,
    )
    if head.returncode != 0 or head.stdout.strip() != "commit":
        raise ArtifactError("Revision is not a commit in the specified repository")

    archived = subprocess.run(
        ["git", "-C", str(repo_path), "archive", "--format=tar", source_revision],
        capture_output=True,
        check=False,
    )
    if archived.returncode != 0:
        raise ArtifactError("git archive failed for requested revision")
    raw_tar = archived.stdout
    if len(raw_tar) > MAX_SOURCE_EXPANDED:
        raise ArtifactError("Uncompressed source tar exceeds bound")

    compressed = lzma.compress(raw_tar, preset=6)
    if len(compressed) > MAX_SOURCE_ARCHIVE:
        raise ArtifactError("Compressed source archive exceeds bound")

    aad = canonical(
        {
            "kind": "harmony2-source",
            "source_revision": source_revision,
            "sdk_version": sdk_version,
        }
    )
    nonce = os.urandom(12)
    ciphertext = nonce + AESGCM(key).encrypt(nonce, compressed, aad)
    encoded = base64.b64encode(ciphertext).decode("ascii")
    chunks = [encoded[i : i + chunk_size] for i in range(0, len(encoded), chunk_size)]
    if len(chunks) > MAX_CHUNKS:
        raise ArtifactError(f"Encoded archive needs {len(chunks)} chunks (max {MAX_CHUNKS})")

    out_dir = Path(out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        out_dir.chmod(0o700)
    bundle_path = out_dir / "harmony2-source.aesgcm"
    bundle_path.write_bytes(ciphertext)
    if os.name != "nt":
        bundle_path.chmod(0o600)

    chunk_files = []
    for idx, chunk in enumerate(chunks, start=1):
        name = f"HARMONY2_SRC_{idx:02d}"
        cpath = out_dir / name
        cpath.write_text(chunk, encoding="ascii")
        if os.name != "nt":
            cpath.chmod(0o600)
        chunk_files.append(name)

    return {
        "source_revision": source_revision,
        "sdk_version": sdk_version,
        "raw_tar_bytes": len(raw_tar),
        "compressed_bytes": len(compressed),
        "ciphertext_bytes": len(ciphertext),
        "sha256": digest(ciphertext),
        "chunks": len(chunks),
        "chunk_size": chunk_size,
        "chunk_files": chunk_files,
        "bundle_file": bundle_path.name,
    }


def decrypt_source_bundle(encoded_path, expected_sha256, source_revision, sdk_version, destination):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    if not isinstance(expected_sha256, str) or re.fullmatch(r"[0-9a-f]{64}", expected_sha256) is None:
        raise BuildFailure("decrypt_source", "invalid_source_sha", "HARMONY2_SRC_SHA256 must be 64 lowercase hex chars")
    encoded = Path(encoded_path)
    if encoded.is_symlink() or not encoded.is_file():
        raise BuildFailure("decrypt_source", "source_missing", "Assembled source input missing")
    try:
        ciphertext = base64.b64decode(encoded.read_bytes(), validate=True)
    except ValueError:
        raise BuildFailure("decrypt_source", "source_b64_invalid", "Assembled source base64 invalid") from None
    if len(ciphertext) <= 28 or len(ciphertext) > MAX_SOURCE_ARCHIVE + 28:
        raise BuildFailure("decrypt_source", "source_size_invalid", "Encrypted source size out of bounds")
    if digest(ciphertext) != expected_sha256:
        raise BuildFailure("decrypt_source", "source_sha_mismatch", "Encrypted source SHA-256 mismatch")

    aad = canonical(
        {
            "kind": "harmony2-source",
            "source_revision": source_revision,
            "sdk_version": sdk_version,
        }
    )
    try:
        compressed = AESGCM(harmony2_key()).decrypt(ciphertext[:12], ciphertext[12:], aad)
    except Exception:
        raise BuildFailure("decrypt_source", "source_auth_failed", "Source AES-GCM authentication failed") from None

    try:
        with lzma.LZMAFile(io.BytesIO(compressed)) as dec:
            expanded = dec.read(MAX_SOURCE_EXPANDED + 1)
    except (EOFError, lzma.LZMAError):
        raise BuildFailure("decrypt_source", "source_decompress_failed", "Source decompression failed") from None
    if len(expanded) > MAX_SOURCE_EXPANDED:
        raise BuildFailure("decrypt_source", "source_expanded_oversized", "Expanded source exceeds bound")

    dest = Path(destination)
    if dest.is_symlink() or (dest.exists() and any(dest.iterdir())):
        raise BuildFailure("decrypt_source", "source_dest_invalid", "Source extraction directory must be new and empty")
    dest.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        dest.chmod(0o700)
    resolved_dest = dest.resolve()

    with tarfile.open(fileobj=io.BytesIO(expanded), mode="r:") as archive:
        for member in archive.getmembers():
            name = member.name
            while name.startswith("./"):
                name = name[2:]
            if not name or name == ".":
                continue
            posix = PurePosixPath(name)
            if (
                posix.is_absolute()
                or ".." in posix.parts
                or "\\" in name
                or ":" in name
                or member.issym()
                or member.islnk()
            ):
                raise BuildFailure("decrypt_source", "unsafe_archive_member", "Unsafe member in source archive")
            target = (resolved_dest / Path(*posix.parts)).resolve()
            if not target.is_relative_to(resolved_dest):
                raise BuildFailure("decrypt_source", "archive_escape", "Source archive member escapes root")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                stream = archive.extractfile(member)
                if stream is None:
                    raise BuildFailure("decrypt_source", "unsafe_archive_member", "Unreadable file in source archive")
                target.write_bytes(stream.read(member.size + 1))
                if os.name != "nt":
                    target.chmod(0o700 if (member.mode & 0o111) else 0o600)
    return resolved_dest


def run_captured(command, phase, code, cwd=None, env=None, timeout=1200):
    try:
        proc = subprocess.run(
            command,
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
            shell=False,
        )
    except subprocess.TimeoutExpired as exc:
        out = (exc.stdout or "") + "\n" + (exc.stderr or "")
        raise BuildFailure(phase, code + "_timeout", f"{phase} timed out after {timeout}s", out) from exc
    except OSError as exc:
        raise BuildFailure(phase, code + "_spawn", f"{phase} executable unavailable", str(exc)) from exc
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    if proc.returncode != 0:
        raise BuildFailure(phase, code, f"{phase} exited with code {proc.returncode}", combined)
    return proc.stdout, combined


V_RELEASE_ASSETS = {
    "x86_64-unknown-linux-gnu": "v_linux.zip",
    "aarch64-unknown-linux-gnu": "v_linux_arm64.zip",
    "x86_64-apple-darwin": "v_macos_x86_64.zip",
    "aarch64-apple-darwin": "v_macos_arm64.zip",
    "x86_64-pc-windows-msvc": "v_windows.zip",
    # V 0.5.3+ ships an official native windows_arm64 zip.
    "aarch64-pc-windows-msvc": "v_windows_arm64.zip",
}


def install_v_compiler(v_tag, expected_os, target, work_dir, child_env):
    """Download the official prebuilt V release zip for v_tag (avoids vc HEAD drift)."""
    import urllib.request
    import zipfile

    asset = V_RELEASE_ASSETS.get(target)
    if not asset:
        raise BuildFailure("install_v", "v_asset_missing", f"No V release asset mapped for {target}")
    url = f"https://github.com/vlang/v/releases/download/{v_tag}/{asset}"
    zip_path = work_dir / asset
    v_dir = work_dir / "vlang"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "harmony2-sdk-builder/1.0"})
        with urllib.request.urlopen(req, timeout=180) as resp:
            zip_path.write_bytes(resp.read())
    except Exception as exc:
        raise BuildFailure("install_v", "v_download_failed", f"Failed to download {asset}", str(exc)) from exc

    v_dir.mkdir(parents=True, exist_ok=True)
    if expected_os == "Windows":
        try:
            with zipfile.ZipFile(zip_path, "r") as zf:
                zf.extractall(v_dir)
        except Exception as exc:
            raise BuildFailure("install_v", "v_extract_failed", f"Failed to extract {asset}", str(exc)) from exc
    else:
        run_captured(
            ["unzip", "-q", str(zip_path), "-d", str(v_dir)],
            "install_v",
            "v_extract_failed",
            cwd=work_dir,
            env=child_env,
            timeout=180,
        )

    # Official zips contain a single top-level `v/` directory.
    inner = v_dir / "v"
    root = inner if inner.is_dir() else v_dir
    v_exe = root / ("v.exe" if expected_os == "Windows" else "v")
    if not v_exe.is_file():
        raise BuildFailure("install_v", "v_binary_missing", f"Extracted V binary missing at {v_exe.name}")
    if expected_os != "Windows":
        v_exe.chmod(0o755)
    patch_v_json2_enum_codegen(root, v_tag)
    return v_exe


def patch_v_json2_enum_codegen(v_root, v_tag):
    """Fix V 0.5.3 generic decode_struct_field enum pointer type mismatch."""
    decode_v = Path(v_root) / "vlib/json2/decode.v"
    if not decode_v.is_file():
        raise BuildFailure("install_v", "v_json2_missing", f"V {v_tag} missing vlib/json2/decode.v")
    text = decode_v.read_text(encoding="utf-8").replace("\r\n", "\n")
    already = "$else $if F.unaliased_typ is $enum {\n\t\t\tmut decoded_enum := unsafe { *field }"
    if already in text:
        return
    old = "\t\t} $else {\n\t\t\tmut target := unsafe { field }\n\t\t\tdecoder.decode_value(mut target)!\n\t\t}"
    new = (
        "\t\t} $else $if F.unaliased_typ is $enum {\n"
        "\t\t\tmut decoded_enum := unsafe { *field }\n"
        "\t\t\tdecoder.decode_value(mut decoded_enum)!\n"
        "\t\t\tunsafe {\n"
        "\t\t\t\t*field = decoded_enum\n"
        "\t\t\t}\n"
        "\t\t} $else {\n"
        "\t\t\tmut target := unsafe { field }\n"
        "\t\t\tdecoder.decode_value(mut target)!\n"
        "\t\t}"
    )
    if text.count(old) != 1:
        raise BuildFailure(
            "install_v",
            "v_json2_patch_failed",
            f"Expected exact decode_struct_field branch once in V {v_tag} vlib/json2/decode.v (found {text.count(old)})",
        )
    decode_v.write_text(text.replace(old, new, 1), encoding="utf-8")


def validate_sdk_manifest(manifest, target, sdk_version, source_revision):
    if not isinstance(manifest, dict):
        raise ArtifactError("Harmony2 SDK envelope manifest must be an object")
    expected_os = "Windows" if "windows" in target else "Darwin" if "apple" in target else "Linux"
    expected_arch = "aarch64" if target.startswith("aarch64-") else "x86_64"
    expected_lib = "lib/harmony2.lib" if expected_os == "Windows" else "lib/libharmony2.a"
    if (
        manifest.get("schema_version") != 1
        or manifest.get("kind") != "harmony2-embedded-sdk"
        or manifest.get("target") != target
        or manifest.get("sdk_version") != sdk_version
        or manifest.get("source_revision") != source_revision
        or manifest.get("abi")
        != {"os": expected_os, "arch": expected_arch, "pointer_width": 64, "endianness": "little"}
    ):
        raise ArtifactError("Harmony2 SDK envelope identity or ABI mismatch")
    smoke = manifest.get("smoke_test", {})
    if not isinstance(smoke, dict) or smoke.get("verified") is not True:
        raise ArtifactError("Harmony2 SDK smoke test is not verified")
    files = manifest.get("files")
    allowed = {expected_lib, HEADER_REL, MANIFEST_REL}
    if not isinstance(files, list) or len(files) != len(allowed):
        raise ArtifactError("Harmony2 SDK file inventory count invalid")
    seen = set()
    total = 0
    for item in files:
        if not isinstance(item, dict):
            raise ArtifactError("Harmony2 SDK inventory entry must be an object")
        name, size, checksum = item.get("path"), item.get("bytes"), item.get("sha256")
        if (
            name not in allowed
            or name in seen
            or type(size) is not int
            or not 0 < size <= MAX_SDK_ARCHIVE
            or not isinstance(checksum, str)
            or re.fullmatch(r"[0-9a-f]{64}", checksum) is None
        ):
            raise ArtifactError("Harmony2 SDK inventory entry invalid")
        seen.add(name)
        total += size
    if seen != allowed or total > MAX_SDK_EXPANDED:
        raise ArtifactError("Harmony2 SDK inventory incomplete or oversized")
    return manifest


def make_sdk_envelope(files_map, identity):
    manifest = dict(
        identity,
        schema_version=1,
        kind="harmony2-embedded-sdk",
        files=[{"path": name, "bytes": len(data), "sha256": digest(data)} for name, data in sorted(files_map.items())],
    )
    validate_sdk_manifest(manifest, identity["target"], identity["sdk_version"], identity["source_revision"])
    metadata = canonical(manifest)
    stream = io.BytesIO()
    with gzip.GzipFile(filename="", fileobj=stream, mode="wb", mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for name, data in sorted(dict(files_map, **{"manifest.json": metadata}).items()):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o600
                info.mtime = 0
                archive.addfile(info, io.BytesIO(data))
    payload = stream.getvalue()
    if len(payload) > MAX_SDK_ARCHIVE:
        raise BuildFailure("encrypt_sdk", "sdk_archive_oversized", "Compressed SDK archive exceeds bound")
    ciphertext, _ = encrypt_blob(payload, manifest)
    return ciphertext, metadata, manifest


def write_encrypted_failure(output_dir, target, sdk_version, source_revision, v_tag, phase, code, log_text):
    raw = f"phase={phase}\ncode={code}\n---\n{log_text}".encode("utf-8", errors="replace")
    raw = raw[-MAX_FAILURE_LOG:]
    meta = {
        "schema_version": 1,
        "purpose": "harmony2_private_build_diagnostics",
        "target": target,
        "sdk_version": sdk_version,
        "source_revision": source_revision,
        "v_tag": v_tag,
        "phase": phase,
        "code": code,
        "bytes": len(raw),
    }
    ciphertext, metadata = encrypt_blob(raw, meta)
    stem = f"failure-{target}"
    (output_dir / f"{stem}.aesgcm").write_bytes(ciphertext)
    (output_dir / f"{stem}.manifest.json").write_bytes(metadata)
    return {"ciphertext": f"{stem}.aesgcm", "manifest": f"{stem}.manifest.json", "bytes": len(raw)}


def cmd_build(args):
    if os.name != "nt":
        os.umask(0o077)
    runner = args.runner
    expected_os, expected_arch, target = probe.TARGETS[runner]
    output_dir = Path(args.output).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    receipt = {
        "schema_version": 1,
        "runner": runner,
        "target": target,
        "sdk_version": args.version,
        "source_revision": args.revision,
        "v_tag": args.v_tag,
        "status": "failed",
        "phase": "init",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    try:
        source_revision = validate_revision(args.revision)
        sdk_version = validate_semver(args.version)
        v_tag = validate_v_tag(args.v_tag)

        identity = probe.machine_identity()
        probe.validate_native(
            runner,
            identity["os"],
            identity["native_arch"],
            identity["process_arch"],
            identity["translated"],
        )
        receipt["native_identity"] = identity

        with tempfile.TemporaryDirectory(prefix="harmony2-sdk-") as tmp_str:
            work_dir = Path(tmp_str)
            receipt["phase"] = "decrypt_source"
            src_dir = decrypt_source_bundle(
                args.source_file,
                os.environ.get("HARMONY2_SRC_SHA256", ""),
                source_revision,
                sdk_version,
                work_dir / "src",
            )

            base_env = (
                probe.windows_compiler_env(expected_arch)
                if expected_os == "Windows"
                else os.environ.copy()
            )
            child_env = clean_child_env(base_env)

            receipt["phase"] = "install_v"
            v_exe = install_v_compiler(v_tag, expected_os, target, work_dir, child_env)
            v_version_out, _ = run_captured(
                [str(v_exe), "version"],
                "install_v",
                "v_version_failed",
                cwd=work_dir,
                env=child_env,
                timeout=30,
            )
            receipt["v_version"] = v_version_out.strip()[:120]

            vmodules_dir = work_dir / "vmodules"
            vmodules_dir.mkdir(parents=True, exist_ok=True)
            build_env = dict(child_env)
            build_env["V"] = str(v_exe)
            build_env["VMODULES"] = str(vmodules_dir)
            build_env["HARMONY2_SOURCE_REVISION"] = source_revision
            build_env["HARMONY2_SDK_VERSION"] = sdk_version

            receipt["phase"] = "build_embedded_sdk"
            run_captured(
                [sys.executable, "scripts/build_embedded_sdk.py", "--target", target, "--verify"],
                "build_embedded_sdk",
                "sdk_build_failed",
                cwd=src_dir,
                env=build_env,
                timeout=1200,
            )

            receipt["phase"] = "validate_outputs"
            dist_dir = src_dir / "dist" / "embedded-sdk" / target
            lib_rel = "lib/harmony2.lib" if expected_os == "Windows" else "lib/libharmony2.a"
            lib_path = dist_dir / lib_rel
            header_path = dist_dir / HEADER_REL
            sdk_manifest_path = dist_dir / MANIFEST_REL

            for rel, path in ((lib_rel, lib_path), (HEADER_REL, header_path), (MANIFEST_REL, sdk_manifest_path)):
                if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
                    raise BuildFailure(
                        "validate_outputs",
                        "sdk_output_missing",
                        f"Expected SDK output missing or empty: {rel}",
                    )

            sdk_manifest = json.loads(sdk_manifest_path.read_text(encoding="utf-8"))
            smoke = sdk_manifest.get("smoke_test", {}) if isinstance(sdk_manifest, dict) else {}
            if smoke.get("verified") is not True:
                raise BuildFailure(
                    "validate_outputs",
                    "smoke_not_verified",
                    "harmony2-sdk-manifest.json did not record smoke_test.verified == true",
                )

            files_map = {
                lib_rel: lib_path.read_bytes(),
                HEADER_REL: header_path.read_bytes(),
                MANIFEST_REL: sdk_manifest_path.read_bytes(),
            }
            if len(files_map[lib_rel]) > MAX_SDK_ARCHIVE:
                raise BuildFailure("validate_outputs", "sdk_lib_oversized", "Static library exceeds size bound")

            receipt["phase"] = "encrypt_sdk"
            envelope_identity = {
                "sdk_version": sdk_version,
                "source_revision": source_revision,
                "v_tag": v_tag,
                "target": target,
                "abi": {
                    "os": expected_os,
                    "arch": expected_arch,
                    "pointer_width": 64,
                    "endianness": "little",
                },
                "smoke_test": {
                    "verified": True,
                    "link_ok": bool(smoke.get("link_ok", True)),
                    "run_ok": bool(smoke.get("run_ok", True)),
                },
            }
            ciphertext, metadata, _ = make_sdk_envelope(files_map, envelope_identity)
            stem = f"harmony2-sdk-{sdk_version}-{target}"
            (output_dir / f"{stem}.aesgcm").write_bytes(ciphertext)
            (output_dir / f"{stem}.manifest.json").write_bytes(metadata)

            receipt.update(
                status="passed",
                phase="completed",
                artifact_name=stem,
                archive_path=lib_rel,
                archive_bytes=len(files_map[lib_rel]),
                archive_sha256=digest(files_map[lib_rel]),
                header_sha256=digest(files_map[HEADER_REL]),
                sdk_manifest_sha256=digest(files_map[MANIFEST_REL]),
                exported_symbols_count=len(sdk_manifest.get("exported_symbols", [])),
                smoke_test_verified=True,
                encrypted_bundle={
                    "stem": stem,
                    "ciphertext_sha256": digest(ciphertext),
                    "manifest_sha256": digest(metadata),
                },
            )
    except BuildFailure as exc:
        receipt["phase"] = exc.phase
        receipt["error_code"] = exc.code
        receipt["error"] = f"Harmony2 SDK build failed during {exc.phase} ({exc.code})"
        try:
            receipt["encrypted_failure_log"] = write_encrypted_failure(
                output_dir,
                target,
                str(args.version),
                str(args.revision),
                str(args.v_tag),
                exc.phase,
                exc.code,
                exc.log_text,
            )
        except Exception:
            receipt["encrypted_failure_log"] = {"status": "unavailable"}
    except (ArtifactError, OSError, ValueError, RuntimeError, probe.ProbeError):
        receipt["error_code"] = "harmony2_sdk_driver_failed"
        receipt["error"] = f"Harmony2 SDK build failed during {receipt['phase']}"
        try:
            receipt["encrypted_failure_log"] = write_encrypted_failure(
                output_dir,
                target,
                str(args.version),
                str(args.revision),
                str(args.v_tag),
                receipt["phase"],
                "harmony2_sdk_driver_failed",
                "",
            )
        except Exception:
            receipt["encrypted_failure_log"] = {"status": "unavailable"}

    receipt_path = output_dir / f"harmony2-build-{target}.json"
    receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(receipt, indent=2, sort_keys=True))
    return 0 if receipt["status"] == "passed" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    app = sub.add_parser("append-source")
    app.add_argument("--start", type=int, required=True)
    app.add_argument("--end", type=int, required=True)
    app.add_argument("--file", type=Path, required=True)

    pack = sub.add_parser("pack-source")
    pack.add_argument("--repo", type=Path, required=True)
    pack.add_argument("--revision", required=True)
    pack.add_argument("--version", required=True)
    pack.add_argument("--out-dir", type=Path, required=True)
    pack.add_argument("--chunk-size", type=int, default=28000)

    bld = sub.add_parser("build")
    bld.add_argument("--runner", choices=sorted(probe.TARGETS), required=True)
    bld.add_argument("--revision", required=True)
    bld.add_argument("--version", required=True)
    bld.add_argument("--v-tag", default="0.5.2")
    bld.add_argument("--source-file", type=Path, required=True)
    bld.add_argument("--output", type=Path, required=True)

    args = parser.parse_args()
    if args.command == "append-source":
        count = int(os.environ.get("HARMONY2_SRC_CHUNKS", "0"))
        for idx in range(args.start, args.end + 1):
            append_source_chunk(args.file, idx, os.environ.get(f"HARMONY2_SRC_{idx:02d}", ""), count)
        return 0
    if args.command == "pack-source":
        summary = pack_source_archive(args.repo, args.revision, args.version, args.out_dir, args.chunk_size)
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0
    return cmd_build(args)


if __name__ == "__main__":
    raise SystemExit(main())
