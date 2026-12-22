#!/usr/bin/env python3
"""Owner-authorized native six-target build, test, packaging, and installer
lifecycle qualification driver for starbound-rs.

Consumes:
  - Encrypted private starbound-rs source bundle (assembled from repo secrets
    into an ephemeral 0600 file and authenticated with AES-256-GCM).
  - Official BloomDB 0.2.0-alpha.1 encrypted SDK artifact from bloom-sdk.yml
    (run 50175126335).
  - Encrypted Harmony2 embedded SDK artifact from harmony2-sdk.yml.

Produces ONLY:
  - AES-256-GCM encrypted standalone binary + packages + qualification bundle
    (starbound-rs-<version>-<target>.{aesgcm,manifest.json})
  - Bounded public build/qualification receipt (starbound-rs-build-<target>.json)
  - On failure, AES-256-GCM encrypted diagnostics (failure-<target>.{aesgcm,manifest.json})

Never emits secrets, tokens, private source, or raw compiler logs into
stdout/stderr or public files.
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
import tomllib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import probe  # noqa: E402
from sdk_artifacts import (  # noqa: E402
    ArtifactError,
    canonical,
    digest,
    native_executable_arch,
    unpack_envelope,
)

BLOOM_SDK_VERSION = "0.2.0-alpha.1"
# Verified against bloom-sdk.yml run 50175126335 (profiles/bloom-sdk-input.json @ 0f134d87)
# and scripts/memoryd_release_build.py.
BLOOM_SDK_SOURCE_INPUT_SHA256 = (
    "8fda0eb8c2efc6152f29409abbec155d5ee7ef0f60a7ae33978a820bcc31adfa"
)
HARMONY2_HEADER_REL = "include/harmony2/harmony2_embedded.h"
HARMONY2_MANIFEST_REL = "harmony2-sdk-manifest.json"
HARMONY2_MAX_ARCHIVE = 64 * 1024 * 1024
HARMONY2_MAX_EXPANDED = 256 * 1024 * 1024

MAX_SOURCE_ARCHIVE = 8 * 1024 * 1024
MAX_SOURCE_EXPANDED = 64 * 1024 * 1024
MAX_BUNDLE_ARCHIVE = 192 * 1024 * 1024
MAX_FAILURE_LOG = 8 * 1024 * 1024
MAX_CHUNKS = 48
MAX_CHUNK_CHARS = 30000

MACOS_PKG_ID = "network.multivac.backstack.starbound-server-rs"
SEMVER_RE = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)


class QualificationFailure(Exception):
    def __init__(self, phase, message, log_text=""):
        self.phase = phase
        self.log_text = log_text
        super().__init__(message)


def sha256_file(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _b64_key(env_name, label):
    try:
        key = base64.b64decode(os.environ.get(env_name, ""), validate=True)
    except ValueError:
        raise ArtifactError(f"{label} key is invalid") from None
    if len(key) != 32:
        raise ArtifactError(f"{label} key must contain 32 bytes")
    return key


def starbound_key():
    return _b64_key("STARBOUND_ARTIFACT_KEY", "starbound-rs artifact")


def harmony2_key():
    return _b64_key("HARMONY2_ARTIFACT_KEY", "Harmony2 artifact")


def validate_revision(value):
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{40}", value) is None:
        raise QualificationFailure("validate_inputs", "Source revision must be 40 lowercase hex chars")
    return value


def validate_semver(value, label="version"):
    match = SEMVER_RE.fullmatch(value) if isinstance(value, str) and len(value) <= 128 else None
    if not match or (
        match[4] and any(p.isdigit() and len(p) > 1 and p.startswith("0") for p in match[4].split("."))
    ):
        raise QualificationFailure("validate_inputs", f"{label} must be exact SemVer")
    return value


def clean_child_env(base_env):
    drop_exact = {
        "STARBOUND_ARTIFACT_KEY",
        "STARBOUND_INPUT_CHUNK",
        "BLOOM_ARTIFACT_KEY",
        "HARMONY2_ARTIFACT_KEY",
        "HARMONY2_INPUT_CHUNK",
        "GH_TOKEN",
        "GITHUB_TOKEN",
    }
    return {
        k: v
        for k, v in base_env.items()
        if k not in drop_exact
        and not k.startswith("STARBOUND_SRC_")
        and not k.startswith("BLOOM_SDK_")
        and not k.startswith("HARMONY2_SRC_")
    }


def append_source_chunk(path, index, chunk, count):
    if not (1 <= count <= MAX_CHUNKS and 1 <= index <= MAX_CHUNKS):
        raise ArtifactError("starbound-rs private source chunk index or count is invalid")
    if index > count:
        if chunk:
            raise ArtifactError("Unexpected extra starbound-rs source chunk")
        return
    if (
        not isinstance(chunk, str)
        or not chunk
        or len(chunk) > MAX_CHUNK_CHARS
        or re.fullmatch(r"[A-Za-z0-9+/=]+", chunk) is None
    ):
        raise ArtifactError("starbound-rs private source chunk is invalid")
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise ArtifactError("starbound-rs private source path must not be a symlink")
    if index == 1:
        path.write_text("", encoding="ascii")
        if os.name != "nt":
            path.chmod(0o600)
    if not path.is_file():
        raise ArtifactError("starbound-rs private source assembly file missing")
    with path.open("a", encoding="ascii") as handle:
        handle.write(chunk)
    if path.stat().st_size > (MAX_SOURCE_ARCHIVE + 28) * 2:
        raise ArtifactError("starbound-rs private source assembly exceeds bound")


def encrypt_blob(payload, metadata_dict, key=None):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    metadata = canonical(metadata_dict)
    nonce = os.urandom(12)
    ciphertext = nonce + AESGCM(starbound_key() if key is None else key).encrypt(nonce, payload, metadata)
    return ciphertext, metadata


def pack_source_archive(repo_path, source_revision, version, out_dir, chunk_size=28000):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    repo_path = Path(repo_path).resolve()
    source_revision = validate_revision(source_revision)
    version = validate_semver(version)
    if not (1024 <= chunk_size <= MAX_CHUNK_CHARS):
        raise ArtifactError("chunk-size must be between 1024 and 30000 characters")
    key = starbound_key()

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
            "kind": "starbound-rs-source",
            "source_revision": source_revision,
            "version": version,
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
    bundle_path = out_dir / "starbound-source.aesgcm"
    bundle_path.write_bytes(ciphertext)
    if os.name != "nt":
        bundle_path.chmod(0o600)

    chunk_files = []
    for idx, chunk in enumerate(chunks, start=1):
        name = f"STARBOUND_SRC_{idx:02d}"
        cpath = out_dir / name
        cpath.write_text(chunk, encoding="ascii")
        if os.name != "nt":
            cpath.chmod(0o600)
        chunk_files.append(name)

    return {
        "source_revision": source_revision,
        "version": version,
        "raw_tar_bytes": len(raw_tar),
        "compressed_bytes": len(compressed),
        "ciphertext_bytes": len(ciphertext),
        "sha256": digest(ciphertext),
        "chunks": len(chunks),
        "chunk_size": chunk_size,
        "chunk_files": chunk_files,
        "bundle_file": bundle_path.name,
    }


def decrypt_source_bundle(encoded_path, expected_sha256, source_revision, version, destination):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    if not isinstance(expected_sha256, str) or re.fullmatch(r"[0-9a-f]{64}", expected_sha256) is None:
        raise QualificationFailure("decrypt_source", "STARBOUND_SRC_SHA256 must be 64 lowercase hex chars")
    encoded = Path(encoded_path)
    if encoded.is_symlink() or not encoded.is_file():
        raise QualificationFailure("decrypt_source", "Assembled source input missing")
    try:
        ciphertext = base64.b64decode(encoded.read_bytes(), validate=True)
    except ValueError:
        raise QualificationFailure("decrypt_source", "Assembled source base64 invalid") from None
    if len(ciphertext) <= 28 or len(ciphertext) > MAX_SOURCE_ARCHIVE + 28:
        raise QualificationFailure("decrypt_source", "Encrypted source size out of bounds")
    if digest(ciphertext) != expected_sha256:
        raise QualificationFailure("decrypt_source", "Encrypted source SHA-256 mismatch")

    aad = canonical(
        {
            "kind": "starbound-rs-source",
            "source_revision": source_revision,
            "version": version,
        }
    )
    try:
        compressed = AESGCM(starbound_key()).decrypt(ciphertext[:12], ciphertext[12:], aad)
    except Exception:
        raise QualificationFailure("decrypt_source", "Source AES-GCM authentication failed") from None

    try:
        with lzma.LZMAFile(io.BytesIO(compressed)) as dec:
            expanded = dec.read(MAX_SOURCE_EXPANDED + 1)
    except (EOFError, lzma.LZMAError):
        raise QualificationFailure("decrypt_source", "Source decompression failed") from None
    if len(expanded) > MAX_SOURCE_EXPANDED:
        raise QualificationFailure("decrypt_source", "Expanded source exceeds bound")

    dest = Path(destination)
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
                raise QualificationFailure("decrypt_source", "Unsafe member in source archive")
            target = (resolved_dest / Path(*posix.parts)).resolve()
            if not target.is_relative_to(resolved_dest):
                raise QualificationFailure("decrypt_source", "Source archive member escapes root")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                stream = archive.extractfile(member)
                if stream is None:
                    raise QualificationFailure("decrypt_source", "Unreadable file in source archive")
                target.write_bytes(stream.read(member.size + 1))
                if os.name != "nt":
                    target.chmod(0o700 if (member.mode & 0o111) else 0o600)

    cargo_toml = tomllib.loads((resolved_dest / "Cargo.toml").read_text(encoding="utf-8"))
    found_version = cargo_toml.get("workspace", {}).get("package", {}).get("version") or cargo_toml.get(
        "package", {}
    ).get("version")
    if found_version != version:
        raise QualificationFailure("decrypt_source", "Cargo.toml version mismatch")
    return resolved_dest, expanded


def unpack_bloom_sdk(sdk_artifact_dir, target, destination):
    stem = f"bloom-sdk-{BLOOM_SDK_VERSION}-{target}"
    ct_path = Path(sdk_artifact_dir) / f"{stem}.aesgcm"
    meta_path = Path(sdk_artifact_dir) / f"{stem}.manifest.json"
    if not ct_path.is_file() or not meta_path.is_file():
        raise QualificationFailure("unpack_bloom_sdk", f"Missing BloomDB SDK artifact files for {target}")
    destination = Path(destination)
    if destination.parent.is_symlink() or destination.is_symlink():
        raise QualificationFailure("unpack_bloom_sdk", "BloomDB destination escapes source containment")
    manifest = unpack_envelope(
        ct_path.read_bytes(),
        meta_path.read_bytes(),
        destination,
        target,
        BLOOM_SDK_VERSION,
        BLOOM_SDK_SOURCE_INPUT_SHA256,
    )
    return destination.resolve(), manifest


def unpack_harmony2_sdk(sdk_artifact_dir, target, sdk_version, destination):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    stem = f"harmony2-sdk-{sdk_version}-{target}"
    ct_path = Path(sdk_artifact_dir) / f"{stem}.aesgcm"
    meta_path = Path(sdk_artifact_dir) / f"{stem}.manifest.json"
    if not ct_path.is_file() or not meta_path.is_file():
        raise QualificationFailure("unpack_harmony2_sdk", f"Missing Harmony2 SDK artifact files for {target}")
    ciphertext = ct_path.read_bytes()
    metadata = meta_path.read_bytes()
    if not 28 < len(ciphertext) <= HARMONY2_MAX_ARCHIVE + 28 or len(metadata) > 65536:
        raise QualificationFailure("unpack_harmony2_sdk", "Harmony2 SDK envelope size invalid")
    try:
        manifest = json.loads(metadata)
        expected_os = "Windows" if "windows" in target else "Darwin" if "apple" in target else "Linux"
        expected_arch = "aarch64" if target.startswith("aarch64-") else "x86_64"
        expected_lib = "lib/harmony2.lib" if expected_os == "Windows" else "lib/libharmony2.a"
        allowed = {expected_lib, HARMONY2_HEADER_REL, HARMONY2_MANIFEST_REL}
        if (
            manifest.get("schema_version") != 1
            or manifest.get("kind") != "harmony2-embedded-sdk"
            or manifest.get("target") != target
            or manifest.get("sdk_version") != sdk_version
            or manifest.get("abi")
            != {"os": expected_os, "arch": expected_arch, "pointer_width": 64, "endianness": "little"}
            or manifest.get("smoke_test", {}).get("verified") is not True
            or re.fullmatch(r"[0-9a-f]{40}", manifest.get("source_revision", "")) is None
        ):
            raise ArtifactError("Harmony2 SDK manifest identity/ABI/smoke verification mismatch")
        files = manifest.get("files", [])
        if not isinstance(files, list) or len(files) != len(allowed):
            raise ArtifactError("Harmony2 SDK manifest file count invalid")
        expected_entries = {}
        for item in files:
            name, size, checksum = item.get("path"), item.get("bytes"), item.get("sha256")
            if (
                name not in allowed
                or name in expected_entries
                or type(size) is not int
                or not 0 < size <= HARMONY2_MAX_ARCHIVE
                or not isinstance(checksum, str)
                or re.fullmatch(r"[0-9a-f]{64}", checksum) is None
            ):
                raise ArtifactError("Harmony2 SDK manifest file entry invalid")
            expected_entries[name] = item
        if set(expected_entries) != allowed:
            raise ArtifactError("Harmony2 SDK required files missing")
        payload = AESGCM(harmony2_key()).decrypt(ciphertext[:12], ciphertext[12:], metadata)
    except ArtifactError as exc:
        raise QualificationFailure("unpack_harmony2_sdk", str(exc)) from None
    except Exception:
        raise QualificationFailure("unpack_harmony2_sdk", "Harmony2 SDK envelope authentication failed") from None

    dest = Path(destination)
    if dest.is_symlink() or (dest.exists() and any(dest.iterdir())):
        raise QualificationFailure("unpack_harmony2_sdk", "Harmony2 extraction directory must be new and empty")
    with gzip.GzipFile(fileobj=io.BytesIO(payload)) as compressed:
        expanded = compressed.read(HARMONY2_MAX_EXPANDED + 1024 * 1024 + 1)
    if len(expanded) > HARMONY2_MAX_EXPANDED + 1024 * 1024:
        raise QualificationFailure("unpack_harmony2_sdk", "Harmony2 SDK decompression bound exceeded")

    seen = {}
    with tarfile.open(fileobj=io.BytesIO(expanded), mode="r:") as archive:
        for item in archive:
            if not item.isfile() or item.name not in set(expected_entries) | {"manifest.json"} or item.name in seen:
                raise QualificationFailure("unpack_harmony2_sdk", "Harmony2 SDK archive has non-allowlisted entry")
            data = archive.extractfile(item).read(item.size + 1)
            if item.name == "manifest.json":
                if data != metadata:
                    raise QualificationFailure("unpack_harmony2_sdk", "Inner Harmony2 SDK manifest mismatch")
            elif len(data) != expected_entries[item.name]["bytes"] or digest(data) != expected_entries[item.name]["sha256"]:
                raise QualificationFailure("unpack_harmony2_sdk", "Harmony2 SDK member checksum mismatch")
            seen[item.name] = data
    if set(seen) != set(expected_entries) | {"manifest.json"}:
        raise QualificationFailure("unpack_harmony2_sdk", "Harmony2 SDK archive inventory mismatch")

    dest.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        dest.chmod(0o700)
    for name, data in seen.items():
        path = dest.joinpath(*PurePosixPath(name).parts)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        if os.name != "nt":
            path.chmod(0o600)
    return dest.resolve(), manifest


def bloom_link_env(bloom_sdk_dir, target):
    lib_dir = str(Path(bloom_sdk_dir).resolve() / "lib")
    static_libs = (
        "bcrypt"
        if "windows" in target
        else "static=crypto,m,pthread"
        if "apple" in target
        else "crypto,m,pthread"
    )
    return {
        "BLOOM_STATIC": "1",
        "BLOOM_LIB_DIR": lib_dir,
        "BLOOM_EXTRA_LIB_DIRS": lib_dir,
        "BLOOM_STATIC_LIBS": static_libs,
    }


def run_step(command, phase, cwd=None, env=None, timeout=1800):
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
        raise QualificationFailure(phase, f"{phase} timed out after {timeout}s", out) from exc
    except OSError as exc:
        raise QualificationFailure(phase, f"{phase} failed to spawn", str(exc)) from exc
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    if proc.returncode != 0:
        raise QualificationFailure(phase, f"{phase} exited with code {proc.returncode}", combined)
    return proc.stdout, combined


def verify_self_test(binary_path, version, data_dir, child_env, phase_prefix="initial"):
    ver_out, ver_log = run_step([str(binary_path), "--version"], f"{phase_prefix}_version", env=child_env, timeout=30)
    if ver_out.strip() != f"starbound-server-rs {version}":
        raise QualificationFailure(
            f"{phase_prefix}_version",
            f"Unexpected --version output: {ver_out.strip()!r}",
            ver_log,
        )
    flag = "--self-test" if phase_prefix == "initial" else "--self-test-verify"
    run_step([str(binary_path), flag, str(data_dir)], f"{phase_prefix}_self_test", env=child_env, timeout=120)
    if not (data_dir / "universe.bloom").is_file():
        raise QualificationFailure(
            f"{phase_prefix}_self_test",
            f"Expected {data_dir / 'universe.bloom'} after {flag}",
        )


def qualify_linux(pkg_dir, expected_bin_sha, version, child_env, work_dir):
    deb_files = sorted(pkg_dir.glob("*.deb"))
    rpm_files = sorted(pkg_dir.glob("*.rpm"))
    if len(deb_files) != 1 or len(rpm_files) != 1:
        raise QualificationFailure("qualification", "Expected exactly one .deb and one .rpm")
    deb_path = deb_files[0]
    rpm_path = rpm_files[0]

    data_dir = work_dir / "deb-qual-data"
    data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    installed_bin = Path("/usr/bin/starbound-server-rs")

    run_step(["sudo", "dpkg", "-i", str(deb_path)], "deb_install", env=child_env, timeout=120)
    if not installed_bin.is_file() or sha256_file(installed_bin) != expected_bin_sha:
        raise QualificationFailure("deb_install", "Installed /usr/bin/starbound-server-rs missing or SHA mismatch")
    verify_self_test(installed_bin, version, data_dir, child_env, phase_prefix="initial")

    run_step(["sudo", "dpkg", "-i", str(deb_path)], "deb_upgrade", env=child_env, timeout=120)
    if not installed_bin.is_file() or sha256_file(installed_bin) != expected_bin_sha:
        raise QualificationFailure("deb_upgrade", "Upgraded /usr/bin/starbound-server-rs missing or SHA mismatch")
    verify_self_test(installed_bin, version, data_dir, child_env, phase_prefix="post_upgrade")

    run_step(["sudo", "dpkg", "-r", "starbound-server-rs"], "deb_remove", env=child_env, timeout=120)
    if installed_bin.exists():
        raise QualificationFailure("deb_remove", "/usr/bin/starbound-server-rs still exists after dpkg -r")
    if not (data_dir / "universe.bloom").is_file():
        raise QualificationFailure("deb_remove", "universe.bloom did not survive .deb removal")

    result = {
        "deb": {
            "package": deb_path.name,
            "install": "passed",
            "launch": "passed",
            "coreJourney": "passed",
            "upgradeDataPreservation": "passed",
            "removal": "passed",
        }
    }

    docker = shutil.which("docker")
    if docker:
        rpm_script = work_dir / "verify_rpm.py"
        rpm_script.write_text(
            f"""import hashlib, os, subprocess
from pathlib import Path

os.umask(0o077)
rpm_file = {rpm_path.name!r}
version = {version!r}
expected_bin_sha = {expected_bin_sha!r}

def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()

def check(flag, data_dir):
    out = subprocess.check_output(["/usr/bin/starbound-server-rs", "--version"], text=True).strip()
    assert out == f"starbound-server-rs {{version}}", out
    subprocess.run(["/usr/bin/starbound-server-rs", flag, str(data_dir)], check=True)
    assert (data_dir / "universe.bloom").is_file()

subprocess.run(["rpm", "-ivh", f"/pkgs/{{rpm_file}}"], check=True)
assert sha("/usr/bin/starbound-server-rs") == expected_bin_sha
data_dir = Path("/tmp/rpm-qual-data")
data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
check("--self-test", data_dir)
subprocess.run(["rpm", "-Uvh", "--force", f"/pkgs/{{rpm_file}}"], check=True)
assert sha("/usr/bin/starbound-server-rs") == expected_bin_sha
check("--self-test-verify", data_dir)
subprocess.run(["rpm", "-e", "starbound-server-rs"], check=True)
assert not Path("/usr/bin/starbound-server-rs").exists()
assert (data_dir / "universe.bloom").is_file()
print("RPM_LIFECYCLE_PASSED")
""",
            encoding="utf-8",
        )
        rpm_script.chmod(0o644)
        rpm_stage = work_dir / "rpm-mount"
        rpm_stage.mkdir(mode=0o755, parents=True, exist_ok=True)
        shutil.copyfile(rpm_path, rpm_stage / rpm_path.name)
        (rpm_stage / rpm_path.name).chmod(0o644)
        shutil.copyfile(rpm_script, rpm_stage / "verify_rpm.py")
        (rpm_stage / "verify_rpm.py").chmod(0o644)

        rpm_out, rpm_log = run_step(
            [
                docker,
                "run",
                "--rm",
                "-v",
                f"{rpm_stage}:/pkgs:ro",
                "fedora:41",
                "bash",
                "-c",
                "command -v python3 >/dev/null 2>&1 || dnf install -y -q python3; python3 /pkgs/verify_rpm.py",
            ],
            "rpm_fedora_lifecycle",
            env=child_env,
            timeout=300,
        )
        if "RPM_LIFECYCLE_PASSED" not in rpm_out:
            raise QualificationFailure("rpm_fedora_lifecycle", "Fedora RPM lifecycle did not confirm pass", rpm_log)
        result["rpm"] = {
            "package": rpm_path.name,
            "environment": "fedora:41-native-container",
            "install": "passed",
            "launch": "passed",
            "coreJourney": "passed",
            "upgradeDataPreservation": "passed",
            "removal": "passed",
        }
    else:
        result["rpm"] = {
            "package": rpm_path.name,
            "environment": "no-docker-on-runner",
            "metadataAndPayloadReadback": "unverified_without_docker",
        }
    return result


def qualify_macos(pkg_dir, expected_bin_sha, version, child_env, work_dir):
    pkg_files = sorted(pkg_dir.glob("*.pkg"))
    dmg_files = sorted(pkg_dir.glob("*.dmg"))
    if len(pkg_files) != 1 or len(dmg_files) != 1:
        raise QualificationFailure("qualification", "Expected exactly one macOS .pkg and one .dmg")
    pkg_path = pkg_files[0]
    dmg_path = dmg_files[0]
    installed_bin = Path("/usr/local/bin/starbound-server-rs")
    data_dir = work_dir / "macos-qual-data"
    data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    run_step(["sudo", "installer", "-pkg", str(pkg_path), "-target", "/"], "pkg_install", env=child_env, timeout=180)
    if not installed_bin.is_file() or sha256_file(installed_bin) != expected_bin_sha:
        raise QualificationFailure("pkg_install", "Installed /usr/local/bin/starbound-server-rs missing or SHA mismatch")
    verify_self_test(installed_bin, version, data_dir, child_env, phase_prefix="initial")

    run_step(["sudo", "installer", "-pkg", str(pkg_path), "-target", "/"], "pkg_upgrade", env=child_env, timeout=180)
    if not installed_bin.is_file() or sha256_file(installed_bin) != expected_bin_sha:
        raise QualificationFailure("pkg_upgrade", "Upgraded /usr/local/bin/starbound-server-rs missing or SHA mismatch")
    verify_self_test(installed_bin, version, data_dir, child_env, phase_prefix="post_upgrade")

    files_out, _ = run_step(
        ["pkgutil", "--only-files", "--files", MACOS_PKG_ID],
        "pkg_list_files",
        env=child_env,
        timeout=60,
    )
    for rel in files_out.splitlines():
        rel = rel.strip()
        if not rel:
            continue
        target_file = Path("/") / rel
        if target_file.is_file() or target_file.is_symlink():
            run_step(["sudo", "rm", "-f", str(target_file)], "pkg_remove_file", env=child_env, timeout=30)
    run_step(["sudo", "pkgutil", "--forget", MACOS_PKG_ID], "pkg_forget", env=child_env, timeout=60)
    if installed_bin.exists():
        raise QualificationFailure("pkg_remove", "/usr/local/bin/starbound-server-rs still exists after removal")
    if not (data_dir / "universe.bloom").is_file():
        raise QualificationFailure("pkg_remove", "universe.bloom did not survive .pkg removal")

    mount_dir = work_dir / "dmg-mount"
    mount_dir.mkdir(parents=True, exist_ok=True)
    run_step(
        ["hdiutil", "attach", "-readonly", "-nobrowse", "-mountpoint", str(mount_dir), str(dmg_path)],
        "dmg_attach",
        env=child_env,
        timeout=120,
    )
    try:
        matches = [p for p in mount_dir.rglob("starbound-server-rs") if p.is_file() and not p.is_symlink()]
        if not matches or not any(sha256_file(p) == expected_bin_sha for p in matches):
            raise QualificationFailure("dmg_verify", "Mounted .dmg does not contain matching starbound-server-rs SHA-256")
    finally:
        subprocess.run(["hdiutil", "detach", str(mount_dir)], capture_output=True, timeout=60, check=False)

    return {
        "pkg": {
            "package": pkg_path.name,
            "install": "passed",
            "launch": "passed",
            "coreJourney": "passed",
            "upgradeDataPreservation": "passed",
            "removal": "passed",
        },
        "dmg": {
            "package": dmg_path.name,
            "readOnlyMount": "passed",
            "binarySha256Matched": "passed",
        },
    }


def qualify_windows(pkg_dir, expected_bin_sha, version, child_env, work_dir):
    msi_files = sorted(pkg_dir.glob("*.msi"))
    if len(msi_files) != 1:
        raise QualificationFailure("qualification", "Expected exactly one Windows .msi")
    msi_path = msi_files[0].resolve()

    local_app_data = Path(os.environ["LOCALAPPDATA"])
    installed_bin = local_app_data / "Programs" / "StarboundServerRs" / "bin" / "starbound-server-rs.exe"
    data_dir = work_dir / "windows-qual-data"
    data_dir.mkdir(parents=True, exist_ok=True)

    run_step(
        ["msiexec", "/i", str(msi_path), "/qn", "/norestart", "/L*v", str(work_dir / "msi-install.log")],
        "msi_install",
        env=child_env,
        timeout=180,
    )
    if not installed_bin.is_file() or sha256_file(installed_bin) != expected_bin_sha:
        raise QualificationFailure("msi_install", "Installed starbound-server-rs.exe missing or SHA mismatch")
    verify_self_test(installed_bin, version, data_dir, child_env, phase_prefix="initial")

    run_step(
        ["msiexec", "/i", str(msi_path), "/qn", "/norestart", "/L*v", str(work_dir / "msi-upgrade.log")],
        "msi_upgrade",
        env=child_env,
        timeout=180,
    )
    if not installed_bin.is_file() or sha256_file(installed_bin) != expected_bin_sha:
        raise QualificationFailure("msi_upgrade", "Upgraded starbound-server-rs.exe missing or SHA mismatch")
    verify_self_test(installed_bin, version, data_dir, child_env, phase_prefix="post_upgrade")

    run_step(
        ["msiexec", "/x", str(msi_path), "/qn", "/norestart", "/L*v", str(work_dir / "msi-uninstall.log")],
        "msi_uninstall",
        env=child_env,
        timeout=180,
    )
    if installed_bin.exists():
        raise QualificationFailure("msi_uninstall", "starbound-server-rs.exe still exists after msiexec /x")
    if not (data_dir / "universe.bloom").is_file():
        raise QualificationFailure("msi_uninstall", "universe.bloom did not survive .msi removal")

    return {
        "msi": {
            "package": msi_path.name,
            "install": "passed",
            "launch": "passed",
            "coreJourney": "passed",
            "upgradeDataPreservation": "passed",
            "removal": "passed",
        }
    }


def encrypt_package_bundle(files_map, identity, output_dir, target, version):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as archive:
        for arcname, raw in sorted(files_map.items()):
            info = tarfile.TarInfo(arcname)
            info.size = len(raw)
            info.mode = 0o644
            info.mtime = 0
            archive.addfile(info, io.BytesIO(raw))
    payload = stream.getvalue()
    if len(payload) > MAX_BUNDLE_ARCHIVE:
        raise QualificationFailure("encrypt_bundle", "Package bundle exceeds encryption bound")

    manifest_dict = dict(
        identity,
        schema_version=1,
        files=[{"path": name, "bytes": len(raw), "sha256": digest(raw)} for name, raw in sorted(files_map.items())],
    )
    ciphertext, metadata = encrypt_blob(payload, manifest_dict)
    stem = f"starbound-rs-{version}-{target}"
    (output_dir / f"{stem}.aesgcm").write_bytes(ciphertext)
    (output_dir / f"{stem}.manifest.json").write_bytes(metadata)
    return stem, digest(ciphertext), digest(metadata)


def write_encrypted_failure(output_dir, target, version, revision, phase, message, log_text):
    raw = f"phase={phase}\nmessage={message}\n---\n{log_text}".encode("utf-8", errors="replace")
    raw = raw[-MAX_FAILURE_LOG:]
    meta_dict = {
        "schema_version": 1,
        "purpose": "starbound_rs_private_build_diagnostics",
        "target": target,
        "version": version,
        "source_revision": revision,
        "phase": phase,
        "bytes": len(raw),
    }
    ciphertext, metadata = encrypt_blob(raw, meta_dict)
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
        "version": args.version,
        "source_revision": args.revision,
        "bloom_sdk_version": BLOOM_SDK_VERSION,
        "harmony2_sdk_version": args.harmony2_sdk_version,
        "status": "failed",
        "phase": "init",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    try:
        source_revision = validate_revision(args.revision)
        version = validate_semver(args.version, "version")
        harmony2_sdk_version = validate_semver(args.harmony2_sdk_version, "harmony2_sdk_version")

        identity = probe.machine_identity()
        probe.validate_native(
            runner,
            identity["os"],
            identity["native_arch"],
            identity["process_arch"],
            identity["translated"],
        )
        receipt["native_identity"] = identity

        with tempfile.TemporaryDirectory(prefix="starbound-native-") as tmp_str:
            work_dir = Path(tmp_str)

            receipt["phase"] = "decrypt_source"
            src_dir, source_tar_bytes = decrypt_source_bundle(
                args.source_file,
                os.environ.get("STARBOUND_SRC_SHA256", ""),
                source_revision,
                version,
                work_dir / "src",
            )

            receipt["phase"] = "unpack_bloom_sdk"
            bloom_dest = src_dir / ".private" / "bloomdb"
            if bloom_dest.exists() and not bloom_dest.is_symlink() and not any(bloom_dest.iterdir()):
                bloom_dest.rmdir()
            bloom_sdk_dir, bloom_manifest = unpack_bloom_sdk(args.bloom_sdk_dir, target, bloom_dest)

            receipt["phase"] = "unpack_harmony2_sdk"
            harmony2_sdk_dir, harmony2_manifest = unpack_harmony2_sdk(
                args.harmony2_sdk_dir, target, harmony2_sdk_version, work_dir / "harmony2-sdk"
            )
            receipt["harmony2_sdk_source_revision"] = harmony2_manifest["source_revision"]

            receipt["phase"] = "native_toolchain"
            rust_cmd, rust_verbose = probe.rust_tool(runner, install=True)
            cargo_prefix = rust_cmd[:-1] + ["cargo"]
            receipt["rust_host"] = probe.rust_host(rust_verbose)

            base_env = (
                probe.windows_compiler_env(expected_arch)
                if expected_os == "Windows"
                else os.environ.copy()
            )
            child_env = clean_child_env(base_env)
            child_env.update(bloom_link_env(bloom_sdk_dir, target))
            child_env["HARMONY2_LIB_DIR"] = str(harmony2_sdk_dir / "lib")
            child_env["CARGO_TERM_COLOR"] = "never"
            child_env["CARGO_INCREMENTAL"] = "0"

            # 1. Run full workspace tests natively
            receipt["phase"] = "cargo_test"
            run_step(
                cargo_prefix + ["test", "--workspace", "--locked", "--", "--test-threads=4"],
                "cargo_test",
                cwd=src_dir,
                env=child_env,
                timeout=1800,
            )
            receipt["cargo_test"] = "passed"

            # 2. Build release binary
            receipt["phase"] = "cargo_build"
            run_step(
                cargo_prefix + ["build", "--release", "--bin", "starbound-server-rs", "--locked"],
                "cargo_build",
                cwd=src_dir,
                env=child_env,
                timeout=1800,
            )
            bin_name = "starbound-server-rs.exe" if expected_os == "Windows" else "starbound-server-rs"
            built_bin = src_dir / "target" / "release" / bin_name
            if not built_bin.is_file():
                raise QualificationFailure("cargo_build", "Release binary missing after cargo build")
            native_executable_arch(built_bin, target)
            bin_sha = sha256_file(built_bin)
            receipt["cargo_build"] = "passed"
            receipt["binary_sha256"] = bin_sha
            receipt["binary_bytes"] = built_bin.stat().st_size

            # Prepare standalone binary + producer receipt
            pkg_out = work_dir / "packages"
            pkg_out.mkdir(parents=True, exist_ok=True)
            ext = ".exe" if expected_os == "Windows" else ""
            standalone_name = f"starbound-server-rs-{version}-{target}{ext}"
            shutil.copyfile(built_bin, pkg_out / standalone_name)
            if os.name != "nt":
                (pkg_out / standalone_name).chmod(0o755)

            producer_dir = work_dir / "producer"
            producer_dir.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(built_bin, producer_dir / bin_name)
            if os.name != "nt":
                (producer_dir / bin_name).chmod(0o755)
            producer_receipt = {
                "exitCode": 0,
                "target": target,
                "version": version,
                "sourceRevision": source_revision,
                "purpose": "native-6-target-release-qualification",
                "binarySha256": bin_sha,
                "sourceArchiveSha256": digest(source_tar_bytes),
                "bloomSdkVersion": BLOOM_SDK_VERSION,
                "bloomSdkManifestFiles": bloom_manifest["files"],
                "harmony2SdkVersion": harmony2_sdk_version,
                "harmony2SdkSourceRevision": harmony2_manifest["source_revision"],
                "harmony2SdkManifestFiles": harmony2_manifest["files"],
            }
            producer_receipt_path = producer_dir / "receipt.json"
            producer_receipt_path.write_text(
                json.dumps(producer_receipt, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )

            # 3. Run native packager
            receipt["phase"] = "packaging"
            if expected_os == "Linux":
                run_step(
                    [
                        sys.executable,
                        str(src_dir / "packaging" / "linux" / "package_linux.py"),
                        "--repo",
                        str(src_dir),
                        "--binary",
                        str(producer_dir / bin_name),
                        "--producer-receipt",
                        str(producer_receipt_path),
                        "--target",
                        target,
                        "--output",
                        str(pkg_out),
                    ],
                    "packaging_linux",
                    cwd=src_dir,
                    env=child_env,
                    timeout=300,
                )
            elif expected_os == "Darwin":
                run_step(
                    [
                        sys.executable,
                        str(src_dir / "packaging" / "macos" / "package_macos.py"),
                        "package",
                        "--repo",
                        str(src_dir),
                        "--binary",
                        str(producer_dir / bin_name),
                        "--producer-receipt",
                        str(producer_receipt_path),
                        "--target",
                        target,
                        "--output",
                        str(pkg_out),
                    ],
                    "packaging_macos",
                    cwd=src_dir,
                    env=child_env,
                    timeout=300,
                )
            else:
                win_cmd = [
                    sys.executable,
                    str(src_dir / "packaging" / "windows" / "package_windows.py"),
                    "package",
                    "--repo",
                    str(src_dir),
                    "--binary",
                    str(producer_dir / bin_name),
                    "--producer-receipt",
                    str(producer_receipt_path),
                    "--target",
                    target,
                    "--output",
                    str(pkg_out),
                ]
                if args.wix:
                    win_cmd += ["--wix", str(args.wix)]
                run_step(win_cmd, "packaging_windows", cwd=src_dir, env=child_env, timeout=300)
            receipt["packaging"] = "passed"

            # 4. Run real native installer lifecycle qualification
            receipt["phase"] = "qualification"
            if expected_os == "Linux":
                qual = qualify_linux(pkg_out, bin_sha, version, child_env, work_dir)
            elif expected_os == "Darwin":
                qual = qualify_macos(pkg_out, bin_sha, version, child_env, work_dir)
            else:
                qual = qualify_windows(pkg_out, bin_sha, version, child_env, work_dir)
            receipt["qualification"] = qual

            prov_path = pkg_out / "provenance.json"
            if prov_path.is_file():
                prov = json.loads(prov_path.read_text(encoding="utf-8"))
                prov["qualification"] = qual
            else:
                prov = dict(producer_receipt, qualification=qual)
            prov_path.write_text(json.dumps(prov, indent=2, sort_keys=True) + "\n", encoding="utf-8")

            qual_json_path = pkg_out / f"qualification-{target}.json"
            qual_json_path.write_text(
                json.dumps(
                    {
                        "target": target,
                        "runner": runner,
                        "version": version,
                        "sourceRevision": source_revision,
                        "binarySha256": bin_sha,
                        "nativeIdentity": identity,
                        "qualification": qual,
                    },
                    indent=2,
                    sort_keys=True,
                )
                + "\n",
                encoding="utf-8",
            )
            sums = "".join(
                f"{sha256_file(p)}  {p.name}\n"
                for p in sorted(pkg_out.iterdir())
                if p.is_file() and p.name != "SHA256SUMS"
            )
            (pkg_out / "SHA256SUMS").write_text(sums, encoding="utf-8")

            # 5. Encrypt standalone binary + packages + provenance + qualification receipts
            receipt["phase"] = "encrypt_bundle"
            files_map = {p.name: p.read_bytes() for p in sorted(pkg_out.iterdir()) if p.is_file()}
            bundle_stem, bundle_ct_sha, bundle_meta_sha = encrypt_package_bundle(
                files_map,
                {
                    "kind": "starbound-rs-native-packages",
                    "target": target,
                    "runner": runner,
                    "version": version,
                    "source_revision": source_revision,
                    "binary_sha256": bin_sha,
                    "bloom_sdk_version": BLOOM_SDK_VERSION,
                    "harmony2_sdk_version": harmony2_sdk_version,
                },
                output_dir,
                target,
                version,
            )
            receipt["packages"] = {
                name: {"bytes": len(raw), "sha256": digest(raw)} for name, raw in sorted(files_map.items())
            }
            receipt["encrypted_bundle"] = {
                "stem": bundle_stem,
                "ciphertext_sha256": bundle_ct_sha,
                "manifest_sha256": bundle_meta_sha,
            }
            receipt["phase"] = "completed"
            receipt["status"] = "passed"
    except QualificationFailure as exc:
        receipt["phase"] = exc.phase
        receipt["error"] = f"starbound-rs build failed during {exc.phase}"
        try:
            receipt["encrypted_failure_log"] = write_encrypted_failure(
                output_dir,
                target,
                str(args.version),
                str(args.revision),
                exc.phase,
                str(exc),
                exc.log_text,
            )
        except Exception:
            receipt["encrypted_failure_log"] = {"status": "unavailable"}
    except (ArtifactError, OSError, ValueError, RuntimeError, probe.ProbeError):
        receipt["error"] = f"starbound-rs build failed during {receipt['phase']}"
        try:
            receipt["encrypted_failure_log"] = write_encrypted_failure(
                output_dir,
                target,
                str(args.version),
                str(args.revision),
                receipt["phase"],
                receipt["error"],
                "",
            )
        except Exception:
            receipt["encrypted_failure_log"] = {"status": "unavailable"}

    receipt_path = output_dir / f"starbound-rs-build-{target}.json"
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
    bld.add_argument("--harmony2-sdk-version", required=True)
    bld.add_argument("--source-file", type=Path, required=True)
    bld.add_argument("--bloom-sdk-dir", type=Path, required=True)
    bld.add_argument("--harmony2-sdk-dir", type=Path, required=True)
    bld.add_argument("--output", type=Path, required=True)
    bld.add_argument("--wix", type=Path)

    args = parser.parse_args()
    if args.command == "append-source":
        count = int(os.environ.get("STARBOUND_SRC_CHUNKS", "0"))
        for idx in range(args.start, args.end + 1):
            append_source_chunk(args.file, idx, os.environ.get(f"STARBOUND_SRC_{idx:02d}", ""), count)
        return 0
    if args.command == "pack-source":
        summary = pack_source_archive(args.repo, args.revision, args.version, args.out_dir, args.chunk_size)
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0
    return cmd_build(args)


if __name__ == "__main__":
    raise SystemExit(main())
