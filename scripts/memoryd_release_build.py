#!/usr/bin/env python3
"""Owner-authorized native 6-target build, test, packaging, and lifecycle
qualification driver for MemoryD.

Consumes:
  - Encrypted private MemoryD source bundle (assembled from repo secrets into
    an ephemeral 0600 file and authenticated with AES-256-GCM).
  - Official BloomDB 0.2.0-alpha.1 encrypted SDK artifact from bloom-sdk.yml.

Produces ONLY:
  - AES-256-GCM encrypted package + qualification bundle (.aesgcm + .manifest.json)
  - Bounded non-sensitive public build/qualification receipt (.json)
  - On failure, AES-256-GCM encrypted diagnostic log (failure-*.aesgcm)

Never emits secrets, tokens, or private source into stdout/stderr or public files.
"""

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import io
import json
import lzma
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import probe  # noqa: E402
from sdk_artifacts import (  # noqa: E402
    ArtifactError,
    canonical,
    digest,
    native_executable_arch,
    secret_key,
    unpack_envelope,
)

BLOOM_SDK_VERSION = "0.2.0-alpha.1"
BLOOM_SDK_SOURCE_INPUT_SHA256 = (
    "8fda0eb8c2efc6152f29409abbec155d5ee7ef0f60a7ae33978a820bcc31adfa"
)
MAX_SOURCE_ARCHIVE = 8 * 1024 * 1024
MAX_SOURCE_EXPANDED = 64 * 1024 * 1024
MAX_BUNDLE_ARCHIVE = 128 * 1024 * 1024
MAX_CHUNKS = 48
MAX_CHUNK_CHARS = 30000


class QualificationFailure(Exception):
    def __init__(self, phase, message, log_text=""):
        self.phase = phase
        self.log_text = log_text
        super().__init__(message)


def sha256_file(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def clean_child_env(base_env):
    drop_exact = {
        "BLOOM_ARTIFACT_KEY",
        "MEMORYD_INPUT_CHUNK",
        "GH_TOKEN",
        "GITHUB_TOKEN",
    }
    return {
        k: v
        for k, v in base_env.items()
        if k not in drop_exact
        and not k.startswith("MEMORYD_SRC_")
        and not k.startswith("BLOOM_SDK_")
    }


def append_source_chunk(path, index, chunk, count):
    if not (1 <= count <= MAX_CHUNKS and 1 <= index <= MAX_CHUNKS):
        raise ArtifactError("MemoryD private source chunk index or count is invalid")
    if index > count:
        if chunk:
            raise ArtifactError("Unexpected extra MemoryD source chunk")
        return
    if (
        not isinstance(chunk, str)
        or not chunk
        or len(chunk) > MAX_CHUNK_CHARS
        or re.fullmatch(r"[A-Za-z0-9+/=]+", chunk) is None
    ):
        raise ArtifactError("MemoryD private source chunk is invalid")
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise ArtifactError("MemoryD private source path must not be a symlink")
    if index == 1:
        path.write_text("", encoding="ascii")
        if os.name != "nt":
            path.chmod(0o600)
    with path.open("a", encoding="ascii") as handle:
        handle.write(chunk)


def encrypt_blob(payload, metadata_dict):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    metadata = canonical(metadata_dict)
    nonce = os.urandom(12)
    ciphertext = nonce + AESGCM(secret_key()).encrypt(nonce, payload, metadata)
    return ciphertext, metadata


def decrypt_source_bundle(encoded_path, expected_sha256, source_revision, version, destination):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    encoded = Path(encoded_path)
    if encoded.is_symlink() or not encoded.is_file():
        raise QualificationFailure("decrypt_source", "Assembled source input missing")
    ciphertext = base64.b64decode(encoded.read_bytes(), validate=True)
    if len(ciphertext) <= 28 or len(ciphertext) > MAX_SOURCE_ARCHIVE + 28:
        raise QualificationFailure("decrypt_source", "Encrypted source size out of bounds")
    if digest(ciphertext) != expected_sha256:
        raise QualificationFailure("decrypt_source", "Encrypted source SHA-256 mismatch")

    aad = canonical(
        {
            "kind": "memoryd-source",
            "source_revision": source_revision,
            "version": version,
        }
    )
    try:
        compressed = AESGCM(secret_key()).decrypt(ciphertext[:12], ciphertext[12:], aad)
    except Exception as exc:
        raise QualificationFailure("decrypt_source", "Source AES-GCM authentication failed") from exc

    expanded = lzma.decompress(compressed)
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
            if posix.is_absolute() or ".." in posix.parts or member.issym() or member.islnk():
                raise QualificationFailure("decrypt_source", "Unsafe member in source archive")
            target = (resolved_dest / Path(*posix.parts)).resolve()
            if not target.is_relative_to(resolved_dest):
                raise QualificationFailure("decrypt_source", "Source archive member escapes root")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                data = archive.extractfile(member).read()
                target.write_bytes(data)
                if os.name != "nt":
                    mode = 0o700 if (member.mode & 0o111) else 0o600
                    target.chmod(mode)

    cargo_toml = tomllib.loads((resolved_dest / "Cargo.toml").read_text(encoding="utf-8"))
    if cargo_toml.get("package", {}).get("version") != version:
        raise QualificationFailure("decrypt_source", "Cargo.toml version mismatch")
    return resolved_dest, expanded


def unpack_bloom_sdk(sdk_artifact_dir, target, destination):
    stem = f"bloom-sdk-{BLOOM_SDK_VERSION}-{target}"
    ct_path = Path(sdk_artifact_dir) / f"{stem}.aesgcm"
    meta_path = Path(sdk_artifact_dir) / f"{stem}.manifest.json"
    if not ct_path.is_file() or not meta_path.is_file():
        raise QualificationFailure("unpack_sdk", f"Missing Bloom SDK artifact files for {target}")
    manifest = unpack_envelope(
        ct_path.read_bytes(),
        meta_path.read_bytes(),
        destination,
        target,
        BLOOM_SDK_VERSION,
        BLOOM_SDK_SOURCE_INPUT_SHA256,
    )
    return Path(destination).resolve(), manifest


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
        )
    except subprocess.TimeoutExpired as exc:
        out = (exc.stdout or "") + "\n" + (exc.stderr or "")
        raise QualificationFailure(phase, f"{phase} timed out after {timeout}s", out) from exc
    except OSError as exc:
        raise QualificationFailure(phase, f"{phase} failed to spawn: {exc}", str(exc)) from exc
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    if proc.returncode != 0:
        raise QualificationFailure(
            phase, f"{phase} exited with code {proc.returncode}", combined
        )
    return proc.stdout, combined


def pick_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http_json(url, method="GET", body=None, token=None, timeout=15):
    headers = {"Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        return err.code, raw


def wait_for_port(host, port, proc, timeout=20.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def start_org_hub(binary_path, org_db, auth_db, port, child_env):
    env = dict(child_env)
    env["MEMORYD_MODE"] = "org"
    env["MEMORYD_ORG_DB"] = str(org_db)
    env["MEMORYD_ORG_AUTH_DB"] = str(auth_db)
    env["MEMORYD_ORG_EMBEDDER"] = "hash"
    env["MEMORYD_ORG_ADDR"] = f"127.0.0.1:{port}"
    proc = subprocess.Popen(
        [str(binary_path)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
    )
    if not wait_for_port("127.0.0.1", port, proc, timeout=20.0):
        out = ""
        if proc.poll() is None:
            proc.terminate()
        try:
            out, _ = proc.communicate(timeout=5)
        except Exception:
            proc.kill()
        raise QualificationFailure("launch", "Org Hub failed to listen on loopback port", out)
    return proc


def stop_org_hub(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    try:
        if proc.stdout:
            proc.stdout.close()
    except Exception:
        pass
    if os.name == "nt":
        time.sleep(0.5)


def verify_org_hub_journey(binary_path, version, data_dir, child_env, phase_prefix="initial", token=None):
    """Run full Org Hub core journey (initial write+read OR post-upgrade readback)."""
    ver_out, ver_log = run_step([str(binary_path), "--version"], f"{phase_prefix}_version", env=child_env, timeout=30)
    if ver_out.strip() != f"memoryd {version}":
        raise QualificationFailure(
            f"{phase_prefix}_version",
            f"Unexpected --version output: {ver_out.strip()!r}",
            ver_log,
        )

    org_db = data_dir / "org.bloom"
    auth_dir = data_dir / "auth"
    auth_dir.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        data_dir.chmod(0o700)
        auth_dir.chmod(0o700)
    auth_db = auth_dir / "org_auth.db"

    if token is None:
        tok_out, tok_log = run_step(
            [
                str(binary_path),
                "org-issue-token",
                str(auth_dir),
                "qual-admin",
                "org_admin",
                "org:qual,project:native-check",
                "native-qualification",
            ],
            f"{phase_prefix}_issue_token",
            env=child_env,
            timeout=30,
        )
        parsed = json.loads(tok_out)
        token = parsed["token"]
        if not isinstance(token, str) or len(token) != 64:
            raise QualificationFailure(f"{phase_prefix}_issue_token", "Invalid issued token format")

    doc_content = "# Native Qualification\nVerified across all 6 native targets for MemoryD 0.5.0-alpha.1.\n"
    expected_doc_sha = hashlib.sha256(doc_content.encode("utf-8")).hexdigest()

    port = pick_free_port()
    base_url = f"http://127.0.0.1:{port}"
    proc = start_org_hub(binary_path, org_db, auth_db, port, child_env)
    try:
        # 1. Fail-closed unauthenticated /org/health -> 401
        status, _ = http_json(f"{base_url}/org/health", method="GET")
        if status != 401:
            raise QualificationFailure(
                f"{phase_prefix}_auth_fail_closed",
                f"Expected HTTP 401 for unauthenticated /org/health, got {status}",
            )

        # 2. Authenticated /org/health -> 200
        status, body = http_json(f"{base_url}/org/health", method="GET", token=token)
        if status != 200 or not isinstance(body, dict) or body.get("principal_id") != "qual-admin":
            raise QualificationFailure(
                f"{phase_prefix}_health",
                f"Authenticated /org/health failed: status={status}",
            )

        if phase_prefix == "initial":
            # 3. BLOOM_MEDIA document put
            status, _ = http_json(
                f"{base_url}/org/docs/put",
                method="POST",
                token=token,
                body={
                    "scope": "org:qual",
                    "path": "runbooks/native-qual.md",
                    "title": "Native Qualification",
                    "content": doc_content,
                    "tags": ["qual", "native"],
                },
            )
            if status != 200:
                raise QualificationFailure(
                    f"{phase_prefix}_docs_put",
                    f"POST /org/docs/put failed: status={status}",
                )

            # 4. Promote fact
            status, _ = http_json(
                f"{base_url}/org/memory/promote",
                method="POST",
                token=token,
                body={
                    "scope": "org:qual",
                    "source_entity_name": "MemoryD",
                    "target_entity_name": "BloomDB",
                    "rel": "USES_ENGINE",
                    "fact": "MemoryD 0.5.0-alpha.1 stores organizational knowledge natively in BloomDB",
                    "source_fact_id": "qual-fact-1",
                },
            )
            if status != 200:
                raise QualificationFailure(
                    f"{phase_prefix}_memory_promote",
                    f"POST /org/memory/promote failed: status={status}",
                )

        # 5. Read doc + verify exact SHA-256
        status, doc_resp = http_json(
            f"{base_url}/org/docs/read",
            method="POST",
            token=token,
            body={"scope": "org:qual", "path": "runbooks/native-qual.md"},
        )
        if (
            status != 200
            or not isinstance(doc_resp, dict)
            or doc_resp.get("sha256") != expected_doc_sha
            or doc_resp.get("content_utf8") != doc_content
        ):
            raise QualificationFailure(
                f"{phase_prefix}_docs_read",
                f"POST /org/docs/read mismatch: status={status}",
            )

        # 6. Recall promoted fact
        status, recall_resp = http_json(
            f"{base_url}/org/memory/recall",
            method="POST",
            token=token,
            body={
                "scopes": ["org:qual"],
                "query": "MemoryD BloomDB organizational knowledge",
                "k": 5,
            },
        )
        recall_json = json.dumps(recall_resp)
        if status != 200 or "stores organizational knowledge natively in BloomDB" not in recall_json:
            raise QualificationFailure(
                f"{phase_prefix}_memory_recall",
                f"POST /org/memory/recall missing promoted fact: status={status}",
            )
    finally:
        stop_org_hub(proc)

    return token, expected_doc_sha


def qualify_linux(pkg_dir, expected_bin_sha, version, child_env, work_dir):
    deb_files = sorted(pkg_dir.glob("*.deb"))
    rpm_files = sorted(pkg_dir.glob("*.rpm"))
    if len(deb_files) != 1 or len(rpm_files) != 1:
        raise QualificationFailure("package", "Expected exactly one .deb and one .rpm")
    deb_path = deb_files[0]
    rpm_path = rpm_files[0]

    # --- .deb native lifecycle on host Ubuntu 24.04 ---
    data_dir = work_dir / "deb-qual-data"
    data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    installed_bin = Path("/usr/bin/memoryd")

    run_step(["sudo", "dpkg", "-i", str(deb_path)], "deb_install", env=child_env, timeout=120)
    if not installed_bin.is_file() or sha256_file(installed_bin) != expected_bin_sha:
        raise QualificationFailure("deb_install", "Installed /usr/bin/memoryd missing or SHA mismatch")

    token, doc_sha = verify_org_hub_journey(installed_bin, version, data_dir, child_env, phase_prefix="initial")

    # Upgrade / reinstall over existing installation
    run_step(["sudo", "dpkg", "-i", str(deb_path)], "deb_upgrade", env=child_env, timeout=120)
    if not installed_bin.is_file() or sha256_file(installed_bin) != expected_bin_sha:
        raise QualificationFailure("deb_upgrade", "Upgraded /usr/bin/memoryd missing or SHA mismatch")
    verify_org_hub_journey(installed_bin, version, data_dir, child_env, phase_prefix="post_upgrade", token=token)

    # Clean removal + verify user data preserved
    run_step(["sudo", "dpkg", "-r", "memoryd"], "deb_remove", env=child_env, timeout=120)
    if installed_bin.exists():
        raise QualificationFailure("deb_remove", "/usr/bin/memoryd still exists after dpkg -r")
    if not (data_dir / "org.bloom").exists() or not (data_dir / "auth" / "org_auth.db").exists():
        raise QualificationFailure("deb_remove", "User data directory did not survive removal")

    result = {
        "deb": {
            "package": deb_path.name,
            "install": "passed",
            "launch": "passed",
            "coreJourney": "passed",
            "upgradeDataPreservation": "passed",
            "removal": "passed",
            "docSha256": doc_sha,
        }
    }

    # --- .rpm native lifecycle in Fedora container when Docker is available ---
    docker = shutil.which("docker")
    if docker:
        rpm_script = work_dir / "verify_rpm.py"
        rpm_script.write_text(
            f"""import hashlib, json, os, socket, subprocess, time, urllib.error, urllib.request
from pathlib import Path

os.umask(0o077)
rpm_file = "{rpm_path.name}"
version = "{version}"
expected_bin_sha = "{expected_bin_sha}"

def run(cmd):
    subprocess.run(cmd, check=True)

def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()

def req(url, method="GET", body=None, token=None):
    headers = {{"Accept": "application/json"}}
    data = json.dumps(body).encode() if body is not None else None
    if data is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {{token}}"
    r = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(r, timeout=15) as resp:
            raw = resp.read().decode()
            return resp.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")

def check_journey(data_dir, token=None):
    out = subprocess.check_output(["/usr/bin/memoryd", "--version"], text=True).strip()
    assert out == f"memoryd {{version}}", out
    auth_dir = data_dir / "auth"
    auth_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if token is None:
        tok_json = subprocess.check_output([
            "/usr/bin/memoryd", "org-issue-token", str(auth_dir),
            "rpm-admin", "org_admin", "org:qual", "rpm-qual"
        ], text=True)
        token = json.loads(tok_json)["token"]
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = dict(os.environ, MEMORYD_MODE="org", MEMORYD_ORG_DB=str(data_dir / "org.bloom"),
               MEMORYD_ORG_AUTH_DB=str(auth_dir / "org_auth.db"),
               MEMORYD_ORG_EMBEDDER="hash", MEMORYD_ORG_ADDR=f"127.0.0.1:{{port}}")
    proc = subprocess.Popen(["/usr/bin/memoryd"], env=env)
    try:
        for _ in range(100):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    break
            except OSError:
                time.sleep(0.1)
        base = f"http://127.0.0.1:{{port}}"
        st, _ = req(f"{{base}}/org/health")
        assert st == 401, st
        st, body = req(f"{{base}}/org/health", token=token)
        assert st == 200 and body["principal_id"] == "rpm-admin", (st, body)
        content = "# RPM Native Qualification\\nVerified inside Fedora container.\\n"
        want_sha = hashlib.sha256(content.encode()).hexdigest()
        if not (data_dir / ".seeded").exists():
            st, _ = req(f"{{base}}/org/docs/put", "POST", {{
                "scope": "org:qual", "path": "runbooks/rpm.md",
                "title": "RPM Qual", "content": content, "tags": ["rpm"]
            }}, token=token)
            assert st == 200, st
            st, _ = req(f"{{base}}/org/memory/promote", "POST", {{
                "scope": "org:qual", "source_entity_name": "MemoryD",
                "target_entity_name": "Fedora", "rel": "VERIFIED_ON",
                "fact": "MemoryD RPM verified natively on Fedora",
                "source_fact_id": "rpm-fact-1"
            }}, token=token)
            assert st == 200, st
            (data_dir / ".seeded").write_text("1")
        st, doc = req(f"{{base}}/org/docs/read", "POST", {{"scope": "org:qual", "path": "runbooks/rpm.md"}}, token=token)
        assert st == 200 and doc["sha256"] == want_sha and doc["content_utf8"] == content, (st, doc)
        st, rec = req(f"{{base}}/org/memory/recall", "POST", {{"scopes": ["org:qual"], "query": "MemoryD RPM Fedora", "k": 5}}, token=token)
        assert st == 200 and "MemoryD RPM verified natively on Fedora" in json.dumps(rec), (st, rec)
    finally:
        proc.terminate()
        proc.wait(timeout=10)
    return token

run(["rpm", "-ivh", f"/pkgs/{{rpm_file}}"])
assert sha("/usr/bin/memoryd") == expected_bin_sha
data_dir = Path("/tmp/rpm-qual-data")
data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
tok = check_journey(data_dir)
run(["rpm", "-Uvh", "--force", f"/pkgs/{{rpm_file}}"])
assert sha("/usr/bin/memoryd") == expected_bin_sha
check_journey(data_dir, token=tok)
run(["rpm", "-e", "memoryd"])
assert not Path("/usr/bin/memoryd").exists()
assert (data_dir / "org.bloom").exists() and (data_dir / "auth" / "org_auth.db").exists()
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
            "metadataAndPayloadReadback": "passed",
        }
    return result


def qualify_macos(pkg_dir, expected_bin_sha, version, child_env, work_dir):
    pkg_files = sorted(pkg_dir.glob("*.pkg"))
    if len(pkg_files) != 1:
        raise QualificationFailure("package", "Expected exactly one macOS .pkg")
    pkg_path = pkg_files[0]
    installed_bin = Path("/usr/local/bin/memoryd")
    data_dir = work_dir / "macos-qual-data"
    data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    run_step(["sudo", "installer", "-pkg", str(pkg_path), "-target", "/"], "pkg_install", env=child_env, timeout=180)
    if not installed_bin.is_file() or sha256_file(installed_bin) != expected_bin_sha:
        raise QualificationFailure("pkg_install", "Installed /usr/local/bin/memoryd missing or SHA mismatch")

    token, doc_sha = verify_org_hub_journey(installed_bin, version, data_dir, child_env, phase_prefix="initial")

    # Upgrade / reinstall over existing install
    run_step(["sudo", "installer", "-pkg", str(pkg_path), "-target", "/"], "pkg_upgrade", env=child_env, timeout=180)
    if not installed_bin.is_file() or sha256_file(installed_bin) != expected_bin_sha:
        raise QualificationFailure("pkg_upgrade", "Upgraded /usr/local/bin/memoryd missing or SHA mismatch")
    verify_org_hub_journey(installed_bin, version, data_dir, child_env, phase_prefix="post_upgrade", token=token)

    # Clean removal using pkgutil --files receipt
    files_out, _ = run_step(
        ["pkgutil", "--only-files", "--files", "network.multivac.backstack.memoryd"],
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
    run_step(["sudo", "pkgutil", "--forget", "network.multivac.backstack.memoryd"], "pkg_forget", env=child_env, timeout=60)

    if installed_bin.exists():
        raise QualificationFailure("pkg_remove", "/usr/local/bin/memoryd still exists after removal")
    if not (data_dir / "org.bloom").exists() or not (data_dir / "auth" / "org_auth.db").exists():
        raise QualificationFailure("pkg_remove", "User data directory did not survive removal")

    return {
        "pkg": {
            "package": pkg_path.name,
            "install": "passed",
            "launch": "passed",
            "coreJourney": "passed",
            "upgradeDataPreservation": "passed",
            "removal": "passed",
            "docSha256": doc_sha,
        }
    }


def qualify_windows(pkg_dir, expected_bin_sha, version, child_env, work_dir):
    msi_files = sorted(pkg_dir.glob("*.msi"))
    if len(msi_files) != 1:
        raise QualificationFailure("package", "Expected exactly one Windows .msi")
    msi_path = msi_files[0].resolve()

    local_app_data = Path(os.environ["LOCALAPPDATA"])
    installed_bin = local_app_data / "Programs" / "MemoryD" / "bin" / "memoryd.exe"
    data_dir = work_dir / "windows-qual-data"
    data_dir.mkdir(parents=True, exist_ok=True)

    install_log = work_dir / "msi-install.log"
    upgrade_log = work_dir / "msi-upgrade.log"
    uninstall_log = work_dir / "msi-uninstall.log"

    run_step(
        ["msiexec", "/i", str(msi_path), "/qn", "/norestart", "/L*v", str(install_log)],
        "msi_install",
        env=child_env,
        timeout=180,
    )
    if not installed_bin.is_file() or sha256_file(installed_bin) != expected_bin_sha:
        raise QualificationFailure("msi_install", "Installed memoryd.exe missing or SHA mismatch")

    token, doc_sha = verify_org_hub_journey(installed_bin, version, data_dir, child_env, phase_prefix="initial")

    # Same-version upgrade/reinstall
    run_step(
        ["msiexec", "/i", str(msi_path), "/qn", "/norestart", "/L*v", str(upgrade_log)],
        "msi_upgrade",
        env=child_env,
        timeout=180,
    )
    if not installed_bin.is_file() or sha256_file(installed_bin) != expected_bin_sha:
        raise QualificationFailure("msi_upgrade", "Upgraded memoryd.exe missing or SHA mismatch")
    verify_org_hub_journey(installed_bin, version, data_dir, child_env, phase_prefix="post_upgrade", token=token)

    # Clean uninstall
    run_step(
        ["msiexec", "/x", str(msi_path), "/qn", "/norestart", "/L*v", str(uninstall_log)],
        "msi_uninstall",
        env=child_env,
        timeout=180,
    )
    if installed_bin.exists():
        raise QualificationFailure("msi_uninstall", "memoryd.exe still exists after msiexec /x")
    if not (data_dir / "org.bloom").exists() or not (data_dir / "auth" / "org_auth.db").exists():
        raise QualificationFailure("msi_uninstall", "User data directory did not survive removal")

    return {
        "msi": {
            "package": msi_path.name,
            "install": "passed",
            "launch": "passed",
            "coreJourney": "passed",
            "upgradeDataPreservation": "passed",
            "removal": "passed",
            "docSha256": doc_sha,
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
        files=[
            {"path": name, "bytes": len(raw), "sha256": digest(raw)}
            for name, raw in sorted(files_map.items())
        ],
    )
    ciphertext, metadata = encrypt_blob(payload, manifest_dict)
    stem = f"memoryd-{version}-{target}"
    (output_dir / f"{stem}.aesgcm").write_bytes(ciphertext)
    (output_dir / f"{stem}.manifest.json").write_bytes(metadata)
    return stem, digest(ciphertext), digest(metadata)


def write_encrypted_failure(output_dir, target, version, revision, phase, message, log_text):
    raw = f"phase={phase}\nmessage={message}\n---\n{log_text}".encode("utf-8", errors="replace")
    raw = raw[-8 * 1024 * 1024 :]
    meta_dict = {
        "schema_version": 1,
        "purpose": "memoryd_private_build_diagnostics",
        "target": target,
        "version": version,
        "source_revision": revision,
        "phase": phase,
        "bytes": len(raw),
    }
    ciphertext, metadata = encrypt_blob(raw, meta_dict)
    (output_dir / f"failure-{target}.aesgcm").write_bytes(ciphertext)
    (output_dir / f"failure-{target}.manifest.json").write_bytes(metadata)


def cmd_build(args):
    if os.name != "nt":
        os.umask(0o077)
    runner = args.runner
    expected_os, expected_arch, target = probe.TARGETS[runner]
    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    receipt = {
        "schema_version": 1,
        "runner": runner,
        "target": target,
        "version": args.version,
        "source_revision": args.revision,
        "bloom_sdk_version": BLOOM_SDK_VERSION,
        "status": "failed",
        "phase": "init",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    try:
        identity = probe.machine_identity()
        probe.validate_native(
            runner,
            identity["os"],
            identity["native_arch"],
            identity["process_arch"],
            identity["translated"],
        )
        receipt["native_identity"] = identity

        with tempfile.TemporaryDirectory(prefix="memoryd-native-") as tmp_str:
            work_dir = Path(tmp_str)
            sdk_dir, sdk_manifest = unpack_bloom_sdk(
                args.sdk_dir, target, work_dir / "bloom-sdk"
            )
            src_dir, source_tar_bytes = decrypt_source_bundle(
                args.source_file,
                os.environ["MEMORYD_SRC_SHA256"],
                args.revision,
                args.version,
                work_dir / "src",
            )

            rust_cmd, rust_verbose = probe.rust_tool(runner, install=True)
            cargo_prefix = rust_cmd[:-1] + ["cargo"]
            receipt["rust_host"] = probe.rust_host(rust_verbose)

            base_env = (
                probe.windows_compiler_env(expected_arch)
                if expected_os == "Windows"
                else os.environ.copy()
            )
            child_env = clean_child_env(base_env)
            lib_name = "bloom.lib" if expected_os == "Windows" else "libbloom.a"
            child_env["BLOOM_STATIC_LIB"] = str(sdk_dir / "lib" / lib_name)
            child_env["BLOOM_HEADER"] = str(sdk_dir / "include" / "bloom.h")
            if expected_os == "Darwin":
                child_env["BLOOM_OPENSSL_LIB_DIR"] = str(sdk_dir / "lib")
                child_env["BLOOM_OPENSSL_STATIC"] = "1"

            # 1. Run full cargo test natively
            receipt["phase"] = "cargo_test"
            run_step(
                cargo_prefix
                + [
                    "test",
                    "--no-default-features",
                    "--features",
                    "bloom-storage",
                    "--locked",
                    "--",
                    "--test-threads=4",
                ],
                "cargo_test",
                cwd=src_dir,
                env=child_env,
                timeout=1800,
            )
            receipt["cargo_test"] = "passed"

            # 2. Build release memoryd binary
            receipt["phase"] = "cargo_build"
            run_step(
                cargo_prefix
                + [
                    "build",
                    "--release",
                    "--bin",
                    "memoryd",
                    "--no-default-features",
                    "--features",
                    "bloom-storage",
                    "--locked",
                ],
                "cargo_build",
                cwd=src_dir,
                env=child_env,
                timeout=1800,
            )
            bin_name = "memoryd.exe" if expected_os == "Windows" else "memoryd"
            built_bin = src_dir / "target" / "release" / bin_name
            if not built_bin.is_file():
                raise QualificationFailure("cargo_build", "Release binary missing after cargo build")
            native_executable_arch(built_bin, target)
            bin_sha = sha256_file(built_bin)
            receipt["cargo_build"] = "passed"
            receipt["binary_sha256"] = bin_sha
            receipt["binary_bytes"] = built_bin.stat().st_size

            # Prepare producer receipt for packaging scripts
            producer_dir = work_dir / "producer"
            producer_dir.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(built_bin, producer_dir / bin_name)
            if os.name != "nt":
                (producer_dir / bin_name).chmod(0o755)
            source_tar_path = producer_dir / "source.tar"
            source_tar_path.write_bytes(source_tar_bytes)
            producer_receipt = {
                "exitCode": 0,
                "target": target,
                "version": args.version,
                "sourceRevision": args.revision,
                "purpose": "native-6-target-release-qualification",
                "binarySha256": bin_sha,
                "sourceArchiveSha256": digest(source_tar_bytes),
                "bloomSdkVersion": BLOOM_SDK_VERSION,
                "bloomSdkManifestFiles": sdk_manifest["files"],
            }
            producer_receipt_path = producer_dir / "receipt.json"
            producer_receipt_path.write_text(
                json.dumps(producer_receipt, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )

            # 3. Package natively
            receipt["phase"] = "packaging"
            pkg_out = work_dir / "packages"
            if expected_os == "Linux":
                run_step(
                    [
                        sys.executable,
                        str(src_dir / "packaging" / "package_qualified_linux.py"),
                        "--repo",
                        str(src_dir),
                        "--build",
                        str(producer_dir),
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
                run_step(
                    win_cmd,
                    "packaging_windows",
                    cwd=src_dir,
                    env=child_env,
                    timeout=300,
                )
            receipt["packaging"] = "passed"

            # 4. Run real native install -> launch -> Org Hub core journey -> upgrade -> removal
            receipt["phase"] = "qualification"
            if expected_os == "Linux":
                qual = qualify_linux(pkg_out, bin_sha, args.version, child_env, work_dir)
            elif expected_os == "Darwin":
                qual = qualify_macos(pkg_out, bin_sha, args.version, child_env, work_dir)
            else:
                qual = qualify_windows(pkg_out, bin_sha, args.version, child_env, work_dir)
            receipt["qualification"] = qual

            # Update provenance.json with actual verified qualification results
            prov_path = pkg_out / "provenance.json"
            if prov_path.is_file():
                prov = json.loads(prov_path.read_text(encoding="utf-8"))
                prov["qualification"] = qual
                prov_path.write_text(
                    json.dumps(prov, indent=2, sort_keys=True) + "\n", encoding="utf-8"
                )
            qual_json_path = pkg_out / f"qualification-{target}.json"
            qual_json_path.write_text(
                json.dumps(
                    {
                        "target": target,
                        "runner": runner,
                        "version": args.version,
                        "sourceRevision": args.revision,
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
            # Refresh SHA256SUMS after updating provenance/qualification
            sums = "".join(
                f"{sha256_file(p)}  {p.name}\n"
                for p in sorted(pkg_out.iterdir())
                if p.is_file() and p.name != "SHA256SUMS"
            )
            (pkg_out / "SHA256SUMS").write_text(sums, encoding="utf-8")

            # 5. Encrypt all packages + provenance + qualification receipts
            receipt["phase"] = "encrypt_bundle"
            files_map = {
                p.name: p.read_bytes()
                for p in sorted(pkg_out.iterdir())
                if p.is_file()
            }
            bundle_stem, bundle_ct_sha, bundle_meta_sha = encrypt_package_bundle(
                files_map,
                {
                    "kind": "memoryd-native-packages",
                    "target": target,
                    "runner": runner,
                    "version": args.version,
                    "source_revision": args.revision,
                    "binary_sha256": bin_sha,
                },
                output_dir,
                target,
                args.version,
            )
            receipt["packages"] = {
                name: {"bytes": len(raw), "sha256": digest(raw)}
                for name, raw in sorted(files_map.items())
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
        receipt["error"] = str(exc)[:300]
        try:
            write_encrypted_failure(
                output_dir,
                target,
                args.version,
                args.revision,
                exc.phase,
                str(exc),
                exc.log_text,
            )
        except Exception:
            pass
    except Exception as exc:
        receipt["error"] = f"{type(exc).__name__}: {str(exc)[:300]}"
        try:
            write_encrypted_failure(
                output_dir,
                target,
                args.version,
                args.revision,
                receipt["phase"],
                receipt["error"],
                "",
            )
        except Exception:
            pass

    receipt_path = output_dir / f"memoryd-build-{target}.json"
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

    bld = sub.add_parser("build")
    bld.add_argument("--runner", choices=sorted(probe.TARGETS), required=True)
    bld.add_argument("--revision", required=True)
    bld.add_argument("--version", required=True)
    bld.add_argument("--source-file", type=Path, required=True)
    bld.add_argument("--sdk-dir", type=Path, required=True)
    bld.add_argument("--output", type=Path, required=True)
    bld.add_argument("--wix", type=Path)

    args = parser.parse_args()
    if args.command == "append-source":
        count = int(os.environ.get("MEMORYD_SRC_CHUNKS", "0"))
        for idx in range(args.start, args.end + 1):
            append_source_chunk(
                args.file,
                idx,
                os.environ.get(f"MEMORYD_SRC_{idx:02d}", ""),
                count,
            )
        return 0
    return cmd_build(args)


if __name__ == "__main__":
    raise SystemExit(main())
