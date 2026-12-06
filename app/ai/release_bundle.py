"""Verify the official sample bundle using its pinned Ed25519 public key."""
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory


RELEASE = Path(__file__).resolve().parents[2] / "release"
PUBLIC_KEY_SHA256 = "73a1142a1ef482d3941b39d58c916317dda94c9404afc4aa3c2df8acef151848"
FILES = {"brute_force_rf.joblib", "model-metadata.json", "model-evaluation.json", "sample.sqlite3"}
LIMIT = 64 * 1024 * 1024


def read_limited(path, limit):
    with path.open("rb") as stream:
        value = stream.read(limit + 1)
    if len(value) > limit:
        raise ValueError("Release artifact is too large.")
    return value


@lru_cache(maxsize=4)
def verify_manifest(public_key, manifest, signature):
    if hashlib.sha256(public_key).hexdigest() != PUBLIC_KEY_SHA256 or len(signature) != 64:
        raise ValueError("Unexpected release public key or signature format.")
    with TemporaryDirectory(prefix="authshield-verify-") as directory:
        directory = Path(directory)
        for name, value in (("key.pem", public_key), ("manifest", manifest), ("signature", signature)):
            (directory / name).write_bytes(value)
        result = subprocess.run([
            "openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(directory / "key.pem"),
            "-rawin", "-in", str(directory / "manifest"), "-sigfile", str(directory / "signature"),
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
    if result.returncode != 0:
        raise ValueError("Invalid release manifest signature.")
    hashes = json.loads(manifest)
    if set(hashes) != FILES:
        raise ValueError("Unexpected release manifest entries.")
    return hashes


def expected_digest(name):
    return verify_manifest(
        read_limited(RELEASE / "model-public.pem", 1024),
        read_limited(RELEASE / "manifest.json", 4096),
        read_limited(RELEASE / "manifest.sig", 64),
    )[name]


def release_bytes(name, digest=None):
    digest = expected_digest(name) if digest is None else digest
    value = read_limited(RELEASE / name, LIMIT)
    if hashlib.sha256(value).hexdigest() != digest:
        raise ValueError("Release artifact integrity check failed.")
    return value
