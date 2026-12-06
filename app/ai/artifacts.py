"""Authenticated local Random Forest artifacts."""
from functools import lru_cache
import hashlib
import hmac
import io
import os
from pathlib import Path
import stat
from tempfile import NamedTemporaryFile

from app.ai.features import FEATURE_NAMES, SCHEMA_VERSION


ROOT = Path(__file__).resolve().parents[2]
MAGIC = b"AUTHSHIELD-RF-2\n"
LIMIT = 64 * 1024 * 1024


def model_path(path=None):
    directory = Path(os.getenv("AUTHSHIELD_MODEL_DIR") or ROOT / "instance" / "models").expanduser().absolute()
    candidate = Path(path or os.getenv("AUTHSHIELD_MODEL_PATH") or directory / "brute_force_rf.joblib").expanduser().absolute()
    if candidate.parent != directory or directory.resolve() != directory or candidate.suffix != ".joblib":
        raise ValueError("Model must be stored directly in the configured local model directory.")
    return candidate


def signing_key():
    key = os.getenv("AUTHSHIELD_MODEL_SIGNING_KEY", "").encode()
    if len(key) < 32:
        raise ValueError("A dedicated model signing key of at least 32 bytes is required.")
    return key


def check_permissions(info, expected_type):
    if not expected_type(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("Model files and directory must be private and owned by the current user.")


def open_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        check_permissions(os.fstat(descriptor), stat.S_ISDIR)
    except Exception:
        os.close(descriptor)
        raise
    return descriptor


def file_identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


@lru_cache(maxsize=4)
def verified_artifact(path, identity, key):
    descriptor = open_directory(path.parent)
    try:
        file = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=descriptor)
        with os.fdopen(file, "rb") as stream:
            info = os.fstat(stream.fileno())
            check_permissions(info, stat.S_ISREG)
            if file_identity(info) != identity or info.st_nlink != 1 or info.st_size > LIMIT:
                return None
            content = stream.read(LIMIT + 1)
    finally:
        os.close(descriptor)
    if len(content) > LIMIT or not content.startswith(MAGIC):
        return None
    signature = content[len(MAGIC):len(MAGIC) + 32]
    payload = content[len(MAGIC) + 32:]
    if not hmac.compare_digest(signature, hmac.digest(key, MAGIC + payload, hashlib.sha256)):
        return None

    return deserialize_artifact(payload)


def deserialize_artifact(payload):
    # Callers must authenticate the exact bytes before deserialization.
    import joblib
    from sklearn import __version__ as sklearn_version
    from sklearn.ensemble import RandomForestClassifier

    artifact = joblib.load(io.BytesIO(payload))
    model = artifact.get("model")
    if (artifact.get("schema_version") != SCHEMA_VERSION
            or tuple(artifact.get("feature_names", ())) != FEATURE_NAMES
            or artifact.get("sklearn_version") != sklearn_version
            or not isinstance(model, RandomForestClassifier)
            or model.n_features_in_ != len(FEATURE_NAMES)
            or set(model.classes_) != {"normal", "brute_force"}):
        return None
    return artifact


@lru_cache(maxsize=4)
def verified_release_artifact(identity, digest):
    from app.ai.release_bundle import release_bytes

    content = release_bytes("brute_force_rf.joblib", digest)
    if not content.startswith(MAGIC):
        return None
    return deserialize_artifact(content[len(MAGIC) + 32:])


def load_artifact(path=None):
    try:
        if path is None and os.getenv("AUTHSHIELD_USE_RELEASE_MODEL") == "1":
            from app.ai.release_bundle import RELEASE, expected_digest

            return verified_release_artifact(
                file_identity((RELEASE / "brute_force_rf.joblib").stat()),
                expected_digest("brute_force_rf.joblib"),
            )
        path = model_path(path)
        key = signing_key()
        check_permissions(path.parent.stat(), stat.S_ISDIR)
        info = path.lstat()
        check_permissions(info, stat.S_ISREG)
        return verified_artifact(path, file_identity(info), key)
    except Exception:
        return None


def write_artifact(path, artifact, key):
    import joblib

    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = open_directory(path.parent)
    os.close(descriptor)
    stream = io.BytesIO()
    joblib.dump(artifact, stream)
    payload = stream.getvalue()
    signed = MAGIC + hmac.digest(key, MAGIC + payload, hashlib.sha256) + payload
    if len(signed) > LIMIT:
        raise ValueError("Model exceeds the artifact size limit.")
    with NamedTemporaryFile(dir=path.parent, delete=False) as temporary:
        staging = Path(temporary.name)
        try:
            temporary.write(signed)
            temporary.flush()
            os.fsync(temporary.fileno())
            os.replace(staging, path)
        finally:
            staging.unlink(missing_ok=True)
