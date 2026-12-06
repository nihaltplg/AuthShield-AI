import json
import shutil
from unittest.mock import Mock

from app.ai import artifacts, release_bundle
from app.ai.predict import model_metadata
import setup_sample


def test_release_model_loads_without_private_key(monkeypatch):
    monkeypatch.delenv("AUTHSHIELD_MODEL_SIGNING_KEY", raising=False)
    monkeypatch.setenv("AUTHSHIELD_USE_RELEASE_MODEL", "1")
    assert model_metadata()["tree_count"] == 200
    assert model_metadata()["schema_version"] == 2


def test_tampered_model_is_rejected_before_deserialization(tmp_path, monkeypatch):
    bundle = tmp_path / "release"
    shutil.copytree(release_bundle.RELEASE, bundle)
    monkeypatch.setattr(release_bundle, "RELEASE", bundle)
    monkeypatch.setenv("AUTHSHIELD_USE_RELEASE_MODEL", "1")
    with (bundle / "brute_force_rf.joblib").open("ab") as file:
        file.write(b"changed")
    unexpected = Mock(side_effect=AssertionError("Unauthenticated bytes reached deserialization."))
    monkeypatch.setattr(artifacts, "deserialize_artifact", unexpected)
    assert artifacts.load_artifact() is None
    unexpected.assert_not_called()


def test_forged_manifest_and_matching_hash_are_rejected(tmp_path, monkeypatch):
    bundle = tmp_path / "release"
    shutil.copytree(release_bundle.RELEASE, bundle)
    monkeypatch.setattr(release_bundle, "RELEASE", bundle)
    manifest = bundle / "manifest.json"
    contents = json.loads(manifest.read_text())
    contents["brute_force_rf.joblib"] = "0" * 64
    manifest.write_text(json.dumps(contents))
    monkeypatch.setenv("AUTHSHIELD_USE_RELEASE_MODEL", "1")
    assert artifacts.load_artifact() is None


def test_sample_setup_creates_local_credentials_and_is_idempotent(tmp_path, monkeypatch):
    import sqlite3

    local = tmp_path / "sample-local"
    monkeypatch.setattr(setup_sample, "LOCAL", local)
    setup_sample.provision()
    first_config = (local / "local.env").read_bytes()
    assert (local / "local.env").stat().st_mode & 0o777 == 0o600
    setup_sample.provision()
    assert (local / "local.env").read_bytes() == first_config
    with sqlite3.connect(local / "sample.sqlite3") as database:
        assert database.execute("SELECT count(*) FROM users").fetchone() == (1,)
        assert database.execute("SELECT count(*) FROM applications WHERE is_active = 1").fetchone() == (1,)
        assert database.execute("SELECT count(*) FROM login_events").fetchone() == (23,)
        assert database.execute("SELECT count(*) FROM alerts").fetchone() == (3,)
