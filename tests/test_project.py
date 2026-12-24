"""Run with:  .venv\\Scripts\\python -m pytest     (Windows)"""
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from fastapi.testclient import TestClient  # noqa: E402

from api.main import app  # noqa: E402
from core import database  # noqa: E402
from core.config import ATTACK_NAMES, SAMPLE_FILE  # noqa: E402
from core.detector import clean_logs  # noqa: E402
from core.features import FeatureBuilder, distance_km  # noqa: E402


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    database.DB_FILE = tmp_path_factory.mktemp("db") / "test.db"  # never touch the real database
    with TestClient(app) as c:
        yield c


def rows(n, **changes):
    start = datetime(2026, 12, 1, 9)
    base = {"user": "asha.rao", "source_ip": "203.0.113.9", "event_name": "ConsoleLogin", "status": "Failure",
            "country": "Brazil"}
    return pd.DataFrame([{**base, "timestamp": start + timedelta(seconds=5 * i), **changes} for i in range(n)])


def test_distance():
    assert distance_km(12.97, 77.59, 51.51, -0.13) == pytest.approx(8030, abs=60)


def test_failed_logins_are_counted_from_the_past_only():
    X = FeatureBuilder().transform(clean_logs(rows(4)))
    assert X["failed_logins_user_10m"].tolist() == [1, 2, 3, 4]


def test_bad_files_are_rejected():
    with pytest.raises(ValueError, match="Missing required"):
        clean_logs(pd.DataFrame({"user": ["a"]}))
    with pytest.raises(ValueError, match="timestamp"):
        clean_logs(rows(1).assign(timestamp="not a date"))


@pytest.mark.parametrize("kind", ATTACK_NAMES)
def test_attacks_raise_alerts(client, kind):
    # Attacks are random, so run several and expect nearly all to be caught.
    caught = sum(client.post(f"/simulate/{kind}").json()["suspicious"] > 0 for _ in range(5))
    assert caught >= 4


def test_normal_work_is_mostly_normal(client):
    client.post("/reset")
    res = [client.post("/simulate/Normal").json() for _ in range(15)]
    assert sum(r["suspicious"] for r in res) / sum(r["events_analysed"] for r in res) < 0.10


def test_upload_and_alert_status(client):
    res = client.post("/analyze", files={"file": ("s.csv", SAMPLE_FILE.read_bytes(), "text/csv")}).json()
    assert res["suspicious"] > 0 and res["alerts"]
    alert = res["alerts"][0]["id"]
    assert client.patch(f"/alerts/{alert}", json={"status": "Resolved"}).json()["status"] == "Resolved"
    assert client.patch("/alerts/999999", json={"status": "Resolved"}).status_code == 404


def test_upload_errors(client):
    for content in (b"", b"a,b\n1,2\n", b"\xff\xfe\x00bad"):
        assert client.post("/analyze", files={"file": ("x.csv", content, "text/csv")}).status_code == 422


def test_login_from_new_country_is_suspicious(client):
    client.post("/reset")
    body = {"user": "asha.rao", "source_ip": "203.0.113.50", "event_name": "ConsoleLogin", "country": "France"}
    r = client.post("/predict", json=body).json()
    assert r["verdict"] == "Suspicious" and r["reasons"] and r["alerts"]


def test_unknown_user_and_minimal_columns(client):
    body = {"user": "new.person", "source_ip": "198.51.100.7", "event_name": "GetObject"}
    assert client.post("/predict", json=body).json()["verdict"] == "Normal"
