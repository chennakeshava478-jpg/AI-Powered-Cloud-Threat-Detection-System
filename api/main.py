"""FastAPI backend. Interactive documentation is at /docs."""
import io
import json
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Literal

import pandas as pd
from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from pydantic import BaseModel, Field

from core import database as db
from core.config import ATTACK_NAMES, METRICS_FILE, MODEL_FILE
from core.detector import Detector, clean_logs
from core.generate_logs import LogGenerator

MAX_BYTES, MAX_ROWS = 20 * 1024 * 1024, 50_000
state: dict = {}


def load_demo():
    """Fill the dashboard with the test period - days the model was never trained on."""
    from core.train import load_split
    logs, _, part = load_split()
    db.save(state["detector"].score(logs[part == "test"].reset_index(drop=True)), "Demo")


@asynccontextmanager
async def lifespan(_: FastAPI):
    if not MODEL_FILE.exists():
        from core.train import main as train
        train()
    state["detector"] = Detector.load()
    state["generator"] = LogGenerator(seed=None)
    db.init()
    if not db.query("SELECT 1 FROM events LIMIT 1"):
        load_demo()
    yield


app = FastAPI(title="AI-Powered Cloud Threat Detection API", version="1.0", lifespan=lifespan)


class LogEvent(BaseModel):
    user: str = Field(min_length=1, max_length=100, examples=["asha.rao"])
    source_ip: str = Field(min_length=1, max_length=64, examples=["203.0.113.50"])
    event_name: str = Field(min_length=1, max_length=100, examples=["ConsoleLogin"])
    status: Literal["Success", "Failure"] = "Success"
    timestamp: datetime | None = Field(default=None, description="Defaults to the current time (UTC)")
    user_type: Literal["human", "service"] = "human"
    country: str = Field(default="Unknown", max_length=60, examples=["Brazil"])
    city: str = Field(default="Unknown", max_length=60)
    lat: float | None = Field(default=None, ge=-90, le=90)
    lon: float | None = Field(default=None, ge=-180, le=180)
    service: str = Field(default="Unknown", max_length=60)
    mfa_used: bool = False
    data_mb: float = Field(default=0, ge=0)


class AlertStatus(BaseModel):
    status: Literal["Open", "Investigating", "Resolved", "False Positive"]


def now_utc():
    return datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)


def records(scored: pd.DataFrame) -> list[dict]:
    out = json.loads(scored.to_json(orient="records", date_format="iso"))
    for r in out:
        r["reasons"] = json.loads(r["reasons"])
    return out


def result(scored, alert_ids):
    bad = scored[scored["verdict"] == "Suspicious"]
    return {"events_analysed": len(scored), "suspicious": len(bad), "normal": len(scored) - len(bad),
            "attack_types": bad["attack_type"].value_counts().to_dict(), "alerts": db.alerts(alert_ids)}


def score_live(events: list[dict]):
    scored = state["detector"].score(clean_logs(pd.DataFrame(events)), live=True)
    return scored, db.save(scored, "Live")


@app.get("/health", tags=["System"])
def health():
    return {"status": "ok", "model_loaded": "detector" in state}


@app.get("/stats", tags=["Results"])
def stats():
    """Headline numbers."""
    total = db.query("SELECT COUNT(*) n, COALESCE(SUM(verdict='Suspicious'),0) s FROM events")[0]
    found = db.query("SELECT severity, COUNT(*) n FROM alerts WHERE status='Open' GROUP BY severity")
    return {"events": total["n"], "suspicious": total["s"], "normal": total["n"] - total["s"],
            "open_alerts": {r["severity"]: r["n"] for r in found}}


@app.get("/events", tags=["Results"])
def events(limit: int = Query(20000, ge=1, le=100000), verdict: Literal["Normal", "Suspicious"] | None = None):
    """Most recent scored events."""
    where, args = ("WHERE verdict=?", [verdict]) if verdict else ("", [])
    return db.query(f"SELECT * FROM events {where} ORDER BY timestamp DESC, id DESC LIMIT ?", [*args, limit])


@app.get("/alerts", tags=["Alerts"])
def alerts():
    return db.alerts()


@app.patch("/alerts/{alert_id}", tags=["Alerts"])
def update_alert(alert_id: int, body: AlertStatus):
    if not db.set_status(alert_id, body.status):
        raise HTTPException(404, "Alert not found")
    return db.alerts([alert_id])[0]


@app.post("/predict", tags=["Detection"])
def predict(event: LogEvent):
    """Classify one event as normal or suspicious. Recent live events count as context."""
    data = event.model_dump()
    data["timestamp"] = data["timestamp"] or now_utc()
    try:
        scored, ids = score_live([data])
    except ValueError as err:
        raise HTTPException(422, str(err)) from err
    return {**records(scored)[0], "alerts": db.alerts(ids)}


@app.post("/analyze", tags=["Detection"])
def analyze(file: UploadFile = File(...)):
    """Analyse a CSV file of cloud logs."""
    content = file.file.read(MAX_BYTES + 1)
    if len(content) > MAX_BYTES:
        raise HTTPException(413, "File is larger than 20 MB")
    try:
        raw = pd.read_csv(io.BytesIO(content))
        if len(raw) > MAX_ROWS:
            raise ValueError(f"File has more than {MAX_ROWS:,} rows")
        logs = clean_logs(raw)
    except (ValueError, UnicodeDecodeError) as err:  # pandas parsing errors are ValueErrors
        raise HTTPException(422, f"Could not read this file: {err}") from err
    scored = state["detector"].score(logs)
    return result(scored, db.save(scored, "Upload"))


@app.post("/simulate/{kind}", tags=["Detection"])
def simulate(kind: str):
    """Create a harmless simulated attack (or 'Normal' work) as log rows and run detection on it."""
    gen, end = state["generator"], now_utc()
    if kind == "Normal":
        rows = gen.work_session(gen.pick(gen.humans), end)
    elif kind in ATTACK_NAMES:
        rows = gen.attack(kind, end)
    else:
        raise HTTPException(404, f"Unknown type. Use Normal or one of: {', '.join(ATTACK_NAMES)}")
    shift = max(r["timestamp"] for r in rows) - end  # make the last event happen "now"
    for r in rows:
        r["timestamp"] -= max(shift, timedelta(0))
    scored, ids = score_live(rows)
    return {**result(scored, ids), "events": records(scored)}


@app.get("/model/metrics", tags=["Model"])
def metrics():
    return json.loads(METRICS_FILE.read_text(encoding="utf-8"))


@app.post("/reset", tags=["System"])
def reset():
    """Delete uploads, live events and alert changes, then load the demo data again."""
    db.clear()
    state["detector"] = Detector.load()
    load_demo()
    return stats()
