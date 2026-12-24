"""Stores scored events and security alerts in a small SQLite file."""
import json
import sqlite3
import threading
from contextlib import closing
from datetime import timedelta

import pandas as pd

from core.config import ATTACKS, DB_FILE, severity

LOCK = threading.RLock()
GAP = timedelta(minutes=30)  # suspicious events closer than this belong to the same alert

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY, dataset TEXT, timestamp TEXT, user TEXT, user_type TEXT, source_ip TEXT,
  country TEXT, city TEXT, lat REAL, lon REAL, service TEXT, event_name TEXT, status TEXT,
  mfa_used INTEGER, data_mb REAL, verdict TEXT, attack_type TEXT, confidence REAL,
  attack_probability REAL, anomaly_score REAL, risk_score REAL, severity TEXT, reasons TEXT);
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY, dataset TEXT, attack_type TEXT, target TEXT, source_ip TEXT, country TEXT,
  first_seen TEXT, last_seen TEXT, events INTEGER, risk_score REAL, severity TEXT, reasons TEXT,
  status TEXT DEFAULT 'Open');
CREATE INDEX IF NOT EXISTS events_time ON events(timestamp);
"""


def connect():
    con = sqlite3.connect(DB_FILE, timeout=30)
    con.row_factory = sqlite3.Row
    return con


def init():
    DB_FILE.parent.mkdir(exist_ok=True)
    with LOCK, closing(connect()) as con:
        con.executescript(SCHEMA)


def query(sql, args=()) -> list[dict]:
    with closing(connect()) as con:
        return [dict(r) for r in con.execute(sql, args)]


def clear():
    with LOCK, closing(connect()) as con, con:
        con.execute("DELETE FROM events")
        con.execute("DELETE FROM alerts")


def _group_key(e):
    # Spraying is one IP against many users, so group it by IP. Everything else is grouped by user.
    return (e["attack_type"], e["source_ip"] if e["attack_type"] == "Password Spraying" else e["user"])


def save(scored: pd.DataFrame, dataset: str) -> list[int]:
    """Save events and create or extend alerts. Returns the ids of the affected alerts."""
    rows = scored.copy()
    rows.insert(0, "dataset", dataset)
    rows["timestamp"] = rows["timestamp"].dt.strftime("%Y-%m-%d %H:%M:%S")
    rows = rows.astype(object).where(rows.notna(), None)
    touched = []
    with LOCK, closing(connect()) as con, con:
        marks = ",".join("?" * len(rows.columns))
        con.executemany(f"INSERT INTO events ({','.join(rows.columns)}) VALUES ({marks})",
                        rows.values.tolist())
        active = {}
        for a in con.execute("SELECT * FROM alerts WHERE dataset=? AND status='Open' ORDER BY id", (dataset,)):
            a = dict(a)
            by_ip = a["attack_type"] == "Password Spraying"
            a["reasons"] = json.loads(a["reasons"])
            active[(a["attack_type"], a["source_ip"] if by_ip else a["target"])] = a

        def write(a):
            v = (a["last_seen"], a["events"], a["risk_score"], severity(a["risk_score"]),
                 json.dumps(a["reasons"]), a["target"], a["id"])
            con.execute("UPDATE alerts SET last_seen=?, events=?, risk_score=?, severity=?, reasons=?, "
                        "target=? WHERE id=?", v)

        changed = {}
        for e in rows[rows["verdict"] == "Suspicious"].to_dict("records"):
            key, now = _group_key(e), pd.Timestamp(e["timestamp"])
            a = active.get(key)
            if a is None or abs(now - pd.Timestamp(a["last_seen"])) > GAP:
                target = "Multiple users" if e["attack_type"] == "Password Spraying" else e["user"]
                cur = con.execute(
                    "INSERT INTO alerts (dataset, attack_type, target, source_ip, country, first_seen, "
                    "last_seen, events, risk_score, severity, reasons) VALUES (?,?,?,?,?,?,?,0,0,'Low','[]')",
                    (dataset, e["attack_type"], target, e["source_ip"], e["country"],
                     e["timestamp"], e["timestamp"]))
                a = {"id": cur.lastrowid, "target": target, "events": 0, "risk_score": 0.0, "reasons": []}
                active[key] = a
                touched.append(a["id"])
            elif a["id"] not in touched:
                touched.append(a["id"])
            a["last_seen"] = e["timestamp"]
            a["events"] += 1
            if e["risk_score"] >= a["risk_score"]:  # keep the reasons from the most serious event
                a["risk_score"], a["reasons"] = e["risk_score"], json.loads(e["reasons"])
            changed[a["id"]] = a
        for a in changed.values():
            write(a)
    return touched


def alerts(ids=None) -> list[dict]:
    rows = query("SELECT * FROM alerts ORDER BY last_seen DESC, id DESC")
    if ids is not None:
        rows = [r for r in rows if r["id"] in set(ids)]
    for r in rows:
        info = ATTACKS[r["attack_type"]]
        r.update(reasons=json.loads(r["reasons"]), mitre=info["mitre"], about=info["about"],
                 recommended_action=info["action"])
    return rows


def set_status(alert_id: int, status: str) -> bool:
    with LOCK, closing(connect()) as con, con:
        return con.execute("UPDATE alerts SET status=? WHERE id=?", (status, alert_id)).rowcount > 0
