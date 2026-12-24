"""Creates realistic (simulated) cloud activity logs, similar in shape to AWS CloudTrail.

Normal traffic deliberately contains confusing behaviour - forgotten passwords, business
trips, VPN use, admin work and nightly backups - so the model has to learn real patterns.
"""
from datetime import datetime, timedelta

import numpy as np
import pandas as pd

from core.config import ATTACK_NAMES, DATA_FILE, LOG_COLUMNS, LOGIN_EVENT, PLACES, SAMPLE_FILE

NAMES = ["asha.rao", "ravi.kumar", "neha.singh", "arjun.nair", "kiran.das", "meera.iyer", "vikram.shah",
         "divya.menon", "rahul.jain", "sneha.pillai", "john.miller", "emma.clark", "liam.walker",
         "olivia.brown", "noah.davis", "sophie.martin", "lucas.weber", "anna.schmidt", "wei.tan",
         "grace.lim", "jack.wilson", "mia.taylor", "ethan.moore", "zara.khan", "oscar.hughes",
         "priya.verma", "sanjay.gupta", "lata.joshi", "tom.evans", "ella.green"]
HOME_COUNTRIES = ["India"] * 5 + ["United States"] * 2 + ["United Kingdom", "Germany", "Singapore"]
SERVICE_ACCOUNTS = ["svc-backup", "svc-deploy", "svc-monitoring", "svc-etl"]

READ_EVENTS = [("S3", "GetObject"), ("S3", "ListBuckets"), ("EC2", "DescribeInstances"),
               ("RDS", "DescribeDBInstances"), ("Lambda", "ListFunctions"), ("CloudWatch", "GetMetricData")]
WRITE_EVENTS = [("S3", "PutObject"), ("EC2", "StartInstances"), ("EC2", "StopInstances"),
                ("Lambda", "UpdateFunctionCode")]
RECON_EVENTS = [("IAM", "ListUsers"), ("IAM", "ListRoles"), ("IAM", "GetAccountAuthorizationDetails"),
                ("S3", "ListBuckets"), ("EC2", "DescribeInstances"), ("EC2", "DescribeSecurityGroups"),
                ("RDS", "DescribeDBInstances"), ("Lambda", "ListFunctions"),
                ("SecretsManager", "ListSecrets"), ("KMS", "ListKeys")]
ESCALATION_EVENTS = [("IAM", "CreateUser"), ("IAM", "CreateAccessKey"), ("IAM", "AttachUserPolicy"),
                     ("IAM", "PutUserPolicy"), ("IAM", "CreateLoginProfile"),
                     ("IAM", "UpdateAssumeRolePolicy"), ("CloudTrail", "StopLogging"),
                     ("CloudTrail", "DeleteTrail"), ("EC2", "AuthorizeSecurityGroupIngress")]


class LogGenerator:
    def __init__(self, seed: int | None = 42):
        self.rng = np.random.default_rng(seed)
        fixed = np.random.default_rng(7)  # users stay the same whatever the seed is
        self.users = []
        for i, name in enumerate(NAMES):
            role = "admin" if i % 8 == 0 else "engineer" if i % 3 == 1 else "staff"
            self.users.append({"user": name, "user_type": "human", "role": role,
                               "country": HOME_COUNTRIES[int(fixed.integers(len(HOME_COUNTRIES)))],
                               "ip": f"100.64.{i}.{int(fixed.integers(2, 250))}",
                               "mfa": bool(fixed.random() < 0.7)})
        for i, name in enumerate(SERVICE_ACCOUNTS):
            self.users.append({"user": name, "user_type": "service", "role": "service", "country": "India",
                               "ip": f"10.0.{i}.10", "mfa": False})
        self.humans = [u for u in self.users if u["user_type"] == "human"]

    # ---------- small helpers ----------
    def pick(self, items):
        return items[int(self.rng.integers(len(items)))]

    def attacker_ip(self):
        # Address blocks reserved for documentation, so no real host is ever named.
        return f"{self.pick(['203.0.113', '198.51.100', '192.0.2'])}.{int(self.rng.integers(1, 255))}"

    def foreign(self, user):
        return self.pick([c for c in PLACES if c != user["country"]])

    def event(self, ts, user, service, name, ok=True, country=None, ip=None, mfa=None, mb=0.0):
        country = country or user["country"]
        city, lat, lon = PLACES[country]
        return {"timestamp": ts, "user": user["user"], "user_type": user["user_type"],
                "source_ip": ip or user["ip"], "country": country, "city": city, "lat": lat, "lon": lon,
                "service": service, "event_name": name, "status": "Success" if ok else "Failure",
                "mfa_used": int(user["mfa"] if mfa is None else mfa), "data_mb": round(float(mb), 2)}

    def login(self, ts, user, ok=True, **kw):
        return self.event(ts, user, "IAM", LOGIN_EVENT, ok=ok, **kw)

    # ---------- normal behaviour ----------
    def work_session(self, user, start, country=None, ip=None, mfa=None):
        rng, where = self.rng, {"country": country, "ip": ip, "mfa": mfa}
        ts, out = start, []
        if rng.random() < 0.12:  # forgotten password
            for _ in range(int(rng.choice([1, 2, 3, 4, 6], p=[.5, .25, .13, .08, .04]))):
                out.append(self.login(ts, user, ok=False, **where))
                ts += timedelta(seconds=float(rng.uniform(8, 60)))
        out.append(self.login(ts, user, **where))
        for _ in range(int(rng.integers(3, 12))):
            ts += timedelta(minutes=float(rng.exponential(18)) + 0.2)
            service, name = self.pick(WRITE_EVENTS if rng.random() < 0.25 else READ_EVENTS)
            mb = rng.lognormal(1.0, 1.3) if name in ("GetObject", "PutObject") else 0
            out.append(self.event(ts, user, service, name, ok=rng.random() > 0.03, mb=mb, **where))
        if user["role"] == "admin" and rng.random() < 0.20:  # genuine admin work
            for _ in range(int(rng.integers(1, 5))):
                ts += timedelta(minutes=float(rng.uniform(0.5, 6)))
                out.append(self.event(ts, user, *self.pick(ESCALATION_EVENTS[:6]), **where))
        if user["role"] == "engineer" and rng.random() < 0.10:  # deployment tool burst
            for _ in range(int(rng.integers(10, 35))):
                ts += timedelta(seconds=float(rng.uniform(1, 8)))
                out.append(self.event(ts, user, *self.pick(READ_EVENTS[1:]), ok=rng.random() > 0.04, **where))
        if rng.random() < 0.03:  # genuine large report download
            for _ in range(int(rng.integers(2, 7))):
                ts += timedelta(minutes=float(rng.uniform(0.3, 3)))
                out.append(self.event(ts, user, "S3", "GetObject", mb=rng.uniform(40, 220), **where))
        return out

    def service_day(self, user, day):
        rng, out = self.rng, []
        if user["user"] == "svc-backup":
            ts = day + timedelta(hours=20, minutes=float(rng.uniform(0, 20)))
            for _ in range(int(rng.integers(8, 16))):
                ts += timedelta(seconds=float(rng.uniform(10, 60)))
                out.append(self.event(ts, user, "S3", "GetObject", mb=rng.uniform(100, 500)))
        else:
            for hour in range(0, 24, 3):
                ts = day + timedelta(hours=hour, minutes=float(rng.uniform(0, 5)))
                for _ in range(int(rng.integers(1, 4))):
                    ts += timedelta(seconds=float(rng.uniform(1, 20)))
                    out.append(self.event(ts, user, *self.pick(READ_EVENTS[2:]), ok=rng.random() > 0.02))
        return out

    # ---------- attacks ----------
    def attack(self, kind, start, target=None):
        """Return the events of one simulated attack of the given kind."""
        rng, ts, out = self.rng, start, []
        user = target or self.pick(self.humans)
        ip = self.attacker_ip()
        country = self.foreign(user) if rng.random() < 0.75 else user["country"]
        where = {"country": country, "ip": ip, "mfa": False}

        if kind == "Brute Force":
            slow = rng.random() < 0.25
            for _ in range(int(rng.integers(8, 45))):
                out.append(self.login(ts, user, ok=False, **where))
                ts += timedelta(seconds=float(rng.uniform(60, 170) if slow else rng.uniform(1, 12)))
            if rng.random() < 0.3:
                out.append(self.login(ts, user, **where))
        elif kind == "Password Spraying":
            count = int(rng.integers(8, 22))
            for i in rng.choice(len(self.humans), count, replace=False):
                victim = self.humans[int(i)]
                for _ in range(int(rng.integers(1, 3))):
                    out.append(self.login(ts, victim, ok=rng.random() < 0.03, **where))
                    ts += timedelta(seconds=float(rng.uniform(2, 25)))
        elif kind == "Unusual Location":
            where["country"] = self.foreign(user)
            for _ in range(int(rng.integers(0, 3))):
                out.append(self.login(ts, user, ok=False, **where))
                ts += timedelta(seconds=float(rng.uniform(10, 60)))
            out.append(self.login(ts, user, **where))
            for _ in range(int(rng.integers(2, 9))):
                ts += timedelta(minutes=float(rng.uniform(0.3, 6)))
                service, name = self.pick(READ_EVENTS)
                out.append(self.event(ts, user, service, name, ok=rng.random() > 0.15,
                                      mb=rng.lognormal(1.5, 1) if name == "GetObject" else 0, **where))
        elif kind == "API Reconnaissance":
            for _ in range(int(rng.integers(20, 60))):
                out.append(self.event(ts, user, *self.pick(RECON_EVENTS), ok=rng.random() > 0.45, **where))
                ts += timedelta(seconds=float(rng.uniform(0.5, 7)))
        elif kind == "Privilege Escalation":
            for _ in range(int(rng.integers(4, 11))):
                out.append(self.event(ts, user, *self.pick(ESCALATION_EVENTS), ok=rng.random() > 0.25, **where))
                ts += timedelta(seconds=float(rng.uniform(5, 90)))
        elif kind == "Data Exfiltration":
            for _ in range(int(rng.integers(10, 40))):
                out.append(self.event(ts, user, "S3", "GetObject", mb=rng.uniform(60, 700), **where))
                ts += timedelta(seconds=float(rng.uniform(3, 45)))
        else:
            raise ValueError(f"Unknown attack type: {kind}")
        return out

    # ---------- full dataset ----------
    def dataset(self, start: datetime, days: int, attacks_per_type: int,
                campaigns: int = 0) -> pd.DataFrame:
        rng, rows = self.rng, []
        trips = {}
        for d in range(days):
            day = start + timedelta(days=d)
            for user in self.users:
                if user["user_type"] == "service":
                    rows += self.service_day(user, day)
                    continue
                if rng.random() > (0.85 if day.weekday() < 5 else 0.12):
                    continue
                # Office hours are roughly 9:00 local time; longitude gives the UTC offset.
                home_hour = 9 - PLACES[user["country"]][2] / 15
                hour = (home_hour + rng.normal(0.5, 1.2)) % 24
                if rng.random() < 0.04:
                    hour = rng.uniform(0, 24)  # working late
                place, mfa = trips.get(user["user"], (None, None, 0))[:2]
                if place and trips[user["user"]][2] <= d:
                    del trips[user["user"]]
                    place = mfa = None
                elif not place and rng.random() < 0.012:  # business trip begins
                    place, mfa = self.foreign(user), rng.random() < 0.85
                    trips[user["user"]] = (place, mfa, d + int(rng.integers(2, 6)))
                ip = f"100.65.{int(rng.integers(255))}.{int(rng.integers(1, 255))}" if place else None
                begin = day + timedelta(hours=float(hour))
                rows += self.work_session(user, begin, place, ip, mfa)
                if rng.random() < 0.012:  # VPN exit in another country
                    rows += self.work_session(user, begin + timedelta(hours=5), self.foreign(user),
                                              f"100.66.{int(rng.integers(255))}.{int(rng.integers(1, 255))}", True)
        for r in rows:
            r.update(label="Normal", incident_id="")
        number = 0

        def add_attack(kind, begin, target=None):
            nonlocal number
            number += 1
            events = self.attack(kind, begin, target)
            for e in events:
                e.update(label=kind, incident_id=f"INC-{number:03d}")
            rows.extend(events)
            return events[-1]["timestamp"]

        def random_time():
            return start + timedelta(minutes=float(rng.uniform(60, days * 1440 - 360)))

        for kind in ATTACK_NAMES:
            for _ in range(attacks_per_type):
                add_attack(kind, random_time())
        # Real break-ins often have several stages against the same account, one after another.
        for _ in range(campaigns):
            victim, ts = self.pick(self.humans), random_time()
            stages = sorted(rng.choice(len(ATTACK_NAMES), int(rng.integers(2, 6)), replace=False))
            for i in stages:
                ts = add_attack(ATTACK_NAMES[i], ts, victim) + timedelta(minutes=float(rng.uniform(0, 25)))
        df = pd.DataFrame(rows).sort_values("timestamp", kind="stable").reset_index(drop=True)
        df["timestamp"] = pd.to_datetime(df["timestamp"]).dt.floor("s")
        return df


def main():
    DATA_FILE.parent.mkdir(exist_ok=True)
    df = LogGenerator(seed=42).dataset(datetime(2026, 10, 25), days=60, attacks_per_type=25, campaigns=40)
    df.to_csv(DATA_FILE, index=False)
    print(f"Saved {len(df):,} events to {DATA_FILE.name} ({(df.label != 'Normal').mean():.1%} attack events)")
    # A separate two-day file, without answers, for trying the Upload page.
    sample = LogGenerator(seed=2026).dataset(datetime(2026, 12, 24), days=2, attacks_per_type=1, campaigns=1)
    sample[LOG_COLUMNS].to_csv(SAMPLE_FILE, index=False)
    print(f"Saved {len(sample):,} events to {SAMPLE_FILE.name}")


if __name__ == "__main__":
    main()
