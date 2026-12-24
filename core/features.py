"""Turns raw log events into numbers the model can learn from.

Events are read in time order and every feature uses only the past, never the future.
The same class is used for training, file uploads and live events, so they always agree.
"""
import copy
import math
from collections import Counter, defaultdict, deque

import pandas as pd

from core.config import LOGIN_EVENT, SENSITIVE_EVENTS

FEATURES = [
    "is_login", "is_failure", "mfa_used", "is_service_account", "is_sensitive_event",
    "failed_logins_user_10m", "failed_logins_user_60m", "failed_logins_ip_10m", "users_targeted_by_ip_10m",
    "country_share", "distance_km", "travel_speed_kmh", "hour_share",
    "api_calls_5m", "distinct_apis_5m", "denied_calls_5m", "sensitive_calls_60m", "event_share",
    "data_mb", "data_mb_60m", "history_events",
]


def distance_km(lat1, lon1, lat2, lon2) -> float:
    """Great-circle (haversine) distance between two points on Earth."""
    p1, p2 = math.radians(lat1), math.radians(lat2)
    a = (math.sin((p2 - p1) / 2) ** 2
         + math.cos(p1) * math.cos(p2) * math.sin(math.radians(lon2 - lon1) / 2) ** 2)
    return 6371 * 2 * math.asin(math.sqrt(min(1, a)))


class UserState:
    def __init__(self):
        self.total = 0
        self.events, self.hours = Counter(), Counter()
        self.days, self.country_days = set(), defaultdict(set)  # days worked, in total and per country
        self.last_place = None  # (time, latitude, longitude)
        self.clear_recent()

    def clear_recent(self):
        self.fails, self.calls, self.sensitive, self.data = deque(), deque(), deque(), deque()


def _trim(queue, now, minutes):
    while queue and (now - queue[0][0]).total_seconds() > minutes * 60:
        queue.popleft()


class FeatureBuilder:
    def __init__(self):
        self.users = defaultdict(UserState)
        self.ips = defaultdict(deque)

    def baseline(self) -> "FeatureBuilder":
        """Copy that keeps each user's habits and last location but forgets recent activity."""
        clone = copy.deepcopy(self)
        clone.ips.clear()
        for state in clone.users.values():
            state.clear_recent()
        return clone

    def add(self, e: dict) -> dict:
        now, user, ip = e["timestamp"], self.users[e["user"]], self.ips[e["source_ip"]]
        login, failed = e["event_name"] == LOGIN_EVENT, e["status"] == "Failure"
        sensitive = e["event_name"] in SENSITIVE_EVENTS

        # Short-term activity windows (including this event)
        if login and failed:
            user.fails.append((now,))
            ip.append((now, e["user"]))
        if not login:
            user.calls.append((now, e["event_name"], failed))
            user.data.append((now, e["data_mb"]))
            if sensitive:
                user.sensitive.append((now,))
        _trim(user.fails, now, 60)
        _trim(ip, now, 10)
        _trim(user.calls, now, 5)
        _trim(user.data, now, 60)
        _trim(user.sensitive, now, 60)

        # Movement since the previous event
        dist = speed = 0.0
        located = not (pd.isna(e["lat"]) or pd.isna(e["lon"]))
        if located:
            if user.last_place:
                before, lat, lon = user.last_place
                dist = distance_km(lat, lon, e["lat"], e["lon"])
                hours = max(abs((now - before).total_seconds()) / 3600, 1 / 60)
                speed = min(dist / hours, 20000)
            user.last_place = (now, e["lat"], e["lon"])

        # Long-term habits, measured before this event is added. New users get a neutral 1.0.
        known, h = user.total >= 20, now.hour
        # Share of earlier days worked from this country. Counting days, not events, means that one
        # burst of attacker activity cannot turn the attacker's country into a "habit".
        today = now.date()
        past_days = len(user.days - {today})
        here = len(user.country_days.get(e["country"], set()) - {today})
        nearby = sum(user.hours[(h + k) % 24] for k in (-1, 0, 1))
        row = {
            "is_login": int(login), "is_failure": int(failed), "mfa_used": int(e["mfa_used"]),
            "is_service_account": int(e["user_type"] == "service"), "is_sensitive_event": int(sensitive),
            "failed_logins_user_10m": sum((now - f[0]).total_seconds() <= 600 for f in user.fails),
            "failed_logins_user_60m": len(user.fails),
            "failed_logins_ip_10m": len(ip), "users_targeted_by_ip_10m": len({x[1] for x in ip}),
            "country_share": here / past_days if past_days >= 3 else 1.0,
            "distance_km": dist, "travel_speed_kmh": speed,
            "hour_share": nearby / user.total if known else 1.0,
            "api_calls_5m": len(user.calls), "distinct_apis_5m": len({c[1] for c in user.calls}),
            "denied_calls_5m": sum(c[2] for c in user.calls),
            "sensitive_calls_60m": len(user.sensitive),
            "event_share": user.events[e["event_name"]] / user.total if known else 1.0,
            "data_mb": e["data_mb"], "data_mb_60m": sum(x[1] for x in user.data),
            "history_events": min(user.total, 200),
        }
        if not failed:  # failed attempts must never become a "habit"
            user.total += 1
            user.country_days[e["country"]].add(now.date())
            user.days.add(now.date())
            user.events[e["event_name"]] += 1
            user.hours[h] += 1
        return row

    def transform(self, df: pd.DataFrame) -> pd.DataFrame:
        """Build features for a whole table that is already sorted by time."""
        return pd.DataFrame([self.add(e) for e in df.to_dict("records")], columns=FEATURES, index=df.index)
