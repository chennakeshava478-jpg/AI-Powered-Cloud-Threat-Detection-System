"""Simple security rules. They explain, in plain words, why an event looks dangerous."""


def check_rules(f: dict) -> list[tuple[float, str]]:
    """Return (strength 0-1, reason) for every rule the event breaks."""
    hits = []
    service = f["is_service_account"]
    if f["failed_logins_user_60m"] >= 5:
        hits.append((0.8, f"{f['failed_logins_user_60m']:.0f} failed logins on this account within an hour"))
    if f["users_targeted_by_ip_10m"] >= 4:
        hits.append((0.9, f"Same IP failed to log in to {f['users_targeted_by_ip_10m']:.0f} accounts in 10 minutes"))
    if f["country_share"] < 0.05:
        hits.append((0.6, "Country is new or very rare for this user"))
        if f["distance_km"] > 500 and f["travel_speed_kmh"] > 900:
            hits.append((0.9, f"Impossible travel: {f['distance_km']:,.0f} km since the user's previous activity"))
        if not f["mfa_used"]:
            hits.append((0.5, "No MFA used from this unusual location"))
    if f["api_calls_5m"] >= 20 and not service:
        hits.append((0.5, f"{f['api_calls_5m']:.0f} API calls in 5 minutes"))
    if f["denied_calls_5m"] >= 4:
        hits.append((0.7, f"{f['denied_calls_5m']:.0f} API calls denied in 5 minutes"))
    if f["is_sensitive_event"] and f["event_share"] < 0.005:
        hits.append((0.7, "Sensitive action this user almost never performs"))
    if f["sensitive_calls_60m"] >= 3:
        hits.append((0.7, f"{f['sensitive_calls_60m']:.0f} sensitive actions within an hour"))
    if f["data_mb_60m"] >= 1000 and not service:
        hits.append((0.8, f"{f['data_mb_60m'] / 1000:.1f} GB transferred within an hour"))
    return sorted(hits, reverse=True)
