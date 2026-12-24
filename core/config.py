"""Shared settings: file paths, log columns and attack descriptions."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_FILE = ROOT / "data" / "cloud_logs.csv"
SAMPLE_FILE = ROOT / "data" / "sample_upload.csv"
MODEL_FILE = ROOT / "models" / "detector.joblib"
METRICS_FILE = ROOT / "models" / "metrics.json"
DB_FILE = ROOT / "data" / "threats.db"

REQUIRED_COLUMNS = ["timestamp", "user", "source_ip", "event_name", "status"]
LOG_COLUMNS = ["timestamp", "user", "user_type", "source_ip", "country", "city", "lat", "lon",
               "service", "event_name", "status", "mfa_used", "data_mb"]

LOGIN_EVENT = "ConsoleLogin"

# API calls that can change permissions, hide activity or destroy resources.
SENSITIVE_EVENTS = {
    "CreateUser", "CreateAccessKey", "AttachUserPolicy", "PutUserPolicy", "CreateLoginProfile",
    "UpdateAssumeRolePolicy", "StopLogging", "DeleteTrail", "DeleteBucket",
    "AuthorizeSecurityGroupIngress",
}

ATTACKS = {
    "Brute Force": {
        "impact": 0.6, "mitre": "T1110 Brute Force",
        "about": "Many wrong passwords tried against one account.",
        "action": "Lock the account, reset its password, enforce MFA and block the source IP."},
    "Password Spraying": {
        "impact": 0.7, "mitre": "T1110.003 Password Spraying",
        "about": "One IP address tries a few passwords on many different accounts.",
        "action": "Block the source IP and check whether any targeted account logged in successfully."},
    "Unusual Location": {
        "impact": 0.7, "mitre": "T1078.004 Valid Accounts: Cloud Accounts",
        "about": "An account is used from a place it does not normally work from.",
        "action": "Contact the user, end active sessions and require a fresh MFA login."},
    "API Reconnaissance": {
        "impact": 0.6, "mitre": "T1580 Cloud Infrastructure Discovery",
        "about": "A burst of List/Describe calls, often with many access-denied replies.",
        "action": "Rotate the account's access keys and review what it was able to list."},
    "Privilege Escalation": {
        "impact": 1.0, "mitre": "T1098 Account Manipulation",
        "about": "Sensitive calls that create users or keys, raise permissions or stop logging.",
        "action": "Revert the permission changes, delete new users and keys, and turn logging back on."},
    "Data Exfiltration": {
        "impact": 1.0, "mitre": "T1530 Data from Cloud Storage",
        "about": "Unusually large downloads from cloud storage.",
        "action": "Disable the account's keys, block the IP and list every object downloaded."},
}
ATTACK_NAMES = list(ATTACKS)

# Country -> (city, latitude, longitude). Used by the generator and to locate uploaded logs.
PLACES = {
    "India": ("Bengaluru", 12.97, 77.59), "United States": ("New York", 40.71, -74.01),
    "United Kingdom": ("London", 51.51, -0.13), "Germany": ("Berlin", 52.52, 13.40),
    "Singapore": ("Singapore", 1.35, 103.82), "Australia": ("Sydney", -33.87, 151.21),
    "Japan": ("Tokyo", 35.68, 139.69), "Brazil": ("Sao Paulo", -23.55, -46.63),
    "South Africa": ("Cape Town", -33.92, 18.42), "Canada": ("Toronto", 43.65, -79.38),
    "France": ("Paris", 48.86, 2.35), "Netherlands": ("Amsterdam", 52.37, 4.90),
    "United Arab Emirates": ("Dubai", 25.20, 55.27), "Mexico": ("Mexico City", 19.43, -99.13),
}


def severity(risk: float) -> str:
    """Turn a 0-100 risk score into a severity level."""
    if risk >= 85:
        return "Critical"
    if risk >= 70:
        return "High"
    if risk >= 50:
        return "Medium"
    return "Low"
