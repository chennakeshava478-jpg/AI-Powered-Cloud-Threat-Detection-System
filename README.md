# 🛡️ AI-Powered Cloud Threat Detection System

Reads cloud activity logs, uses machine learning to find suspicious behaviour, explains why, and raises security alerts.

**Built with:** Python, Pandas, Scikit-learn, FastAPI, Streamlit, Plotly, SQLite

## Run it in VS Code

1. Install **Python 3.10 or newer** from python.org. On Windows, tick *Add Python to PATH*.
2. Unzip the project. In VS Code choose **File > Open Folder** and select `cloud-threat-detection`.
3. Open `run.py` and press the **Run ▶** button, or type `python run.py` in the terminal.

The first run installs the libraries and trains the model, so it needs internet and a few minutes. After that it starts in seconds. The dashboard opens in your browser at http://127.0.0.1:8501 and the API documentation is at http://127.0.0.1:8000/docs. If a port is busy the next free one is used, so check the address printed in the terminal. Press **Ctrl+C** to stop.

## Features

| Feature | Where to see it |
|---|---|
| Analyse login activities | **Login analysis**: attempts, failures, daily trend |
| Detect unusual login locations | **Login analysis**: map, rare countries, impossible travel |
| Identify repeated failed logins | **Login analysis**: grouped by account and IP |
| Detect suspicious API activities | **API activity**: reconnaissance, privilege changes, large downloads |
| Classify as normal or suspicious | Every event has a verdict, confidence, risk score and reasons |
| Generate security alerts | **Alerts**: severity, recommended action, status, CSV download |
| Display attack patterns | **Attack patterns**: timeline, hour heatmap, top IPs, countries |
| Try it live | **Live detection**: simulate an attack or check one event |
| Use your own logs | **Upload logs**: try `data/sample_upload.csv` |

## How it works

Think of a security guard who knows every employee's routine.

1. **Logs** (`core/generate_logs.py`): the visitor register. Simulated activity for 34 accounts over 60 days, including honest mistakes such as forgotten passwords and business trips.
2. **Features** (`core/features.py`): what the guard notices. 21 numbers per event, such as failed logins in 10 minutes, travel speed since the last activity, and how normal this country is for this user. Only past events are used.
3. **Models** (`core/train.py`): the guard's experience.
   - **Random Forest** decides normal or suspicious and names the attack type.
   - **Isolation Forest** measures how strange an event is compared with normal activity. It adds to the risk score.
4. **Rules** (`core/rules.py`): the guard's written report. They give the reasons in plain words.
5. **Alerts** (`core/database.py`): suspicious events less than 30 minutes apart, with the same attack type and target, become one alert.

```
Logs (CSV / live) -> Features -> Random Forest + Isolation Forest + Rules
                                          |
                     Streamlit dashboard <- FastAPI <- SQLite (events, alerts)
```

**Risk score (0-100)** = 50% attack probability + 30% attack impact + 10% anomaly score + 10% strongest rule.

## Attack types

| Attack | Meaning | MITRE ATT&CK |
|---|---|---|
| Brute Force | Many passwords tried on one account | T1110 |
| Password Spraying | One IP tries many accounts | T1110.003 |
| Unusual Location | Account used from an unexpected place | T1078.004 |
| API Reconnaissance | Burst of List/Describe calls, many denied | T1580 |
| Privilege Escalation | New users or keys, raised permissions, logging stopped | T1098 |
| Data Exfiltration | Very large downloads | T1530 |

## Results

The model trains on the oldest 60% of the time period, the alert cut-off is chosen on the next 15%, and the score comes from the latest 25%, which it never saw.

| Measure | Result |
|---|---|
| Precision | 99.1% |
| Recall | 99.3% |
| F1 score | 99.2% |
| False alarms on normal events | 0.42% |
| Attacks with at least one event caught | 84 of 84 |

The Model performance page shows the exact numbers from your own run, the confusion matrix and a comparison with other methods.

**Be clear about this in a presentation:** the logs are simulated, so real company logs would give lower scores. The weakest class is Unusual Location: other attacks also start from a new place, and a genuine trip looks similar. Another limit is that if an attacker gets in from a country and is not cleaned out of the history, later logins from there look slightly less strange. Before real use, the model should be retrained on the organisation's own logs.

## Upload format

Required CSV columns: `timestamp, user, source_ip, event_name, status` (Success or Failure).
Optional: `user_type` (human or service), `country, city, lat, lon, service, mfa_used, data_mb`. Logins must use the event name `ConsoleLogin`. Times without a time zone are read as UTC. Location checks need `country`, plus `lat` and `lon` for countries that are not in `core/config.py`.

## Useful commands (Windows)

| Task | Command |
|---|---|
| Run the tests | `.venv\Scripts\python -m pytest` |
| Create new logs | `.venv\Scripts\python -m core.generate_logs` |
| Train again | `.venv\Scripts\python -m core.train` |

Restart the project after training, then press **Reset to demo data**.

## If something goes wrong

- **`python` is not recognised:** reinstall Python with *Add Python to PATH* ticked, or use `py run.py`.
- **Installation failed:** check the internet connection and run again. If it still fails, delete the `.venv` folder first.

This is a learning project. It runs only on your own computer and has no login page, so do not put it on the internet as it is.
