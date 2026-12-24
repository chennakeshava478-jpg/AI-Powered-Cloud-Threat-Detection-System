"""Streamlit dashboard. It gets everything from the FastAPI backend."""
import json
import os
from pathlib import Path

import httpx
import pandas as pd
import plotly.graph_objects as go
import streamlit as st

API = os.environ.get("API_URL", "http://127.0.0.1:8000")
ATTACK_COLORS = {"Brute Force": "#338ced", "Password Spraying": "#e76624", "Unusual Location": "#00a888",
                 "API Reconnaissance": "#d28e05", "Privilege Escalation": "#e24d8b",
                 "Data Exfiltration": "#0aac23"}
BLUE, RED, CARD, INK, MUTED, GRID = "#338ced", "#dc3c3d", "#191919", "#efefef", "#9c9c9c", "#2c2c2c"
BLUES = [[0, "#1c2733"], [0.25, "#0f4a96"], [0.6, "#338ced"], [1, "#cce3fd"]]
ICONS = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🔵"}
DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]

st.set_page_config(page_title="Cloud Threat Detection", page_icon="🛡️", layout="wide")


# ---------------- backend access ----------------
def call(method, path, **kw):
    try:
        r = httpx.request(method, API + path, timeout=120, **kw)
    except httpx.HTTPError:
        st.error(f"The API at {API} is not reachable. Start the project with **python run.py**.")
        st.stop()
    if r.is_error:
        detail = r.json().get("detail") if "json" in r.headers.get("content-type", "") else r.text
        st.error(detail if isinstance(detail, str) else "The API rejected this input. Please check the values.")
        return None
    return r.json()


@st.cache_data(ttl=10, show_spinner="Loading events ...")
def load_events():
    df = pd.DataFrame(call("GET", "/events"))
    if not df.empty:
        df["timestamp"] = pd.to_datetime(df["timestamp"])
        df["reasons"] = df["reasons"].map(lambda x: "; ".join(json.loads(x)))
    return df


@st.cache_data(ttl=10, show_spinner=False)
def load_alerts():
    return pd.DataFrame(call("GET", "/alerts"))


def refresh():
    load_events.clear()
    load_alerts.clear()


# ---------------- chart helpers ----------------
def show(fig, height=320, key=None):
    fig.update_layout(height=height, paper_bgcolor=CARD, plot_bgcolor=CARD, font=dict(color=MUTED, size=13),
                      margin=dict(l=12, r=16, t=16, b=12), legend=dict(orientation="h", y=1.02, yanchor="bottom"),
                      hoverlabel=dict(bgcolor="#2a2a2a", font_color=INK), bargap=0.25)
    fig.update_xaxes(gridcolor=GRID, zeroline=False, automargin=True)
    fig.update_yaxes(gridcolor=GRID, zeroline=False, automargin=True)
    st.plotly_chart(fig, key=key, theme=None, config={"displayModeBar": False})


def ranked_bars(counts, unit, color=BLUE, key=None):
    """Horizontal bars, largest on top, with values printed at the ends."""
    counts = counts[::-1]
    fig = go.Figure(go.Bar(x=counts.values, y=[str(i) for i in counts.index], orientation="h",
                           marker=dict(color=color, cornerradius=4), text=counts.values, textposition="outside",
                           cliponaxis=False, hovertemplate="%{y}: %{x} " + unit + "<extra></extra>"))
    fig.update_xaxes(visible=False, range=[0, max(counts.max(), 0.001) * 1.15])
    fig.update_yaxes(type="category")
    show(fig, max(180, 34 * len(counts) + 40), key)


def daily_stack(df, column, colors, key):
    """Events per day, stacked by the values of one column."""
    fig = go.Figure()
    days = pd.date_range(df["timestamp"].min().normalize(), df["timestamp"].max().normalize())
    for name, color in colors.items():
        part = df[df[column] == name]
        if part.empty:
            continue
        n = part.groupby(part["timestamp"].dt.normalize()).size().reindex(days, fill_value=0)
        fig.add_bar(x=days, y=n, name=name, marker=dict(color=color, line=dict(color=CARD, width=1)),
                    hovertemplate="%{x|%d %b}: %{y}<extra>" + name + "</extra>")
    fig.update_layout(barmode="stack", showlegend=True)
    fig.update_yaxes(title="Events")
    show(fig, key=key)


@st.cache_data
def world_outline():
    """Country borders (Natural Earth, public domain), stored locally so the map works offline."""
    return json.loads((Path(__file__).parent / "world_outline.json").read_text(encoding="utf-8"))


def heatmap(grid, xtitle, key, height=300):
    fig = go.Figure(go.Heatmap(z=grid.values, x=grid.columns, y=grid.index, colorscale=BLUES, xgap=2, ygap=2,
                               hovertemplate="%{y}, %{x}: %{z} events<extra></extra>",
                               colorbar=dict(title="Events", thickness=10)))
    fig.update_xaxes(title=xtitle, showgrid=False)
    fig.update_yaxes(autorange="reversed", showgrid=False)
    show(fig, height, key)


def table(df, columns, height=320):
    st.dataframe(df[list(columns)].rename(columns=columns), hide_index=True, height=height, column_config={
        "Risk": st.column_config.ProgressColumn("Risk", min_value=0, max_value=100, format="%.0f"),
        "Time": st.column_config.DatetimeColumn("Time", format="DD MMM YYYY, HH:mm:ss")})


EVENT_TABLE = {"timestamp": "Time", "user": "User", "event_name": "Event", "status": "Status",
               "verdict": "Verdict", "attack_type": "Attack type", "risk_score": "Risk",
               "country": "Country", "source_ip": "Source IP", "reasons": "Why"}


def alert_card(a):
    with st.container(border=True):
        st.markdown(f"**{ICONS[a['severity']]} {a['severity']} · {a['attack_type']}** · alert #{a['id']}")
        st.text(f"Target: {a['target']}    Source IP: {a['source_ip']}    Country: {a['country']}    "
                f"Events: {a['events']}    Risk: {a['risk_score']:.0f}/100")
        st.text(f"From {a['first_seen']} to {a['last_seen']} UTC")
        for reason in a["reasons"]:
            st.markdown(f"- {reason}")
        st.info(f"**What to do:** {a['recommended_action']}  \n**MITRE ATT&CK:** {a['mitre']}")


# ---------------- pages ----------------
def overview(df, alerts):
    st.title("Security overview")
    bad = df[df["verdict"] == "Suspicious"]
    opened = alerts[alerts["status"] == "Open"] if len(alerts) else alerts
    c = st.columns(5)
    c[0].metric("Events analysed", f"{len(df):,}", border=True)
    c[1].metric("Normal", f"{len(df) - len(bad):,}", border=True)
    c[2].metric("Suspicious", f"{len(bad):,}", border=True)
    c[3].metric("Open alerts", f"{len(opened):,}", border=True)
    c[4].metric("Critical open", int((opened["severity"] == "Critical").sum()) if len(opened) else 0, border=True)
    st.subheader("Normal and suspicious activity per day")
    daily_stack(df, "verdict", {"Normal": BLUE, "Suspicious": RED}, "ov1")
    left, right = st.columns(2)
    with left:
        st.subheader("Suspicious events by attack type")
        if len(bad):
            ranked_bars(bad["attack_type"].value_counts(), "events", key="ov2")
    with right:
        st.subheader("Latest alerts")
        if len(alerts):
            top = alerts.head(8).assign(severity=lambda d: d["severity"].map(lambda s: f"{ICONS[s]} {s}"))
            table(top, {"severity": "Severity", "attack_type": "Attack", "target": "Target",
                        "last_seen": "Last seen (UTC)", "status": "Status"}, 316)
    st.subheader("Most recent events")
    table(df.head(200), EVENT_TABLE)


def logins(df, _):
    st.title("Login analysis")
    lg = df[df["event_name"] == "ConsoleLogin"]
    if lg.empty:
        return st.info("There are no login events in this selection.")
    failed = lg[lg["status"] == "Failure"]
    odd = lg[(lg["attack_type"] == "Unusual Location") | lg["reasons"].str.contains("Country is new")]
    c = st.columns(4)
    c[0].metric("Login attempts", f"{len(lg):,}", border=True)
    c[1].metric("Failed logins", f"{len(failed):,}", border=True)
    c[2].metric("Failure rate", f"{len(failed) / len(lg):.0%}", border=True)
    c[3].metric("Logins from rare countries", f"{len(odd):,}", border=True)
    st.subheader("Successful and failed logins per day")
    daily_stack(lg, "status", {"Success": BLUE, "Failure": RED}, "lg1")

    st.subheader("Unusual login locations")
    st.caption("Logins from a country that is new or very rare for that user. Some are genuine trips, "
               "so the table shows the model's final verdict.")
    if odd.empty:
        st.info("No unusual login locations found.")
    else:
        spots = odd.dropna(subset=["lat"]).groupby(["country", "lat", "lon"], as_index=False).agg(
            n=("user", "size"), users=("user", "nunique"))
        spots = spots.sort_values("n", ascending=False)
        labels, placed = [], []  # where countries sit close together, name only the busiest one
        for s in spots.itertuples():
            crowded = any(abs(s.lon - x) < 24 and abs(s.lat - y) < 8 for x, y in placed)
            labels.append("" if crowded else s.country)
            if not crowded:
                placed.append((s.lon, s.lat))
        land = world_outline()
        fig = go.Figure(go.Scatter(x=land["lon"], y=land["lat"], mode="lines", hoverinfo="skip",
                                   line=dict(color="#565c63", width=1)))
        fig.add_scatter(
            x=spots["lon"], y=spots["lat"], mode="markers+text", text=labels,
            textposition="bottom center", textfont=dict(color=INK, size=11), customdata=spots[["n", "users", "country"]],
            marker=dict(size=10 + 22 * (spots["n"] / spots["n"].max()) ** 0.5, color=RED, opacity=0.9,
                        line=dict(color=CARD, width=2)),
            hovertemplate="%{customdata[2]}: %{customdata[0]} logins, %{customdata[1]} users<extra></extra>")
        fig.update_layout(showlegend=False)
        fig.update_xaxes(visible=False, range=[-170, 185])
        fig.update_yaxes(visible=False, range=[-58, 82])
        show(fig, 520, "lg2")
        table(odd, EVENT_TABLE, 260)

    st.subheader("Repeated failed logins")
    st.caption("Groups of failed logins by account and IP address.")
    g = failed.groupby(["user", "source_ip", "country"], as_index=False).agg(
        attempts=("status", "size"), first=("timestamp", "min"), last=("timestamp", "max"),
        risk_score=("risk_score", "max"))
    least = st.slider("Minimum failed attempts", 1, 30, 5)
    table(g[g["attempts"] >= least].sort_values("attempts", ascending=False),
          {"user": "User", "source_ip": "Source IP", "country": "Country", "attempts": "Failed attempts",
           "first": "First", "last": "Last", "risk_score": "Risk"})


def api_activity(df, _):
    st.title("API activity")
    calls = df[df["event_name"] != "ConsoleLogin"]
    if calls.empty:
        return st.info("There are no API calls in this selection.")
    bad = calls[calls["verdict"] == "Suspicious"]
    c = st.columns(4)
    c[0].metric("API calls", f"{len(calls):,}", border=True)
    c[1].metric("Suspicious calls", f"{len(bad):,}", border=True)
    c[2].metric("Denied calls", f"{(calls['status'] == 'Failure').sum():,}", border=True)
    c[3].metric("Data in suspicious calls", f"{bad['data_mb'].sum() / 1000:,.1f} GB", border=True)
    if bad.empty:
        return st.success("No suspicious API activity found.")
    left, right = st.columns(2)
    with left:
        st.subheader("API calls most used in attacks")
        ranked_bars(bad["event_name"].value_counts().head(10), "calls", key="ap1")
    with right:
        st.subheader("Accounts with most suspicious calls")
        ranked_bars(bad["user"].value_counts().head(10), "calls", key="ap2")
    st.subheader("Suspicious API calls")
    table(bad.head(1000), {**EVENT_TABLE, "service": "Service", "data_mb": "Data (MB)"}, 400)


def alerts_page(_, alerts):
    st.title("Security alerts")
    st.caption("Related suspicious events are joined into one alert, so an attack with 50 events does not give 50 alerts.")
    if alerts.empty:
        return st.info("No alerts yet.")
    c = st.columns(3)
    sev = c[0].multiselect("Severity", list(ICONS), placeholder="All")
    kind = c[1].multiselect("Attack type", list(ATTACK_COLORS), placeholder="All")
    status = c[2].multiselect("Status", ["Open", "Investigating", "Resolved", "False Positive"],
                              default=["Open", "Investigating"], placeholder="All")
    view = alerts[(alerts["severity"].isin(sev) if sev else True)
                  & (alerts["attack_type"].isin(kind) if kind else True)
                  & (alerts["status"].isin(status) if status else True)] if (sev or kind or status) else alerts
    if view.empty:
        return st.info("No alerts match these filters.")
    cols = {"id": "Alert", "severity": "Severity", "attack_type": "Attack", "target": "Target",
            "source_ip": "Source IP", "country": "Country", "events": "Events", "risk_score": "Risk",
            "last_seen": "Last seen (UTC)", "status": "Status"}
    table(view.assign(severity=view["severity"].map(lambda s: f"{ICONS[s]} {s}")), cols)
    st.download_button("Download these alerts (CSV)", view.to_csv(index=False), "security_alerts.csv", "text/csv")
    st.subheader("Investigate an alert")
    names = {a["id"]: f"#{a['id']} · {a['severity']} · {a['attack_type']} · {a['target']}"
             for a in view.to_dict("records")}
    chosen = st.selectbox("Alert", list(names), format_func=names.get, label_visibility="collapsed")
    a = view[view["id"] == chosen].iloc[0].to_dict()
    alert_card(a)
    options = ["Open", "Investigating", "Resolved", "False Positive"]
    c1, c2 = st.columns([3, 1], vertical_alignment="bottom")
    new = c1.selectbox("Status", options, index=options.index(a["status"]), key=f"status{chosen}")
    if c2.button("Save status", width="stretch") and call("PATCH", f"/alerts/{chosen}", json={"status": new}):
        refresh()
        st.rerun()


def patterns(df, _):
    st.title("Attack patterns")
    bad = df[df["verdict"] == "Suspicious"]
    if bad.empty:
        return st.success("No attacks in this selection.")
    st.subheader("Attacks per day")
    daily_stack(bad, "attack_type", ATTACK_COLORS, "pt1")
    st.subheader("When attacks happen")
    t = bad["timestamp"].dt
    grid = pd.crosstab(t.day_of_week, t.hour).reindex(index=range(7), columns=range(24), fill_value=0)
    grid.index = DAYS
    heatmap(grid, "Hour of day (UTC)", "pt2")
    left, right = st.columns(2)
    with left:
        st.subheader("Top attacking IP addresses")
        ranked_bars(bad["source_ip"].value_counts().head(10), "events", key="pt3")
    with right:
        st.subheader("Most targeted accounts")
        ranked_bars(bad["user"].value_counts().head(10), "events", key="pt4")
    st.subheader("Where each attack type comes from")
    heatmap(pd.crosstab(bad["attack_type"], bad["country"]), "", "pt5", 360)


def live(_, __):
    st.title("Live detection")
    st.caption("Simulations only create log rows inside this project. Nothing is sent to any real system.")
    st.subheader("Simulate activity")
    cols = st.columns(4)
    for i, kind in enumerate(["Normal", *ATTACK_COLORS]):
        if cols[i % 4].button(f"▶ {kind}", width="stretch"):
            res = call("POST", f"/simulate/{kind}")
            refresh()
            if res:
                st.session_state["sim"] = (kind, res)
    if "sim" in st.session_state:
        kind, res = st.session_state["sim"]
        text = f"**{kind}** simulation: {res['suspicious']} of {res['events_analysed']} events marked suspicious."
        (st.error if res["suspicious"] else st.success)(text)
        for a in res["alerts"]:
            alert_card(a)
        ev = pd.DataFrame(res["events"])
        ev["timestamp"] = pd.to_datetime(ev["timestamp"])
        ev["reasons"] = ev["reasons"].map("; ".join)
        table(ev, EVENT_TABLE, 260)

    st.subheader("Check one event yourself")
    with st.form("one"):
        c = st.columns(3)
        user = c[0].text_input("User", "asha.rao")
        ip = c[1].text_input("Source IP", "203.0.113.50")
        country = c[2].selectbox("Country", ["France", "India", "Brazil", "United States", "United Kingdom", "Germany",
                                             "Singapore", "Japan", "South Africa", "Netherlands"])
        c = st.columns(4, vertical_alignment="bottom")
        name = c[0].selectbox("Event", ["ConsoleLogin", "GetObject", "ListUsers", "DescribeInstances", "CreateUser",
                                        "CreateAccessKey", "AttachUserPolicy", "StopLogging"])
        status = c[1].selectbox("Status", ["Success", "Failure"])
        mb = c[2].number_input("Data (MB)", 0.0, 100000.0, 0.0)
        mfa = c[3].checkbox("MFA used")
        if st.form_submit_button("Check event", type="primary"):
            r = call("POST", "/predict", json={"user": user, "source_ip": ip, "country": country, "event_name": name,
                                               "status": status, "data_mb": mb, "mfa_used": mfa})
            if r:
                refresh()
                if r["verdict"] == "Suspicious":
                    st.error(f"**Suspicious: {r['attack_type']}** · confidence {r['confidence']:.0%} · "
                             f"risk {r['risk_score']:.0f}/100 · {r['severity']}")
                else:
                    st.success(f"**Normal** · confidence {r['confidence']:.0%} · risk {r['risk_score']:.0f}/100")
                for reason in r["reasons"]:
                    st.markdown(f"- {reason}")


def upload(_, __):
    st.title("Analyse a log file")
    st.markdown("Upload a CSV. **Required columns:** `timestamp, user, source_ip, event_name, status`. "
                "**Optional:** `user_type, country, city, lat, lon, service, mfa_used, data_mb`. "
                "To try it now, use `data/sample_upload.csv` from the project folder.")
    file = st.file_uploader("Cloud log CSV (up to 20 MB, 50,000 rows)", type="csv")
    if file and st.button("Analyse file", type="primary"):
        with st.spinner("Analysing ..."):
            res = call("POST", "/analyze", files={"file": (file.name, file.getvalue(), "text/csv")})
        refresh()
        if res:
            c = st.columns(4)
            c[0].metric("Events", f"{res['events_analysed']:,}", border=True)
            c[1].metric("Normal", f"{res['normal']:,}", border=True)
            c[2].metric("Suspicious", f"{res['suspicious']:,}", border=True)
            c[3].metric("Alerts", len(res["alerts"]), border=True)
            for a in res["alerts"][:20]:
                alert_card(a)
            if len(res["alerts"]) > 20:
                st.caption("Showing the latest 20. See the Alerts page for the rest.")


def model(_, __):
    st.title("Model performance")
    m = call("GET", "/model/metrics")
    if not m:
        return
    best = m["models"]["Random Forest (used)"]
    n = m["events"]
    st.caption(f"Trained on the oldest {n['train']:,} events, tuned on the next {n['val']:,} and tested on the latest "
               f"{n['test']:,}, which the model had never seen. The logs are simulated, so expect lower scores "
               "on real company data.")
    c = st.columns(5)
    c[0].metric("Precision", f"{best['precision']:.1%}", border=True)
    c[1].metric("Recall", f"{best['recall']:.1%}", border=True)
    c[2].metric("F1 score", f"{best['f1']:.1%}", border=True)
    c[3].metric("False alarms", f"{best['false_positive_rate']:.2%}", border=True,
                help="Share of normal events wrongly marked suspicious")
    c[4].metric("Attacks caught", f"{m['incidents_detected']} / {m['incidents_total']}", border=True,
                help="Attacks with at least one event marked suspicious")
    st.subheader("Comparison of methods")
    comp = pd.DataFrame(m["models"]).T.reset_index()
    comp.columns = ["Method", "Precision", "Recall", "F1", "False-positive rate", "ROC-AUC", "PR-AUC"]
    st.dataframe(comp.style.format("{:.3f}", subset=list(comp.columns[1:])), hide_index=True)
    st.caption("This table is only about suspicious or not. Random Forest is used because it also names the attack "
               "type in one step and shows which features matter.")
    left, right = st.columns(2)
    with left:
        st.subheader("Confusion matrix")
        rows = pd.DataFrame(m["confusion"], index=m["labels"], columns=m["labels"])
        share = rows.div(rows.sum(axis=1).clip(lower=1), axis=0)
        fig = go.Figure(go.Heatmap(z=share.values, x=rows.columns, y=rows.index, colorscale=BLUES[:3][:-1] + [[1, BLUE]],
                                   text=rows.values, texttemplate="%{text}", textfont=dict(color=INK), xgap=2, ygap=2,
                                   showscale=False, hovertemplate="Actual %{y}<br>Predicted %{x}<br>%{text} events"
                                                                  "<extra></extra>"))
        fig.update_yaxes(autorange="reversed", title="Actual", showgrid=False)
        fig.update_xaxes(title="Predicted", showgrid=False, tickangle=-40)
        show(fig, 470, "md1")
    with right:
        st.subheader("Most important features")
        imp = pd.Series(m["importance"]).head(12).round(3)
        imp.index = imp.index.str.replace("_", " ")
        ranked_bars(imp, "importance", key="md2")
    st.subheader("Results for each class")
    per = pd.DataFrame(m["per_class"]).T.reset_index()
    per.columns = ["Class", "Precision", "Recall", "F1", "Test events"]
    st.dataframe(per.style.format({"Precision": "{:.3f}", "Recall": "{:.3f}", "F1": "{:.3f}", "Test events": "{:.0f}"}),
                 hide_index=True)


# ---------------- layout ----------------
PAGES = {"📊 Overview": overview, "🔑 Login analysis": logins, "🔌 API activity": api_activity,
         "🚨 Alerts": alerts_page, "🧭 Attack patterns": patterns, "⚡ Live detection": live,
         "📁 Upload logs": upload, "🧠 Model performance": model}
with st.sidebar:
    st.markdown("## 🛡️ Cloud Threat Detection")
    page = st.radio("Page", list(PAGES), label_visibility="collapsed")
    st.divider()
    data = st.selectbox("Data shown", ["All", "Demo", "Upload", "Live"])
    if st.button("Refresh", width="stretch"):
        refresh()
    if st.button("Reset to demo data", width="stretch", help="Removes uploads, live events and alert changes"):
        call("POST", "/reset")
        st.session_state.pop("sim", None)
        refresh()
    st.link_button("API documentation", f"{API}/docs", width="stretch")

events_df, alerts_df = load_events(), load_alerts()
if data != "All":
    events_df = events_df[events_df["dataset"] == data] if len(events_df) else events_df
    alerts_df = alerts_df[alerts_df["dataset"] == data] if len(alerts_df) else alerts_df
if events_df.empty and PAGES[page] not in (live, upload, model):
    st.info(f"No {data} events yet. Use the Live detection or Upload logs page to add some.")
else:
    PAGES[page](events_df, alerts_df)
