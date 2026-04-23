"""
Network + DB Intrusion Monitor — Streamlit Dashboard
=====================================================
Run backend first:
    python monitor.py --demo

Then launch dashboard:
    streamlit run dashboard.py

Requirements:
    pip install streamlit requests pandas plotly
"""

import streamlit as st
import requests
import pandas as pd
import plotly.graph_objects as go
import plotly.express as px
from datetime import datetime
import time

# ── Config ────────────────────────────────────────────────────────────────────
API = "http://localhost:5000/api"
REFRESH_SEC = 3

st.set_page_config(
    page_title="Intrusion Monitor",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── Custom CSS ────────────────────────────────────────────────────────────────
st.markdown("""
<style>
  /* Dark base */
  .stApp { background-color: #0d1117; }
  section[data-testid="stSidebar"] { background-color: #161b22; border-right: 1px solid #30363d; }

  /* Metric cards */
  [data-testid="metric-container"] {
    background: #161b22;
    border: 1px solid #30363d;
    border-radius: 10px;
    padding: 14px 18px;
  }
  [data-testid="metric-container"] label { color: #8b949e !important; font-size: 12px !important; }
  [data-testid="metric-container"] [data-testid="stMetricValue"] { font-size: 28px !important; font-weight: 700 !important; }

  /* Dataframe */
  [data-testid="stDataFrame"] { border: 1px solid #30363d; border-radius: 8px; }

  /* Headings */
  h1, h2, h3 { color: #e6edf3 !important; }
  p, li { color: #8b949e; }

  /* Severity badges */
  .badge-danger  { background:#2d1117; color:#f85149; padding:2px 10px; border-radius:12px; font-size:12px; font-weight:600; }
  .badge-warning { background:#2d1f00; color:#d29922; padding:2px 10px; border-radius:12px; font-size:12px; font-weight:600; }
  .badge-info    { background:#0d1a2d; color:#58a6ff; padding:2px 10px; border-radius:12px; font-size:12px; font-weight:600; }
  .badge-success { background:#0d2117; color:#3fb950; padding:2px 10px; border-radius:12px; font-size:12px; font-weight:600; }

  /* Alert box */
  .alert-high { background:#2d1117; border:1px solid #f85149; border-radius:8px; padding:12px 16px; color:#f85149; font-weight:600; }
  .alert-medium { background:#2d1f00; border:1px solid #d29922; border-radius:8px; padding:12px 16px; color:#d29922; font-weight:600; }
  .alert-low { background:#0d2117; border:1px solid #3fb950; border-radius:8px; padding:12px 16px; color:#3fb950; font-weight:600; }

  /* Hide streamlit branding */
  #MainMenu, footer, header { visibility: hidden; }
  .block-container { padding-top: 1.5rem; }
</style>
""", unsafe_allow_html=True)


# ── API helpers ────────────────────────────────────────────────────────────────
@st.cache_data(ttl=REFRESH_SEC)
def get_stats():
    try:
        return requests.get(f"{API}/stats", timeout=3).json()
    except Exception:
        return None

@st.cache_data(ttl=REFRESH_SEC)
def get_events(filter_type=None, filter_sev=None, limit=100):
    params = {"limit": limit}
    if filter_type: params["type"] = filter_type
    if filter_sev:  params["severity"] = filter_sev
    try:
        return requests.get(f"{API}/events", params=params, timeout=3).json()
    except Exception:
        return []

@st.cache_data(ttl=REFRESH_SEC)
def get_blocked():
    try:
        return requests.get(f"{API}/blocked", timeout=3).json()
    except Exception:
        return []

@st.cache_data(ttl=REFRESH_SEC)
def get_db_queries(flagged_only=False):
    params = {"flagged": "1"} if flagged_only else {}
    try:
        return requests.get(f"{API}/db_queries", params=params, timeout=3).json()
    except Exception:
        return []

def unblock_ip(ip):
    try:
        r = requests.post(f"{API}/unblock/{ip}", timeout=3)
        return r.json()
    except Exception:
        return None


# ── Sidebar ────────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("## 🛡️ Intrusion Monitor")
    st.markdown("---")

    page = st.radio("Navigate", [
        "📊 Dashboard",
        "📋 Event Log",
        "🗄️ DB Queries",
        "🚫 Blocked IPs",
    ], label_visibility="collapsed")

    st.markdown("---")
    auto_refresh = st.toggle("Auto-refresh (3s)", value=True)
    if st.button("🔄 Refresh now", use_container_width=True):
        st.cache_data.clear()
        st.rerun()

    st.markdown("---")
    st.markdown(f"<p style='font-size:11px;color:#30363d'>API: {API}</p>",
                unsafe_allow_html=True)
    st.markdown(f"<p style='font-size:11px;color:#30363d'>{datetime.now().strftime('%H:%M:%S  %d %b %Y')}</p>",
                unsafe_allow_html=True)


# ── Helper: connection check ───────────────────────────────────────────────────
stats = get_stats()
if stats is None:
    st.error("⚠️ Cannot connect to backend — make sure `python monitor.py --demo` is running on port 5000.")
    st.stop()


# ══════════════════════════════════════════════════════════════════════════════
# PAGE: Dashboard
# ══════════════════════════════════════════════════════════════════════════════
if page == "📊 Dashboard":

    # Threat level alert
    lvl = stats.get("threat_level", "low")
    lvl_map = {
        "high":   ("alert-high",   "🔴 THREAT LEVEL: HIGH — Immediate action recommended"),
        "medium": ("alert-medium", "🟡 THREAT LEVEL: MEDIUM — Monitor closely"),
        "low":    ("alert-low",    "🟢 THREAT LEVEL: LOW — Systems normal"),
    }
    cls, msg = lvl_map.get(lvl, lvl_map["low"])
    st.markdown(f'<div class="{cls}">{msg}</div>', unsafe_allow_html=True)
    st.markdown("")

    # Metric row
    c1, c2, c3, c4, c5, c6 = st.columns(6)
    c1.metric("Total Events",   stats.get("total_events", 0))
    c2.metric("Critical",       stats.get("critical", 0),       delta=None)
    c3.metric("Warnings",       stats.get("warnings", 0))
    c4.metric("SQLi Attempts",  stats.get("sqli_attempts", 0))
    c5.metric("Blocked IPs",    stats.get("blocked_ips", 0))
    safe = max(0, stats.get("total_events",0)
               - stats.get("critical",0) - stats.get("warnings",0))
    c6.metric("Safe Events", safe)

    st.markdown("---")

    # Charts row
    left, right = st.columns([1, 1])

    with left:
        st.markdown("#### Severity breakdown")
        crit = stats.get("critical", 0)
        warn = stats.get("warnings", 0)
        safe_c = max(0, stats.get("total_events", 0) - crit - warn)
        fig = go.Figure(go.Pie(
            labels=["Critical", "Warning", "Safe"],
            values=[crit, warn, safe_c],
            hole=0.6,
            marker=dict(colors=["#f85149", "#d29922", "#3fb950"],
                        line=dict(color="#0d1117", width=2)),
            textinfo="label+percent",
            textfont=dict(color="#e6edf3", size=12),
        ))
        fig.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font=dict(color="#8b949e"),
            margin=dict(t=10, b=10, l=10, r=10),
            showlegend=False,
            height=260,
        )
        st.plotly_chart(fig, use_container_width=True)

    with right:
        st.markdown("#### Top attack sources")
        sources = stats.get("top_sources", [])
        if sources:
            df_src = pd.DataFrame(sources)
            fig2 = go.Figure(go.Bar(
                x=df_src["count"],
                y=df_src["ip"],
                orientation="h",
                marker=dict(
                    color=df_src["count"],
                    colorscale=[[0,"#0d1a2d"],[0.5,"#d29922"],[1,"#f85149"]],
                    showscale=False,
                ),
                text=df_src["count"],
                textposition="outside",
                textfont=dict(color="#e6edf3", size=11),
            ))
            fig2.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                xaxis=dict(showgrid=False, zeroline=False,
                           tickfont=dict(color="#8b949e")),
                yaxis=dict(tickfont=dict(color="#e6edf3", size=11),
                           autorange="reversed"),
                margin=dict(t=10, b=10, l=10, r=40),
                height=260,
            )
            st.plotly_chart(fig2, use_container_width=True)

    # Recent critical events
    st.markdown("---")
    st.markdown("#### Recent critical events")
    events = get_events(filter_sev="danger", limit=10)
    if events:
        rows = []
        for e in events:
            rows.append({
                "Time": e.get("timestamp","")[:19].replace("T"," "),
                "Type": e.get("event_type","").upper(),
                "Description": e.get("description",""),
                "Source IP": e.get("source_ip") or "—",
            })
        df = pd.DataFrame(rows)
        st.dataframe(df, use_container_width=True, hide_index=True,
                     column_config={
                         "Type": st.column_config.TextColumn(width="small"),
                         "Source IP": st.column_config.TextColumn(width="medium"),
                     })
    else:
        st.info("No critical events yet.")


# ══════════════════════════════════════════════════════════════════════════════
# PAGE: Event Log
# ══════════════════════════════════════════════════════════════════════════════
elif page == "📋 Event Log":
    st.markdown("## Event Log")

    col1, col2, col3 = st.columns([1,1,2])
    with col1:
        type_filter = st.selectbox("Event type",
                                   ["All","Network","Database"],
                                   label_visibility="visible")
    with col2:
        sev_filter = st.selectbox("Severity",
                                  ["All","danger","warning","info","success"])
    with col3:
        limit = st.slider("Max events", 20, 200, 80, step=10)

    t = type_filter.lower() if type_filter != "All" else None
    if t == "database": t = "db"
    s = sev_filter if sev_filter != "All" else None

    events = get_events(filter_type=t, filter_sev=s, limit=limit)

    if events:
        rows = []
        for e in events:
            rows.append({
                "Time":        e.get("timestamp","")[:19].replace("T"," "),
                "Type":        e.get("event_type","").upper(),
                "Severity":    e.get("severity","").upper(),
                "Description": e.get("description",""),
                "Source IP":   e.get("source_ip") or "—",
            })
        df = pd.DataFrame(rows)

        sev_colors = {
            "DANGER":  "#f85149",
            "WARNING": "#d29922",
            "INFO":    "#58a6ff",
            "SUCCESS": "#3fb950",
        }

        st.dataframe(
            df, use_container_width=True, hide_index=True,
            column_config={
                "Severity": st.column_config.TextColumn(width="small"),
                "Type":     st.column_config.TextColumn(width="small"),
                "Source IP":st.column_config.TextColumn(width="medium"),
            }
        )
        st.caption(f"Showing {len(rows)} events")
    else:
        st.info("No events found for the selected filters.")


# ══════════════════════════════════════════════════════════════════════════════
# PAGE: DB Queries
# ══════════════════════════════════════════════════════════════════════════════
elif page == "🗄️ DB Queries":
    st.markdown("## Database Query Monitor")

    flagged_only = st.toggle("Show flagged (SQLi) only", value=False)
    queries = get_db_queries(flagged_only=flagged_only)

    if queries:
        rows = []
        for q in queries:
            rows.append({
                "Time":    q.get("timestamp","")[:19].replace("T"," "),
                "Query":   q.get("query",""),
                "Source":  q.get("source") or "—",
                "Flagged": "🚨 YES" if q.get("flagged") else "✅ Clean",
                "Reason":  q.get("flag_reason") or "—",
            })
        df = pd.DataFrame(rows)
        st.dataframe(df, use_container_width=True, hide_index=True,
                     column_config={
                         "Flagged": st.column_config.TextColumn(width="small"),
                         "Query":   st.column_config.TextColumn(width="large"),
                     })

        flagged_count = sum(1 for r in rows if "YES" in r["Flagged"])
        col1, col2 = st.columns(2)
        col1.metric("Total queries", len(rows))
        col2.metric("Flagged (SQLi)", flagged_count)
    else:
        st.info("No queries logged yet.")


# ══════════════════════════════════════════════════════════════════════════════
# PAGE: Blocked IPs
# ══════════════════════════════════════════════════════════════════════════════
elif page == "🚫 Blocked IPs":
    st.markdown("## Blocked IP Manager")

    blocked = get_blocked()

    if blocked:
        rows = []
        for b in blocked:
            rows.append({
                "IP Address":  b.get("ip",""),
                "Reason":      b.get("reason",""),
                "Blocked at":  (b.get("blocked_at","") or "")[:19].replace("T"," "),
                "Unblock at":  (b.get("unblock_at","") or "")[:19].replace("T"," "),
            })
        df = pd.DataFrame(rows)
        st.dataframe(df, use_container_width=True, hide_index=True)

        st.markdown("---")
        st.markdown("#### Unblock an IP")
        ip_list = [b.get("ip","") for b in blocked]
        selected_ip = st.selectbox("Select IP to unblock", ip_list)
        if st.button("🔓 Unblock selected IP", type="primary"):
            result = unblock_ip(selected_ip)
            if result:
                st.success(f"✅ {selected_ip} has been unblocked.")
                st.cache_data.clear()
                time.sleep(0.5)
                st.rerun()
            else:
                st.error("Failed to unblock. Is the backend running?")
    else:
        st.success("✅ No IPs are currently blocked.")


# ── Auto-refresh ───────────────────────────────────────────────────────────────
if auto_refresh:
    time.sleep(REFRESH_SEC)
    st.cache_data.clear()
    st.rerun()