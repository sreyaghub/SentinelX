# 🛡️ SentinelX — Network & Database Intrusion Monitor

> Real-time cybersecurity monitoring tool that detects, logs, and blocks network and database threats automatically.

![Python](https://img.shields.io/badge/Python-3.12-blue?style=flat-square&logo=python)
![Streamlit](https://img.shields.io/badge/Streamlit-1.35-red?style=flat-square&logo=streamlit)
![Flask](https://img.shields.io/badge/Flask-3.0-black?style=flat-square&logo=flask)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)

---

## 📌 What is SentinelX?

SentinelX is a full-stack intrusion detection and prevention system built in Python. It monitors network traffic and database queries in real time, detects attack patterns, automatically blocks malicious IPs, and displays everything on a live Streamlit dashboard.

---

## ✨ Features

- 🔍 **Live packet sniffing** — captures and analyses all network traffic
- 🧠 **Threat detection** — detects SQL injection, brute force, port scans, DDoS, privilege escalation
- 🚫 **Auto IP blocking** — automatically blocks suspicious IPs for 5 minutes
- 🗄️ **Database protection** — intercepts and blocks malicious SQL queries before execution
- 📊 **Live dashboard** — real-time Streamlit GUI with charts, event logs, and IP manager
- 🔌 **REST API** — 6 endpoints for integration with other tools
- 💾 **Persistent logging** — all events stored in SQLite database

---

## 🖥️ Dashboard Preview

> Dashboard showing live threat level, metrics, severity breakdown chart, top attack sources, and event log.

| Dashboard | Event Log | Blocked IPs |
|---|---|---|
| Live metrics + charts | Filterable event table | One-click IP unblock |

---

## 🛠️ Tech Stack

| Layer | Technology |
|---|---|
| Language | Python 3.12 |
| Packet sniffing | Scapy |
| Backend API | Flask + Flask-CORS |
| Dashboard | Streamlit |
| Charts | Plotly |
| Database | SQLite |
| Data handling | Pandas |

---

## 📁 Project Structure

```
SentinelX/
├── monitor.py          # Core engine — packet sniffer, threat detector, REST API
├── dashboard.py        # Streamlit GUI dashboard
├── db_interceptor.py   # Drop-in database wrapper — blocks SQL injection
├── requirements.txt    # Python dependencies
└── README.md
```

---

## ⚙️ Installation

```bash
# 1. Clone the repository
git clone https://github.com/sreyaghub/SentinelX.git
cd SentinelX

# 2. Create virtual environment
python -m venv venv
venv\Scripts\activate        # Windows
source venv/bin/activate     # macOS/Linux

# 3. Install dependencies
pip install -r requirements.txt
```

---

## 🚀 Run the Project

You need **two terminals** running at the same time:

**Terminal 1 — Start the backend:**
```bash
# Demo mode (no admin rights needed)
python monitor.py --demo

# Real packet capture (requires admin/sudo)
sudo python monitor.py
```

**Terminal 2 — Launch the dashboard:**
```bash
streamlit run dashboard.py
```

Then open your browser at **http://localhost:8501**

---

## 🔌 REST API Endpoints

The backend runs on `http://localhost:5000`

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/stats` | Summary stats and threat level |
| GET | `/api/events` | Event log (filter by severity, type) |
| GET | `/api/blocked` | All blocked IPs |
| POST | `/api/unblock/<ip>` | Unblock an IP address |
| POST | `/api/check_query` | Scan a SQL query for injection |
| GET | `/api/db_queries` | All logged DB queries |

**Example:**
```bash
# Get live stats
curl http://localhost:5000/api/stats

# Check a query for SQL injection
curl -X POST http://localhost:5000/api/check_query \
  -H "Content-Type: application/json" \
  -d '{"query": "SELECT * FROM users WHERE id=1 OR 1=1"}'
```

---

## 🔐 Threat Detection

SentinelX detects and responds to the following attacks:

| Attack | Detection Method | Response |
|---|---|---|
| SQL Injection | 10 regex patterns | Block query + log event |
| Brute Force | 5+ failed logins/min | Auto-block IP |
| Port Scan | 10+ ports in 30s | Auto-block IP |
| DDoS | High request rate | Flag + alert |
| Privilege Escalation | Query pattern match | Log + alert |

---

## 🗄️ Database Interceptor Usage

Replace your normal database connection with `SafeConnection` to automatically block SQL injection:

```python
from db_interceptor import SafeConnection

# Any injection attempt is blocked and logged automatically
with SafeConnection("myapp.db", source="webapp") as conn:
    conn.execute("SELECT * FROM users WHERE id=?", (user_id,))
```

---

## 📊 Sample API Response

```json
{
  "total_events": 847,
  "critical": 15,
  "warnings": 34,
  "blocked_ips": 4,
  "sqli_attempts": 7,
  "threat_level": "high",
  "top_sources": [
    {"ip": "192.168.1.100", "count": 10},
    {"ip": "10.0.0.44",     "count": 9}
  ]
}
```

---

## 🤝 Contributing

Pull requests are welcome! For major changes, please open an issue first to discuss what you would like to change.

---

## 👤 Author

**Sreya** — [@sreyaghub](https://github.com/sreyaghub)

---

## 📄 License

This project is licensed under the MIT License.

---

> Built as part of a Cybersecurity & Database Security project — 2025
