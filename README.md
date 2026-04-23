# 🛡️ SentinelX — Network & Database Intrusion Monitor

> Real-time cybersecurity monitoring tool that detects, logs, and blocks network and database threats automatically.

![Python](https://img.shields.io/badge/Python-3.12-blue?style=flat-square&logo=python)
![Streamlit](https://img.shields.io/badge/Streamlit-1.35-red?style=flat-square&logo=streamlit)
![Flask](https://img.shields.io/badge/Flask-3.0-black?style=flat-square&logo=flask)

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
├── dbinceptor.py       # Drop-in database wrapper — blocks SQL injection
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
python monitor.py --demo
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

---

## 🔐 Threat Detection

| Attack | Detection Method | Response |
|---|---|---|
| SQL Injection | 10 regex patterns | Block query + log event |
| Brute Force | 5+ failed logins/min | Auto-block IP |
| Port Scan | 10+ ports in 30s | Auto-block IP |
| DDoS | High request rate | Flag + alert |
| Privilege Escalation | Query pattern match | Log + alert |

---

## 👤 Author

**Sreya** — [@sreyaghub](https://github.com/sreyaghub)

---

> Built as part of a Cybersecurity & Database Security project — 2025
