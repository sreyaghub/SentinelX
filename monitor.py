"""
Network + DB Intrusion Monitor — Backend
=========================================
Real-time packet sniffing (scapy) + SQLite DB logging + threat detection.

Requirements:
    pip install scapy flask flask-cors

Run:
    sudo python monitor.py          # sudo needed for raw packet capture
    python monitor.py --demo        # run in demo mode (no root needed)
"""

import sqlite3
import threading
import time
import random
import argparse
import re
from datetime import datetime, timezone
from collections import defaultdict

from flask import Flask, jsonify, request
from flask_cors import CORS

# ─── Config ──────────────────────────────────────────────────────────────────
DB_PATH = "intrusion_monitor.db"
BRUTE_FORCE_THRESHOLD = 5       # failed logins per minute = brute force
PORT_SCAN_THRESHOLD = 10        # distinct ports per 30s = port scan
BLOCK_DURATION = 300            # seconds to keep IP blocked

# SQL injection patterns
SQLI_PATTERNS = [
    r"('|\")(\s)*(or|and)(\s)+.*=.*",
    r"union(\s)+select",
    r"drop(\s)+table",
    r"insert(\s)+into",
    r";\s*--",
    r"xp_cmdshell",
    r"exec(\s)*\(",
    r"sleep\s*\(\s*\d+",
    r"benchmark\s*\(",
    r"1\s*=\s*1",
]
SQLI_REGEX = re.compile("|".join(SQLI_PATTERNS), re.IGNORECASE)

app = Flask(__name__)
CORS(app)

# In-memory state
blocked_ips = {}          # ip -> unblock_timestamp
ip_connections = defaultdict(list)   # ip -> [timestamps]
ip_ports = defaultdict(set)          # ip -> set of ports (last 30s)
failed_logins = defaultdict(list)    # ip -> [timestamps]


# ─── Database Setup ───────────────────────────────────────────────────────────
def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT    NOT NULL,
            event_type  TEXT    NOT NULL,
            severity    TEXT    NOT NULL,
            source_ip   TEXT,
            destination TEXT,
            description TEXT    NOT NULL,
            raw_data    TEXT
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS blocked_ips (
            ip          TEXT PRIMARY KEY,
            reason      TEXT,
            blocked_at  TEXT,
            unblock_at  TEXT
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS db_queries (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT    NOT NULL,
            query       TEXT    NOT NULL,
            source      TEXT,
            flagged     INTEGER DEFAULT 0,
            flag_reason TEXT
        )
    """)
    conn.commit()
    conn.close()
    print("[DB] Database initialised →", DB_PATH)


def log_event(event_type, severity, description, source_ip=None,
              destination=None, raw_data=None):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute(
        "INSERT INTO events (timestamp,event_type,severity,source_ip,"
        "destination,description,raw_data) VALUES (?,?,?,?,?,?,?)",
        (datetime.now(timezone.utc).isoformat(), event_type, severity,
         source_ip, destination, description, raw_data)
    )
    conn.commit()
    conn.close()


def block_ip(ip, reason):
    unblock_at = time.time() + BLOCK_DURATION
    blocked_ips[ip] = unblock_at
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute(
        "INSERT OR REPLACE INTO blocked_ips (ip,reason,blocked_at,unblock_at)"
        " VALUES (?,?,?,?)",
        (ip, reason, datetime.now(timezone.utc).isoformat(),
         datetime.fromtimestamp(unblock_at, timezone.utc).isoformat())
    )
    conn.commit()
    conn.close()
    log_event("network", "danger", f"IP blocked: {ip} — {reason}",
              source_ip=ip)
    print(f"[BLOCK] {ip} blocked — {reason}")


def is_blocked(ip):
    if ip in blocked_ips:
        if time.time() < blocked_ips[ip]:
            return True
        else:
            del blocked_ips[ip]
    return False


# ─── Threat Detection ─────────────────────────────────────────────────────────
def check_brute_force(ip):
    now = time.time()
    failed_logins[ip] = [t for t in failed_logins[ip] if now - t < 60]
    failed_logins[ip].append(now)
    if len(failed_logins[ip]) >= BRUTE_FORCE_THRESHOLD:
        block_ip(ip, f"Brute force — {len(failed_logins[ip])} failed logins/min")
        log_event("network", "danger",
                  f"Brute force detected from {ip}", source_ip=ip)
        return True
    return False


def check_port_scan(ip, port):
    now = time.time()
    ip_ports[ip] = {p for p in ip_ports[ip]}   # keep set
    ip_ports[ip].add(port)
    # Reset every 30s tracked via connection timestamps
    ip_connections[ip] = [t for t in ip_connections[ip] if now - t < 30]
    ip_connections[ip].append(now)
    if len(ip_ports[ip]) >= PORT_SCAN_THRESHOLD:
        block_ip(ip, f"Port scan — {len(ip_ports[ip])} ports probed")
        log_event("network", "danger",
                  f"Port scan from {ip} ({len(ip_ports[ip])} ports)",
                  source_ip=ip)
        ip_ports[ip] = set()   # reset after block
        return True
    return False


def check_sql_injection(query, source=None):
    if SQLI_REGEX.search(query):
        reason = "SQL injection pattern matched"
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute(
            "INSERT INTO db_queries (timestamp,query,source,flagged,flag_reason)"
            " VALUES (?,?,?,1,?)",
            (datetime.now(timezone.utc).isoformat(), query, source, reason)
        )
        conn.commit()
        conn.close()
        log_event("db", "danger",
                  f"SQL injection attempt from {source}: {query[:80]}",
                  source_ip=source)
        print(f"[SQLI] Injection attempt from {source}: {query[:60]}...")
        return True
    # Log clean query
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute(
        "INSERT INTO db_queries (timestamp,query,source) VALUES (?,?,?)",
        (datetime.now(timezone.utc).isoformat(), query, source)
    )
    conn.commit()
    conn.close()
    return False


# ─── Packet Sniffer (real mode) ───────────────────────────────────────────────
def start_sniffer():
    try:
        from scapy.all import sniff, IP, TCP, UDP
        print("[SNIFFER] Starting real packet capture (requires root)...")

        def process_packet(pkt):
            if IP not in pkt:
                return
            src = pkt[IP].src
            dst = pkt[IP].dst

            if is_blocked(src):
                return

            if TCP in pkt:
                dport = pkt[TCP].dport
                flags = pkt[TCP].flags

                # SYN scan detection
                if flags == 0x02:
                    check_port_scan(src, dport)

                # Common service ports — log connection attempts
                if dport in (22, 23, 3306, 5432, 1433, 6379, 27017):
                    svc = {22:'SSH',23:'Telnet',3306:'MySQL',5432:'Postgres',
                           1433:'MSSQL',6379:'Redis',27017:'MongoDB'}.get(dport,'DB')
                    log_event("network", "warning",
                              f"Connection attempt to {svc} port {dport} from {src}",
                              source_ip=src, destination=dst)

            elif UDP in pkt:
                dport = pkt[UDP].dport
                if dport == 53:
                    log_event("network", "info",
                              f"DNS query from {src}", source_ip=src)

        sniff(filter="ip", prn=process_packet, store=False)

    except PermissionError:
        print("[SNIFFER] Permission denied — run with sudo for real capture.")
    except ImportError:
        print("[SNIFFER] scapy not installed. Run: pip install scapy")


# ─── Demo Mode (simulated events) ────────────────────────────────────────────
DEMO_IPS = ["203.0.113.42", "198.51.100.9", "10.0.0.44",
            "172.16.0.3", "192.168.1.100"]
DEMO_QUERIES = [
    "SELECT * FROM users WHERE id=1",
    "SELECT name FROM products WHERE id=42",
    "' OR '1'='1",
    "SELECT * FROM users; DROP TABLE users; --",
    "SELECT id FROM orders WHERE user_id=7",
    "1 UNION SELECT username,password FROM admin--",
    "SELECT email FROM customers WHERE active=1",
    "exec(xp_cmdshell('dir'))",
]
DEMO_EVENTS = [
    ("network","info","New connection established"),
    ("network","warning","Unusual traffic spike detected"),
    ("network","danger","ICMP flood detected"),
    ("db","info","Scheduled backup completed"),
    ("db","warning","Slow query — execution time >10s"),
    ("db","danger","Privilege escalation attempt"),
]

def demo_loop():
    print("[DEMO] Running in demo mode — generating simulated events...")
    while True:
        time.sleep(random.uniform(2, 5))
        ip = random.choice(DEMO_IPS)

        roll = random.random()
        if roll < 0.35:
            # Simulate network event
            etype, sev, desc = random.choice(DEMO_EVENTS)
            log_event(etype, sev, f"{desc} from {ip}", source_ip=ip)
            print(f"[EVENT] {sev.upper()} — {desc} ({ip})")

        elif roll < 0.55:
            # Simulate DB query (some malicious)
            q = random.choice(DEMO_QUERIES)
            check_sql_injection(q, source=ip)

        elif roll < 0.70:
            # Simulate failed login
            check_brute_force(ip)
            log_event("network", "warning",
                      f"Failed login attempt from {ip}", source_ip=ip)

        elif roll < 0.85:
            # Simulate port scan
            port = random.randint(1, 65535)
            check_port_scan(ip, port)

        else:
            # Simulate successful block
            if not is_blocked(ip):
                block_ip(ip, "Suspicious activity threshold exceeded")


# ─── REST API ─────────────────────────────────────────────────────────────────
@app.route("/api/events")
def get_events():
    limit = int(request.args.get("limit", 50))
    severity = request.args.get("severity")
    event_type = request.args.get("type")
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    query = "SELECT * FROM events"
    params = []
    filters = []
    if severity:
        filters.append("severity=?"); params.append(severity)
    if event_type:
        filters.append("event_type=?"); params.append(event_type)
    if filters:
        query += " WHERE " + " AND ".join(filters)
    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    rows = c.execute(query, params).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/stats")
def get_stats():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    total   = c.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    danger  = c.execute("SELECT COUNT(*) FROM events WHERE severity='danger'").fetchone()[0]
    warning = c.execute("SELECT COUNT(*) FROM events WHERE severity='warning'").fetchone()[0]
    blocked = c.execute("SELECT COUNT(*) FROM blocked_ips").fetchone()[0]
    sqli    = c.execute("SELECT COUNT(*) FROM db_queries WHERE flagged=1").fetchone()[0]
    top_ips = c.execute(
        "SELECT source_ip, COUNT(*) as cnt FROM events "
        "WHERE source_ip IS NOT NULL GROUP BY source_ip ORDER BY cnt DESC LIMIT 5"
    ).fetchall()
    conn.close()

    level = "low"
    if danger > 5:  level = "high"
    elif danger > 2: level = "medium"

    return jsonify({
        "total_events": total,
        "critical": danger,
        "warnings": warning,
        "blocked_ips": blocked,
        "sqli_attempts": sqli,
        "threat_level": level,
        "top_sources": [{"ip": r[0], "count": r[1]} for r in top_ips],
    })


@app.route("/api/blocked")
def get_blocked():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT * FROM blocked_ips ORDER BY blocked_at DESC").fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/unblock/<ip>", methods=["POST"])
def unblock_ip_route(ip):
    if ip in blocked_ips:
        del blocked_ips[ip]
    conn = sqlite3.connect(DB_PATH)
    conn.execute("DELETE FROM blocked_ips WHERE ip=?", (ip,))
    conn.commit()
    conn.close()
    log_event("network", "info", f"IP manually unblocked: {ip}")
    return jsonify({"status": "unblocked", "ip": ip})


@app.route("/api/check_query", methods=["POST"])
def check_query_route():
    data = request.get_json()
    query = data.get("query", "")
    source = data.get("source", "api")
    flagged = check_sql_injection(query, source=source)
    return jsonify({"flagged": flagged, "query": query})


@app.route("/api/db_queries")
def get_db_queries():
    flagged_only = request.args.get("flagged") == "1"
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    if flagged_only:
        rows = conn.execute(
            "SELECT * FROM db_queries WHERE flagged=1 ORDER BY id DESC LIMIT 50"
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM db_queries ORDER BY id DESC LIMIT 50"
        ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


# ─── Entry Point ──────────────────────────────────────────────────────────────
if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--demo", action="store_true",
                        help="Run in demo mode (no root required)")
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args()

    init_db()

    if args.demo:
        t = threading.Thread(target=demo_loop, daemon=True)
        t.start()
    else:
        t = threading.Thread(target=start_sniffer, daemon=True)
        t.start()

    print(f"\n[API] Server running → http://localhost:{args.port}")
    print("[API] Endpoints:")
    print("       GET  /api/events?limit=50&severity=danger&type=network")
    print("       GET  /api/stats")
    print("       GET  /api/blocked")
    print("       POST /api/unblock/<ip>")
    print("       POST /api/check_query  body: {query, source}")
    print("       GET  /api/db_queries?flagged=1\n")

    app.run(host="0.0.0.0", port=args.port, debug=False)