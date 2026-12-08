"""Stand-in SOC SIEM: dashboard + JSON API on http://localhost:5555

Standard library only, so there is nothing to pip install.
Run it with:   python siem_server.py
Then open:     http://localhost:5555

API (this is what siem_mcp_server.py talks to):
  GET  /alerts          list all alerts (summary fields only, keeps AI context small)
  GET  /alerts/<id>     one alert with FULL details: description, evidence
                        timeline, notes and audit trail
  POST /alerts          create an alert (handy for testing)
  POST /alerts/<id>     change an alert:
                          {"action": "status",  "value": "OPEN|IN_PROGRESS|CLOSED"}
                          {"action": "verdict", "value": "True Positive|False Positive"}
                          {"action": "note",    "value": "free text closing note"}
  POST /reset           restore the seed alerts, all OPEN
  GET  /logs            recent security log lines

Changes made through the API are recorded as "AI SOC Analyst" unless the caller
sends an "analyst" field (the dashboard sends "Manual (Dashboard)").
The data lives in memory, so restarting the server also resets everything.
"""

import json
import random
import threading
import time
from collections import deque
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST, PORT = "127.0.0.1", 5555
SEVERITIES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
STATUSES = ["OPEN", "IN_PROGRESS", "CLOSED"]
VERDICTS = ["True Positive", "False Positive"]
AI_ANALYST = "AI SOC Analyst"
FMT = "%Y-%m-%d %H:%M:%S"

# Fields returned by GET /alerts (the list). Everything else is detail-only.
SUMMARY_FIELDS = ["id", "timestamp", "alert_name", "severity", "source_ip",
                  "destination", "status", "verdict", "analyst", "category"]

lock = threading.Lock()
alerts = []
logs = deque(maxlen=60)


# ---------------------------------------------------------------- data
def now():
    return datetime.now().strftime(FMT)


def slim(alert):
    return {k: alert[k] for k in SUMMARY_FIELDS}


def add_alert(alert_name, severity, source_ip, destination, minutes_ago=0, **extra):
    """Append an alert. Callers hold the lock (or run before the server starts)."""
    when = datetime.now() - timedelta(minutes=minutes_ago)
    events = []
    for ev in extra.get("events", []):
        if isinstance(ev, (tuple, list)) and len(ev) == 2:
            offset, text = ev
            events.append({"time": (when - timedelta(minutes=offset)).strftime("%H:%M:%S"),
                           "text": str(text)[:500]})
        else:
            events.append({"time": when.strftime("%H:%M:%S"), "text": str(ev)[:500]})
    rule = str(extra.get("rule", ""))[:64]
    alert = {
        "id": len(alerts) + 1,
        "timestamp": when.strftime(FMT),
        "alert_name": alert_name,
        "severity": severity,
        "source_ip": source_ip,
        "destination": destination,
        "status": "OPEN",
        "verdict": "",
        "analyst": "",
        "category": str(extra.get("category", ""))[:64],
        "host": str(extra.get("host", ""))[:128],
        "user": str(extra.get("user", ""))[:128],
        "rule": rule,
        "mitre": str(extra.get("mitre", ""))[:128],
        "description": str(extra.get("description", ""))[:1500],
        "events": events,
        "notes": [],
        "history": [{"time": when.strftime(FMT), "analyst": "System",
                     "action": "created",
                     "value": "Alert raised" + (" by rule " + rule if rule else "")}],
    }
    alerts.append(alert)
    return alert


# Domain-only indicators (mining pool, DNS tunnel, ...) are fake, non-resolving names on purpose.
# Alerts that carry a full link use real, harmless, resolvable URLs so VirusTotal and URLScan
# have something to scan: Google's Safe Browsing test pages (flagged on purpose, no real malware
# or phishing behind them) and one genuine Google update URL (benign).
# Alerts 1-3 keep their original ids and names. Verdicts are NOT stored anywhere;
# the evidence in each alert is what an analyst (or the AI) has to judge.
SEED = [
    dict(name="Suspected Phishing Email", sev="CRITICAL", src="10.0.9.12",
         dst="https://testsafebrowsing.appspot.com/s/phishing.html", ago=6,
         category="Phishing", host="WS-FIN-014", user="a.rahman",
         rule="EML-PHISH-001", mitre="T1566.002 Spearphishing Link",
         description="A user received an email posing as IT Support with a link to an "
                     "account-verification page, then clicked the link and submitted a form.",
         events=[(9, "Email delivered to a.rahman@corp.example, subject 'Action required: verify your account'"),
                 (9, "Sender helpdesk@notifyhubss.example fails SPF, no DKIM signature"),
                 (4, "Link clicked; browser requested https://testsafebrowsing.appspot.com/s/phishing.html"),
                 (3, "Proxy logged an HTTP POST to the same URL (form submission, 412 bytes)"),
                 (0, "Link domain first seen in proxy logs 2 days ago, no reputation history")]),
    dict(name="Multiple Failed Logins", sev="HIGH", src="203.0.113.45",
         dst="vpn.corp.internal", ago=14,
         category="Brute Force", host="vpn-gw-01", user="admin, svc-backup, jsmith",
         rule="AUTH-BF-014", mitre="T1110.001 Password Guessing",
         description="148 failed VPN authentication attempts in 6 minutes from one external "
                     "IP, spread across 3 accounts.",
         events=[(6, "First failed login for user 'admin' from 203.0.113.45"),
                 (5, "Attempts rotate through admin, svc-backup and jsmith, roughly 25 per minute"),
                 (1, "148 failures total, 0 successful logins from this IP"),
                 (0, "Source IP is external and not on the corporate allow-list")]),
    dict(name="Outbound Connection to Mining Pool", sev="MEDIUM", src="10.0.21.7",
         dst="pool.mining.example", ago=31,
         category="Cryptomining", host="WS-ENG-207", user="d.novak",
         rule="NET-MINER-003", mitre="T1496 Resource Hijacking",
         description="A workstation opened repeated connections to a domain used by a "
                     "cryptocurrency mining pool.",
         events=[(12, "DNS query for pool.mining.example from 10.0.21.7"),
                 (11, "6 outbound TCP connections to port 3333 (stratum protocol)"),
                 (10, "Unsigned process svchost32.exe owns the connections"),
                 (0, "Endpoint CPU averaging 97% for the last 10 minutes")]),
    dict(name="Port Scan from Internal Host", sev="LOW", src="10.0.4.50",
         dst="10.0.0.0/16 (sweep)", ago=48,
         category="Reconnaissance", host="scan-01.corp.internal", user="svc-nessus",
         rule="NET-SCAN-002", mitre="T1046 Network Service Discovery",
         description="An internal host probed 1,240 addresses across 22 ports in 9 minutes.",
         events=[(9, "Sweep started against 10.0.0.0/16, TCP SYN to common service ports"),
                 (9, "Start time falls inside the weekly vulnerability scan window (Mon 09:00-10:00, change calendar CHG-2291)"),
                 (5, "Source is registered asset 'scan-01', owner: IT Security"),
                 (0, "Scan profile 'Nessus Weekly Authenticated' matches the scheduled job")]),
    dict(name="Malware Hash Detected on Endpoint", sev="CRITICAL", src="10.0.12.33",
         dst="C:\\Users\\m.haddad\\Downloads\\invoice_8841.exe", ago=75,
         category="Malware", host="WS-HR-031", user="m.haddad",
         rule="EDR-HASH-007", mitre="T1204.002 Malicious File",
         description="EDR matched an executable against a known malware hash. The file was "
                     "run by the user and spawned a shell.",
         events=[(8, "File invoice_8841.exe downloaded from a webmail attachment"),
                 (6, "SHA256 9f2c...e41a matches a known commodity loader in the EDR threat feed"),
                 (5, "Process spawned cmd.exe, which spawned powershell.exe"),
                 (0, "Automatic quarantine failed: file in use")]),
    dict(name="Impossible Travel Login", sev="HIGH", src="198.51.100.77",
         dst="Microsoft 365 sign-in", ago=102,
         category="Identity", host="m365-tenant", user="l.carter",
         rule="IAM-TRAVEL-004", mitre="T1078 Valid Accounts",
         description="The same account signed in from two countries within a short time.",
         events=[(40, "Sign-in from Dubai, AE on managed laptop LAPTOP-LC02 (corporate VPN)"),
                 (3, "Sign-in from Frankfurt, DE from 198.51.100.77, same device LAPTOP-LC02"),
                 (3, "MFA satisfied with the registered authenticator app; device is compliant and managed"),
                 (0, "HR travel calendar shows l.carter on flight DXB to FRA this morning")]),
    dict(name="Large Outbound Data Transfer", sev="HIGH", src="10.0.30.5",
         dst="backup-eu.cloudvault.example", ago=140,
         category="Data Exfiltration", host="bkp-srv-02", user="svc-veeam",
         rule="NET-EXFIL-009", mitre="T1048 Exfiltration Over Alternative Protocol",
         description="212 GB was sent to an external cloud destination in about 2 hours.",
         events=[(120, "Transfer started over TLS to backup-eu.cloudvault.example"),
                 (120, "Matches scheduled job 'Nightly-Offsite' (runs 01:00 daily)"),
                 (60, "Destination is on the approved vendor list (contract on file)"),
                 (0, "Volume is in line with the previous 14 nights (average 205 GB)")]),
    dict(name="Suspicious PowerShell Execution", sev="HIGH", src="10.0.7.88",
         dst="powershell.exe -nop -w hidden -enc JABzAD0ATgBlAHcALQBPAGIA...", ago=190,
         category="Execution", host="WS-MKT-009", user="s.ibrahim",
         rule="EDR-PS-011", mitre="T1059.001 PowerShell",
         description="Microsoft Word launched PowerShell with an encoded, hidden command.",
         events=[(5, "WINWORD.EXE opened Q3_budget_FINAL.docm from an email attachment"),
                 (4, "WINWORD.EXE spawned powershell.exe with -nop -w hidden -enc"),
                 (4, "Decoded command downloads a payload from https://testsafebrowsing.appspot.com/s/malware.html"),
                 (0, "Host then connected out to testsafebrowsing.appspot.com on port 443")]),
    dict(name="Admin Account Created Outside Business Hours", sev="MEDIUM", src="10.0.2.10",
         dst="dc01.corp.internal", ago=260,
         category="Privilege Escalation", host="dc01.corp.internal", user="p.nair",
         rule="IAM-ADM-005", mitre="T1136.001 Create Account: Local Account",
         description="A new domain admin account was created at 02:14.",
         events=[(2, "Account 'adm-temp-contractor' created in the Domain Admins group by p.nair"),
                 (2, "Change ticket CHG-2310 (contractor onboarding) approved by the CISO"),
                 (1, "Creation time is inside the approved change window 02:00-04:00"),
                 (0, "MFA enrolled for the new account; expiry set to 30 days")]),
    dict(name="DNS Tunneling Suspected", sev="MEDIUM", src="10.0.15.61",
         dst="x7f3k.t.exfil-dns.example", ago=340,
         category="Command and Control", host="SRV-APP-22", user="svc-app",
         rule="DNS-TUN-006", mitre="T1071.004 Application Layer Protocol: DNS",
         description="Very high volume of long, random-looking DNS TXT queries to a single domain.",
         events=[(10, "3,900 TXT queries to subdomains of exfil-dns.example in 10 minutes"),
                 (10, "Average label length 58 characters, high entropy"),
                 (5, "Domain exfil-dns.example registered 3 days ago"),
                 (0, "No business application on SRV-APP-22 uses this domain")]),
    dict(name="Phishing URL Click", sev="HIGH", src="10.0.18.40",
         dst="https://testsafebrowsing.appspot.com/s/phishing.html", ago=480,
         category="Phishing", host="WS-ACC-018", user="k.omar",
         rule="WEB-PHISH-002", mitre="T1566.002 Spearphishing Link",
         description="A user visited a look-alike of the company payroll portal.",
         events=[(3, "Proxy allowed GET https://testsafebrowsing.appspot.com/s/phishing.html"),
                 (3, "Page presented itself as the company payroll sign-in portal"),
                 (2, "Domain first seen in proxy logs 1 day ago, no reputation history"),
                 (0, "Page requested corporate credentials")]),
    dict(name="Suspicious Process Injection (Updater)", sev="LOW", src="10.0.9.77",
         dst="https://update.googleapis.com/service/update2", ago=700,
         category="Execution", host="WS-DEV-044", user="r.kim",
         rule="EDR-INJ-013", mitre="T1055 Process Injection",
         description="EDR flagged GoogleUpdate.exe for writing into another process.",
         events=[(2, "GoogleUpdate.exe wrote to chrome.exe memory during an update"),
                 (2, "Binary signed by Google LLC, certificate valid and not revoked"),
                 (1, "Parent process is Task Scheduler (task 'GoogleUpdateTaskMachineCore')"),
                 (0, "Host is covered by the managed software deployment policy")]),
    dict(name="Repeated Authentication Failures", sev="MEDIUM", src="10.0.20.15",
         dst="dc01.corp.internal", ago=900,
         category="Brute Force", host="mon-srv-03", user="svc-monitor",
         rule="AUTH-BF-015", mitre="T1110 Brute Force",
         description="One internal service account produced 96 failed Kerberos logins.",
         events=[(60, "First failure for svc-monitor at 01:10, error 0xC000006A (bad password)"),
                 (60, "Failures repeat every 30 seconds, always from mon-srv-03"),
                 (30, "Password for svc-monitor expired 2 days ago (AD policy 90 days)"),
                 (0, "No failures for any other account, no lateral movement seen")]),
]


def seed():
    for s in SEED:
        add_alert(s["name"], s["sev"], s["src"], s["dst"], minutes_ago=s["ago"],
                  category=s["category"], host=s["host"], user=s["user"],
                  rule=s["rule"], mitre=s["mitre"], description=s["description"],
                  events=s["events"])


def reset_alerts():
    """Wipe every alert and re-seed the starting alerts, all OPEN."""
    with lock:
        alerts.clear()
        seed()
        return 200, [slim(a) for a in alerts]


def create_alert(data):
    name = str(data.get("alert_name", "")).strip()
    severity = str(data.get("severity", "")).strip().upper()
    if not name:
        return 400, {"error": "alert_name is required"}
    if severity not in SEVERITIES:
        return 400, {"error": "severity must be one of " + ", ".join(SEVERITIES)}
    events = data.get("events")
    events = events[:20] if isinstance(events, list) else []
    with lock:
        alert = add_alert(
            name[:200], severity,
            str(data.get("source_ip", ""))[:64],
            str(data.get("destination", ""))[:500],
            category=data.get("category", ""), host=data.get("host", ""),
            user=data.get("user", ""), rule=data.get("rule", ""),
            mitre=data.get("mitre", ""), description=data.get("description", ""),
            events=events,
        )
        return 201, dict(alert)


def update_alert(raw_id, data):
    action = str(data.get("action", "")).strip().lower()
    value = str(data.get("value", "")).strip()
    analyst = str(data.get("analyst", "")).strip()[:60] or AI_ANALYST
    try:
        alert_id = int(raw_id)
    except ValueError:
        return 404, {"error": "alert id must be a number"}

    with lock:
        alert = next((a for a in alerts if a["id"] == alert_id), None)
        if alert is None:
            return 404, {"error": "no alert with id %d" % alert_id}

        if action == "status":
            new_status = value.upper().replace(" ", "_")
            if new_status not in STATUSES:
                return 400, {"error": "status must be one of " + ", ".join(STATUSES)}
            alert["status"] = new_status
            value = new_status
        elif action == "verdict":
            match = next((v for v in VERDICTS if v.lower() == value.lower()), None)
            if match is None:
                return 400, {"error": "verdict must be one of " + ", ".join(VERDICTS)}
            alert["verdict"] = match
            value = match
        elif action == "note":
            if not value:
                return 400, {"error": "note text is required"}
            value = value[:1000]
            alert["notes"].append({"time": now(), "analyst": analyst, "text": value})
        else:
            return 400, {"error": "action must be 'status', 'verdict' or 'note'"}

        alert["analyst"] = analyst
        alert["history"].append({"time": now(), "analyst": analyst,
                                 "action": action, "value": value})
        return 200, slim(alert)


LOG_TEMPLATES = [
    ("INFO", "Syslog CEF:0|Firewall|FW|1.0|100|Connection allowed|3|src={ip}"),
    ("INFO", "Syslog CEF:0|Firewall|FW|1.0|375|Connection denied|2|src={ip}"),
    ("INFO", "VPN session established user=admin assigned={ip}"),
    ("WARN", "IDS signature match SID:{sid} src={ip} proto=TCP"),
    ("ERROR", "Failed sudo attempt user=jsmith cmd=/bin/bash host=srv-17.internal"),
    ("ERROR", "SSL certificate error cn=pool.mining.example expired=true src={ip}"),
    ("INFO", "NetFlow {ip}:53 -> {ip2}:80 proto=6 bytes={n}"),
]


def rand_ip():
    return ".".join(str(random.randint(1, 254)) for _ in range(4))


def add_log():
    level, template = random.choice(LOG_TEMPLATES)
    message = template.format(ip=rand_ip(), ip2=rand_ip(),
                              sid=random.randint(10000, 99999),
                              n=random.randint(100, 9999))
    with lock:
        logs.append({"time": datetime.now().strftime("%I:%M:%S %p"),
                     "level": level, "message": message})


def log_worker():
    while True:
        add_log()
        time.sleep(random.uniform(1, 3))


# ---------------------------------------------------------------- http
class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        # Hide the dashboard's own polling; show changes and outside callers
        # (the MCP server, curl) so you can watch what the AI is doing.
        if self.command != "GET" or not self.headers.get("Referer"):
            print("%s %s" % (self.log_date_time_string(), fmt % args))

    def _send(self, code, payload, content_type="application/json"):
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        # Requiring application/json stops other websites from quietly
        # posting to this local server (browsers block that cross-site).
        if not self.headers.get("Content-Type", "").startswith("application/json"):
            self._send(415, {"error": "Content-Type must be application/json"})
            return None
        try:
            length = int(self.headers.get("Content-Length", 0))
            if length > 1_000_000:
                raise ValueError("body too large")
            data = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(data, dict):
                raise ValueError("body must be an object")
            return data
        except ValueError:
            self._send(400, {"error": "Body must be a JSON object"})
            return None

    def _parts(self):
        return [p for p in self.path.split("?")[0].split("/") if p]

    def do_GET(self):
        parts = self._parts()
        if not parts:
            self._send(200, INDEX_HTML.encode("utf-8"), "text/html; charset=utf-8")
        elif parts == ["alerts"]:
            with lock:
                self._send(200, [slim(a) for a in alerts])
        elif len(parts) == 2 and parts[0] == "alerts":
            with lock:
                found = next((a for a in alerts if str(a["id"]) == parts[1]), None)
                result = json.loads(json.dumps(found)) if found else None
            if result:
                self._send(200, result)
            else:
                self._send(404, {"error": "no alert with that id"})
        elif parts == ["logs"]:
            with lock:
                self._send(200, list(logs))
        elif parts == ["favicon.ico"]:
            self._send(204, b"", "image/x-icon")
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        parts = self._parts()
        if parts == ["reset"]:
            if self._read_json() is not None:
                code, payload = reset_alerts()
                self._send(code, payload)
        elif parts == ["alerts"]:
            data = self._read_json()
            if data is not None:
                code, payload = create_alert(data)
                self._send(code, payload)
        elif len(parts) == 2 and parts[0] == "alerts":
            data = self._read_json()
            if data is not None:
                code, payload = update_alert(parts[1], data)
                self._send(code, payload)
        else:
            self._send(404, {"error": "not found"})


# ---------------------------------------------------------------- page
INDEX_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SOC SIEM</title>
<style>
:root{
  --bg:#080d18; --bg2:#0b1220; --panel:#0f1729; --panel2:#131d34; --line:#1c2842; --line2:#26355a;
  --text:#dbe4f3; --muted:#7d8cab; --dim:#5a6988; --accent:#38bdf8; --accent2:#6366f1;
  --critical:#ef4444; --high:#f97316; --medium:#eab308; --low:#22c55e;
  --tp:#f87171; --fp:#2dd4bf; --ok:#34d399;
  --mono:ui-monospace,"SF Mono",Menlo,Consolas,monospace;
}
*{box-sizing:border-box}
html{color-scheme:dark}
body{margin:0;background:radial-gradient(1200px 600px at 80% -10%,#122042 0%,transparent 60%),var(--bg);
  color:var(--text);font:13px/1.5 Inter,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;min-height:100vh}
button,select,input,textarea{font:inherit;color:var(--text);background:var(--bg2);
  border:1px solid var(--line);border-radius:8px;padding:8px 12px;outline:none;transition:border-color .15s,background .15s}
button{cursor:pointer;display:inline-flex;align-items:center;gap:6px;white-space:nowrap}
button:hover,select:hover{border-color:var(--line2);background:var(--panel2)}
button:focus-visible,input:focus,select:focus,textarea:focus,tr:focus-visible{border-color:var(--accent);box-shadow:0 0 0 3px rgba(56,189,248,.15)}
button.primary{background:linear-gradient(135deg,#0ea5e9,#6366f1);border-color:transparent;color:#fff;font-weight:600}
button.primary:hover{filter:brightness(1.1)}
button.danger:hover{border-color:var(--critical);color:#fca5a5}
button:disabled{opacity:.45;cursor:default}
svg.i{width:15px;height:15px;stroke:currentColor;fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}

header{display:flex;align-items:center;gap:20px;padding:12px 28px;border-bottom:1px solid var(--line);
  background:rgba(8,13,24,.8);backdrop-filter:blur(8px);position:sticky;top:0;z-index:20}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;letter-spacing:.06em;font-size:15px}
.brand .logo{width:30px;height:30px;border-radius:8px;display:grid;place-items:center;
  background:linear-gradient(135deg,#0ea5e9,#6366f1);color:#fff}
.brand small{display:block;font-weight:500;letter-spacing:.04em;color:var(--muted);font-size:10px;margin-top:-2px}
.spacer{flex:1}
.live{display:flex;align-items:center;gap:8px;color:var(--muted);font-size:12px}
.pulse{width:8px;height:8px;border-radius:50%;background:var(--ok);box-shadow:0 0 0 0 rgba(52,211,153,.6);animation:pulse 2s infinite}
.pulse.off{background:var(--critical);animation:none}
@keyframes pulse{70%{box-shadow:0 0 0 8px rgba(52,211,153,0)}100%{box-shadow:0 0 0 0 rgba(52,211,153,0)}}
#clock{font-family:var(--mono);color:var(--text)}

main{padding:20px 28px 40px;max-width:1700px;margin:0 auto}
.kpis{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:14px;margin-bottom:16px}
@media(max-width:1200px){.kpis{grid-template-columns:repeat(3,minmax(0,1fr))}}
@media(max-width:640px){.kpis{grid-template-columns:repeat(2,minmax(0,1fr))}}
.kpi{background:linear-gradient(180deg,var(--panel2),var(--panel));border:1px solid var(--line);border-radius:12px;padding:14px 16px;
  position:relative;overflow:hidden}
.kpi::before{content:"";position:absolute;left:0;top:0;bottom:0;width:3px;background:var(--c,var(--accent))}
.kpi .lbl{color:var(--muted);font-size:11px;letter-spacing:.08em;text-transform:uppercase}
.kpi .val{font-size:28px;font-weight:700;line-height:1.2;margin-top:2px;font-variant-numeric:tabular-nums}
.kpi .sub{color:var(--dim);font-size:11px}

.layout{display:grid;grid-template-columns:minmax(0,1fr) 330px;gap:16px;align-items:start}
@media(max-width:1100px){.layout{grid-template-columns:1fr}}
.side{display:flex;flex-direction:column;gap:16px;min-width:0}
.card{background:linear-gradient(180deg,var(--panel2),var(--panel));border:1px solid var(--line);border-radius:12px;padding:16px;min-width:0}
.card h2{margin:0 0 12px;font-size:11px;letter-spacing:.1em;color:var(--muted);font-weight:600;
  display:flex;justify-content:space-between;align-items:center;gap:8px}
.card h2 .tools{display:flex;gap:8px}

.filters{display:flex;flex-wrap:wrap;gap:10px;margin-bottom:12px}
.filters input{flex:1;min-width:180px}
.chips{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px}
.chip{padding:4px 12px;border-radius:99px;font-size:12px;color:var(--muted)}
.chip.on{background:rgba(56,189,248,.14);border-color:rgba(56,189,248,.5);color:#bae6fd}
.tablewrap{overflow-x:auto;border:1px solid var(--line);border-radius:10px}
table{width:100%;border-collapse:collapse;min-width:900px}
th{text-align:left;font-size:10px;letter-spacing:.09em;color:var(--muted);font-weight:600;padding:10px 12px;
  background:var(--bg2);border-bottom:1px solid var(--line);white-space:nowrap;cursor:pointer;user-select:none}
th:hover{color:var(--text)}
th.sorted::after{content:" \25B2";font-size:8px;color:var(--accent)}
th.sorted.desc::after{content:" \25BC"}
td{padding:11px 12px;border-bottom:1px solid var(--line);vertical-align:middle}
tr.row{cursor:pointer;transition:background .12s}
tr.row:hover td{background:#111c36}
tr.row.sel td{background:#13234a}
tr.row td:first-child{box-shadow:inset 3px 0 0 var(--sev,transparent)}
tr.row.flash td{animation:flash 1.6s ease-out}
@keyframes flash{0%{background:rgba(56,189,248,.28)}100%{background:transparent}}
tr:last-child td{border-bottom:0}
td.id{color:var(--muted);font-family:var(--mono)}
td .name{font-weight:600}
td .cat{color:var(--dim);font-size:11px}
td.when{color:var(--muted);white-space:nowrap}
td.ip,td.dest{font-family:var(--mono);font-size:12px}
td.dest{word-break:break-all;max-width:300px;color:#b6c4de}
td.empty{text-align:center;color:var(--muted);padding:36px}
.badge{display:inline-block;padding:2px 9px;border-radius:5px;font-size:11px;font-weight:600;letter-spacing:.04em;white-space:nowrap}
.sev-CRITICAL{color:#fecaca;background:rgba(239,68,68,.2);--sev:var(--critical)}
.sev-HIGH{color:#fed7aa;background:rgba(249,115,22,.2);--sev:var(--high)}
.sev-MEDIUM{color:#fde68a;background:rgba(234,179,8,.18);--sev:var(--medium)}
.sev-LOW{color:#bbf7d0;background:rgba(34,197,94,.16);--sev:var(--low)}
tr.r-CRITICAL{--sev:var(--critical)}
tr.r-HIGH{--sev:var(--high)}
tr.r-MEDIUM{--sev:var(--medium)}
tr.r-LOW{--sev:var(--low)}
.st-OPEN{color:#fca5a5;background:rgba(239,68,68,.14)}
.st-IN_PROGRESS{color:#fde68a;background:rgba(234,179,8,.14)}
.st-CLOSED{color:#6ee7b7;background:rgba(16,185,129,.16)}
.vd-True{color:#fecaca;background:rgba(248,113,113,.16)}
.vd-False{color:#99f6e4;background:rgba(45,212,191,.14)}
.none{color:var(--dim)}

.donutwrap{display:flex;align-items:center;gap:20px}
.donut{width:120px;height:120px;border-radius:50%;position:relative;flex:none}
.donut::after{content:"";position:absolute;inset:26px;border-radius:50%;background:var(--panel)}
.donut .c{position:absolute;inset:0;display:grid;place-content:center;text-align:center;z-index:1}
.donut .c b{font-size:22px;line-height:1}
.donut .c span{font-size:10px;color:var(--muted)}
.legend{list-style:none;margin:0;padding:0;display:grid;gap:7px;flex:1}
.legend li{display:flex;align-items:center;gap:8px}
.legend b{margin-left:auto;font-variant-numeric:tabular-nums}
.sw{width:10px;height:10px;border-radius:3px;flex:none}
.logs{height:190px;overflow-y:auto;font:11px/1.55 var(--mono);background:#070c18;border:1px solid var(--line);border-radius:8px;padding:8px}
.log{color:var(--muted);word-break:break-all}
.log.lvl-WARN{color:#fbbf24}
.log.lvl-ERROR{color:#f87171}
.bars{display:flex;align-items:flex-end;gap:3px;height:90px;border-bottom:1px solid var(--line)}
.bar{flex:1;background:linear-gradient(180deg,#38bdf8,#6366f1);border-radius:3px 3px 0 0}
.bar.zero{opacity:.2}
.axis{display:flex;justify-content:space-between;color:var(--muted);font-size:10px;margin-top:4px}

/* drawer */
#scrim{position:fixed;inset:0;background:rgba(2,6,16,.55);backdrop-filter:blur(2px);opacity:0;pointer-events:none;transition:opacity .2s;z-index:40}
#scrim.on{opacity:1;pointer-events:auto}
#drawer{position:fixed;top:0;right:0;bottom:0;width:min(580px,100vw);background:var(--panel);border-left:1px solid var(--line2);
  transform:translateX(100%);transition:transform .25s cubic-bezier(.2,.8,.2,1);z-index:50;display:flex;flex-direction:column;
  box-shadow:-20px 0 60px rgba(0,0,0,.5)}
#drawer.on{transform:none}
.dhead{padding:18px 22px 14px;border-bottom:1px solid var(--line);display:flex;gap:12px;align-items:flex-start}
.dhead .t{flex:1;min-width:0}
.dhead h3{margin:2px 0 8px;font-size:17px;line-height:1.3}
.dhead .id{font-family:var(--mono);color:var(--muted);font-size:12px}
.badges{display:flex;gap:6px;flex-wrap:wrap}
#dBody{flex:1;overflow-y:auto;padding:16px 22px}
.sec{margin-bottom:20px}
.sec h4{margin:0 0 8px;font-size:10px;letter-spacing:.1em;color:var(--muted);text-transform:uppercase}
.actions{display:flex;flex-wrap:wrap;gap:8px}
.actions .grp{display:flex;gap:6px;align-items:center;flex-wrap:wrap}
.actions .lab{color:var(--dim);font-size:11px;width:56px}
button.act.cur{border-color:var(--accent);background:rgba(56,189,248,.12);color:#bae6fd}
.desc{color:#c3cfe6}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:1px;background:var(--line);border:1px solid var(--line);border-radius:10px;overflow:hidden}
.grid>div{background:var(--bg2);padding:9px 12px;min-width:0}
.grid .k{color:var(--muted);font-size:10px;letter-spacing:.07em;text-transform:uppercase}
.grid .v{font-family:var(--mono);font-size:12px;word-break:break-all;display:flex;gap:6px;align-items:flex-start;justify-content:space-between}
.grid .full{grid-column:1/-1}
.cp{padding:1px 6px;font-size:10px;border-radius:5px;color:var(--muted)}
.tl{list-style:none;margin:0;padding:0 0 0 14px;border-left:2px solid var(--line2)}
.tl li{position:relative;padding:0 0 12px 12px}
.tl li::before{content:"";position:absolute;left:-21px;top:5px;width:8px;height:8px;border-radius:50%;background:var(--accent);box-shadow:0 0 0 3px var(--panel)}
.tl .tm{font-family:var(--mono);font-size:11px;color:var(--muted)}
.note{background:var(--bg2);border:1px solid var(--line);border-radius:8px;padding:9px 12px;margin-bottom:8px}
.note .m{color:var(--muted);font-size:11px;margin-bottom:2px}
.hist{font-size:12px;color:var(--muted);display:grid;gap:5px}
.hist div{display:flex;gap:8px}
.hist .tm{font-family:var(--mono);color:var(--dim);flex:none}
.dfoot{border-top:1px solid var(--line);padding:12px 22px;display:flex;gap:10px;align-items:flex-end;background:var(--bg2)}
.dfoot textarea{flex:1;resize:none;height:44px}
#toasts{position:fixed;bottom:20px;left:50%;transform:translateX(-50%);display:grid;gap:8px;z-index:90;justify-items:center}
.toast{background:#14213f;border:1px solid var(--line2);border-radius:10px;padding:9px 16px;box-shadow:0 10px 30px rgba(0,0,0,.4);animation:tin .2s}
.toast.err{border-color:var(--critical);color:#fecaca}
@keyframes tin{from{opacity:0;transform:translateY(8px)}}
kbd{font:11px var(--mono);border:1px solid var(--line2);border-bottom-width:2px;border-radius:4px;padding:0 5px;color:var(--muted)}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
</style>
</head>
<body>
<header>
  <div class="brand">
    <div class="logo"><svg class="i" viewBox="0 0 24 24" style="width:18px;height:18px"><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6l8-3z"/></svg></div>
    <div>SOC SIEM<small>Security Operations Center</small></div>
  </div>
  <div class="spacer"></div>
  <div class="live"><span id="sysdot" class="pulse"></span><span id="systext">System Online</span></div>
  <div id="clock">--:--:--</div>
</header>
<main>
  <div class="kpis" id="kpis"></div>
  <div class="layout">
    <section class="card">
      <h2>ALERT QUEUE
        <span class="tools">
          <button id="sim" type="button" class="primary" title="Create a new random test alert">+ Simulate alert</button>
          <button id="csv" type="button">Export CSV</button>
          <button id="reset" type="button" class="danger">Reset alerts</button>
          <button id="refresh" type="button">Refresh</button>
        </span>
      </h2>
      <div class="chips" id="chips"></div>
      <div class="filters">
        <select id="sev" aria-label="Filter by severity">
          <option value="">All severities</option>
          <option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option>
        </select>
        <select id="vd" aria-label="Filter by verdict">
          <option value="">All verdicts</option>
          <option value="True Positive">True Positive</option>
          <option value="False Positive">False Positive</option>
          <option value="none">No verdict yet</option>
        </select>
        <input id="q" type="search" placeholder="Search alerts, IPs, hosts...  ( / )" aria-label="Search alerts">
      </div>
      <div class="tablewrap">
        <table>
          <thead><tr>
            <th data-k="id">ID</th><th data-k="timestamp">TIME</th><th data-k="alert_name">ALERT</th><th data-k="severity">SEVERITY</th>
            <th data-k="source_ip">SOURCE</th><th data-k="destination">DESTINATION</th><th data-k="status">STATUS</th>
            <th data-k="verdict">VERDICT</th><th data-k="analyst">ANALYST</th>
          </tr></thead>
          <tbody id="rows"></tbody>
        </table>
      </div>
    </section>
    <div class="side">
      <section class="card">
        <h2>SEVERITY DISTRIBUTION</h2>
        <div class="donutwrap">
          <div class="donut" id="donut" role="img" aria-label="Severity distribution"><div class="c"><b id="dTotal">0</b><span>alerts</span></div></div>
          <ul class="legend" id="legend"></ul>
        </div>
      </section>
      <section class="card">
        <h2>SECURITY LOGS <span style="color:var(--dim);font-weight:500">live</span></h2>
        <div class="logs" id="logs"></div>
      </section>
      <section class="card">
        <h2>ALERTS TIMELINE (LAST 24H) <span>max <span id="ymax">1</span>/hr</span></h2>
        <div class="bars" id="bars"></div>
        <div class="axis"><span>24h ago</span><span>now</span></div>
      </section>
    </div>
  </div>
</main>

<div id="scrim"></div>
<aside id="drawer" aria-hidden="true" aria-label="Alert details">
  <div id="dHead" class="dhead"></div>
  <div id="dBody"></div>
  <form id="noteForm" class="dfoot">
    <textarea id="noteText" placeholder="Add an analyst note..." maxlength="1000" aria-label="Analyst note"></textarea>
    <button class="primary" type="submit">Add note</button>
  </form>
</aside>
<div id="toasts" aria-live="polite"></div>

<script>
const $ = s => document.querySelector(s);
const SEV = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
const RANK = {CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1};
const SEV_COLOR = {CRITICAL: "#ef4444", HIGH: "#f97316", MEDIUM: "#eab308", LOW: "#22c55e"};
const ANALYST = "Manual (Dashboard)";
let alerts = [], sort = {key: "severity", dir: -1}, openId = null, lastDetail = "", prev = {}, statusChip = "";

const esc = s => String(s == null ? "" : s).replace(/[&<>"']/g, c =>
  ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const pretty = s => esc(String(s).replace(/_/g, " "));

async function api(path, body) {
  const opt = body ? {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)} : {};
  const r = await fetch(path, opt);
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || r.statusText);
  return data;
}
function toast(msg, err) {
  const t = document.createElement("div");
  t.className = "toast" + (err ? " err" : "");
  t.textContent = msg;
  $("#toasts").appendChild(t);
  setTimeout(() => t.remove(), 3200);
}
function ago(ts) {
  const s = Math.max(0, (Date.now() - new Date(ts.replace(" ", "T")).getTime()) / 1000);
  if (s < 60) return "just now";
  if (s < 3600) return Math.floor(s / 60) + "m ago";
  if (s < 86400) return Math.floor(s / 3600) + "h ago";
  return Math.floor(s / 86400) + "d ago";
}
const vdBadge = v => v ? `<span class="badge vd-${esc(v.split(" ")[0])}">${esc(v)}</span>` : '<span class="none">&mdash;</span>';
const sevBadge = s => `<span class="badge sev-${esc(s)}">${esc(s)}</span>`;
const stBadge = s => `<span class="badge st-${esc(s)}">${pretty(s)}</span>`;

/* ---------- summary widgets ---------- */
function renderKPIs() {
  const c = f => alerts.filter(f).length;
  const cards = [
    ["Total alerts", alerts.length, "all time", "#38bdf8"],
    ["Open", c(a => a.status === "OPEN"), c(a => a.status === "OPEN" && a.severity === "CRITICAL") + " critical", "#ef4444"],
    ["In progress", c(a => a.status === "IN_PROGRESS"), "being investigated", "#eab308"],
    ["Closed", c(a => a.status === "CLOSED"), alerts.length ? Math.round(c(a => a.status === "CLOSED") / alerts.length * 100) + "% resolved" : "", "#34d399"],
    ["True positives", c(a => a.verdict === "True Positive"), "confirmed threats", "#f87171"],
    ["False positives", c(a => a.verdict === "False Positive"), "benign activity", "#2dd4bf"],
  ];
  $("#kpis").innerHTML = cards.map(([l, v, s, col]) =>
    `<div class="kpi" style="--c:${col}"><div class="lbl">${l}</div><div class="val">${v}</div><div class="sub">${esc(s)}</div></div>`).join("");
}
function renderChips() {
  const opts = [["", "All"], ["OPEN", "Open"], ["IN_PROGRESS", "In progress"], ["CLOSED", "Closed"]];
  $("#chips").innerHTML = opts.map(([v, l]) => {
    const n = v ? alerts.filter(a => a.status === v).length : alerts.length;
    return `<button type="button" class="chip${statusChip === v ? " on" : ""}" data-v="${v}">${l} · ${n}</button>`;
  }).join("");
}
function renderDonut() {
  const counts = SEV.map(s => alerts.filter(a => a.severity === s).length);
  const total = counts.reduce((a, b) => a + b, 0);
  let acc = 0; const stops = [];
  SEV.forEach((s, i) => {
    if (!counts[i]) return;
    const start = acc / total * 360; acc += counts[i];
    stops.push(`${SEV_COLOR[s]} ${start}deg ${acc / total * 360}deg`);
  });
  $("#donut").style.background = total ? `conic-gradient(${stops.join(",")})` : "#1c2842";
  $("#dTotal").textContent = total;
  $("#donut").setAttribute("aria-label", "Severity distribution: " + SEV.map((s, i) => `${counts[i]} ${s.toLowerCase()}`).join(", "));
  $("#legend").innerHTML = SEV.map((s, i) =>
    `<li><span class="sw" style="background:${SEV_COLOR[s]}"></span>${s[0] + s.slice(1).toLowerCase()}<b>${counts[i]}</b></li>`).join("");
}
function renderTimeline() {
  const H = 3600e3, now = Date.now(), buckets = new Array(24).fill(0);
  alerts.forEach(a => {
    const age = now - new Date(a.timestamp.replace(" ", "T")).getTime();
    if (age < 24 * H) buckets[23 - Math.floor(Math.max(age, 0) / H)]++;
  });
  const max = Math.max(1, ...buckets);
  $("#ymax").textContent = max;
  $("#bars").innerHTML = buckets.map((n, i) => {
    const h = 23 - i, when = h === 0 ? "in the last hour" : `${h}h ago`;
    return `<div class="bar${n ? "" : " zero"}" title="${n} alert(s) ${when}" style="height:${n ? Math.max(8, n / max * 100) : 2}%"></div>`;
  }).join("");
}
function renderLogs(lines) {
  const box = $("#logs");
  const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 30;
  box.innerHTML = lines.slice(-40).map(l =>
    `<div class="log lvl-${esc(l.level)}">[${esc(l.time)}] <b>${esc(l.level)}</b> ${esc(l.message)}</div>`).join("");
  if (atBottom) box.scrollTop = box.scrollHeight;
}

/* ---------- table ---------- */
function visible() {
  const sev = $("#sev").value, vd = $("#vd").value, q = $("#q").value.toLowerCase();
  const rows = alerts.filter(a =>
    (!sev || a.severity === sev) && (!statusChip || a.status === statusChip) &&
    (!vd || (vd === "none" ? !a.verdict : a.verdict === vd)) &&
    (!q || JSON.stringify(a).toLowerCase().includes(q)));
  const k = sort.key, d = sort.dir;
  rows.sort((a, b) => {
    let x = a[k], y = b[k];
    if (k === "severity") { x = RANK[x]; y = RANK[y]; }
    if (typeof x === "number" && typeof y === "number") return (x - y) * d || a.id - b.id;
    return String(x || "").localeCompare(String(y || "")) * d || a.id - b.id;
  });
  return rows;
}
function renderTable() {
  const rows = visible();
  document.querySelectorAll("th[data-k]").forEach(th => {
    th.className = th.dataset.k === sort.key ? "sorted" + (sort.dir < 0 ? " desc" : "") : "";
  });
  $("#rows").innerHTML = rows.length ? rows.map(a => {
    const changed = prev[a.id] && prev[a.id] !== a.status + "|" + a.verdict;
    return `<tr class="row r-${esc(a.severity)}${a.id === openId ? " sel" : ""}${changed ? " flash" : ""}" data-id="${a.id}" tabindex="0">
      <td class="id">#${a.id}</td>
      <td class="when" title="${esc(a.timestamp)}">${esc(ago(a.timestamp))}</td>
      <td><div class="name">${esc(a.alert_name)}</div><div class="cat">${esc(a.category)}</div></td>
      <td>${sevBadge(a.severity)}</td>
      <td class="ip">${esc(a.source_ip)}</td>
      <td class="dest">${esc(a.destination)}</td>
      <td>${stBadge(a.status)}</td>
      <td>${vdBadge(a.verdict)}</td>
      <td>${esc(a.analyst) || '<span class="none">&mdash;</span>'}</td>
    </tr>`;
  }).join("") : '<tr><td class="empty" colspan="9">No alerts match your filters.</td></tr>';
  prev = {}; alerts.forEach(a => prev[a.id] = a.status + "|" + a.verdict);
}
function renderAll() { renderKPIs(); renderChips(); renderTable(); renderDonut(); renderTimeline(); }

/* ---------- drawer ---------- */
const row = (k, v, cp, full) => `<div class="${full ? "full" : ""}"><div class="k">${k}</div><div class="v"><span>${esc(v) || "&mdash;"}</span>${cp && v ? `<button type="button" class="cp" data-copy="${esc(v)}">copy</button>` : ""}</div></div>`;
function renderDrawer(d) {
  $("#dHead").innerHTML = `<div class="t"><span class="id">ALERT #${d.id} · ${esc(d.rule)}</span><h3>${esc(d.alert_name)}</h3>
      <div class="badges">${sevBadge(d.severity)}${stBadge(d.status)}${vdBadge(d.verdict)}</div></div>
      <button type="button" id="dClose" aria-label="Close details" title="Close (Esc)">&#10005;</button>`;
  const stBtn = (v, l) => `<button type="button" class="act${d.status === v ? " cur" : ""}" data-act="status" data-v="${v}">${l}</button>`;
  const vdBtn = (v) => `<button type="button" class="act${d.verdict === v ? " cur" : ""}" data-act="verdict" data-v="${v}">${v}</button>`;
  $("#dBody").innerHTML = `
    <div class="sec"><h4>Actions</h4><div class="actions">
      <div class="grp"><span class="lab">Status</span>${stBtn("OPEN", "Open")}${stBtn("IN_PROGRESS", "In progress")}${stBtn("CLOSED", "Close alert")}</div>
      <div class="grp"><span class="lab">Verdict</span>${vdBtn("True Positive")}${vdBtn("False Positive")}</div>
    </div></div>
    <div class="sec"><h4>Summary</h4><div class="desc">${esc(d.description) || "No description."}</div></div>
    <div class="sec"><h4>Details</h4><div class="grid">
      ${row("Source IP", d.source_ip, true)}${row("Host", d.host, true)}
      ${row("User", d.user)}${row("Category", d.category)}
      ${row("Time", d.timestamp)}${row("Analyst", d.analyst)}
      ${row("MITRE ATT&amp;CK", d.mitre, false, true)}
      ${row("Destination / indicator (shown as text, never a link)", d.destination, true, true)}
    </div></div>
    <div class="sec"><h4>Evidence timeline</h4>${d.events.length ? `<ul class="tl">${d.events.map(e =>
      `<li><div class="tm">${esc(e.time)}</div>${esc(e.text)}</li>`).join("")}</ul>` : '<div class="none">No events recorded.</div>'}</div>
    <div class="sec"><h4>Analyst notes (${d.notes.length})</h4>${d.notes.length ? d.notes.map(n =>
      `<div class="note"><div class="m">${esc(n.analyst)} · ${esc(n.time)}</div>${esc(n.text)}</div>`).join("") : '<div class="none">No notes yet.</div>'}</div>
    <div class="sec"><h4>Audit trail</h4><div class="hist">${d.history.slice().reverse().map(h =>
      `<div><span class="tm">${esc(h.time.slice(11))}</span><span><b>${esc(h.analyst)}</b> ${esc(h.action)}: ${esc(h.value)}</span></div>`).join("")}</div></div>`;
}
async function loadDetail(force) {
  if (openId == null) return;
  try {
    const d = await api("/alerts/" + openId);
    const sig = JSON.stringify(d);
    if (force || sig !== lastDetail) {
      const top = $("#dBody").scrollTop;
      lastDetail = sig; renderDrawer(d); $("#dBody").scrollTop = top;
    }
  } catch (e) { toast(e.message, true); }
}
function openDrawer(id) {
  openId = id; lastDetail = "";
  $("#drawer").classList.add("on"); $("#scrim").classList.add("on");
  $("#drawer").setAttribute("aria-hidden", "false");
  $("#dBody").innerHTML = ""; $("#dBody").scrollTop = 0;
  loadDetail(true); renderTable();
}
function closeDrawer() {
  openId = null;
  $("#drawer").classList.remove("on"); $("#scrim").classList.remove("on");
  $("#drawer").setAttribute("aria-hidden", "true");
  renderTable();
}
async function act(action, value) {
  try {
    await api("/alerts/" + openId, {action, value, analyst: ANALYST});
    toast(action === "note" ? "Note added" : `${action} set to ${value.replace("_", " ")}`);
    await refresh(); await loadDetail(true);
  } catch (e) { toast(e.message, true); }
}

/* ---------- events ---------- */
$("#rows").addEventListener("click", e => { const tr = e.target.closest("tr[data-id]"); if (tr) openDrawer(+tr.dataset.id); });
$("#rows").addEventListener("keydown", e => { if (e.key === "Enter") { const tr = e.target.closest("tr[data-id]"); if (tr) openDrawer(+tr.dataset.id); } });
document.querySelector("thead").addEventListener("click", e => {
  const th = e.target.closest("th[data-k]"); if (!th) return;
  sort = {key: th.dataset.k, dir: sort.key === th.dataset.k ? -sort.dir : (th.dataset.k === "severity" ? -1 : 1)};
  renderTable();
});
$("#chips").addEventListener("click", e => { const b = e.target.closest("[data-v]"); if (b) { statusChip = b.dataset.v; renderChips(); renderTable(); } });
$("#dBody").addEventListener("click", async e => {
  const cp = e.target.closest("[data-copy]");
  if (cp) { try { await navigator.clipboard.writeText(cp.dataset.copy); toast("Copied"); } catch (_) { toast("Copy not available", true); } return; }
  const b = e.target.closest("[data-act]"); if (b) act(b.dataset.act, b.dataset.v);
});
$("#dHead").addEventListener("click", e => { if (e.target.closest("#dClose")) closeDrawer(); });
$("#scrim").addEventListener("click", closeDrawer);
$("#noteForm").addEventListener("submit", async e => {
  e.preventDefault();
  const t = $("#noteText").value.trim(); if (!t) return;
  await act("note", t); $("#noteText").value = "";
});
$("#noteText").addEventListener("keydown", e => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); $("#noteForm").requestSubmit(); } });
document.addEventListener("keydown", e => {
  const typing = /INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName);
  if (e.key === "Escape" && openId != null) closeDrawer();
  else if (e.key === "/" && !typing) { e.preventDefault(); $("#q").focus(); }
});
["sev", "vd"].forEach(id => $("#" + id).addEventListener("change", renderTable));
$("#q").addEventListener("input", renderTable);
$("#refresh").addEventListener("click", () => refresh().then(() => toast("Refreshed")));
$("#reset").addEventListener("click", async () => {
  if (!confirm("Reset all alerts back to their starting state (all OPEN)?")) return;
  try { await api("/reset", {}); closeDrawer(); await refresh(); toast("Alerts reset"); } catch (e) { toast(e.message, true); }
});
$("#csv").addEventListener("click", () => {
  const cols = ["id", "timestamp", "alert_name", "severity", "category", "source_ip", "destination", "status", "verdict", "analyst"];
  const q = v => '"' + String(v == null ? "" : v).replace(/"/g, '""') + '"';
  const csv = [cols.join(",")].concat(visible().map(a => cols.map(c => q(a[c])).join(","))).join("\n");
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([csv], {type: "text/csv"}));
  a.download = "alerts.csv"; a.click(); URL.revokeObjectURL(a.href);
});
const SIM = [
  {alert_name: "Suspicious Login from New Country", severity: "MEDIUM", destination: "vpn.corp.internal", category: "Identity", description: "Successful sign-in from a country never seen for this user."},
  {alert_name: "Possible Ransomware File Activity", severity: "CRITICAL", destination: "\\\\fileserver01\\finance", category: "Malware", description: "Rapid renaming of files with an unknown extension."},
  {alert_name: "Unusual Outbound Traffic Volume", severity: "LOW", destination: "cdn.media-host.example", category: "Network", description: "Traffic volume 3x above the host baseline."},
  {alert_name: "Disabled Security Tool", severity: "HIGH", destination: "EDR agent service", category: "Defense Evasion", description: "The endpoint security agent stopped unexpectedly."},
];
$("#sim").addEventListener("click", async () => {
  const t = SIM[Math.floor(Math.random() * SIM.length)];
  const ip = "10.0." + (1 + Math.floor(Math.random() * 40)) + "." + (2 + Math.floor(Math.random() * 250));
  try { const a = await api("/alerts", {...t, source_ip: ip, host: "WS-" + Math.floor(100 + Math.random() * 900)}); await refresh(); toast("New alert #" + a.id + " raised"); }
  catch (e) { toast(e.message, true); }
});

async function refresh() {
  try {
    const [a, l] = await Promise.all([api("/alerts"), api("/logs")]);
    alerts = a; renderAll(); renderLogs(l);
    $("#sysdot").className = "pulse"; $("#systext").textContent = "System Online";
    if (openId != null) loadDetail(false);
  } catch (e) {
    $("#sysdot").className = "pulse off"; $("#systext").textContent = "System Offline";
  }
}
setInterval(() => { $("#clock").textContent = new Date().toLocaleTimeString([], {hour12: false}); }, 1000);
refresh();
setInterval(refresh, 3000);
</script>
</body>
</html>
"""


# ---------------------------------------------------------------- main
def main():
    seed()
    for _ in range(15):
        add_log()
    threading.Thread(target=log_worker, daemon=True).start()
    try:
        server = ThreadingHTTPServer((HOST, PORT), Handler)
    except OSError as e:
        print("Could not start on port %d: %s" % (PORT, e))
        print("Something else may already be using that port.")
        return
    print("SOC SIEM running on http://localhost:%d  (press Ctrl+C to stop)" % PORT)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
