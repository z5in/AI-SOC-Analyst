# AI SOC Analyst

An AI agent built in [n8n](https://n8n.io) that works through a queue of SIEM alerts like a junior SOC analyst. It reads the open alerts, checks links with VirusTotal and URLScan, decides **True Positive** or **False Positive**, closes the alert, and emails an HTML incident report.

The SIEM is a small simulated one written in Python (standard library only), with a dashboard and a mix of real threats and benign false positives to test the agent against.

> Based on the n8n AI SOC Analyst walkthrough in [this YouTube video](https://www.youtube.com/watch?v=xWPsmQq3Le8). I followed the video's architecture and extended the SIEM with a redesigned dashboard, alert detail views and a larger set of true and false positive test alerts.

![SIEM dashboard](docs/dashboard.png)

## How it works

```
 Chat message ──► AI SOC Analyst agent (n8n, Google Gemini)
                      │
                      ├─ MCP Client ──► siem_mcp_server.py ──► siem_server.py (SIEM + dashboard)
                      │                   get_alerts · manage_alert
                      ├─ Call Analysis Workflow ──► sub-workflow: VirusTotal + URLScan
                      └─ Gmail ──► HTML incident report per closed alert
```

![n8n workflow](docs/n8n-workflow.png)

For each OPEN alert the agent is instructed to:

1. Fetch the alerts from the SIEM (`get_alerts`).
2. Check any link with VirusTotal and URLScan, without opening it.
3. Decide a verdict from the evidence, set it and close the alert (`manage_alert`). If the evidence is not enough it leaves the alert IN_PROGRESS instead of guessing.
4. Write an incident report (header, summary, verdict, analysis results, phishing page preview, defanged IOCs, report links, recommended actions) and email it with Gmail.

![URL analysis sub-workflow](docs/url-analysis-subworkflow.png)

After a run, the dashboard shows the verdict, status and "AI SOC Analyst" as the analyst:

![Dashboard after an agent run](docs/dashboard-after-run.png)

## The simulated SIEM

13 alerts ship with it: 7 real threats (phishing, malware, encoded PowerShell, DNS tunneling, brute force, mining pool, phishing URL click) and 6 false positives (weekly vulnerability scan, approved nightly backup, a traveller with MFA, an approved admin change, a signed updater, an expired service-account password). Verdicts are not stored anywhere. Each alert carries its own evidence timeline, which you can open from the dashboard by clicking an alert.

Dashboard features: sortable and filterable alert queue, KPI cards, click-through alert details (evidence, notes, audit trail), manual status and verdict buttons, **Simulate alert**, **Export CSV** and **Reset alerts**.

![Alert details](docs/alert-details.png)

## Setup

Requirements: Python 3.10+, n8n (Docker or local), a Google Gemini API key, a Gmail account connected to n8n, and free VirusTotal and URLScan API keys.

1. **Start the SIEM** (dashboard at http://localhost:5555):
   ```bash
   python siem_server.py
   ```
2. **Start the MCP server** in a second terminal:
   ```bash
   pip install -r requirements.txt
   python siem_mcp_server.py
   ```
3. **Import both workflows** into n8n (Workflows, Import from file): `workflows/URL_Analysis_Sub-workflow.json` and `workflows/AI_SOC_Analyst.json`.
4. **Reconnect credentials** (they are not included): VirusTotal and urlscan.io in the sub-workflow; Gemini and Gmail in the agent workflow (also set the recipient address in the Gmail tool).
5. **Publish the sub-workflow**, otherwise the agent gets "Workflow is not active". Then open the *Call Analysis Workflow* node in the agent workflow and select it.
6. Set the *MCP Client* endpoint to `http://host.docker.internal:8000/mcp` (n8n in Docker) or `http://localhost:8000/mcp` (n8n installed directly).
7. Open the chat and send a message such as: *"Check the SIEM for open alerts and investigate each one."*

Use **Reset alerts** on the dashboard (or `POST /reset`) to restore all alerts between runs.

## SIEM API

| Method | Path | Purpose |
|---|---|---|
| GET | `/alerts` | Alert list (summary fields) |
| GET | `/alerts/<id>` | Full details: evidence timeline, notes, audit trail |
| POST | `/alerts` | Create a test alert |
| POST | `/alerts/<id>` | `{"action": "status" \| "verdict" \| "note", "value": "..."}` |
| POST | `/reset` | Restore the seed alerts |
| GET | `/logs` | Recent simulated log lines |

The MCP server exposes `get_alerts` and `manage_alert` (status and verdict). Data is kept in memory, so restarting the SIEM also resets it.

## Limitations

- The URL-analysis sub-workflow currently scans a fixed demo URL (Google's Safe Browsing test page), set in its *Set Phishing Link* node, so VirusTotal and URLScan results do not yet come from each alert's own URL. To scan the alert's URL, change that node's value to the URL the agent passes in.
- The SIEM and its alerts are simulated. The domains use `.example`, which cannot be scanned.
- LLM output varies between runs. On long runs a model can stop early or skip an email; raising *Max Iterations* and using a stronger model helps.
- `siem_mcp_server.py` listens on all interfaces by default and can close alerts. Use a trusted network, or set `MCP_HOST=127.0.0.1` (Docker then cannot reach it).

## Files

| File | What it is |
|---|---|
| `siem_server.py` | Simulated SIEM: JSON API and dashboard |
| `siem_mcp_server.py` | MCP server exposing the SIEM to the agent |
| `workflows/AI_SOC_Analyst.json` | n8n agent workflow (credentials removed) |
| `workflows/URL_Analysis_Sub-workflow.json` | n8n sub-workflow: VirusTotal + URLScan (credentials removed) |
| `docs/` | Screenshots |
