# MCP Server for the custom SOC SIEM (for n8n running in Docker)
#
# Same structure as the video: fastmcp + requests, with two tools
# (get_alerts and manage_alert) that call the SIEM's own HTTP API.
#
# HOW TO USE
#   1. Start siem_server.py first (it listens on http://localhost:5555).
#   2. Run THIS file in its own terminal. It starts a web server on port 8000.
#   3. In n8n, set the MCP Client Tool endpoint to:
#        http://host.docker.internal:8000/mcp      (n8n in Docker)
#        http://localhost:8000/mcp                 (n8n installed directly on your PC)
#      with Server Transport = HTTP Streamable and Authentication = None.
#
# Run modes:
#   python siem_mcp_server.py          -> web server for n8n (the default)
#   python siem_mcp_server.py sse      -> older SSE transport, if an n8n node only has
#                                         an "SSE Endpoint" field
#   python siem_mcp_server.py stdio    -> for Claude Desktop / Claude Code, which start
#                                         this file themselves
#
# SECURITY: the default host 0.0.0.0 means every device on your network can reach
# this server, and manage_alert can close alerts. Use it on a trusted network.
# To restrict it to this PC only, set the environment variable MCP_HOST=127.0.0.1
# (note: Docker then cannot reach it).
#
# IMPORTANT: never print() to stdout in this file. In stdio mode, stdout carries
# the MCP protocol itself and a stray print breaks it. Use stderr instead.

import os
import sys

import requests
from fastmcp import FastMCP

SIEM_URL = "http://localhost:5555"  # the SIEM runs on this PC, next to this file

MCP_HOST = os.environ.get("MCP_HOST", "0.0.0.0")
MCP_PORT = int(os.environ.get("MCP_PORT", "8000"))

mcp = FastMCP("SIEM Server")


def _request(method: str, path: str, **kwargs):
    """Call the SIEM API. Errors are returned as data so the AI can read them."""
    try:
        response = requests.request(method, f"{SIEM_URL}{path}", timeout=15, **kwargs)
        response.raise_for_status()
        return response.json()
    except requests.HTTPError as e:
        return {
            "error": f"SIEM returned HTTP {e.response.status_code} for {method} {path}",
            "detail": e.response.text[:500],
        }
    except requests.RequestException as e:
        return {
            "error": f"Cannot reach the SIEM at {SIEM_URL}. Is siem_server.py running?",
            "detail": str(e),
        }
    except ValueError:
        return {"error": f"{method} {path} did not return valid JSON"}


# -- Tool 1: Get SIEM Alerts ---------------------------------------------
@mcp.tool()
def get_alerts():
    """
    Fetch and return all security alerts from the SOC SIEM dashboard.

    Returns:
        The alerts as JSON (id, timestamp, alert name, severity, source IP,
        destination, status, verdict, analyst).
    """
    # Call SIEM /alerts API endpoint
    return _request("GET", "/alerts")


# -- Tool 2: Manage a SIEM Alert -----------------------------------------
@mcp.tool()
def manage_alert(alert_id: int, action: str, value: str = ""):
    """
    Update one alert in the SOC SIEM.

    Args:
        alert_id: The ID of the alert, as shown in the dashboard.
        action: "status" (value OPEN, IN_PROGRESS or CLOSED) or
            "verdict" (value "True Positive" or "False Positive").
        value: The new value for that action.

    Returns:
        The updated alert, or an error message.
    """
    # Matches the route in siem_server.py. If you use a different SIEM backend,
    # change the path and body here to match its route.
    return _request("POST", f"/alerts/{alert_id}", json={"action": action, "value": value})


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "http"

    if mode == "stdio":
        mcp.run()
    elif mode in ("http", "sse"):
        path = "/mcp" if mode == "http" else "/sse"
        print(f"SIEM MCP server ({mode}) starting on {MCP_HOST}:{MCP_PORT}", file=sys.stderr)
        print(f"n8n endpoint: http://host.docker.internal:{MCP_PORT}{path}", file=sys.stderr)
        mcp.run(transport=mode, host=MCP_HOST, port=MCP_PORT)
    else:
        sys.exit("Usage: python siem_mcp_server.py [http|sse|stdio]")
