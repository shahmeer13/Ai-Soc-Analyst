# triage.py - AI SOC Analyst v0.1
# Reads alerts, decides the facts with rules (code), then asks the local AI to explain.

import base64
import getpass
import json
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

# --- Splunk connection (your homelab VM) ---
SPLUNK_URL = "https://192.168.68.113:8089/services/search/jobs/export"
SPLUNK_SEARCH = """search index=* EventCode=4625
| eval target_user=coalesce(mvindex(Account_Name,1), Account_Name)
| stats count min(_time) as first max(_time) as last by host, target_user, Source_Network_Address, Logon_Type, Failure_Reason
| eval first_seen=strftime(first,"%m/%d/%Y %H:%M"), last_seen=strftime(last,"%m/%d/%Y %H:%M")
| table host target_user Source_Network_Address Logon_Type Failure_Reason count first_seen last_seen"""

OLLAMA_URL = "http://localhost:11434/api/generate"   # Ollama's local web service
MODEL = "soc-analyst"                                 # your custom model

# The AI's instructions live here now (this overrides the Modelfile, so no rebuild needed).
SYSTEM_PROMPT = """You are a Tier 1 SOC analyst. Severity, MITRE and action guidance are decided by code. Never change them and never output severity or MITRE.
Facts: 4624 = successful logon, 4625 = failed logon, 4672 = admin privileges assigned. The account in a 4625 is the TARGET.
Answer with exactly these 2 sections and nothing else:
WHAT HAPPENED: 1-2 plain English sentences. Someone tried to log in AS the target account; do not say the target did it.
RECOMMENDED ACTIONS: 2-3 short steps that follow the ACTION GUIDANCE exactly. Do not add actions that the guidance forbids."""

LOCAL_ADDRESSES = ["::1", "127.0.0.1", "-", ""]
ADMIN_ACCOUNTS = ["administrator", "admin"]
LOGON_TYPES = {2: "at the keyboard", 3: "network", 7: "screen unlock", 10: "remote desktop (RDP)"}


def decide_facts(alert):
    """Rules decide severity and MITRE, so the AI can't get them wrong."""
    is_local = alert["source_ip"] in LOCAL_ADDRESSES
    is_admin = alert["target_user"].lower() in ADMIN_ACCOUNTS

    # How long did the failures take, in minutes?
    fmt = "%m/%d/%Y %H:%M"
    start = datetime.strptime(alert["first_seen"], fmt)
    end = datetime.strptime(alert["last_seen"], fmt)
    minutes = max((end - start).total_seconds() / 60, 1)

    # MITRE: lots of failed logons = Brute Force
    if alert["logon_type"] == 7:
        mitre = "None (looks like user error)"
    elif alert["count"] >= 10:
        mitre = "T1110 Brute Force"
    else:
        mitre = "None (too few failures)"

    # Severity rules
    if alert["logon_type"] == 7:
        severity, reason = "Low", "screen unlock failures, most likely the user mistyping"
    elif is_local and is_admin:
        severity, reason = "Medium", "repeated local failures on an admin account"
    elif is_local:
        severity, reason = "Low", "local failures on a normal account"
    elif alert["count"] >= 20 and minutes <= 10:
        severity, reason = "High", f"{alert['count']} network failures in {minutes:.0f} minutes"
    else:
        severity, reason = "Medium", "network failures spread over time"

    # Code picks the action rule, so the AI can't mix up local and remote advice
    if is_local:
        guidance = ("Source is LOCAL (the machine itself). Do NOT suggest blocking any IP or firewall changes. "
                    "Suggest finding out who was at the machine and whether it was authorized.")
    else:
        guidance = (f"Source is a REMOTE IP ({alert['source_ip']}). Suggest blocking {alert['source_ip']} at the firewall "
                    "and checking if login services (RDP, SMB) are exposed to the internet. "
                    "Do NOT suggest checking who was at the machine.")

    # The key check for failed logons is always the same: did they eventually get in?
    if alert["logon_type"] == 7:
        key_check = (f"Confirm with '{alert['target_user']}' that they were the one unlocking the screen. "
                     "A later successful logon is expected here and is not a compromise on its own.")
    else:
        key_check = (f"Search for Event 4624 (successful logon) for '{alert['target_user']}' after {alert['last_seen']}. "
                     "If one exists, treat it as a possible compromise and escalate.")

    return {
        "key_check": key_check,
        "action_guidance": guidance,
        "location": "local (the machine itself)" if is_local else "network",
        "logon_type": LOGON_TYPES.get(alert["logon_type"], "unknown"),
        "duration_minutes": round(minutes),
        "mitre": mitre,
        "severity": severity,
        "severity_reason": reason,
    }


def ask_ai(alert, facts):
    """Send the alert + decided facts to the local AI and return its explanation."""
    prompt = (
        f"Alert: {json.dumps(alert)}\n"
        f"Facts decided by rules (these are correct, do not change them): {json.dumps(facts)}\n"
        "Answer with only: WHAT HAPPENED, RECOMMENDED ACTIONS. "
        "Do not output severity or MITRE."
    )
    body = json.dumps({
        "model": MODEL,
        "system": SYSTEM_PROMPT,
        "prompt": prompt,
        "stream": False,
        "options": {"temperature": 0.2},
    }).encode()
    request = urllib.request.Request(OLLAMA_URL, data=body, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=300) as response:
            return json.loads(response.read())["response"]
    except Exception as error:
        return f"[AI unavailable: {error}. Is Ollama running?]"


SEVERITY_COLORS = {"High": 0xE74C3C, "Medium": 0xF39C12, "Low": 0x2ECC71}   # red, orange, green
SEVERITY_ICONS = {"High": "🔴", "Medium": "🟠", "Low": "🟢"}


def load_webhook():
    """Read the Discord webhook URL from webhook.txt (keep this file private, never upload it)."""
    try:
        with open("webhook.txt") as f:
            return f.read().strip()
    except FileNotFoundError:
        return None


def build_discord_message(alert, facts, analysis):
    """Build a color-coded Discord message for one alert."""
    icon = SEVERITY_ICONS.get(facts["severity"], "⚪")
    return {
        "username": "AI SOC Analyst",
        "embeds": [{
            "title": f"{icon} {facts['severity'].upper()} | Event {alert['event_id']} on {alert['host']}",
            "color": SEVERITY_COLORS.get(facts["severity"], 0x95A5A6),
            "fields": [
                {"name": "Target", "value": alert["target_user"], "inline": True},
                {"name": "Source", "value": f"{alert['source_ip']} ({facts['location']})", "inline": True},
                {"name": "Count", "value": f"{alert['count']} failures over {facts['duration_minutes']} min", "inline": True},
                {"name": "MITRE", "value": facts["mitre"], "inline": True},
                {"name": "Why this severity", "value": facts["severity_reason"], "inline": True},
                {"name": "Key check", "value": facts["key_check"][:1000]},
                {"name": "AI analysis", "value": analysis[:1000]},
            ],
        }],
    }


def send_to_discord(webhook, message):
    """Post the message to your Discord channel."""
    request = urllib.request.Request(
        webhook,
        data=json.dumps(message).encode(),
        headers={"Content-Type": "application/json", "User-Agent": "ai-soc-analyst/0.1"},
    )
    try:
        urllib.request.urlopen(request, timeout=30)
        return "sent to Discord"
    except Exception as error:
        return f"Discord failed: {error}"


def parse_splunk_export(text):
    """Turn Splunk's export output (one JSON object per line) into our alert format."""
    alerts = []
    for line in text.splitlines():
        if not line.strip():
            continue
        row = json.loads(line).get("result")
        if not row:
            continue
        alerts.append({
            "host": row.get("host", "unknown"),
            "event_id": 4625,
            "target_user": row.get("target_user", "unknown"),
            "source_ip": row.get("Source_Network_Address", "-"),
            "logon_type": int(row.get("Logon_Type", 0)),
            "failure_reason": row.get("Failure_Reason", "unknown"),
            "count": int(row.get("count", 0)),
            "first_seen": row["first_seen"],
            "last_seen": row["last_seen"],
        })
    return alerts


def fetch_from_splunk():
    """Ask Splunk directly for failed-logon alerts, using its REST API (port 8089)."""
    user = input("Splunk username: ")
    password = getpass.getpass("Splunk password (hidden while typing): ")

    # Homelab Splunk uses a self-signed certificate, so skip certificate checks.
    # Fine for your own lab. Never do this against a real company's server.
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    data = urllib.parse.urlencode({
        "search": SPLUNK_SEARCH,
        "output_mode": "json",
        "earliest_time": "0",      # all time
        "latest_time": "now",
    }).encode()
    request = urllib.request.Request(SPLUNK_URL, data=data)
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    request.add_header("Authorization", f"Basic {token}")

    try:
        with urllib.request.urlopen(request, context=context, timeout=120) as response:
            return parse_splunk_export(response.read().decode())
    except urllib.error.HTTPError as error:
        if error.code == 401:
            sys.exit("Splunk said: wrong username or password.")
        sys.exit(f"Splunk returned an error: {error.code} {error.reason}")
    except urllib.error.URLError as error:
        sys.exit(f"Can't reach Splunk ({error.reason}). Is the VM on and is port 8089 reachable?")


def main():
    if "--splunk" in sys.argv:
        alerts = fetch_from_splunk()
        print(f"Pulled {len(alerts)} alert(s) from Splunk.")
    else:
        with open("alerts.json") as f:
            alerts = json.load(f)

    webhook = load_webhook()
    print("Discord alerts: ON" if webhook else "Discord alerts: OFF (no webhook.txt found)")

    for number, alert in enumerate(alerts, start=1):
        facts = decide_facts(alert)
        print("=" * 70)
        print(f"ALERT {number}: Event {alert['event_id']} on {alert['host']} | target: {alert['target_user']} | from: {alert['source_ip']}")
        print(f"SEVERITY: {facts['severity']} ({facts['severity_reason']})")
        print(f"MITRE:    {facts['mitre']}")
        print(f"WHERE:    {facts['location']}, logon type = {facts['logon_type']}")
        print(f"COUNT:    {alert['count']} failures over {facts['duration_minutes']} minutes")
        print(f"KEY CHECK: {facts['key_check']}")
        print("-" * 70)
        print("AI ANALYSIS:")
        analysis = ask_ai(alert, facts)
        print(analysis)
        if webhook:
            print(f"[{send_to_discord(webhook, build_discord_message(alert, facts, analysis))}]")
    print("=" * 70)


if __name__ == "__main__":
    main()
