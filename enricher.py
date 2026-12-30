import ipaddress
import json
import os
import re
import threading
import time
import requests
from dotenv import load_dotenv

# Load .env from script directory or current working directory
_BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(_BASE_DIR, ".env"))
load_dotenv()

# Configuration
INPUT_LOG = os.getenv("LOG_FILE", "events.jsonl").strip()
ENRICHED_LOG = os.getenv("ENRICHED_LOG", "enriched_events.jsonl").strip()
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "").strip()
DISCORD_WEBHOOK_URL = os.getenv("DISCORD_WEBHOOK_URL", "").strip()
ALERT_COOLDOWN_SECONDS = int(os.getenv("ALERT_COOLDOWN_SECONDS", "60").strip())

# Only process meaningful attacker actions, not raw TCP open/close events
TARGET_EVENTS = {"login_attempt", "command", "exec_command"}

# Thread-safe in-memory caches
_ip_cache_lock = threading.Lock()
ip_cache: dict[str, dict] = {}

_cooldown_lock = threading.Lock()
_last_alert_time: dict[tuple[str, str], float] = {}

# Detection patterns
_STAGE2_RE = re.compile(
    r"\b(?:wget|curl|chmod|tftp|scp|base64|python|python3|perl)\b", re.IGNORECASE
)
_PERSISTENCE_RE = re.compile(
    r"\b(?:crontab|useradd|adduser)\b|\.ssh/authorized_keys", re.IGNORECASE
)
_EVASION_RE = re.compile(
    r"\$\(\(|\$\$|\bset\s+--|\(\s*\)\s*\{|\b(?:ba)?sh\s+-c\b", re.IGNORECASE
)
_CHECK_PROBE_RE = re.compile(r"\bcheck_[a-z0-9_]+", re.IGNORECASE)

# Baseline known recon / benign shell commands (used to spot unrecognized non-probe commands)
_KNOWN_RECON_COMMANDS = {
    "whoami", "id", "groups", "hostname", "pwd", "w", "who", "last", "env",
    "printenv", "uname", "arch", "uptime", "date", "nproc", "lscpu", "free",
    "df", "ifconfig", "ip", "route", "netstat", "ss", "ps", "ls", "ll", "cat",
    "history", "which", "clear", "help", "cd", "echo", "printf", "exit",
    "logout", "quit", "true", ":",
}


def is_public_ip(ip_str: str) -> bool:
    try:
        return ipaddress.ip_address(ip_str).is_global
    except ValueError:
        return False


def check_abuseipdb(ip: str) -> dict:
    with _ip_cache_lock:
        if ip in ip_cache:
            return ip_cache[ip]

    if not is_public_ip(ip):
        return {
            "score": 0,
            "country": "LOCAL",
            "isp": "Private or Local",
            "total_reports": 0,
        }

    if not ABUSEIPDB_API_KEY:
        return {
            "score": "N/A",
            "country": "N/A",
            "isp": "No API Key",
            "total_reports": 0,
        }

    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {
        "Accept": "application/json",
        "Key": ABUSEIPDB_API_KEY,
    }
    params = {
        "ipAddress": ip,
        "maxAgeInDays": "90",
    }

    try:
        resp = requests.get(url, headers=headers, params=params, timeout=5)

        if resp.status_code == 429:
            print("[!] AbuseIPDB daily rate limit reached")
            return {
                "score": "RATE_LIMITED",
                "country": "N/A",
                "isp": "N/A",
                "total_reports": 0,
            }

        resp.raise_for_status()
        data = resp.json().get("data", {})

        intel = {
            "score": data.get("abuseConfidenceScore", 0),
            "country": data.get("countryCode") or "Unknown",
            "isp": data.get("isp") or "Unknown",
            "total_reports": data.get("totalReports", 0),
        }

        with _ip_cache_lock:
            ip_cache[ip] = intel
        return intel

    except requests.RequestException as e:
        print(f"[!] AbuseIPDB lookup failed for {ip}: {e}")
        return {"score": "ERR", "country": "ERR", "isp": "ERR", "total_reports": 0}


def map_mitre_attack(event: dict) -> list[str]:
    """Maps honeypot events to MITRE ATT&CK technique IDs."""
    event_type = event.get("event_type")
    techniques: list[str] = []

    if event_type == "login_attempt":
        techniques.append("T1110 (Brute Force)")

    elif event_type in ("command", "exec_command"):
        raw_cmd = event.get("command", "")
        cmd = raw_cmd.lower()
        techniques.append("T1059.004 (Unix Shell)")

        if _EVASION_RE.search(raw_cmd):
            techniques.append("T1497 (Virtualization/Sandbox Evasion)")
        if re.search(r"\b(?:wget|curl|tftp|scp)\b", cmd):
            techniques.append("T1105 (Ingress Tool Transfer)")
        if re.search(r"\bbase64\b", cmd):
            techniques.append("T1027 (Obfuscated Files or Information)")
        if re.search(r"\b(?:python|python3)\b", cmd):
            techniques.append("T1059.006 (Python)")
        if re.search(r"\b(?:uname|lscpu|nproc|uptime|hostname|arch|free|df|env|printenv)\b", cmd) or any(
            p in cmd for p in ("/proc/", "/etc/os-release")
        ):
            techniques.append("T1082 (System Information Discovery)")
        if re.search(r"\b(?:whoami|id|groups|who|w|last)\b", cmd) or any(
            p in cmd for p in ("/etc/passwd", "/etc/group")
        ):
            techniques.append("T1087 (Account Discovery)")
        if "/etc/shadow" in cmd:
            techniques.append("T1003.008 (OS Credential Dumping: /etc/shadow)")
        if re.search(r"\bhistory\b", cmd) or ".bash_history" in cmd:
            techniques.append("T1552.003 (Credentials in Bash History)")
        if re.search(r"\b(?:ifconfig|ip\s+(?:a|addr|route)|route)\b", cmd) or any(
            p in cmd for p in ("/etc/hosts", "/etc/resolv.conf")
        ):
            techniques.append("T1016 (System Network Configuration Discovery)")
        if re.search(r"\b(?:netstat|ss)\b", cmd):
            techniques.append("T1049 (System Network Connections Discovery)")
        if re.search(r"\bps\b", cmd):
            techniques.append("T1057 (Process Discovery)")
        if re.search(r"\b(?:ls|ll|pwd|find)\b", cmd):
            techniques.append("T1083 (File and Directory Discovery)")
        if re.search(r"\b(?:chmod|chown)\b", cmd):
            techniques.append("T1222.002 (Linux File Permissions Modification)")
        if _PERSISTENCE_RE.search(cmd):
            techniques.append("T1098/T1053 (Persistence Attempt)")

    return techniques


def _is_unrecognized_command(cmd: str) -> bool:
    """Returns True if a command contains a non-standard base executable."""
    stripped = cmd.strip()
    if not stripped:
        return False
    # Check each semicolon/&& segment's first token
    for segment in re.split(r"[;&\n]+", stripped):
        tokens = segment.strip().split()
        if not tokens:
            continue
        base = tokens[0].lstrip("./")
        if base == "sudo" and len(tokens) > 1:
            base = tokens[1].lstrip("./")
        if "=" in base and not base.startswith("="):
            continue
        if base.lower() not in _KNOWN_RECON_COMMANDS:
            return True
    return False


def classify_discord_alert(record: dict) -> tuple[bool, str, str]:
    """
    Decides whether a record should trigger a Discord alert.

    Returns (should_send, priority_label, cooldown_bucket):
    - Suppresses failed logins and repetitive check_... / anti-honeypot probes.
    - Prioritizes successful logins, Stage 2 payloads, persistence, and unrecognized commands.
    """
    event_type = record.get("event_type", "")

    if event_type == "login_attempt":
        if not record.get("accepted", False):
            return False, "SUPPRESSED (failed login)", ""
        return True, "HIGH - Successful Login", "login_attempt"

    if event_type in ("command", "exec_command"):
        cmd = record.get("command", "").strip()
        if not cmd:
            return False, "SUPPRESSED (empty command)", ""

        # Always alert immediately on Stage 2 download/execution or persistence
        if _STAGE2_RE.search(cmd):
            return True, "CRITICAL - Stage 2 Payload / Execution", f"{event_type}:critical"
        if _PERSISTENCE_RE.search(cmd):
            return True, "CRITICAL - Persistence Attempt", f"{event_type}:critical"

        # Suppress repetitive anti-honeypot / check_... probes
        if _CHECK_PROBE_RE.search(cmd) or _EVASION_RE.search(cmd):
            return False, "SUPPRESSED (anti-honeypot probe)", ""

        # High-priority alert for any unrecognized non-probe command
        if _is_unrecognized_command(cmd):
            return True, "HIGH - Unrecognized Command", f"{event_type}:unrecognized"

        # Routine recon command (subject to standard per-IP cooldown)
        return True, "INFO - Recon Command", event_type

    return False, "SUPPRESSED (non-target event)", ""


def _check_and_update_cooldown(ip: str, bucket: str, now: float | None = None) -> bool:
    """Returns True if an alert is allowed (not in cooldown), and records the send time."""
    current_time = time.monotonic() if now is None else now
    key = (ip, bucket)
    with _cooldown_lock:
        last_sent = _last_alert_time.get(key)
        if last_sent is not None and (current_time - last_sent) < ALERT_COOLDOWN_SECONDS:
            return False
        _last_alert_time[key] = current_time
        return True


def save_enriched_event(enriched_record: dict):
    """Appends the enriched JSON record to enriched_events.jsonl for SIEM/analytics."""
    with open(ENRICHED_LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(enriched_record) + "\n")


def send_discord_alert(record: dict) -> bool:
    """Applies alert filtering + per-IP cooldown and pushes qualifying alerts to Discord."""
    if not DISCORD_WEBHOOK_URL:
        return False

    should_send, priority_label, cooldown_bucket = classify_discord_alert(record)
    ip = record["src_ip"]

    if not should_send:
        print(f"[~] Discord {priority_label} for {ip}")
        return False

    if not _check_and_update_cooldown(ip, cooldown_bucket):
        print(f"[~] Discord cooldown ({ALERT_COOLDOWN_SECONDS}s) active for {ip} [{cooldown_bucket}]")
        return False

    event_type = record["event_type"]
    intel = record["threat_intel"]
    mitre = ", ".join(record["mitre_attack"]) or "None"

    if event_type == "login_attempt":
        detail = f"**Credentials:** `{record.get('username')}:{record.get('password')}` (accepted)"
    else:
        detail = f"**Command:** `{record.get('command')}`"

    icon = "🚨" if priority_label.startswith(("CRITICAL", "HIGH")) else "🍯"

    payload = {
        "content": (
            f"{icon} **{priority_label}** (`{event_type}`)\n"
            f"**Source IP:** `{ip}` ({intel['country']} | {intel['isp']})\n"
            f"**AbuseIPDB Score:** `{intel['score']}/100` ({intel['total_reports']} reports)\n"
            f"**MITRE ATT&CK:** `{mitre}`\n"
            f"{detail}\n"
            f"**UTC Time:** `{record['timestamp']}`"
        )
    }

    try:
        resp = requests.post(DISCORD_WEBHOOK_URL, json=payload, timeout=5)
        resp.raise_for_status()
        return True
    except requests.RequestException as e:
        err_body = ""
        if getattr(e, "response", None) is not None:
            err_body = f" | HTTP {e.response.status_code}: {e.response.text}"
        print(f"[!] Discord alert failed: {e}{err_body}")
        return False


def tail_and_enrich():
    """Continuously watches events.jsonl for new lines."""
    while not os.path.exists(INPUT_LOG):
        print(f"[*] Waiting for {INPUT_LOG} to be created...")
        time.sleep(2)

    with open(INPUT_LOG, "r", encoding="utf-8") as f:
        # Jump to the end of the file so restarting doesn't re-alert old events
        f.seek(0, os.SEEK_END)
        print(f"[*] Watching {INPUT_LOG} for attacker activity...")

        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue

            # Skip partially written lines
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            if event.get("event_type") not in TARGET_EVENTS:
                continue

            intel = check_abuseipdb(event["src_ip"])
            mitre = map_mitre_attack(event)

            enriched_record = {
                **event,
                "threat_intel": intel,
                "mitre_attack": mitre,
            }

            # Always persist every target event to enriched_events.jsonl
            save_enriched_event(enriched_record)
            send_discord_alert(enriched_record)
            print(f"[+] Enriched {event['event_type']} from {event['src_ip']} -> {mitre}")


if __name__ == "__main__":
    tail_and_enrich()
