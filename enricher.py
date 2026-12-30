import ipaddress
import json
import os
import re
import time
import requests
from dotenv import load_dotenv

load_dotenv()

#configuration
INPUT_LOG = "events.jsonl"
ENRICHED_LOG = "enriched_events.jsonl"
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
DISCORD_WEBHOOK_URL = os.getenv("DISCORD_WEBHOOK_URL", "")

#only alerts for meaningful attacker actions not for raw TCP disconnects
TARGET_EVENTS = {"login_attempt", "command", "exec_command"}

#in-memo chache
ip_cache = {}

def is_public_ip(ip_str: str) -> bool:
    try:
        return ipaddress.ip_address(ip_str).is_global
    except ValueError:
        return False

def check_abuseipdb(ip: str) -> dict:
    if ip in ip_cache:
        return ip_cache[ip]
    
    if not is_public_ip(ip):
        return {"score":0, "country": "LOCAL", "isp": "Private or Local", "total_reports": 0}
    
    if not ABUSEIPDB_API_KEY:
        return {"score": "N/A", "country": "N/A", "isp": "No API Key", "total_reports": 0}
    
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {
        "Accept": "application/json",
        "Key": ABUSEIPDB_API_KEY   
    }
    params = {
        "ipAddress": ip,
        "maxAgeInDays": "90"    
    }
    
    try:
        resp = requests.get(url, headers=headers, params=params, timeout=5)
        
        if resp.status_code ==429:
            print("[!] AbuseIPDB daily rate limit reached")
            return {"score": "RATE_LIMITED", "country": "N/A", "isp": "N/A", "total_reports": 0}

        resp.raise_for_status()
        data = resp.json().get("data", {})
        
        intel = {
            "score": data.get("abuseConfidenceScore", 0),
            "country": data.get("countryCode") or "Unknown",
            "isp": data.get("isp") or "Unknown",
            "total_reports": data.get("totalReports", 0),
        }   
        
        ip_cache[ip] = intel
        return intel
    
    except requests.RequestException as e:
        print(f"[!] AbuseIPDB lookup failed for {ip}: {e}")
        return {"score": "ERR", "country": "ERR", "isp": "ERR", "total_reports": 0}

def map_mitre_attack(event: dict) -> list:
    # Maps honeypot events to MITRE ATT&CK technique IDs
    event_type = event.get("event_type")
    techniques = []

    if event_type == "login_attempt":
        techniques.append("T1110 (Brute Force)")

    elif event_type in ("command", "exec_command"):
        cmd = event.get("command", "").lower()
        techniques.append("T1059.004 (Unix Shell)")

        if re.search(r"\b(?:wget|curl|tftp|scp)\b", cmd):
            techniques.append("T1105 (Ingress Tool Transfer)")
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
        if re.search(r"\b(?:crontab|useradd|adduser)\b", cmd) or ".ssh/authorized_keys" in cmd:
            techniques.append("T1098/T1053 (Persistence Attempt)")

    return techniques

def save_enriched_event(enriched_record: dict):
    #Appends the enriched JSON record to enriched_events.jsonl for SIEM/analytics.
    with open(ENRICHED_LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(enriched_record) + "\n")

def send_discord_alert(record: dict):
    #Pushes realtime alerts to discord
    if not DISCORD_WEBHOOK_URL:
        return
    
    event_type = record["event_type"]
    ip = record["src_ip"]
    intel = record["threat_intel"]
    mitre = ", ".join(record["mitre_attack"]) or "None"

    if event_type == "login_attempt":
        detail = f"**Credentials:** `{record.get('username')}:{record.get('password')}`"
    else:
        detail = f"**Command:** `{record.get('command')}`"

    payload = {
        "content": (
            f"🍯\n\n**Honeypot Alert: `{event_type}`**\n"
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
    except requests.RequestException as e:
        print(f"[!] Discord alert failed: {e}")

def tail_and_enrich():
    #Continuously watches events.jsonl for new lines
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
            
            #skips partially written lines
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

            save_enriched_event(enriched_record)
            send_discord_alert(enriched_record)
            print(f"[+] Enriched {event['event_type']} from {event['src_ip']} -> {mitre}")

if __name__ == "__main__":
    tail_and_enrich()