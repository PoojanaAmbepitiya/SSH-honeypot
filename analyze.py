import json
import os
from collections import Counter
from datetime import datetime, timezone
import matplotlib.pyplot as plt

# --- CONFIGURATION ---
INPUT_LOG = "enriched_events.jsonl"
REPORT_DIR = "reports"
CHARTS_DIR = os.path.join(REPORT_DIR, "charts")
REPORT_FILE = os.path.join(REPORT_DIR, "THREAT_REPORT.md")

os.makedirs(CHARTS_DIR, exist_ok=True)


def load_events(filepath: str) -> list:
    """Reads all enriched JSONL records into a list of dictionaries."""
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"Could not find {filepath}. Run honeypot.py and enricher.py first.")

    events = []
    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return events


def save_bar_chart(counter: Counter, title: str, xlabel: str, filename: str, top_n: int = 10, color: str = "#1f77b4"):
    """Generates and saves a clean horizontal bar chart from a Counter object."""
    top_items = counter.most_common(top_n)
    if not top_items:
        return False

    labels = [str(item[0]) for item in top_items]
    values = [item[1] for item in top_items]

    fig, ax = plt.subplots(figsize=(9, 5))
    bars = ax.barh(labels, values, color=color, edgecolor="none", height=0.65)

    # Put the highest value at the top
    ax.invert_yaxis()

    # Clean up visual clutter (remove top and right borders)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.grid(axis="x", linestyle="--", alpha=0.4)
    ax.set_axisbelow(True)

    # Add exact count labels next to each bar
    for bar in bars:
        width = bar.get_width()
        ax.text(
            width + (max(values) * 0.015),
            bar.get_y() + bar.get_height() / 2,
            f"{int(width)}",
            va="center",
            fontsize=9,
            fontweight="bold",
        )

    ax.set_title(title, fontsize=13, fontweight="bold", pad=12)
    ax.set_xlabel(xlabel, fontsize=10)
    plt.tight_layout()
    plt.savefig(os.path.join(CHARTS_DIR, filename), dpi=150)
    plt.close()
    return True


def analyze_and_report():
    events = load_events(INPUT_LOG)
    if not events:
        print("[!] No events found in enriched_events.jsonl.")
        return

    # Counters for SOC metrics
    unique_ips = set()
    ip_counts = Counter()
    ip_metadata = {}
    countries = Counter()
    usernames = Counter()
    passwords = Counter()
    commands = Counter()
    mitre_counts = Counter()
    timestamps = []

    login_count = 0
    cmd_count = 0

    for ev in events:
        ip = ev.get("src_ip", "Unknown")
        ev_type = ev.get("event_type")
        intel = ev.get("threat_intel", {})
        ts = ev.get("timestamp")

        if ts:
            timestamps.append(ts)

        unique_ips.add(ip)
        ip_counts[ip] += 1
        ip_metadata[ip] = intel

        country = intel.get("country", "Unknown")
        if country not in ("N/A", "ERR"):
            countries[country] += 1

        for tech in ev.get("mitre_attack", []):
            mitre_counts[tech] += 1

        if ev_type == "login_attempt":
            login_count += 1
            usernames[ev.get("username", "")] += 1
            passwords[ev.get("password", "")] += 1
        elif ev_type in ("command", "exec_command"):
            cmd_count += 1
            cmd = ev.get("command", "").strip()
            if cmd:
                commands[cmd] += 1

    # Generate Charts
    has_countries = save_bar_chart(
        countries, "Top Attacker Source Countries", "Total Events", "top_countries.png", color="#2c3e50"
    )
    has_passwords = save_bar_chart(
        passwords, "Top Attempted SSH Passwords", "Attempts", "top_passwords.png", color="#c0392b"
    )
    has_mitre = save_bar_chart(
        mitre_counts, "Observed MITRE ATT&CK Techniques", "Occurrences", "mitre_breakdown.png", color="#2980b9"
    )

    # Determine observation window
    start_time = min(timestamps) if timestamps else "N/A"
    end_time = max(timestamps) if timestamps else "N/A"
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    # Build Markdown Threat Intelligence Report
    lines = [
        "# SSH Honeypot Threat Intelligence Report",
        f"**Generated:** {generated_at}  ",
        f"**Observation Window:** `{start_time}` to `{end_time}`",
        "",
        "---",
        "",
        "## 1. Executive Summary",
        "| Metric | Count |",
        "| :--- | :--- |",
        f"| **Total Enriched Events** | {len(events)} |",
        f"| **Unique Source IPs** | {len(unique_ips)} |",
        f"| **Brute-Force Login Attempts** | {login_count} |",
        f"| **Post-Exploitation Commands** | {cmd_count} |",
        "",
        "---",
        "",
        "## 2. Top Attacker IPs (IOCs)",
        "| Source IP | Country | ISP | AbuseIPDB Score | Total Events |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]

    for ip, count in ip_counts.most_common(10):
        meta = ip_metadata.get(ip, {})
        lines.append(
            f"| `{ip}` | {meta.get('country', 'N/A')} | {meta.get('isp', 'N/A')} | "
            f"{meta.get('score', 'N/A')}/100 | {count} |"
        )

    lines.append("")
    if has_countries:
        lines.append("### Geographic Distribution")
        lines.append("![Top Attacker Countries](charts/top_countries.png)")
        lines.append("")

    lines.extend([
        "---",
        "",
        "## 3. Credential Stuffing & Brute-Force Analysis",
        "**Top 5 Targeted Usernames:** " + ", ".join(f"`{u}` ({c})" for u, c in usernames.most_common(5)),
        "",
    ])
    if has_passwords:
        lines.append("![Top Attempted Passwords](charts/top_passwords.png)")
        lines.append("")

    lines.extend([
        "---",
        "",
        "## 4. MITRE ATT&CK Mapping & Post-Exploitation Commands",
    ])
    if has_mitre:
        lines.append("![MITRE ATT&CK Breakdown](charts/mitre_breakdown.png)")
        lines.append("")

    lines.append("### Most Frequent Attacker Commands")
    if commands:
        lines.append("| Command | Count |")
        lines.append("| :--- | :--- |")
        for cmd, count in commands.most_common(10):
            safe_cmd = cmd.replace("|", "\\|")
            lines.append(f"| `{safe_cmd}` | {count} |")
    else:
        lines.append("*No post-exploitation commands recorded in this window.*")

    with open(REPORT_FILE, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print(f"[+] Report generated successfully: {REPORT_FILE}")
    print(f"[+] Charts saved to: {CHARTS_DIR}/")


if __name__ == "__main__":
    analyze_and_report()
