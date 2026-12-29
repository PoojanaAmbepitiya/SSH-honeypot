import json
import threading
from datetime import datetime, timezone

LOG_FILE = "events.jsonl"
_log_lock = threading.Lock()

def log_event(event_type: str, src_ip: str, src_port: int, **details):
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "src_ip": src_ip,
        "src_port": src_port,
        **details,
    }

    line = json.dumps(record)
    with _log_lock:
        print(line)
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
