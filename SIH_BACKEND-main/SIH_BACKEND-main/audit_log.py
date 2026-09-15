"""Tamper-evident local audit log. Sensitive event details are encrypted."""
import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from security import encrypt_json

_AUDIT_PATH = Path(os.getenv("AUDIT_LOG_PATH", "data/audit.log"))
_LOCK = threading.Lock()


def _last_hash() -> str:
    if not _AUDIT_PATH.exists():
        return "0" * 64
    try:
        last = ""
        with _AUDIT_PATH.open("r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    last = line
        return json.loads(last)["hash"] if last else "0" * 64
    except Exception:
        return "0" * 64


def append_event(event: dict) -> dict:
    with _LOCK:
        _AUDIT_PATH.parent.mkdir(parents=True, exist_ok=True)
        previous_hash = _last_hash()
        block = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "previous_hash": previous_hash,
            "event": encrypt_json(event),
        }
        block["hash"] = hashlib.sha256(json.dumps(block, sort_keys=True).encode()).hexdigest()
        with _AUDIT_PATH.open("a", encoding="utf-8") as f:
            f.write(json.dumps(block, sort_keys=True) + "\n")
        return {"timestamp": block["timestamp"], "hash": block["hash"], "previous_hash": previous_hash}


def verify_chain() -> bool:
    if not _AUDIT_PATH.exists():
        return True
    previous = "0" * 64
    with _AUDIT_PATH.open("r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            block = json.loads(line)
            supplied = block.pop("hash")
            expected = hashlib.sha256(json.dumps(block, sort_keys=True).encode()).hexdigest()
            if supplied != expected or block["previous_hash"] != previous:
                return False
            previous = supplied
    return True
