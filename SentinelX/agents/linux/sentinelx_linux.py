#!/usr/bin/env python3
"""Low-privilege, checkpointed Linux auth/system file collector for SentinelX."""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import logging
import os
import platform
import re
import socket
import ssl
import sys
import shutil
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

VERSION = "1.0.0"
DEFAULT_PATHS = ["/var/log/auth.log", "/var/log/secure", "/var/log/syslog", "/var/log/messages"]
MAX_BATCH = 100
MAX_LINE_BYTES = 16_384
LOG = logging.getLogger("sentinelx-agent")

def parse_line(line: str, path: str, event_key: str) -> dict:
    """Normalize common sshd/PAM auth records and preserve every original line."""
    low = line.lower()
    failure = bool(re.search(r"failed password|authentication failure|failed publickey|invalid user", low))
    success = bool(re.search(r"accepted (password|publickey)|session opened for user", low))
    category = "auth" if (failure or success or "sshd" in low or "pam_" in low) else "system"
    action = "failure" if failure else ("success" if success else "observed")
    user = None
    patterns = [r"invalid user\s+([\w.$@-]+)", r"for\s+([\w.$@-]+)", r"user=([\w.$@-]+)"]
    for pattern in patterns:
        match = re.search(pattern, line, re.I)
        if match:
            user = match.group(1)[:255]
            break
    source_ip = None
    match = re.search(r"\bfrom\s+((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{3,})\b", line)
    if match:
        source_ip = match.group(1)
    timestamp = datetime.now(timezone.utc)
    # Traditional syslog omits year and timezone; interpret it in the machine's local zone.
    stamp = re.match(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d)\s", line)
    if stamp:
        try:
            local = datetime.strptime(f"{datetime.now().year} {stamp.group(1)}", "%Y %b %d %H:%M:%S").replace(tzinfo=datetime.now().astimezone().tzinfo)
            timestamp = local.astimezone(timezone.utc)
        except ValueError:
            pass
    else:
        stamp_iso = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)?)", line)
        if stamp_iso:
            try:
                timestamp = datetime.fromisoformat(stamp_iso.group(1).replace("Z", "+00:00")).astimezone(timezone.utc)
            except ValueError:
                pass
    return {"external_id": event_key, "timestamp": timestamp.isoformat(), "source_type": "linux_file", "hostname": socket.gethostname(), "username": user, "source_ip": source_ip, "category": category, "action": action, "severity": "Medium" if failure else ("Low" if success else "Info"), "message": line[:MAX_LINE_BYTES].rstrip("\r\n"), "parsed": {"file": path, "parser": "sentinelx-linux-auth-v1", "synthetic": False}}

class Collector:
    def __init__(self, server: str, credential: str, state_file: Path, ca_file: str | None = None, paths: list[str] | None = None, use_journal: bool = True):
        self.server = server.rstrip("/")
        self.credential = credential
        self.state_file = state_file
        self.ca_file = ca_file
        self.paths = paths or DEFAULT_PATHS
        self.use_journal = use_journal and shutil.which("journalctl") is not None
        self.state = self._load_state()
        self.context = ssl.create_default_context(cafile=ca_file)

    def _load_state(self) -> dict:
        try:
            return json.loads(self.state_file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {"version": 1, "files": {}}
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"Cannot read checkpoint {self.state_file}: {exc}") from exc

    def _save_state(self, state: dict) -> None:
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        temp = self.state_file.with_suffix(self.state_file.suffix + ".tmp")
        temp.write_text(json.dumps(state, indent=2), encoding="utf-8")
        try:
            os.chmod(temp, 0o600)
        except OSError:
            pass
        temp.replace(self.state_file)

    def _sources(self) -> list[Path]:
        found: set[Path] = set()
        for source in self.paths:
            for name in glob.glob(source) + glob.glob(source + ".[0-9]*"):
                path = Path(name)
                if path.is_file():
                    found.add(path)
        return sorted(found, key=lambda p: (str(p), p.stat().st_mtime_ns))

    def _read_batch(self) -> tuple[list[dict], dict]:
        candidate = json.loads(json.dumps(self.state))
        events: list[dict] = []
        for path in self._sources():
            if len(events) >= MAX_BATCH:
                break
            try:
                stat = path.stat()
                key = str(path.resolve())
                signature = f"{stat.st_dev}:{stat.st_ino}"
                previous = candidate["files"].get(key, {})
                offset = int(previous.get("offset", 0)) if previous.get("identity") == signature else 0
                if stat.st_size < offset:
                    offset = 0  # copy-truncate rotation
                with path.open("rb") as stream:
                    stream.seek(offset)
                    while len(events) < MAX_BATCH:
                        start = stream.tell()
                        raw = stream.readline(MAX_LINE_BYTES + 1)
                        if not raw:
                            break
                        if len(raw) > MAX_LINE_BYTES and not raw.endswith(b"\n"):
                            # Skip a single oversized record safely while recording a visible error.
                            while raw and not raw.endswith(b"\n"):
                                raw = stream.readline(MAX_LINE_BYTES + 1)
                            LOG.error("Skipped oversized log record: %s at byte %d", path, start)
                            offset = stream.tell()
                            continue
                        text = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                        if not text:
                            offset = stream.tell()
                            continue
                        event_key = hashlib.sha256(f"{key}:{signature}:{start}".encode()).hexdigest()
                        events.append(parse_line(text, str(path), event_key))
                        offset = stream.tell()
                candidate["files"][key] = {"identity": signature, "offset": offset}
            except (OSError, ValueError) as exc:
                LOG.exception("Collector read failure for %s: %s", path, exc)
        if self.use_journal and len(events) < MAX_BATCH:
            cursor = candidate.get("journal_cursor")
            command = ["journalctl", "--output=json", "--no-pager", "-n", str(MAX_BATCH-len(events))]
            if cursor:
                command.extend(["--after-cursor", cursor])
            try:
                result = subprocess.run(command, check=True, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=12)
                for raw_record in result.stdout.splitlines():
                    if len(events) >= MAX_BATCH:
                        break
                    try:
                        record = json.loads(raw_record)
                        message = str(record.get("MESSAGE", ""))[:MAX_LINE_BYTES]
                        next_cursor = record.get("__CURSOR")
                        if not message or not next_cursor:
                            LOG.error("Ignored malformed journal record without MESSAGE or __CURSOR")
                            continue
                        event_key = hashlib.sha256(("journal:" + next_cursor).encode()).hexdigest()
                        event = parse_line(message, "systemd-journal", event_key)
                        micros = record.get("__REALTIME_TIMESTAMP")
                        if micros:
                            event["timestamp"] = datetime.fromtimestamp(int(micros) / 1_000_000, timezone.utc).isoformat()
                        event["source_type"] = "linux_journal"
                        event["hostname"] = str(record.get("_HOSTNAME", socket.gethostname()))[:255]
                        event["parsed"].update({"journal_cursor": next_cursor, "syslog_identifier": record.get("SYSLOG_IDENTIFIER")})
                        events.append(event)
                        candidate["journal_cursor"] = next_cursor
                    except (ValueError, TypeError, json.JSONDecodeError) as exc:
                        LOG.error("Malformed journal JSON record: %s", exc)
            except (OSError, subprocess.SubprocessError) as exc:
                LOG.error("journald collection failed (check journalctl access): %s", exc)
        return events, candidate

    def _post(self, route: str, payload: dict, headers: dict[str, str] | None = None) -> dict:
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        request = urllib.request.Request(self.server + route, data=data, method="POST", headers={"Content-Type": "application/json", **(headers or {})})
        with urllib.request.urlopen(request, context=self.context, timeout=15) as response:
            return json.loads(response.read(1_000_000).decode("utf-8"))

    def heartbeat(self) -> None:
        self._post("/api/v1/agents/heartbeat?collector_version=" + urllib.parse.quote(VERSION), {}, {"Authorization": "Bearer " + self.credential})

    def upload_once(self) -> int:
        events, candidate = self._read_batch()
        if not events:
            self._save_state(candidate)
            self.state = candidate
            return 0
        # Deterministic id allows the server to acknowledge a retried batch idempotently.
        batch_id = hashlib.sha256("".join(event["external_id"] for event in events).encode()).hexdigest()
        self._post("/api/v1/agents/events", {"batch_id": batch_id, "events": events}, {"Authorization": "Bearer " + self.credential})
        self._save_state(candidate)  # checkpoints advance only after server acknowledgment
        self.state = candidate
        return len(events)

    def run(self, interval: int = 5) -> None:
        backoff = 1
        while True:
            try:
                self.heartbeat()
                count = self.upload_once()
                if count:
                    LOG.info("Uploaded %d events", count)
                backoff = 1
                time.sleep(interval)
            except KeyboardInterrupt:
                LOG.info("Stopping collector")
                return
            except (urllib.error.URLError, TimeoutError, OSError, RuntimeError, ValueError) as exc:
                LOG.error("Upload/collector failure (retry in %ss): %s", backoff, exc)
                time.sleep(backoff)
                backoff = min(backoff * 2, 60)

def enroll(server: str, token: str, config: Path, ca_file: str | None) -> None:
    parsed = urllib.parse.urlparse(server)
    local = parsed.hostname in {"localhost", "127.0.0.1", "::1"}
    if parsed.scheme != "https" and not local:
        raise SystemExit("Enrollment requires https:// for non-local servers.")
    context = ssl.create_default_context(cafile=ca_file)
    payload = json.dumps({"hostname": socket.gethostname(), "operating_system": platform.system().lower(), "collector_version": VERSION}).encode()
    request = urllib.request.Request(server.rstrip("/") + "/api/v1/agents/enroll", data=payload, method="POST", headers={"Content-Type": "application/json", "X-Enrollment-Token": token})
    try:
        with urllib.request.urlopen(request, context=context, timeout=15) as response:
            data = json.loads(response.read(100_000).decode())
    except Exception as exc:
        raise SystemExit(f"Enrollment failed: {exc}") from exc
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text(json.dumps({"server": server.rstrip("/"), "agent_id": data["agent_id"], "credential": data["credential"]}, indent=2), encoding="utf-8")
    try:
        os.chmod(config, 0o600)
    except OSError:
        pass
    print(f"Enrolled as {data['agent_id']}. Credential saved to {config}; protect this file.")

def main() -> None:
    parser = argparse.ArgumentParser(description="SentinelX Linux log collector")
    parser.add_argument("--server", help="Central API base URL, e.g. https://siem.example:8000")
    parser.add_argument("--enroll-token", default=os.environ.get("SENTINELX_ENROLLMENT_TOKEN"), help="One-time enrollment token (prefer SENTINELX_ENROLLMENT_TOKEN environment variable)")
    parser.add_argument("--config", type=Path, default=Path.home() / ".config/sentinelx/agent.json")
    parser.add_argument("--state", type=Path, default=Path.home() / ".local/state/sentinelx/checkpoint.json")
    parser.add_argument("--ca", help="Custom CA certificate bundle (system trust is used by default)")
    parser.add_argument("--interval", type=int, default=5)
    parser.add_argument("--source", action="append", dest="sources", help="Log file to collect; may be specified multiple times")
    parser.add_argument("--no-journal", action="store_true", help="Disable optional journalctl collection")
    parser.add_argument("--once", action="store_true", help="Collect and upload one bounded batch")
    parser.add_argument("--status", action="store_true", help="Report readable supported sources and exit")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    if args.status:
        for name in args.sources or DEFAULT_PATHS:
            print(f"{'available' if os.access(name, os.R_OK) else 'unavailable'}: {name}")
        return
    if args.enroll_token:
        if not args.server:
            parser.error("--server is required with --enroll-token")
        enroll(args.server, args.enroll_token, args.config, args.ca)
        return
    try:
        cfg = json.loads(args.config.read_text(encoding="utf-8"))
        collector = Collector(cfg["server"], cfg["credential"], args.state, args.ca, args.sources, not args.no_journal)
    except Exception as exc:
        raise SystemExit(f"Cannot load agent configuration; enroll first: {exc}") from exc
    if args.once:
        print(f"Uploaded {collector.upload_once()} event(s)")
    else:
        collector.run(max(1, args.interval))

if __name__ == "__main__":
    main()
