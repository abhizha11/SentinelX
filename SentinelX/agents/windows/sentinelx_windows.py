"""Windows Security/System Event Log collector (requires pywin32 on Windows)."""
from __future__ import annotations
import argparse, hashlib, json, logging, os, platform, socket, ssl, time, urllib.error, urllib.parse, urllib.request, uuid
from datetime import datetime, timezone
from pathlib import Path
import xml.etree.ElementTree as ET

VERSION = "1.0.0"
MAX_BATCH = 50
MAX_XML_BYTES = 16_384
MAX_EVENT_FIELDS = 40
MAX_FIELD_CHARS = 512
LOG = logging.getLogger("sentinelx-windows-agent")
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
RULES = {
    4625: ("auth", "failure", "Medium"), 4624: ("auth", "success", "Low"),
    4720: ("account_change", "created", "High"), 4722: ("account_change", "enabled", "High"),
    4726: ("account_change", "deleted", "High"), 4728: ("privilege", "group_member_added", "Critical"),
    4732: ("privilege", "group_member_added", "Critical"), 4756: ("privilege", "group_member_added", "Critical"),
    4719: ("audit", "policy_changed", "Critical"), 1102: ("audit", "log_cleared", "Critical"),
}

def close_event_handle(handle) -> None:
    """Close a pywin32 event handle across builds with/without EvtClose."""
    close = getattr(handle, "Close", None)
    if close:
        close()
        return
    raise RuntimeError("pywin32 event handle does not expose Close()")

def parse_event(xml_text: str, channel: str) -> dict:
    root = ET.fromstring(xml_text)
    system = root.find("e:System", NS)
    if system is None: raise ValueError("Event XML has no System element")
    def val(path: str) -> str | None:
        node = system.find(path, NS)
        return node.text if node is not None else None
    event_id = int(val("e:EventID") or 0)
    record_id = val("e:EventRecordID") or "0"
    provider_node = system.find("e:Provider", NS)
    provider = provider_node.get("Name", "unknown") if provider_node is not None else "unknown"
    computer = val("e:Computer") or socket.gethostname()
    time_node = system.find("e:TimeCreated", NS)
    raw_time = time_node.get("SystemTime") if time_node is not None else None
    timestamp = datetime.fromisoformat(raw_time.replace("Z", "+00:00")).astimezone(timezone.utc) if raw_time else datetime.now(timezone.utc)
    fields: dict[str, str] = {}
    for node in root.findall("e:EventData/e:Data", NS):
        if len(fields) >= MAX_EVENT_FIELDS:
            break
        name = node.get("Name") or f"field_{len(fields)}"
        fields[name[:128]] = (node.text or "")[:MAX_FIELD_CHARS]
    category, action, severity = RULES.get(event_id, ("system", "observed", "Info"))
    if event_id == 4625:
        fields["authentication_outcome"] = "failure"
    if event_id == 4624:
        fields["authentication_outcome"] = "success"
    user = fields.get("TargetUserName") or fields.get("SubjectUserName") or fields.get("AccountName")
    ip = fields.get("IpAddress") or fields.get("SourceAddress")
    if ip in {"-", "::1", "127.0.0.1"}: ip = None
    event_key = f"{channel}:{record_id}"
    return {"external_id": event_key, "timestamp": timestamp.isoformat(), "source_type": "windows_eventlog", "hostname": computer, "username": user[:255] if user else None, "source_ip": ip[:64] if ip else None, "category": category, "action": action, "severity": severity, "message": f"{channel} EventID {event_id} from {provider}", "parsed": {"channel": channel, "provider": provider, "event_id": event_id, "record_id": int(record_id), "computer": computer, "event_data": fields, "raw_xml": xml_text[:MAX_XML_BYTES], "raw_xml_truncated": len(xml_text) > MAX_XML_BYTES, "parser": "sentinelx-windows-eventlog-v1"}}

class WindowsCollector:
    def __init__(self, server: str, credential: str, state_file: Path, ca_file: str | None = None, channels: list[str] | None = None):
        try:
            import win32evtlog  # type: ignore
        except ImportError as exc:
            raise RuntimeError("Windows Event Log support requires pywin32: python -m pip install -r agents/windows/requirements.txt") from exc
        self.api = win32evtlog
        self.server, self.credential, self.state_file = server.rstrip("/"), credential, state_file
        self.channels = channels or ["Security", "System"]
        self.context = ssl.create_default_context(cafile=ca_file)
        self.history_highwater: dict[str, int] | None = None
        try: self.state = json.loads(state_file.read_text(encoding="utf-8"))
        except FileNotFoundError: self.state = {"channels": {}}

    def latest_record_id(self, channel: str) -> int:
        handle = None
        try:
            handle = self.api.EvtQuery(channel, self.api.EvtQueryChannelPath | self.api.EvtQueryReverseDirection, "*")
            records = self.api.EvtNext(handle, 1)
            if not records: return 0
            try:
                xml_text = self.api.EvtRender(records[0], self.api.EvtRenderEventXml)
                return int(parse_event(xml_text, channel)["parsed"]["record_id"])
            finally:
                close_event_handle(records[0])
        finally:
            if handle is not None: close_event_handle(handle)

    def initialize_cursors(self) -> None:
        state = json.loads(json.dumps(self.state))
        state.setdefault("channels", {})
        state.setdefault("live_channels", {})
        state.setdefault("history_complete", {})
        highwater = state.get("history_highwater")
        if highwater is None:
            highwater = {}
            for channel in self.channels:
                highwater[channel] = self.latest_record_id(channel)
                state["live_channels"][channel] = highwater[channel]
                state["history_complete"][channel] = int(state["channels"].get(channel, 0)) >= highwater[channel]
            state["history_highwater"] = highwater
            self.save_state(state)
            self.state = state
        else:
            for channel in self.channels:
                if channel not in highwater:
                    highwater[channel] = self.latest_record_id(channel)
                    state["live_channels"][channel] = highwater[channel]
                    state["history_complete"][channel] = int(state["channels"].get(channel, 0)) >= highwater[channel]
            self.save_state(state)
            self.state = state
        self.history_highwater = highwater
        starts = ", ".join(f"{ch}:{self.state['live_channels'][ch]}" for ch in self.channels)
        LOG.info("Live polling active for %s (independent of backlog)", starts)

    def read_batch(self) -> tuple[list[dict], dict]:
        candidate = json.loads(json.dumps(self.state)); output: list[dict] = []
        # Keep a busy channel from consuming the whole batch and starving later
        # channels (for example, Security must not prevent System from advancing).
        per_channel_limit = max(1, (MAX_BATCH + len(self.channels) - 1) // len(self.channels))
        for channel in self.channels:
            if len(output) >= MAX_BATCH: break
            if candidate.get("history_complete", {}).get(channel): continue
            last = int(candidate["channels"].get(channel, 0))
            highwater = self.history_highwater.get(channel) if self.history_highwater is not None else None
            if highwater is not None and last >= highwater:
                candidate["history_complete"][channel] = True
                continue
            query = f"*[System[(EventRecordID > {last}) and (EventRecordID <= {highwater})]]" if highwater is not None else f"*[System[(EventRecordID > {last})]]"
            handle = None; channel_count = 0; exhausted = False; read_ok = False
            try:
                handle = self.api.EvtQuery(channel, self.api.EvtQueryChannelPath | self.api.EvtQueryForwardDirection, query)
                read_ok = True
                while len(output) < MAX_BATCH and channel_count < per_channel_limit:
                    handles = self.api.EvtNext(handle, min(20, per_channel_limit - channel_count, MAX_BATCH - len(output)))
                    if not handles:
                        exhausted = True
                        break
                    for event_handle in handles:
                        try:
                            xml_text = self.api.EvtRender(event_handle, self.api.EvtRenderEventXml)
                            event = parse_event(xml_text, channel)
                            output.append(event); channel_count += 1
                            candidate["channels"][channel] = max(int(candidate["channels"].get(channel, 0)), int(event["parsed"]["record_id"]))
                        finally: close_event_handle(event_handle)
            except Exception as exc:
                read_ok = False
                LOG.error("Cannot read channel %s (check channel availability and account permissions): %s", channel, exc)
            finally:
                if handle is not None: close_event_handle(handle)
            if read_ok and (exhausted or (highwater is not None and int(candidate["channels"].get(channel, 0)) >= highwater)):
                candidate["history_complete"][channel] = True
        return output, candidate

    def read_live_batch(self) -> tuple[list[dict], dict]:
        candidate = json.loads(json.dumps(self.state)); output: list[dict] = []
        per_channel_limit = max(1, (MAX_BATCH + len(self.channels) - 1) // len(self.channels))
        for channel in self.channels:
            if len(output) >= MAX_BATCH: break
            last = int(candidate.setdefault("live_channels", {}).get(channel, 0))
            query = f"*[System[(EventRecordID > {last})]]"
            handle = None; channel_count = 0
            try:
                handle = self.api.EvtQuery(channel, self.api.EvtQueryChannelPath | self.api.EvtQueryForwardDirection, query)
                while len(output) < MAX_BATCH and channel_count < per_channel_limit:
                    handles = self.api.EvtNext(handle, min(20, per_channel_limit - channel_count, MAX_BATCH - len(output)))
                    if not handles: break
                    for event_handle in handles:
                        try:
                            xml_text = self.api.EvtRender(event_handle, self.api.EvtRenderEventXml)
                            event = parse_event(xml_text, channel)
                            output.append(event); channel_count += 1
                            candidate["live_channels"][channel] = max(int(candidate["live_channels"].get(channel, 0)), int(event["parsed"]["record_id"]))
                        finally: close_event_handle(event_handle)
            except Exception as exc:
                LOG.error("Cannot poll live channel %s: %s", channel, exc)
            finally:
                if handle is not None: close_event_handle(handle)
        return output, candidate

    def post(self, path: str, payload: dict, headers: dict | None = None) -> dict:
        body = json.dumps(payload, separators=(",", ":")).encode()
        req = urllib.request.Request(self.server + path, body, method="POST", headers={"Content-Type": "application/json", **(headers or {})})
        with urllib.request.urlopen(req, context=self.context, timeout=45) as response:
            return json.loads(response.read(1_000_000).decode())

    def save_state(self, state: dict) -> None:
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        temp = self.state_file.with_suffix(".tmp"); temp.write_text(json.dumps(state, indent=2), encoding="utf-8")
        try: os.chmod(temp, 0o600)
        except OSError: pass
        temp.replace(self.state_file)

    def upload_once(self) -> int:
        events, candidate = self.read_batch()
        if not events:
            self.save_state(candidate)
            self.state = candidate
            return 0
        batch_id = hashlib.sha256("".join(e["external_id"] for e in events).encode()).hexdigest()
        self.post("/api/v1/agents/events", {"batch_id": batch_id, "events": events}, {"Authorization": "Bearer " + self.credential})
        self.save_state(candidate); self.state = candidate
        return len(events)

    def upload_live_once(self) -> int:
        events, candidate = self.read_live_batch()
        if not events: return 0
        batch_id = hashlib.sha256("".join(e["external_id"] for e in events).encode()).hexdigest()
        self.post("/api/v1/agents/events", {"batch_id": batch_id, "events": events}, {"Authorization": "Bearer " + self.credential})
        self.save_state(candidate); self.state = candidate
        return len(events)

    def run(self, interval: int = 1) -> None:
        self.initialize_cursors()
        delay = 1; last_heartbeat = 0.0
        try:
            while True:
                try:
                    now = time.monotonic()
                    if now - last_heartbeat >= 30:
                        self.post("/api/v1/agents/heartbeat?collector_version=" + VERSION, {}, {"Authorization": "Bearer " + self.credential})
                        last_heartbeat = time.monotonic()
                    historical = self.upload_once()
                    live = self.upload_live_once()
                    if historical: LOG.info("Uploaded %d backlog events", historical)
                    if live: LOG.info("Uploaded %d live events", live)
                    delay = 1; time.sleep(interval)
                except KeyboardInterrupt: return
                except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
                    LOG.error("Collector failure; retrying in %s seconds: %s", delay, exc)
                    time.sleep(delay); delay = min(delay * 2, 60)
        finally:
            self.live_stop.set()
            for signal, subscription in self.live_handles:
                close_event_handle(subscription); close_event_handle(signal)
            for thread in self.live_threads: thread.join(timeout=2)

def enroll(server: str, token: str, config: Path, ca: str | None) -> None:
    if urllib.parse.urlparse(server).scheme != "https" and urllib.parse.urlparse(server).hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise SystemExit("Enrollment requires HTTPS outside localhost")
    payload = json.dumps({"hostname": socket.gethostname(), "operating_system": "windows", "collector_version": VERSION}).encode()
    req = urllib.request.Request(server.rstrip("/") + "/api/v1/agents/enroll", payload, method="POST", headers={"Content-Type": "application/json", "X-Enrollment-Token": token})
    try:
        with urllib.request.urlopen(req, context=ssl.create_default_context(cafile=ca), timeout=15) as response: data = json.loads(response.read().decode())
    except Exception as exc: raise SystemExit(f"Enrollment failed: {exc}") from exc
    config.parent.mkdir(parents=True, exist_ok=True); config.write_text(json.dumps({"server":server.rstrip("/"),"agent_id":data["agent_id"],"credential":data["credential"]},indent=2),encoding="utf-8")
    try: os.chmod(config, 0o600)
    except OSError: pass
    print(f"Enrolled agent {data['agent_id']}; protect credential file {config}")

def main() -> None:
    p=argparse.ArgumentParser(description="SentinelX Windows Event Log collector")
    local_data = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData/Local"))) / "SentinelX"
    p.add_argument("--server"); p.add_argument("--enroll-token",default=os.environ.get("SENTINELX_ENROLLMENT_TOKEN")); p.add_argument("--config",type=Path,default=local_data/"agent.json")
    p.add_argument("--state",type=Path,default=local_data/"checkpoint.json")
    p.add_argument("--ca"); p.add_argument("--channel",action="append",dest="channels"); p.add_argument("--interval",type=int,default=1,help="Seconds between collection batches (default: 1)"); p.add_argument("--once",action="store_true"); p.add_argument("--status",action="store_true",help="Check Windows Event Log channel access and exit")
    a=p.parse_args(); logging.basicConfig(level=logging.INFO,format="%(asctime)s %(levelname)s %(message)s")
    if a.status:
        try:
            import win32evtlog  # type: ignore
        except ImportError as exc:
            raise SystemExit("Windows Event Log support requires pywin32: python -m pip install -r agents/windows/requirements.txt") from exc
        for channel in a.channels or ["Security", "System"]:
            handle = None
            try:
                handle = win32evtlog.EvtQuery(channel, win32evtlog.EvtQueryChannelPath, "*")
                print(f"readable: {channel}")
            except Exception as exc:
                print(f"unavailable: {channel}: {exc}")
            finally:
                if handle is not None: close_event_handle(handle)
        return
    if a.enroll_token:
        if not a.server: p.error("--server is required with --enroll-token")
        enroll(a.server,a.enroll_token,a.config,a.ca); return
    try: cfg=json.loads(a.config.read_text(encoding="utf-8")); agent=WindowsCollector(cfg["server"],cfg["credential"],a.state,a.ca,a.channels)
    except Exception as exc: raise SystemExit(f"Cannot initialize collector (enroll first and check permissions): {exc}") from exc
    if a.once: print(f"Uploaded {agent.upload_once()} event(s)"); return
    delay=1
    while True:
        try:
            agent.run(max(1,a.interval))
            return  # run() returns after KeyboardInterrupt; do not restart the collector
        except KeyboardInterrupt: return
        except Exception as exc: LOG.error("Collector stopped: %s",exc);time.sleep(delay);delay=min(delay*2,60)

if __name__=="__main__": main()
