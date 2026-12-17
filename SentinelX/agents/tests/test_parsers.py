import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from agents.linux.sentinelx_linux import parse_line
from agents.windows.sentinelx_windows import parse_event


def test_linux_failed_ssh_record_is_normalized_and_preserved():
    raw = "Oct 28 12:00:00 lab sshd[42]: Failed password for invalid user demo from 203.0.113.20 port 5222 ssh2"
    event = parse_line(raw, "/var/log/auth.log", "stable-id")
    assert event["external_id"] == "stable-id"
    assert event["category"] == "auth"
    assert event["action"] == "failure"
    assert event["username"] == "demo"
    assert event["source_ip"] == "203.0.113.20"
    assert event["message"] == raw


def test_windows_event_xml_preserves_provider_record_and_fields():
    xml = '''<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4625</EventID><TimeCreated SystemTime="2026-10-28T12:00:00.000Z"/><EventRecordID>77</EventRecordID><Computer>LAB-WIN</Computer></System><EventData><Data Name="TargetUserName">analyst</Data><Data Name="IpAddress">203.0.113.9</Data></EventData></Event>'''
    event = parse_event(xml, "Security")
    assert event["action"] == "failure"
    assert event["username"] == "analyst"
    assert event["source_ip"] == "203.0.113.9"
    assert event["parsed"]["record_id"] == 77
    assert event["parsed"]["provider"] == "Microsoft-Windows-Security-Auditing"
    assert event["parsed"]["raw_xml"] == xml
