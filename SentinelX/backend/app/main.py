from datetime import datetime, timedelta, timezone
from pathlib import Path
import json
import re
import uuid
import hashlib
import hmac
import os
import secrets
import time
from contextlib import asynccontextmanager
import logging
import csv
import io
import urllib.parse
import urllib.request
import urllib.error
import base64
import ssl

from fastapi import FastAPI, Depends, HTTPException, Query, Header, Request, UploadFile, File, Form
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, FileResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, String, DateTime, Boolean, Integer, Float, Text, ForeignKey, UniqueConstraint, select, func, or_, text, event as sa_event
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker, Session

DB_URL = __import__("os").environ.get("DATABASE_URL", "sqlite:///./sentinelx.db")
engine = create_engine(DB_URL, connect_args={"check_same_thread": False, "timeout": 30} if DB_URL.startswith("sqlite") else {})
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)
EVENT_SEARCH_FTS_AVAILABLE = False

if engine.dialect.name == "sqlite":
    @sa_event.listens_for(engine, "connect")
    def configure_sqlite_connection(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA busy_timeout=30000")
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

def enable_sqlite_wal():
    """Use WAL so dashboard readers do not block collector writes (and vice versa)."""
    if engine.dialect.name == "sqlite":
        with engine.connect() as connection:
            mode = connection.exec_driver_sql("PRAGMA journal_mode=WAL").scalar_one()
            if str(mode).lower() != "wal":
                raise RuntimeError(f"Could not enable SQLite WAL mode (journal mode is {mode})")

def initialize_event_search_index():
    """Create a trigram index for fast substring search on SQLite event data."""
    global EVENT_SEARCH_FTS_AVAILABLE
    if engine.dialect.name != "sqlite":
        return
    try:
        with engine.begin() as conn:
            conn.exec_driver_sql("""
                CREATE VIRTUAL TABLE IF NOT EXISTS event_search USING fts5(
                    event_id UNINDEXED, message, hostname, username, source_ip,
                    searchable_data, tokenize='trigram'
                )
            """)
            conn.exec_driver_sql("""
                CREATE TABLE IF NOT EXISTS event_search_state (
                    key TEXT PRIMARY KEY, value TEXT NOT NULL
                )
            """)
            conn.exec_driver_sql("""
                CREATE TRIGGER IF NOT EXISTS events_search_insert AFTER INSERT ON events BEGIN
                    INSERT INTO event_search(event_id, message, hostname, username, source_ip, searchable_data)
                    VALUES (new.id, new.message, new.hostname, coalesce(new.username, ''),
                        coalesce(new.source_ip, ''),
                        coalesce(json_extract(new.parsed, '$.event_data'), '') || ' ' ||
                        coalesce(json_extract(new.parsed, '$.provider'), '') || ' ' ||
                        coalesce(json_extract(new.parsed, '$.channel'), '') || ' ' ||
                        coalesce(json_extract(new.parsed, '$.event_id'), ''));
                END
            """)
            conn.exec_driver_sql("""
                CREATE TRIGGER IF NOT EXISTS events_search_delete AFTER DELETE ON events BEGIN
                    DELETE FROM event_search WHERE event_id = old.id;
                END
            """)
            conn.exec_driver_sql("""
                CREATE TRIGGER IF NOT EXISTS events_search_update AFTER UPDATE ON events BEGIN
                    DELETE FROM event_search WHERE event_id = old.id;
                    INSERT INTO event_search(event_id, message, hostname, username, source_ip, searchable_data)
                    VALUES (new.id, new.message, new.hostname, coalesce(new.username, ''),
                        coalesce(new.source_ip, ''),
                        coalesce(json_extract(new.parsed, '$.event_data'), '') || ' ' ||
                        coalesce(json_extract(new.parsed, '$.provider'), '') || ' ' ||
                        coalesce(json_extract(new.parsed, '$.channel'), '') || ' ' ||
                        coalesce(json_extract(new.parsed, '$.event_id'), ''));
                END
            """)
            initialized = conn.exec_driver_sql(
                "SELECT value FROM event_search_state WHERE key = 'backfill_v1'"
            ).scalar_one_or_none()
            if initialized != "complete":
                conn.exec_driver_sql("DELETE FROM event_search")
                conn.exec_driver_sql("""
                    INSERT INTO event_search(event_id, message, hostname, username, source_ip, searchable_data)
                    SELECT id, message, hostname, coalesce(username, ''), coalesce(source_ip, ''),
                        coalesce(json_extract(parsed, '$.event_data'), '') || ' ' ||
                        coalesce(json_extract(parsed, '$.provider'), '') || ' ' ||
                        coalesce(json_extract(parsed, '$.channel'), '') || ' ' ||
                        coalesce(json_extract(parsed, '$.event_id'), '')
                    FROM events
                """)
                conn.exec_driver_sql("""
                    INSERT INTO event_search_state(key, value) VALUES ('backfill_v1', 'complete')
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """)
        EVENT_SEARCH_FTS_AVAILABLE = True
    except Exception:
        logging.getLogger(__name__).exception("SQLite event search index unavailable; using basic search")

class Base(DeclarativeBase): pass

class Event(Base):
    __tablename__ = "events"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    source_type: Mapped[str] = mapped_column(String, index=True)
    hostname: Mapped[str] = mapped_column(String, default="unknown", index=True)
    username: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    source_ip: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    destination_ip: Mapped[str | None] = mapped_column(String, nullable=True)
    destination_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    category: Mapped[str] = mapped_column(String, index=True)
    action: Mapped[str] = mapped_column(String)
    severity: Mapped[str] = mapped_column(String, index=True)
    message: Mapped[str] = mapped_column(Text)
    parsed: Mapped[str] = mapped_column(Text, default="{}")

class Alert(Base):
    __tablename__ = "alerts"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    rule_id: Mapped[str] = mapped_column(String, index=True)
    rule_name: Mapped[str] = mapped_column(String)
    severity: Mapped[str] = mapped_column(String, index=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    source_ip: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    username: Mapped[str | None] = mapped_column(String, nullable=True)
    event_count: Mapped[int] = mapped_column(Integer)
    explanation: Mapped[str] = mapped_column(Text)
    evidence_ids: Mapped[str] = mapped_column(Text)
    recommendations: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String, default="New", index=True)
    assignee: Mapped[str | None] = mapped_column(String, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class Rule(Base):
    __tablename__ = "rules"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    name: Mapped[str] = mapped_column(String)
    description: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String)
    threshold: Mapped[int] = mapped_column(Integer)
    window_minutes: Mapped[int] = mapped_column(Integer)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)

class Source(Base):
    __tablename__ = "sources"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    name: Mapped[str] = mapped_column(String)
    source_type: Mapped[str] = mapped_column(String)
    hostname: Mapped[str] = mapped_column(String, default="unknown")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_event_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

class Note(Base):
    __tablename__ = "notes"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    alert_id: Mapped[str] = mapped_column(ForeignKey("alerts.id"), index=True)
    analyst: Mapped[str] = mapped_column(String)
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class Agent(Base):
    __tablename__ = "agents"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    hostname: Mapped[str] = mapped_column(String, index=True)
    operating_system: Mapped[str] = mapped_column(String)
    credential_hash: Mapped[str] = mapped_column(String, unique=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    collector_version: Mapped[str] = mapped_column(String, default="unknown")

class IngestBatch(Base):
    __tablename__ = "ingest_batches"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    agent_id: Mapped[str] = mapped_column(ForeignKey("agents.id"), index=True)
    event_count: Mapped[int] = mapped_column(Integer)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class AuditRecord(Base):
    __tablename__ = "audit_records"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    actor: Mapped[str] = mapped_column(String)
    action: Mapped[str] = mapped_column(String)
    target: Mapped[str] = mapped_column(String)
    outcome: Mapped[str] = mapped_column(String)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    username: Mapped[str] = mapped_column(String, unique=True, index=True)
    password_salt: Mapped[str] = mapped_column(String)
    password_hash: Mapped[str] = mapped_column(String)
    role: Mapped[str] = mapped_column(String, default="viewer")
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class UserSession(Base):
    __tablename__ = "user_sessions"
    token_hash: Mapped[str] = mapped_column(String, primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class ComplianceFramework(Base):
    __tablename__ = "compliance_frameworks"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    framework_key: Mapped[str] = mapped_column(String(100), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(200))
    source_url: Mapped[str] = mapped_column(String(1000))
    license_note: Mapped[str] = mapped_column(Text, default="Use an authorized control catalog; SentinelX does not certify compliance.")
    custom: Mapped[bool] = mapped_column(Boolean, default=False)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class FrameworkVersion(Base):
    __tablename__ = "framework_versions"
    __table_args__ = (UniqueConstraint("framework_id", "version", name="uq_framework_version"),)
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    framework_id: Mapped[str] = mapped_column(ForeignKey("compliance_frameworks.id", ondelete="CASCADE"), index=True)
    version: Mapped[str] = mapped_column(String(80))
    source_url: Mapped[str] = mapped_column(String(1000))
    provenance: Mapped[str] = mapped_column(String(500), default="Framework metadata seed; control text not bundled")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class FrameworkControl(Base):
    __tablename__ = "framework_controls"
    __table_args__ = (UniqueConstraint("framework_version_id", "control_key", name="uq_framework_control"),)
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    framework_version_id: Mapped[str] = mapped_column(ForeignKey("framework_versions.id", ondelete="CASCADE"), index=True)
    control_key: Mapped[str] = mapped_column(String(120))
    title: Mapped[str] = mapped_column(String(500))
    description: Mapped[str] = mapped_column(Text, default="")
    source_ref: Mapped[str] = mapped_column(String(1000), default="")

class InternalSecurityControl(Base):
    __tablename__ = "internal_security_controls"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    control_key: Mapped[str] = mapped_column(String(100), unique=True, index=True)
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text)
    scope: Mapped[str] = mapped_column(Text, default="")
    criteria: Mapped[str] = mapped_column(Text, default="")
    owner: Mapped[str | None] = mapped_column(String(120), nullable=True, index=True)
    priority: Mapped[str] = mapped_column(String(20), default="Medium")
    applicable: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class ControlMapping(Base):
    __tablename__ = "control_mappings"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    internal_control_id: Mapped[str] = mapped_column(ForeignKey("internal_security_controls.id", ondelete="CASCADE"), index=True)
    framework_control_id: Mapped[str] = mapped_column(ForeignKey("framework_controls.id", ondelete="CASCADE"), index=True)
    rationale: Mapped[str] = mapped_column(Text)
    mapping_source: Mapped[str] = mapped_column(String(300), default="Human authored")
    confidence: Mapped[int] = mapped_column(Integer, default=50)
    status: Mapped[str] = mapped_column(String(20), default="Draft", index=True)
    reviewer: Mapped[str | None] = mapped_column(String(120), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class EvidenceRecord(Base):
    __tablename__ = "compliance_evidence"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    internal_control_id: Mapped[str] = mapped_column(ForeignKey("internal_security_controls.id", ondelete="CASCADE"), index=True)
    evidence_type: Mapped[str] = mapped_column(String(80))
    source: Mapped[str] = mapped_column(String(120))
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)
    owner: Mapped[str] = mapped_column(String(120))
    asset: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    reference: Mapped[str] = mapped_column(String(1000), default="")
    integrity_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    original_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    storage_key: Mapped[str | None] = mapped_column(String(80), nullable=True, unique=True)
    automated: Mapped[bool] = mapped_column(Boolean, default=False)
    review_status: Mapped[str] = mapped_column(String(30), default="Pending", index=True)
    summary_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class ControlAssessment(Base):
    __tablename__ = "control_assessments"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    internal_control_id: Mapped[str] = mapped_column(ForeignKey("internal_security_controls.id", ondelete="CASCADE"), index=True)
    status: Mapped[str] = mapped_column(String(30), index=True)
    rationale: Mapped[str] = mapped_column(Text)
    method: Mapped[str] = mapped_column(String(200))
    evidence_ids: Mapped[str] = mapped_column(Text, default="[]")
    assessor: Mapped[str] = mapped_column(String(120))
    review_status: Mapped[str] = mapped_column(String(20), default="Pending", index=True)
    reviewer: Mapped[str | None] = mapped_column(String(120), nullable=True)
    review_comments: Mapped[str | None] = mapped_column(Text, nullable=True)
    assessed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)
    next_due: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

class AssessmentHistory(Base):
    __tablename__ = "assessment_history"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    assessment_id: Mapped[str] = mapped_column(ForeignKey("control_assessments.id", ondelete="CASCADE"), index=True)
    internal_control_id: Mapped[str] = mapped_column(ForeignKey("internal_security_controls.id", ondelete="CASCADE"), index=True)
    actor: Mapped[str] = mapped_column(String(120))
    action: Mapped[str] = mapped_column(String(40))
    before_after: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)

class ComplianceSnapshot(Base):
    __tablename__ = "compliance_snapshots"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    calculated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)
    applicable: Mapped[int] = mapped_column(Integer)
    assessed: Mapped[int] = mapped_column(Integer)
    compliant: Mapped[int] = mapped_column(Integer)
    partial: Mapped[int] = mapped_column(Integer)
    non_compliant: Mapped[int] = mapped_column(Integer)
    insufficient_evidence: Mapped[int] = mapped_column(Integer)
    score: Mapped[float | None] = mapped_column(Float, nullable=True)

class ComplianceFinding(Base):
    __tablename__ = "compliance_findings"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    internal_control_id: Mapped[str] = mapped_column(ForeignKey("internal_security_controls.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(300))
    severity: Mapped[str] = mapped_column(String(20), index=True)
    assets: Mapped[str] = mapped_column(Text, default="[]")
    evidence_ids: Mapped[str] = mapped_column(Text, default="[]")
    reproduction_notes: Mapped[str] = mapped_column(Text, default="")
    recommendation: Mapped[str] = mapped_column(Text, default="")
    owner: Mapped[str | None] = mapped_column(String(120), nullable=True, index=True)
    due_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(30), default="Open", index=True)
    verification_evidence: Mapped[str] = mapped_column(Text, default="[]")
    closure_approval: Mapped[str | None] = mapped_column(String(120), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class RemediationTask(Base):
    __tablename__ = "remediation_tasks"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    finding_id: Mapped[str] = mapped_column(ForeignKey("compliance_findings.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(300))
    owner: Mapped[str | None] = mapped_column(String(120), nullable=True, index=True)
    due_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(30), default="Open", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

DEFAULT_RULES = [
    ("brute_force", "Brute-force login", "Repeated failed authentication from one source IP", "High", 10, 5),
    ("password_spray", "Password spraying", "Failures across distinct accounts from one source", "High", 5, 10),
    ("login_after_failures", "Successful login after failures", "Success follows repeated failures for one account and IP", "Critical", 3, 15),
    ("web_scan", "Suspicious web requests", "Sensitive path access or repeated missing resources", "Medium", 8, 5),
    ("port_scan", "Port scanning", "Connections to many destination ports from one source", "High", 10, 5),
    ("privileged_change", "Privileged account change", "Administrative group or privileged account change", "Critical", 1, 5),
    ("audit_interference", "Audit logging interference", "Security audit policy changes or security event log clearing", "Critical", 1, 5),
]

def initialize_default_rules():
    with SessionLocal() as s:
        for row in DEFAULT_RULES:
            if not s.get(Rule, row[0]):
                s.add(Rule(id=row[0], name=row[1], description=row[2], severity=row[3], threshold=row[4], window_minutes=row[5]))
        s.commit()

FRAMEWORK_SEEDS = [
    ("nist-csf", "NIST Cybersecurity Framework", "2.0", "https://www.nist.gov/cyberframework", "NIST reference; import a control catalog from an authorized source."),
    ("cis-controls", "CIS Critical Security Controls", "8.1", "https://www.cisecurity.org/controls/v8", "CIS reference; import a control catalog under the applicable CIS terms."),
    ("iso-27001", "ISO/IEC 27001 Annex A", "2022", "https://www.iso.org/standard/27001", "ISO copyrighted standard; import only an authorized catalog."),
    ("soc-2", "SOC 2 Trust Services Criteria", "2017 (AICPA TSC)", "https://www.aicpa-cima.com/resources/landing/system-and-organization-controls-soc-suite-of-services", "AICPA materials may be restricted; import only an authorized catalog."),
    ("owasp-top-10", "OWASP Top 10", "2021", "https://owasp.org/Top10/", "OWASP project reference; catalog text is not bundled."),
]
INTERNAL_CONTROL_SEEDS = [
    ("SX-LOG-001", "Security events are collected and monitored", "Authorized endpoint security and system events are collected, retained, and available for investigation.", "Registered Windows and Linux endpoints in the assessed environment.", "Verify collector health, recent event timestamps, source coverage, and a reviewed sample of source records.", "High"),
    ("SX-ACCESS-001", "Administrative access is reviewed", "Administrative access and authentication activity are monitored and periodically reviewed.", "Privileged and administrative accounts in the assessed environment.", "Review access inventory, authentication evidence, and documented owner approval.", "High"),
    ("SX-CHANGE-001", "Security-relevant changes are investigated", "Changes to privileged accounts, audit settings, and security logging are reviewed.", "Windows and Linux systems with relevant audit sources enabled.", "Review configuration evidence and representative change records with an accountable system owner.", "Medium"),
]

def initialize_compliance_catalog():
    with SessionLocal() as s:
        for key, name, version, source_url, license_note in FRAMEWORK_SEEDS:
            framework = s.scalar(select(ComplianceFramework).where(ComplianceFramework.framework_key == key))
            if not framework:
                framework = ComplianceFramework(framework_key=key, name=name, source_url=source_url, license_note=license_note)
                s.add(framework); s.flush()
            if not s.scalar(select(FrameworkVersion).where(FrameworkVersion.framework_id == framework.id, FrameworkVersion.version == version)):
                s.add(FrameworkVersion(framework_id=framework.id, version=version, source_url=source_url, provenance="Framework metadata only; no licensed control text bundled"))
        for key, title, description, scope, criteria, priority in INTERNAL_CONTROL_SEEDS:
            if not s.scalar(select(InternalSecurityControl).where(InternalSecurityControl.control_key == key)):
                s.add(InternalSecurityControl(control_key=key, title=title, description=description, scope=scope, criteria=criteria, priority=priority))
        s.commit()

@asynccontextmanager
async def lifespan(app: FastAPI):
    enable_sqlite_wal()
    initialize_event_search_index()
    initialize_default_rules()
    initialize_compliance_catalog()
    yield

app = FastAPI(title="SentinelX SIEM API", version="1.0.0", description="Local-first security event ingestion, detection, and incident workflow API.", lifespan=lifespan)
allowed = __import__("os").environ.get("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",")
app.add_middleware(CORSMiddleware, allow_origins=allowed, allow_credentials=False, allow_methods=["GET", "POST", "PATCH", "DELETE"], allow_headers=["Content-Type", "Authorization", "X-Setup-Token"])

@app.middleware("http")
async def limit_request_size(request: Request, call_next):
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > 4 * 1024 * 1024:
        return JSONResponse(status_code=413, content={"detail": "Request body exceeds 4 MiB limit"})
    return await call_next(request)

ADMIN_ONLY = (("PATCH", "/api/rules/"), ("POST", "/api/sources"), ("PATCH", "/api/sources/"), ("POST", "/api/events"), ("GET", "/api/v1/users"), ("POST", "/api/v1/users"), ("GET", "/api/v1/audit"))
ANALYST_WRITE = (("PATCH", "/api/alerts/"), ("POST", "/api/alerts/"))
COMPLIANCE_MANAGERS = {"administrator", "compliance_manager"}
COMPLIANCE_ASSESSORS = COMPLIANCE_MANAGERS | {"assessor"}
COMPLIANCE_REVIEWERS = {"administrator", "reviewer"}
COMPLIANCE_READERS = {"administrator", "compliance_manager", "assessor", "reviewer", "soc_analyst", "auditor", "viewer"}

@app.middleware("http")
async def authenticate_dashboard_api(request: Request, call_next):
    path = request.url.path
    public = request.method.upper() == "OPTIONS" or path == "/api/health" or path in {"/api/v1/auth/login", "/api/v1/auth/bootstrap"} or path.startswith("/api/v1/agents/")
    if path.startswith("/api/") and not public:
        authorization = request.headers.get("authorization", "")
        token = authorization[7:] if authorization.startswith("Bearer ") else ""
        token_digest = hash_secret(token) if token else ""
        with SessionLocal() as s:
            session = s.get(UserSession, token_digest) if token_digest else None
            user = s.get(User, session.user_id) if session else None
            if not session or not user or not user.active or session.expires_at < datetime.utcnow():
                return JSONResponse(status_code=401, content={"detail": "Sign in required"})
            request.state.user_id = user.id
            request.state.username = user.username
            request.state.role = user.role
            method = request.method.upper()
            required_role = None
            if any(method == m and path.startswith(prefix) for m, prefix in ADMIN_ONLY): required_role = "administrator"
            elif any(method == m and path.startswith(prefix) for m, prefix in ANALYST_WRITE): required_role = "soc_analyst"
            if required_role == "administrator" and user.role != "administrator":
                return JSONResponse(status_code=403, content={"detail": "Administrator role required"})
            if required_role == "soc_analyst" and user.role not in {"soc_analyst", "administrator"}:
                return JSONResponse(status_code=403, content={"detail": "SOC Analyst role required"})
    return await call_next(request)

def db():
    s = SessionLocal()
    try: yield s
    finally: s.close()

class EventIn(BaseModel):
    timestamp: datetime | None = None
    source_type: str = "json"
    hostname: str = "unknown"
    username: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    destination_port: int | None = Field(default=None, ge=1, le=65535)
    category: str = "system"
    action: str = "observed"
    severity: str = "Info"
    message: str = Field(min_length=1, max_length=10000)
    parsed: dict = Field(default_factory=dict)

class SourceIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    source_type: str
    hostname: str = "unknown"

class StatusIn(BaseModel):
    status: str
    assignee: str | None = None

class NoteIn(BaseModel):
    analyst: str = Field(min_length=1, max_length=120)
    body: str = Field(min_length=1, max_length=4000)

class RuleIn(BaseModel):
    enabled: bool | None = None
    threshold: int | None = Field(default=None, ge=1, le=10000)
    window_minutes: int | None = Field(default=None, ge=1, le=1440)

class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=120)
    password: str = Field(min_length=1, max_length=256)

class BootstrapIn(LoginIn):
    username: str = Field(min_length=3, max_length=120, pattern=r"^[A-Za-z0-9_.@-]+$")
    password: str = Field(min_length=12, max_length=256)

class UserIn(BootstrapIn):
    role: str = "viewer"

class FrameworkCreate(BaseModel):
    framework_key: str = Field(min_length=2, max_length=100, pattern=r"^[a-z0-9][a-z0-9._-]+$")
    name: str = Field(min_length=2, max_length=200)
    version: str = Field(min_length=1, max_length=80)
    source_url: str = Field(min_length=8, max_length=1000)
    license_note: str = Field(default="Custom framework; verify source authorization.", max_length=1000)

class FrameworkControlCreate(BaseModel):
    control_key: str = Field(min_length=1, max_length=120)
    title: str = Field(min_length=1, max_length=500)
    description: str = Field(default="", max_length=5000)
    source_ref: str = Field(default="", max_length=1000)

class InternalControlCreate(BaseModel):
    control_key: str = Field(min_length=2, max_length=100, pattern=r"^[A-Za-z0-9._-]+$")
    title: str = Field(min_length=2, max_length=300)
    description: str = Field(min_length=2, max_length=5000)
    scope: str = Field(default="", max_length=5000)
    criteria: str = Field(default="", max_length=5000)
    owner: str | None = Field(default=None, max_length=120)
    priority: str = "Medium"
    applicable: bool = True

class InternalControlUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=2, max_length=300)
    description: str | None = Field(default=None, min_length=2, max_length=5000)
    scope: str | None = Field(default=None, max_length=5000)
    criteria: str | None = Field(default=None, max_length=5000)
    owner: str | None = Field(default=None, max_length=120)
    priority: str | None = None
    applicable: bool | None = None
    active: bool | None = None

class ControlMappingCreate(BaseModel):
    framework_control_id: str
    rationale: str = Field(min_length=10, max_length=3000)
    mapping_source: str = Field(min_length=2, max_length=300)
    confidence: int = Field(default=50, ge=0, le=100)

class AssessmentCreate(BaseModel):
    status: str
    rationale: str = Field(min_length=5, max_length=5000)
    method: str = Field(min_length=2, max_length=200)
    evidence_ids: list[str] = Field(default_factory=list, max_length=100)
    next_due: datetime | None = None

class ReviewDecision(BaseModel):
    decision: str
    comments: str = Field(default="", max_length=3000)

class FindingCreate(BaseModel):
    title: str = Field(min_length=2, max_length=300)
    severity: str
    assets: list[str] = Field(default_factory=list, max_length=100)
    evidence_ids: list[str] = Field(default_factory=list, max_length=100)
    reproduction_notes: str = Field(default="", max_length=5000)
    recommendation: str = Field(default="", max_length=5000)
    owner: str | None = Field(default=None, max_length=120)
    due_date: datetime | None = None

class FindingUpdate(BaseModel):
    status: str | None = None
    owner: str | None = Field(default=None, max_length=120)
    due_date: datetime | None = None
    verification_evidence: list[str] | None = Field(default=None, max_length=100)
    closure_approval: str | None = Field(default=None, max_length=120)

class RemediationCreate(BaseModel):
    title: str = Field(min_length=2, max_length=300)
    owner: str | None = Field(default=None, max_length=120)
    due_date: datetime | None = None

class RemediationUpdate(BaseModel):
    status: str
    owner: str | None = Field(default=None, max_length=120)
    due_date: datetime | None = None

class EvidenceReview(BaseModel):
    decision: str
    comment: str = Field(default="", max_length=1000)

class EnrollIn(BaseModel):
    hostname: str = Field(min_length=1, max_length=255)
    operating_system: str = Field(min_length=1, max_length=40)
    collector_version: str = Field(default="1.0.0", max_length=40)

class AgentEvent(EventIn):
    external_id: str | None = Field(default=None, max_length=255)

class BatchIn(BaseModel):
    batch_id: str = Field(min_length=16, max_length=80)
    events: list[AgentEvent] = Field(min_length=1, max_length=100)

def hash_secret(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()

def password_hash(password: str, salt: bytes | None = None) -> tuple[str, str]:
    salt = salt or secrets.token_bytes(16)
    value = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return salt.hex(), value.hex()

def password_matches(password: str, salt_hex: str, expected_hex: str) -> bool:
    _, candidate = password_hash(password, bytes.fromhex(salt_hex))
    return hmac.compare_digest(candidate, expected_hex)

def require_agent(authorization: str | None, s: Session) -> Agent:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Agent bearer credential required")
    credential_hash = hash_secret(authorization[7:])
    agent = s.scalar(select(Agent).where(Agent.credential_hash == credential_hash, Agent.active == True))
    if not agent: raise HTTPException(401, "Invalid or revoked agent credential")
    return agent

def require_admin(authorization: str | None, s: Session, action: str, target: str):
    expected = os.environ.get("SENTINELX_ADMIN_TOKEN")
    if not expected:
        audit_action(s, "unknown", action, target, "rejected: administrator token is not configured")
        s.commit()
        raise HTTPException(503, "Administrative API token is not configured")
    if not authorization or not authorization.startswith("Bearer ") or not hmac.compare_digest(hash_secret(authorization[7:]), hash_secret(expected)):
        audit_action(s, "unknown", action, target, "rejected: invalid administrator credential")
        s.commit()
        raise HTTPException(401, "Administrator bearer credential required")

def audit_action(s: Session, actor: str, action: str, target: str, outcome: str):
    """Record security-relevant API actions without storing bearer credentials."""
    s.add(AuditRecord(actor=actor[:120], action=action[:120], target=target[:255], outcome=outcome[:1000]))

def normalize(raw: EventIn) -> Event:
    ts = raw.timestamp or datetime.now(timezone.utc)
    if ts.tzinfo is None: ts = ts.replace(tzinfo=timezone.utc)
    severity = raw.severity.title()
    if severity not in {"Critical", "High", "Medium", "Low", "Info"}: severity = "Info"
    # SQLite drops timezone metadata; store naive UTC consistently and add UTC on output.
    return Event(timestamp=ts.astimezone(timezone.utc).replace(tzinfo=None), source_type=raw.source_type[:40], hostname=raw.hostname[:255], username=(raw.username[:255] if raw.username else None), source_ip=raw.source_ip[:64] if raw.source_ip else None, destination_ip=raw.destination_ip[:64] if raw.destination_ip else None, destination_port=raw.destination_port, category=raw.category[:80], action=raw.action[:80], severity=severity, message=raw.message, parsed=json.dumps(raw.parsed, ensure_ascii=False))

def detect(s: Session, ev: Event):
    if not ev.source_ip: return
    rules = {r.id: r for r in s.scalars(select(Rule).where(Rule.enabled)).all()}
    checks = []
    failed = ev.action.lower() in {"failure", "failed", "denied", "login_failed"} and ev.category.lower() in {"auth", "authentication", "login"}
    if failed:
        for rid in ("brute_force", "password_spray"):
            r = rules.get(rid)
            if r:
                since = ev.timestamp - timedelta(minutes=r.window_minutes)
                q = select(Event).where(Event.source_ip == ev.source_ip, Event.timestamp >= since, Event.timestamp <= ev.timestamp, Event.category.in_(["auth", "authentication", "login"]), Event.action.in_(["failure", "failed", "denied", "login_failed"]))
                events = list(s.scalars(q).all())
                if rid == "brute_force" and len(events) >= r.threshold: checks.append((r, events, f"{len(events)} failed logins from {ev.source_ip} within {r.window_minutes} minutes."))
                if rid == "password_spray" and len({x.username for x in events if x.username}) >= r.threshold: checks.append((r, events, f"Failures from {ev.source_ip} affected {len({x.username for x in events if x.username})} usernames."))
        r = rules.get("login_after_failures")
        if r and ev.action.lower() in {"success", "successful", "allowed", "login_success"} and ev.username:
            since = ev.timestamp - timedelta(minutes=r.window_minutes)
            events = list(s.scalars(select(Event).where(Event.source_ip == ev.source_ip, Event.username == ev.username, Event.timestamp >= since, Event.timestamp <= ev.timestamp, Event.action.in_(["failure", "failed", "denied", "login_failed"]))).all())
            if len(events) >= r.threshold: checks.append((r, events + [ev], f"Successful login for {ev.username} followed {len(events)} failures from {ev.source_ip}."))
    if ev.category.lower() in {"web", "http", "web_access"}:
        r = rules.get("web_scan")
        if r:
            since = ev.timestamp - timedelta(minutes=r.window_minutes)
            events = list(s.scalars(select(Event).where(Event.source_ip == ev.source_ip, Event.category.in_(["web", "http", "web_access"]), Event.timestamp >= since, Event.timestamp <= ev.timestamp).all()))
            if len(events) >= r.threshold or re.search(r"/\.env|/admin|/wp-login|/phpmyadmin|/etc/passwd", ev.message, re.I): checks.append((r, events or [ev], f"{len(events)} web requests observed; request matched a sensitive path or exceeded threshold."))
    if ev.category.lower() in {"firewall", "network"}:
        r = rules.get("port_scan")
        if r:
            since = ev.timestamp - timedelta(minutes=r.window_minutes)
            events = list(s.scalars(select(Event).where(Event.source_ip == ev.source_ip, Event.category.in_(["firewall", "network"]), Event.timestamp >= since, Event.timestamp <= ev.timestamp).all()))
            if len({x.destination_port for x in events if x.destination_port}) >= r.threshold: checks.append((r, events, f"{len({x.destination_port for x in events if x.destination_port})} distinct destination ports contacted from {ev.source_ip}."))
    if ev.category.lower() in {"privilege", "account_change"}:
        r = rules.get("privileged_change")
        if r: checks.append((r, [ev], "Privileged account or administrative group change observed."))
    if ev.category.lower() == "audit":
        r = rules.get("audit_interference")
        if r: checks.append((r, [ev], "An event indicating audit policy modification or security log clearing was observed."))
    for rule, evidence, explanation in checks:
        first = min(x.timestamp for x in evidence); last = max(x.timestamp for x in evidence)
        exists = s.scalar(select(Alert).where(Alert.rule_id == rule.id, Alert.source_ip == ev.source_ip, Alert.status.in_(["New", "Investigating"])))
        if exists:
            exists.last_seen = last; exists.event_count = max(exists.event_count, len(evidence)); exists.evidence_ids = json.dumps(sorted(set(json.loads(exists.evidence_ids) + [x.id for x in evidence]))); exists.explanation = explanation; exists.updated_at = datetime.now(timezone.utc)
        else:
            s.add(Alert(rule_id=rule.id, rule_name=rule.name, severity=rule.severity, first_seen=first, last_seen=last, source_ip=ev.source_ip, username=ev.username, event_count=len(evidence), explanation=explanation, evidence_ids=json.dumps([x.id for x in evidence]), recommendations="Review supporting events and verify the activity with the account owner. Contain affected credentials or host if unauthorized.", status="New"))

@app.get("/api/health")
def health(s: Session = Depends(db)): return {"status": "ok", "database": "connected", "events": s.scalar(select(func.count()).select_from(Event))}

LOGIN_FAILURES: dict[str, list[float]] = {}

@app.post("/api/v1/auth/bootstrap", status_code=201)
def bootstrap_admin(payload: BootstrapIn, x_setup_token: str | None = Header(default=None), s: Session = Depends(db)):
    expected = os.environ.get("SENTINELX_BOOTSTRAP_TOKEN")
    if not expected: raise HTTPException(503, "Administrator bootstrap is not configured")
    if not x_setup_token or not hmac.compare_digest(hash_secret(x_setup_token), hash_secret(expected)):
        raise HTTPException(401, "Invalid setup token")
    if s.scalar(select(func.count()).select_from(User)):
        raise HTTPException(409, "Bootstrap is only available before the first user is created")
    salt, digest = password_hash(payload.password)
    user = User(username=payload.username, password_salt=salt, password_hash=digest, role="administrator")
    s.add(user); s.flush(); s.add(AuditRecord(actor=user.username, action="bootstrap_admin", target=user.id, outcome="created")); s.commit()
    return {"id":user.id,"username":user.username,"role":user.role}

@app.post("/api/v1/auth/login")
def login(payload: LoginIn, request: Request, s: Session = Depends(db)):
    peer = request.client.host if request.client else "unknown"
    now = time.time()
    attempts = [t for t in LOGIN_FAILURES.get(peer, []) if now - t < 300]
    if len(attempts) >= 5:
        s.add(AuditRecord(actor=payload.username[:120], action="login", target=peer, outcome="rate_limited")); s.commit()
        raise HTTPException(429, "Too many login attempts; try again in five minutes")
    user = s.scalar(select(User).where(User.username == payload.username, User.active == True))
    valid = password_matches(payload.password, user.password_salt, user.password_hash) if user else False
    if not valid:
        attempts.append(now); LOGIN_FAILURES[peer] = attempts
        s.add(AuditRecord(actor=payload.username[:120], action="login", target=peer, outcome="rejected")); s.commit()
        raise HTTPException(401, "Invalid username or password")
    LOGIN_FAILURES.pop(peer, None)
    token = secrets.token_urlsafe(48)
    s.add(UserSession(token_hash=hash_secret(token), user_id=user.id, expires_at=datetime.utcnow()+timedelta(hours=8)))
    s.add(AuditRecord(actor=user.username, action="login", target=peer, outcome="success")); s.commit()
    return {"access_token":token,"token_type":"bearer","expires_in":28800,"user":{"id":user.id,"username":user.username,"role":user.role}}

@app.get("/api/v1/auth/me")
def current_user(request: Request):
    return {"id":request.state.user_id,"username":request.state.username,"role":request.state.role}

@app.post("/api/v1/auth/logout", status_code=204)
def logout(request: Request, authorization: str | None = Header(default=None), s: Session = Depends(db)):
    token = authorization[7:] if authorization and authorization.startswith("Bearer ") else ""
    session = s.get(UserSession, hash_secret(token)) if token else None
    if session: s.delete(session)
    s.add(AuditRecord(actor=request.state.username, action="logout", target=request.state.user_id, outcome="success")); s.commit()

@app.get("/api/v1/users")
def list_users(s: Session = Depends(db)):
    return [{"id":u.id,"username":u.username,"role":u.role,"active":u.active,"created_at":u.created_at.isoformat()} for u in s.scalars(select(User).order_by(User.username)).all()]

@app.post("/api/v1/users", status_code=201)
def add_user(payload: UserIn, request: Request, s: Session = Depends(db)):
    if payload.role not in {"administrator","compliance_manager","assessor","reviewer","soc_analyst","auditor","viewer"}: raise HTTPException(422,"Invalid role")
    if s.scalar(select(User).where(User.username==payload.username)): raise HTTPException(409,"Username already exists")
    salt,digest=password_hash(payload.password); user=User(username=payload.username,password_salt=salt,password_hash=digest,role=payload.role)
    s.add(user); s.flush(); s.add(AuditRecord(actor=request.state.username,action="user_created",target=user.id,outcome=payload.role)); s.commit()
    return {"id":user.id,"username":user.username,"role":user.role}

@app.get("/api/v1/audit")
def audit_events(limit:int=Query(100,ge=1,le=500),s:Session=Depends(db)):
    rows=s.scalars(select(AuditRecord).order_by(AuditRecord.created_at.desc()).limit(limit)).all()
    return [{"id":r.id,"timestamp":r.created_at.isoformat(),"actor":r.actor,"action":r.action,"target":r.target,"outcome":r.outcome} for r in rows]

COMPLIANCE_STATUSES = {"Compliant", "Partially Compliant", "Non-Compliant", "Not Assessed", "Not Applicable", "Insufficient Evidence"}
ASSESSABLE_STATUSES = {"Compliant", "Partially Compliant", "Non-Compliant", "Insufficient Evidence"}
EVIDENCE_DIR = Path(os.environ.get("SENTINELX_EVIDENCE_DIR") or str(Path(__file__).resolve().parent.parent / "compliance-evidence")).resolve()
MAX_EVIDENCE_BYTES = 3 * 1024 * 1024
ALLOWED_EVIDENCE_TYPES = {".pdf", ".csv", ".json", ".txt", ".log"}
WAZUH_CACHE: dict = {"expires": 0.0, "value": None}

def require_compliance_role(request: Request, allowed: set[str]):
    if getattr(request.state, "role", None) not in allowed:
        raise HTTPException(403, "Your SentinelX role cannot perform this compliance action")

def _list_json(value: str | None) -> list:
    try: return json.loads(value or "[]")
    except (TypeError, json.JSONDecodeError): return []

def _latest_approved_assessments(s: Session, control_ids: list[str] | None = None) -> dict[str, ControlAssessment]:
    query = select(ControlAssessment).where(ControlAssessment.review_status == "Approved").order_by(ControlAssessment.assessed_at.desc())
    if control_ids is not None:
        if not control_ids: return {}
        query = query.where(ControlAssessment.internal_control_id.in_(control_ids))
    latest = {}
    for assessment in s.scalars(query).all():
        latest.setdefault(assessment.internal_control_id, assessment)
    return latest

def _evidence_payload(e: EvidenceRecord) -> dict:
    summary=None
    if e.automated and e.summary_json:
        try:
            stored=json.loads(e.summary_json)
            # Only expose bounded, known summary fields; never return arbitrary stored JSON.
            if stored.get("kind")=="bounded_alert_summary":
                summary={"kind":"bounded_alert_summary","total":stored.get("total"),"collected_at":stored.get("collected_at"),"interpretation":stored.get("interpretation"),"alerts":[{"timestamp":a.get("timestamp"),"rule_id":a.get("rule_id"),"rule_level":a.get("rule_level"),"description":a.get("description"),"agent_id":a.get("agent_id"),"agent_name":a.get("agent_name")} for a in stored.get("alerts",[])[:500] if isinstance(a,dict)]}
            elif "agents" in stored and "operating_systems" in stored:
                summary={"kind":"agent_inventory","collected_at":stored.get("collected_at"),"agents":stored.get("agents"),"operating_systems":stored.get("operating_systems"),"groups":stored.get("groups")}
        except (ValueError,TypeError,AttributeError):
            summary=None
    return {"id":e.id,"control_id":e.internal_control_id,"type":e.evidence_type,"source":e.source,"collected_at":e.collected_at.isoformat(),"owner":e.owner,"asset":e.asset,"reference":e.reference,"sha256":e.integrity_sha256,"original_name":e.original_name,"automated":e.automated,"review_status":e.review_status,"created_at":e.created_at.isoformat(),"download_available":bool(e.storage_key),"summary":summary}

def _assessment_payload(a: ControlAssessment) -> dict:
    return {"id":a.id,"control_id":a.internal_control_id,"status":a.status,"rationale":a.rationale,"method":a.method,"evidence_ids":_list_json(a.evidence_ids),"assessor":a.assessor,"review_status":a.review_status,"reviewer":a.reviewer,"review_comments":a.review_comments,"assessed_at":a.assessed_at.isoformat(),"next_due":a.next_due.isoformat() if a.next_due else None}

def _mapping_payload(s: Session, m: ControlMapping) -> dict:
    item=s.get(FrameworkControl,m.framework_control_id)
    version=s.get(FrameworkVersion,item.framework_version_id) if item else None
    framework=s.get(ComplianceFramework,version.framework_id) if version else None
    return {"id":m.id,"internal_control_id":m.internal_control_id,"framework_id":framework.id if framework else None,"framework":framework.name if framework else "Unknown framework","version":version.version if version else "Unknown","requirement_id":item.control_key if item else "Unknown","title":item.title if item else "Unknown","source_ref":item.source_ref if item else "","rationale":m.rationale,"mapping_source":m.mapping_source,"confidence":m.confidence,"status":m.status,"reviewer":m.reviewer,"reviewed_at":m.reviewed_at.isoformat() if m.reviewed_at else None}

def _finding_payload(f: ComplianceFinding) -> dict:
    return {"id":f.id,"control_id":f.internal_control_id,"title":f.title,"severity":f.severity,"assets":_list_json(f.assets),"evidence_ids":_list_json(f.evidence_ids),"reproduction_notes":f.reproduction_notes,"recommendation":f.recommendation,"owner":f.owner,"due_date":f.due_date.isoformat() if f.due_date else None,"status":f.status,"verification_evidence":_list_json(f.verification_evidence),"closure_approval":f.closure_approval,"created_at":f.created_at.isoformat(),"updated_at":f.updated_at.isoformat()}

def _score_counts(controls: list[InternalSecurityControl], latest: dict[str, ControlAssessment]) -> dict:
    counts={status:0 for status in COMPLIANCE_STATUSES}
    applicable=0
    for control in controls:
        status=(latest[control.id].status if control.id in latest else "Not Assessed") if control.applicable else "Not Applicable"
        if status in counts: counts[status]+=1
        if control.applicable and status != "Not Applicable": applicable+=1
    assessed=sum(counts[x] for x in ASSESSABLE_STATUSES)
    score=round((counts["Compliant"] + 0.5*counts["Partially Compliant"]) * 100 / assessed, 1) if assessed else None
    return {"applicable_controls":applicable,"assessed_controls":assessed,"unassessed_controls":counts["Not Assessed"],"not_applicable_controls":counts["Not Applicable"],"compliant_controls":counts["Compliant"],"partially_compliant_controls":counts["Partially Compliant"],"non_compliant_controls":counts["Non-Compliant"],"insufficient_evidence_controls":counts["Insufficient Evidence"],"score":score,"formula":"(Compliant + 0.5 × Partially Compliant) / Assessed applicable controls × 100; Insufficient Evidence scores 0. Not Assessed and Not Applicable are excluded.","calculated_at":datetime.now(timezone.utc).isoformat()}

def _save_compliance_snapshot(s: Session):
    controls=s.scalars(select(InternalSecurityControl).where(InternalSecurityControl.active == True)).all()
    latest=_latest_approved_assessments(s,[c.id for c in controls])
    result=_score_counts(controls,latest)
    s.add(ComplianceSnapshot(applicable=result["applicable_controls"],assessed=result["assessed_controls"],compliant=result["compliant_controls"],partial=result["partially_compliant_controls"],non_compliant=result["non_compliant_controls"],insufficient_evidence=result["insufficient_evidence_controls"],score=result["score"]))

def _control_payload(s: Session, control: InternalSecurityControl, latest: ControlAssessment | None = None) -> dict:
    assessment=latest or _latest_approved_assessments(s,[control.id]).get(control.id)
    evidence=s.scalars(select(EvidenceRecord).where(EvidenceRecord.internal_control_id==control.id,EvidenceRecord.review_status!="Deleted").order_by(EvidenceRecord.collected_at.desc()).limit(20)).all()
    newest=evidence[0] if evidence else None
    freshness="not_collected" if not newest else ("fresh" if (datetime.now(timezone.utc).replace(tzinfo=None)-newest.collected_at.replace(tzinfo=None)).days<=30 else "stale")
    mappings=s.scalars(select(ControlMapping).where(ControlMapping.internal_control_id==control.id).order_by(ControlMapping.created_at.desc())).all()
    findings_count=s.scalar(select(func.count()).select_from(ComplianceFinding).where(ComplianceFinding.internal_control_id==control.id,ComplianceFinding.status.in_(["Open","Investigating","Remediating"]))) or 0
    return {"id":control.id,"control_key":control.control_key,"title":control.title,"description":control.description,"scope":control.scope,"criteria":control.criteria,"owner":control.owner,"priority":control.priority,"applicable":control.applicable,"active":control.active,"status":assessment.status if assessment else "Not Assessed","assessment":_assessment_payload(assessment) if assessment else None,"evidence_freshness":freshness,"last_evidence_at":newest.collected_at.isoformat() if newest else None,"last_assessed_at":assessment.assessed_at.isoformat() if assessment else None,"next_due":assessment.next_due.isoformat() if assessment and assessment.next_due else None,"mapping_count":len(mappings),"mappings":[_mapping_payload(s,m) for m in mappings],"open_findings":findings_count}

def _compliance_overview(s: Session) -> dict:
    controls=s.scalars(select(InternalSecurityControl).where(InternalSecurityControl.active == True).order_by(InternalSecurityControl.control_key)).all()
    latest=_latest_approved_assessments(s,[c.id for c in controls])
    counts=_score_counts(controls,latest)
    open_findings=s.scalar(select(func.count()).select_from(ComplianceFinding).where(ComplianceFinding.status.in_(["Open","Investigating","Remediating"]))) or 0
    overdue=s.scalar(select(func.count()).select_from(RemediationTask).where(RemediationTask.status.not_in(["Done","Cancelled"]),RemediationTask.due_date.is_not(None),RemediationTask.due_date<datetime.now(timezone.utc))) or 0
    overdue+=s.scalar(select(func.count()).select_from(ComplianceFinding).where(ComplianceFinding.status.not_in(["Resolved","Accepted"]),ComplianceFinding.due_date.is_not(None),ComplianceFinding.due_date<datetime.now(timezone.utc))) or 0
    last_assessment=max((a.assessed_at for a in latest.values()),default=None)
    evidence=s.scalar(select(func.max(EvidenceRecord.collected_at)).where(EvidenceRecord.review_status!="Deleted"))
    freshness="not_collected" if evidence is None else ("fresh" if (datetime.now(timezone.utc).replace(tzinfo=None)-evidence.replace(tzinfo=None)).days<=30 else "stale")
    frameworks=s.scalars(select(ComplianceFramework).where(ComplianceFramework.active==True).order_by(ComplianceFramework.name)).all()
    framework_rows=[]
    for framework in frameworks:
        versions=s.scalars(select(FrameworkVersion).where(FrameworkVersion.framework_id==framework.id).order_by(FrameworkVersion.created_at.desc())).all()
        version_rows=[]
        for version in versions:
            requirement_count=s.scalar(select(func.count()).select_from(FrameworkControl).where(FrameworkControl.framework_version_id==version.id)) or 0
            mappings=s.scalar(select(func.count(func.distinct(ControlMapping.framework_control_id))).select_from(ControlMapping).join(FrameworkControl,ControlMapping.framework_control_id==FrameworkControl.id).where(FrameworkControl.framework_version_id==version.id,ControlMapping.status.in_(["Reviewed","Approved"]))) or 0
            version_rows.append({"id":version.id,"version":version.version,"source_url":version.source_url,"requirements":requirement_count,"reviewed_mappings":mappings,"coverage_percent":round(mappings*100/requirement_count,1) if requirement_count else None})
        framework_rows.append({"id":framework.id,"framework_key":framework.framework_key,"name":framework.name,"source_url":framework.source_url,"license_note":framework.license_note,"custom":framework.custom,"versions":version_rows})
    trend=s.scalars(select(ComplianceSnapshot).order_by(ComplianceSnapshot.calculated_at.desc()).limit(20)).all()
    trend.reverse()
    return {**counts,"open_findings":open_findings,"overdue_remediation":overdue,"last_assessment_at":last_assessment.isoformat() if last_assessment else None,"evidence_freshness":freshness,"frameworks":framework_rows,"trend":[{"calculated_at":x.calculated_at.isoformat(),"score":x.score,"assessed":x.assessed,"applicable":x.applicable} for x in trend],"certification_notice":"Internal assessment aid only. A score is not a certification, independent audit opinion, or legal compliance determination."}

def fetch_wazuh_summary(force: bool=False) -> dict:
    if not force and WAZUH_CACHE["value"] is not None and time.monotonic() < WAZUH_CACHE["expires"]:
        return WAZUH_CACHE["value"]
    base=os.environ.get("WAZUH_API_URL", "").strip()
    username=os.environ.get("WAZUH_API_USER", "")
    password=os.environ.get("WAZUH_API_PASSWORD", "")
    now=datetime.now(timezone.utc).isoformat()
    if not base or not username or not password:
        result={"status":"unavailable","reason":"Wazuh API credentials are not configured","last_checked":now,"agents":None}
    else:
        parsed=urllib.parse.urlsplit(base)
        local=parsed.hostname in {"localhost","127.0.0.1","::1"}
        if parsed.scheme != "https" and not local:
            result={"status":"unavailable","reason":"Remote Wazuh API connections require HTTPS","last_checked":now,"agents":None}
        else:
            try:
                context=ssl.create_default_context(cafile=os.environ.get("WAZUH_API_CA_BUNDLE") or None)
                root=base.rstrip("/")+"/"
                credentials=base64.b64encode(f"{username}:{password}".encode()).decode()
                login=urllib.request.Request(urllib.parse.urljoin(root,"security/user/authenticate?raw=true"),method="POST",headers={"Authorization":"Basic "+credentials,"Content-Length":"0"})
                with urllib.request.urlopen(login,context=context,timeout=8) as response:
                    token=response.read(16_384).decode("utf-8").strip().strip('"')
                if not token: raise RuntimeError("Wazuh API authentication returned no token")
                request=urllib.request.Request(urllib.parse.urljoin(root,"agents/summary"),headers={"Authorization":"Bearer "+token,"Accept":"application/json"})
                with urllib.request.urlopen(request,context=context,timeout=8) as response:
                    data=json.loads(response.read(1_000_000).decode("utf-8"))
                if data.get("error",0) != 0: raise RuntimeError("Wazuh API returned an error")
                summary=data.get("data",{})
                result={"status":"connected","reason":None,"last_checked":now,"agents":summary.get("status",{}),"operating_systems":summary.get("os",{}),"groups":summary.get("groups",{})}
            except Exception as exc:
                result={"status":"error","reason":f"Wazuh API request failed ({type(exc).__name__})","last_checked":now,"agents":None}
    WAZUH_CACHE.update(value=result,expires=time.monotonic()+30)
    return result

def fetch_wazuh_alert_summary(limit: int=100) -> dict:
    """Fetch a bounded Wazuh alert summary; these records are leads, not control verdicts."""
    base=os.environ.get("WAZUH_API_URL", "").strip()
    username=os.environ.get("WAZUH_API_USER", "")
    password=os.environ.get("WAZUH_API_PASSWORD", "")
    now=datetime.now(timezone.utc).isoformat()
    if not base or not username or not password:
        return {"status":"unavailable","reason":"Wazuh API credentials are not configured","last_checked":now,"total":None,"alerts":None}
    parsed=urllib.parse.urlsplit(base)
    if parsed.scheme!="https" and parsed.hostname not in {"localhost","127.0.0.1","::1"}:
        return {"status":"unavailable","reason":"Remote Wazuh API connections require HTTPS","last_checked":now,"total":None,"alerts":None}
    try:
        context=ssl.create_default_context(cafile=os.environ.get("WAZUH_API_CA_BUNDLE") or None)
        root=base.rstrip("/")+"/"
        credentials=base64.b64encode(f"{username}:{password}".encode()).decode()
        login=urllib.request.Request(urllib.parse.urljoin(root,"security/user/authenticate?raw=true"),method="POST",headers={"Authorization":"Basic "+credentials,"Content-Length":"0"})
        with urllib.request.urlopen(login,context=context,timeout=8) as response:
            token=response.read(16_384).decode("utf-8").strip().strip('"')
        if not token: raise RuntimeError("Wazuh API authentication returned no token")
        endpoint=urllib.parse.urljoin(root,os.environ.get("WAZUH_ALERTS_PATH","security/alerts").lstrip("/"))
        query=urllib.parse.urlencode({"limit":max(1,min(limit,500)),"sort":"-timestamp"})
        request=urllib.request.Request(endpoint+"?"+query,headers={"Authorization":"Bearer "+token,"Accept":"application/json"})
        with urllib.request.urlopen(request,context=context,timeout=8) as response:
            data=json.loads(response.read(2_000_000).decode("utf-8"))
        if data.get("error",0)!=0: raise RuntimeError("Wazuh API returned an error")
        payload=data.get("data",{})
        raw_alerts=payload.get("affected_items",[])
        # Whitelist fields; avoid persisting full raw alerts or arbitrary user data.
        alerts=[{"timestamp":a.get("timestamp"),"rule_id":(a.get("rule") or {}).get("id"),"rule_level":(a.get("rule") or {}).get("level"),"description":(a.get("rule") or {}).get("description"),"agent_id":(a.get("agent") or {}).get("id"),"agent_name":(a.get("agent") or {}).get("name"),"location":a.get("location")} for a in raw_alerts if isinstance(a,dict)]
        return {"status":"connected","reason":None,"last_checked":now,"total":payload.get("total_affected_items",len(alerts)),"alerts":alerts}
    except Exception as exc:
        return {"status":"error","reason":f"Wazuh alert query failed ({type(exc).__name__})","last_checked":now,"total":None,"alerts":None}

@app.get("/api/compliance/overview")
def compliance_overview(request: Request, s: Session=Depends(db)):
    require_compliance_role(request,COMPLIANCE_READERS)
    return _compliance_overview(s)

@app.get("/api/compliance/wazuh")
def compliance_wazuh(request: Request):
    require_compliance_role(request,COMPLIANCE_READERS)
    return {**fetch_wazuh_summary(),"alert_summary_status":fetch_wazuh_alert_summary(1)["status"]}

@app.get("/api/compliance/frameworks")
def compliance_frameworks(request: Request, s: Session=Depends(db)):
    require_compliance_role(request,COMPLIANCE_READERS)
    return _compliance_overview(s)["frameworks"]

@app.post("/api/compliance/frameworks",status_code=201)
def add_compliance_framework(payload: FrameworkCreate, request: Request, s: Session=Depends(db)):
    require_compliance_role(request,COMPLIANCE_MANAGERS)
    if s.scalar(select(ComplianceFramework).where(ComplianceFramework.framework_key==payload.framework_key)):
        raise HTTPException(409,"Framework key already exists")
    framework=ComplianceFramework(framework_key=payload.framework_key,name=payload.name,source_url=payload.source_url,license_note=payload.license_note,custom=True)
    s.add(framework);s.flush()
    version=FrameworkVersion(framework_id=framework.id,version=payload.version,source_url=payload.source_url,provenance="Custom framework metadata supplied by an administrator")
    s.add(version);audit_action(s,request.state.username,"compliance_framework_created",framework.id,json.dumps({"key":payload.framework_key,"version":payload.version}));s.commit()
    return {"id":framework.id,"framework_key":framework.framework_key,"name":framework.name,"version":{"id":version.id,"version":version.version},"source_url":framework.source_url,"custom":True}

@app.post("/api/compliance/frameworks/{framework_id}/versions/{version_id}/controls/import")
async def import_framework_catalog(framework_id: str, version_id: str, request: Request, file: UploadFile=File(...), s: Session=Depends(db)):
    require_compliance_role(request,COMPLIANCE_MANAGERS)
    version=s.get(FrameworkVersion,version_id)
    if not version or version.framework_id!=framework_id: raise HTTPException(404,"Framework version not found")
    data=await file.read(2*1024*1024+1)
    if len(data)>2*1024*1024: raise HTTPException(413,"Catalog CSV must be 2 MiB or smaller")
    try:
        reader=csv.DictReader(io.StringIO(data.decode("utf-8-sig")))
        required={"control_id","title","description","source_ref"}
        if not reader.fieldnames or not required.issubset(set(reader.fieldnames)): raise ValueError("Required CSV columns: control_id,title,description,source_ref")
        rows=[]
        for row in reader:
            if len(rows)>=5000: raise ValueError("A catalog may contain at most 5,000 controls")
            control_key=(row.get("control_id") or "").strip()
            title=(row.get("title") or "").strip()
            if not control_key or not title: raise ValueError("Each row requires control_id and title")
            if len(control_key)>120 or len(title)>500 or len(row.get("description") or "")>5000 or len(row.get("source_ref") or "")>1000: raise ValueError("A catalog field exceeds its permitted length")
            rows.append((control_key,title,(row.get("description") or "")[:5000],(row.get("source_ref") or "")[:1000]))
    except (UnicodeDecodeError,csv.Error,ValueError) as exc:
        raise HTTPException(422,f"Invalid authorized control catalog: {exc}") from exc
    for key,title,description,source_ref in rows:
        control=s.scalar(select(FrameworkControl).where(FrameworkControl.framework_version_id==version.id,FrameworkControl.control_key==key))
        if control:
            control.title=title;control.description=description;control.source_ref=source_ref
        else:
            s.add(FrameworkControl(framework_version_id=version.id,control_key=key,title=title,description=description,source_ref=source_ref))
    audit_action(s,request.state.username,"compliance_catalog_imported",version.id,json.dumps({"rows":len(rows),"filename":Path(file.filename or "catalog.csv").name}));s.commit()
    return {"imported":len(rows),"framework_version_id":version.id,"provenance":"Uploaded CSV; verify the source license and mapping before use."}

@app.get("/api/compliance/frameworks/{framework_id}/versions/{version_id}/controls")
def list_framework_controls(framework_id: str, version_id: str, request: Request, page: int=Query(1,ge=1), page_size: int=Query(50,ge=1,le=200), search: str|None=None, s: Session=Depends(db)):
    require_compliance_role(request,COMPLIANCE_READERS)
    version=s.get(FrameworkVersion,version_id)
    if not version or version.framework_id!=framework_id: raise HTTPException(404,"Framework version not found")
    query=select(FrameworkControl).where(FrameworkControl.framework_version_id==version_id)
    if search: query=query.where(or_(FrameworkControl.control_key.contains(search),FrameworkControl.title.contains(search),FrameworkControl.description.contains(search)))
    total=s.scalar(select(func.count()).select_from(query.subquery())) or 0
    items=s.scalars(query.order_by(FrameworkControl.control_key).offset((page-1)*page_size).limit(page_size)).all()
    return {"items":[{"id":x.id,"control_key":x.control_key,"title":x.title,"description":x.description,"source_ref":x.source_ref} for x in items],"total":total,"page":page,"page_size":page_size}

@app.post("/api/compliance/frameworks/{framework_id}/versions/{version_id}/controls",status_code=201)
def create_framework_control(framework_id: str, version_id: str, payload: FrameworkControlCreate, request: Request, s: Session=Depends(db)):
    require_compliance_role(request,COMPLIANCE_MANAGERS)
    version=s.get(FrameworkVersion,version_id)
    if not version or version.framework_id!=framework_id: raise HTTPException(404,"Framework version not found")
    if s.scalar(select(FrameworkControl).where(FrameworkControl.framework_version_id==version.id,FrameworkControl.control_key==payload.control_key)):
        raise HTTPException(409,"Requirement ID already exists in this framework version")
    control=FrameworkControl(framework_version_id=version.id,**payload.model_dump())
    s.add(control);s.flush();audit_action(s,request.state.username,"compliance_framework_control_created",control.id,json.dumps(payload.model_dump()));s.commit()
    return {"id":control.id,"control_key":control.control_key,"title":control.title,"description":control.description,"source_ref":control.source_ref}

@app.get("/api/compliance/controls")
def list_internal_controls(request: Request, page: int=Query(1,ge=1), page_size: int=Query(50,ge=1,le=200), search: str|None=None, framework_id: str|None=None, status: str|None=None, owner: str|None=None, asset: str|None=None, evidence_source: str|None=None, start: datetime|None=None, end: datetime|None=None, s: Session=Depends(db)):
    require_compliance_role(request,COMPLIANCE_READERS)
    latest_status=select(ControlAssessment.status).where(ControlAssessment.internal_control_id==InternalSecurityControl.id,ControlAssessment.review_status=="Approved").order_by(ControlAssessment.assessed_at.desc()).limit(1).scalar_subquery()
    query=select(InternalSecurityControl).where(InternalSecurityControl.active==True)
    if search: query=query.where(or_(InternalSecurityControl.control_key.contains(search),InternalSecurityControl.title.contains(search),InternalSecurityControl.description.contains(search)))
    if owner: query=query.where(InternalSecurityControl.owner==owner)
    if framework_id:
        # Framework coverage is meaningful only for mappings that passed human review.
        mapped=select(ControlMapping.internal_control_id).join(FrameworkControl,ControlMapping.framework_control_id==FrameworkControl.id).join(FrameworkVersion,FrameworkControl.framework_version_id==FrameworkVersion.id).where(FrameworkVersion.framework_id==framework_id,ControlMapping.status.in_(["Reviewed","Approved"]))
        query=query.where(InternalSecurityControl.id.in_(mapped))
    if status=="Not Assessed": query=query.where(or_(latest_status.is_(None),latest_status=="Not Assessed"))
    elif status=="Not Applicable": query=query.where(or_(InternalSecurityControl.applicable==False,latest_status=="Not Applicable"))
    elif status: query=query.where(latest_status==status)
    evidence_query=select(EvidenceRecord.internal_control_id)
    if asset: query=query.where(InternalSecurityControl.id.in_(evidence_query.where(EvidenceRecord.asset.contains(asset))))
    if evidence_source: query=query.where(InternalSecurityControl.id.in_(evidence_query.where(EvidenceRecord.source==evidence_source)))
    if start or end:
        # Date filters refer to approved assessment/evidence activity, not control edits.
        assessment_activity=select(ControlAssessment.internal_control_id).where(
            ControlAssessment.internal_control_id==InternalSecurityControl.id,
            ControlAssessment.review_status=="Approved",
        )
        evidence_activity=select(EvidenceRecord.internal_control_id).where(
            EvidenceRecord.internal_control_id==InternalSecurityControl.id,
            EvidenceRecord.review_status!="Deleted",
        )
        if start:
            assessment_activity=assessment_activity.where(ControlAssessment.assessed_at>=start)
            evidence_activity=evidence_activity.where(EvidenceRecord.collected_at>=start)
        if end:
            assessment_activity=assessment_activity.where(ControlAssessment.assessed_at<=end)
            evidence_activity=evidence_activity.where(EvidenceRecord.collected_at<=end)
        query=query.where(or_(InternalSecurityControl.id.in_(assessment_activity),InternalSecurityControl.id.in_(evidence_activity)))
    total=s.scalar(select(func.count()).select_from(query.subquery())) or 0
    controls=s.scalars(query.order_by(InternalSecurityControl.control_key).offset((page-1)*page_size).limit(page_size)).all()
    latest=_latest_approved_assessments(s,[c.id for c in controls])
    return {"items":[_control_payload(s,c,latest.get(c.id)) for c in controls],"total":total,"page":page,"page_size":page_size}

@app.post("/api/compliance/controls",status_code=201)
def create_internal_control(payload: InternalControlCreate, request: Request, s: Session=Depends(db)):
    require_compliance_role(request,COMPLIANCE_MANAGERS)
    if payload.priority not in {"Critical","High","Medium","Low"}: raise HTTPException(422,"Invalid control priority")
    if s.scalar(select(InternalSecurityControl).where(InternalSecurityControl.control_key==payload.control_key)): raise HTTPException(409,"Control ID already exists")
    values=payload.model_dump();control=InternalSecurityControl(**values)
    s.add(control);s.flush();audit_action(s,request.state.username,"compliance_control_created",control.id,json.dumps(values));s.commit()
    return _control_payload(s,control)

@app.patch("/api/compliance/controls/{control_id}")
def update_internal_control(control_id: str, payload: InternalControlUpdate, request: Request, s: Session=Depends(db)):
    require_compliance_role(request,COMPLIANCE_MANAGERS)
    control=s.get(InternalSecurityControl,control_id)
    if not control: raise HTTPException(404,"Internal control not found")
    before={k:getattr(control,k) for k in payload.model_fields_set}
    changes=payload.model_dump(exclude_unset=True)
    if changes.get("priority") is not None and changes["priority"] not in {"Critical","High","Medium","Low"}: raise HTTPException(422,"Invalid control priority")
    for key,value in changes.items(): setattr(control,key,value)
    control.updated_at=datetime.now(timezone.utc)
    audit_action(s,request.state.username,"compliance_control_updated",control.id,json.dumps({"before":before,"after":changes},default=str));s.commit()
    return _control_payload(s,control)

@app.get("/api/compliance/controls/{control_id}")
def compliance_control_detail(control_id: str, request: Request, s: Session=Depends(db)):
    require_compliance_role(request,COMPLIANCE_READERS)
    control=s.get(InternalSecurityControl,control_id)
    if not control: raise HTTPException(404,"Internal control not found")
    data=_control_payload(s,control)
    evidence=s.scalars(select(EvidenceRecord).where(EvidenceRecord.internal_control_id==control.id, EvidenceRecord.review_status!="Deleted").order_by(EvidenceRecord.collected_at.desc()).limit(100)).all()
    assessments=s.scalars(select(ControlAssessment).where(ControlAssessment.internal_control_id==control.id).order_by(ControlAssessment.assessed_at.desc()).limit(50)).all()
    findings=s.scalars(select(ComplianceFinding).where(ComplianceFinding.internal_control_id==control.id).order_by(ComplianceFinding.created_at.desc()).limit(50)).all()
    tasks=s.scalars(select(RemediationTask).join(ComplianceFinding,RemediationTask.finding_id==ComplianceFinding.id).where(ComplianceFinding.internal_control_id==control.id).order_by(RemediationTask.created_at.desc()).limit(50)).all()
    data.update(evidence=[_evidence_payload(e) for e in evidence],assessment_history=[_assessment_payload(a) for a in assessments],pending_assessments=[_assessment_payload(a) for a in assessments if a.review_status=="Pending"],findings=[_finding_payload(f) for f in findings],remediation_tasks=[{"id":t.id,"finding_id":t.finding_id,"title":t.title,"owner":t.owner,"due_date":t.due_date.isoformat() if t.due_date else None,"status":t.status} for t in tasks])
    return data

@app.post("/api/compliance/controls/{control_id}/mappings",status_code=201)
def create_control_mapping(control_id: str, payload: ControlMappingCreate, request: Request, s: Session=Depends(db)):
    require_compliance_role(request,COMPLIANCE_MANAGERS)
    control=s.get(InternalSecurityControl,control_id); framework_control=s.get(FrameworkControl,payload.framework_control_id)
    if not control or not framework_control: raise HTTPException(404,"Control or framework requirement not found")
    if s.scalar(select(ControlMapping).where(ControlMapping.internal_control_id==control.id,ControlMapping.framework_control_id==framework_control.id)): raise HTTPException(409,"This mapping already exists")
    mapping=ControlMapping(internal_control_id=control.id,framework_control_id=framework_control.id,rationale=payload.rationale,mapping_source=payload.mapping_source,confidence=payload.confidence,status="Draft")
    s.add(mapping);s.flush();audit_action(s,request.state.username,"compliance_mapping_created",mapping.id,json.dumps({"status":"Draft","confidence":mapping.confidence}));s.commit()
    return _mapping_payload(s,mapping)

@app.patch("/api/compliance/mappings/{mapping_id}/review")
def review_control_mapping(mapping_id: str, payload: ReviewDecision, request: Request, s: Session=Depends(db)):
    require_compliance_role(request,COMPLIANCE_REVIEWERS)
    if payload.decision not in {"Reviewed","Approved","Rejected"}: raise HTTPException(422,"Decision must be Reviewed, Approved, or Rejected")
    mapping=s.get(ControlMapping,mapping_id)
    if not mapping: raise HTTPException(404,"Mapping not found")
    creator=s.scalar(select(AuditRecord).where(AuditRecord.action=="compliance_mapping_created",AuditRecord.target==mapping.id).order_by(AuditRecord.created_at.desc()).limit(1))
    if creator and creator.actor==request.state.username: raise HTTPException(409,"A mapping must be reviewed by a different user")
    before=mapping.status;mapping.status=payload.decision;mapping.reviewer=request.state.username;mapping.reviewed_at=datetime.now(timezone.utc)
    audit_action(s,request.state.username,"compliance_mapping_reviewed",mapping.id,json.dumps({"before":before,"after":mapping.status,"comments":payload.comments}));s.commit()
    return _mapping_payload(s,mapping)

@app.post("/api/compliance/controls/{control_id}/assessments",status_code=201)
def submit_control_assessment(control_id: str, payload: AssessmentCreate, request: Request, s: Session=Depends(db)):
    require_compliance_role(request,COMPLIANCE_ASSESSORS)
    if payload.status not in COMPLIANCE_STATUSES: raise HTTPException(422,"Invalid compliance status")
    control=s.get(InternalSecurityControl,control_id)
    if not control: raise HTTPException(404,"Internal control not found")
    if payload.status=="Compliant" and not payload.evidence_ids: raise HTTPException(422,"A Compliant assessment requires supporting evidence and reviewer approval")
    if not control.applicable and payload.status not in {"Not Applicable","Not Assessed"}: raise HTTPException(422,"This control is marked not applicable")
    evidence=[]
    if payload.evidence_ids:
        evidence=s.scalars(select(EvidenceRecord).where(EvidenceRecord.id.in_(payload.evidence_ids),EvidenceRecord.internal_control_id==control.id,EvidenceRecord.review_status!="Deleted")).all()
        if len(evidence)!=len(set(payload.evidence_ids)): raise HTTPException(422,"Evidence must exist and belong to this control")
    if payload.status=="Compliant" and any(e.review_status!="Verified" for e in evidence): raise HTTPException(422,"Compliant status requires evidence reviewed as Verified")
    assessment=ControlAssessment(internal_control_id=control.id,status=payload.status,rationale=payload.rationale,method=payload.method,evidence_ids=json.dumps(payload.evidence_ids),assessor=request.state.username,review_status="Pending",assessed_at=datetime.now(timezone.utc),next_due=payload.next_due)
    s.add(assessment);s.flush()
    s.add(AssessmentHistory(assessment_id=assessment.id,internal_control_id=control.id,actor=request.state.username,action="submitted",before_after=json.dumps({"status":payload.status,"review_status":"Pending","evidence_ids":payload.evidence_ids})))
    audit_action(s,request.state.username,"compliance_assessment_submitted",assessment.id,json.dumps({"control_id":control.id,"status":payload.status,"evidence_ids":payload.evidence_ids}));s.commit()
    return _assessment_payload(assessment)

@app.patch("/api/compliance/assessments/{assessment_id}/review")
def review_control_assessment(assessment_id: str, payload: ReviewDecision, request: Request, s: Session=Depends(db)):
    require_compliance_role(request,COMPLIANCE_REVIEWERS)
    if payload.decision not in {"Approved","Rejected"}: raise HTTPException(422,"Decision must be Approved or Rejected")
    assessment=s.get(ControlAssessment,assessment_id)
    if not assessment: raise HTTPException(404,"Assessment not found")
    if assessment.assessor==request.state.username: raise HTTPException(409,"An assessment must be reviewed by a different user")
    if payload.decision=="Approved" and assessment.status=="Compliant":
        ids=_list_json(assessment.evidence_ids)
        evidence=s.scalars(select(EvidenceRecord).where(EvidenceRecord.id.in_(ids),EvidenceRecord.internal_control_id==assessment.internal_control_id,EvidenceRecord.review_status=="Verified")).all()
        if len(evidence)!=len(set(ids)): raise HTTPException(422,"Cannot approve compliance without verified supporting evidence")
    before={"review_status":assessment.review_status,"reviewer":assessment.reviewer}
    assessment.review_status=payload.decision;assessment.reviewer=request.state.username;assessment.review_comments=payload.comments
    s.add(AssessmentHistory(assessment_id=assessment.id,internal_control_id=assessment.internal_control_id,actor=request.state.username,action="reviewed",before_after=json.dumps({"before":before,"after":{"review_status":payload.decision,"comments":payload.comments}})))
    if payload.decision=="Approved": _save_compliance_snapshot(s)
    audit_action(s,request.state.username,"compliance_assessment_reviewed",assessment.id,json.dumps({"before":before,"after":payload.decision,"comments":payload.comments}));s.commit()
    return _assessment_payload(assessment)

@app.get("/api/compliance/controls/{control_id}/history")
def compliance_control_history(control_id: str, request: Request, s: Session=Depends(db)):
    require_compliance_role(request,COMPLIANCE_READERS)
    if not s.get(InternalSecurityControl,control_id): raise HTTPException(404,"Internal control not found")
    history=s.scalars(select(AssessmentHistory).where(AssessmentHistory.internal_control_id==control_id).order_by(AssessmentHistory.created_at.desc()).limit(100)).all()
    return [{"id":h.id,"assessment_id":h.assessment_id,"actor":h.actor,"action":h.action,"details":json.loads(h.before_after),"timestamp":h.created_at.isoformat()} for h in history]

@app.get("/api/compliance/evidence")
def list_compliance_evidence(request: Request, control_id: str|None=None, source: str|None=None, asset: str|None=None, review_status: str|None=None, page: int=Query(1,ge=1), page_size: int=Query(50,ge=1,le=200), s: Session=Depends(db)):
    require_compliance_role(request,COMPLIANCE_READERS)
    query=select(EvidenceRecord).where(EvidenceRecord.review_status!="Deleted")
    if control_id: query=query.where(EvidenceRecord.internal_control_id==control_id)
    if source: query=query.where(EvidenceRecord.source==source)
    if asset: query=query.where(EvidenceRecord.asset.contains(asset))
    if review_status: query=query.where(EvidenceRecord.review_status==review_status)
    total=s.scalar(select(func.count()).select_from(query.subquery())) or 0
    items=s.scalars(query.order_by(EvidenceRecord.collected_at.desc()).offset((page-1)*page_size).limit(page_size)).all()
    return {"items":[_evidence_payload(e) for e in items],"total":total,"page":page,"page_size":page_size}

@app.post("/api/compliance/controls/{control_id}/evidence",status_code=201)
async def upload_compliance_evidence(control_id: str, request: Request, evidence_type: str=Form(...,min_length=2,max_length=80), source: str=Form("Manual upload",max_length=120), asset: str|None=Form(None,max_length=255), reference: str=Form("",max_length=1000), file: UploadFile=File(...), s: Session=Depends(db)):
    require_compliance_role(request,COMPLIANCE_ASSESSORS)
    control=s.get(InternalSecurityControl,control_id)
    if not control: raise HTTPException(404,"Internal control not found")
    original=Path(file.filename or "evidence").name
    suffix=Path(original).suffix.lower()
    if suffix not in ALLOWED_EVIDENCE_TYPES: raise HTTPException(415,"Allowed evidence files: PDF, CSV, JSON, TXT, and LOG")
    content=await file.read(MAX_EVIDENCE_BYTES+1)
    if not content: raise HTTPException(422,"Evidence file is empty")
    if len(content)>MAX_EVIDENCE_BYTES: raise HTTPException(413,"Evidence file exceeds the 3 MiB limit")
    try:
        if suffix==".pdf":
            if not content.startswith(b"%PDF-"): raise ValueError("Invalid PDF signature")
        elif suffix==".json": json.loads(content.decode("utf-8-sig"))
        else: content.decode("utf-8-sig")
    except (UnicodeDecodeError,json.JSONDecodeError,ValueError) as exc:
        raise HTTPException(422,"Evidence file content does not match its file type") from exc
    storage_key=uuid.uuid4().hex
    EVIDENCE_DIR.mkdir(parents=True,exist_ok=True)
    target=(EVIDENCE_DIR/storage_key).resolve()
    if not target.is_relative_to(EVIDENCE_DIR): raise HTTPException(400,"Invalid evidence destination")
    target.write_bytes(content)
    safe_name=re.sub(r"[^A-Za-z0-9_. -]","_",original)[:255] or "evidence"+suffix
    evidence=EvidenceRecord(internal_control_id=control.id,evidence_type=evidence_type.strip(),source=source.strip() or "Manual upload",collected_at=datetime.now(timezone.utc),owner=request.state.username,asset=asset,reference=reference.strip(),integrity_sha256=hashlib.sha256(content).hexdigest(),original_name=safe_name,storage_key=storage_key,automated=False,review_status="Pending")
    s.add(evidence);s.flush();audit_action(s,request.state.username,"compliance_evidence_uploaded",evidence.id,json.dumps({"control_id":control.id,"sha256":evidence.integrity_sha256,"bytes":len(content)}));s.commit()
    return _evidence_payload(evidence)

@app.post("/api/compliance/controls/{control_id}/wazuh-evidence",status_code=201)
def capture_wazuh_evidence(control_id: str, request: Request, asset: str|None=None, s: Session=Depends(db)):
    require_compliance_role(request,COMPLIANCE_ASSESSORS)
    control=s.get(InternalSecurityControl,control_id)
    if not control: raise HTTPException(404,"Internal control not found")
    summary=fetch_wazuh_summary(force=True)
    if summary["status"]!="connected": raise HTTPException(503,"Wazuh integration unavailable; no evidence was recorded")
    snapshot={"status":summary["status"],"agents":summary.get("agents"),"operating_systems":summary.get("operating_systems"),"groups":summary.get("groups"),"collected_at":summary["last_checked"]}
    raw=json.dumps(snapshot,sort_keys=True)
    evidence=EvidenceRecord(internal_control_id=control.id,evidence_type="Wazuh agent inventory/status snapshot",source="Wazuh API",collected_at=datetime.now(timezone.utc),owner=request.state.username,asset=asset,reference="GET /agents/summary",integrity_sha256=hashlib.sha256(raw.encode()).hexdigest(),automated=True,review_status="Pending",summary_json=raw)
    s.add(evidence);s.flush();audit_action(s,request.state.username,"compliance_wazuh_evidence_captured",evidence.id,json.dumps({"control_id":control.id,"sha256":evidence.integrity_sha256}));s.commit()
    return {**_evidence_payload(evidence),"snapshot":snapshot}

@app.post("/api/compliance/controls/{control_id}/wazuh-alert-evidence",status_code=201)
def capture_wazuh_alert_evidence(control_id: str, request: Request, asset: str|None=None, limit: int=Query(100,ge=1,le=500), s: Session=Depends(db)):
    require_compliance_role(request,COMPLIANCE_ASSESSORS)
    control=s.get(InternalSecurityControl,control_id)
    if not control: raise HTTPException(404,"Internal control not found")
    result=fetch_wazuh_alert_summary(limit)
    if result["status"]!="connected": raise HTTPException(503,"Wazuh alert integration unavailable; no evidence was recorded")
    snapshot={"kind":"bounded_alert_summary","status":result["status"],"total":result["total"],"alerts":result["alerts"],"collected_at":result["last_checked"],"interpretation":"Alert records are review leads; they do not by themselves establish control compliance or non-compliance."}
    raw=json.dumps(snapshot,sort_keys=True)
    evidence=EvidenceRecord(internal_control_id=control.id,evidence_type="Wazuh security alert summary",source="Wazuh API",collected_at=datetime.now(timezone.utc),owner=request.state.username,asset=asset,reference=os.environ.get("WAZUH_ALERTS_PATH","security/alerts"),integrity_sha256=hashlib.sha256(raw.encode()).hexdigest(),automated=True,review_status="Pending",summary_json=raw)
    s.add(evidence);s.flush();audit_action(s,request.state.username,"compliance_wazuh_alert_evidence_captured",evidence.id,json.dumps({"control_id":control.id,"total":result["total"],"sha256":evidence.integrity_sha256}));s.commit()
    return {**_evidence_payload(evidence),"snapshot":snapshot}

@app.patch("/api/compliance/evidence/{evidence_id}/review")
def review_compliance_evidence(evidence_id: str, payload: EvidenceReview, request: Request, s: Session=Depends(db)):
    require_compliance_role(request,COMPLIANCE_REVIEWERS)
    if payload.decision not in {"Verified","Rejected"}: raise HTTPException(422,"Evidence decision must be Verified or Rejected")
    evidence=s.get(EvidenceRecord,evidence_id)
    if not evidence or evidence.review_status=="Deleted": raise HTTPException(404,"Evidence not found")
    if evidence.owner==request.state.username: raise HTTPException(409,"Evidence must be reviewed by a different user")
    before=evidence.review_status;evidence.review_status=payload.decision
    audit_action(s,request.state.username,"compliance_evidence_reviewed",evidence.id,json.dumps({"before":before,"after":payload.decision,"comment":payload.comment}));s.commit()
    return _evidence_payload(evidence)

@app.get("/api/compliance/evidence/{evidence_id}/download")
def download_compliance_evidence(evidence_id: str, request: Request, s: Session=Depends(db)):
    require_compliance_role(request,COMPLIANCE_ASSESSORS|COMPLIANCE_REVIEWERS|{"soc_analyst"})
    evidence=s.get(EvidenceRecord,evidence_id)
    if not evidence or evidence.review_status=="Deleted" or not evidence.storage_key: raise HTTPException(404,"Stored evidence file not found")
    path=(EVIDENCE_DIR/evidence.storage_key).resolve()
    if not path.is_relative_to(EVIDENCE_DIR) or not path.is_file(): raise HTTPException(404,"Stored evidence file not found")
    return FileResponse(path,media_type="application/octet-stream",filename=evidence.original_name or "evidence")

@app.delete("/api/compliance/evidence/{evidence_id}",status_code=204)
def delete_compliance_evidence(evidence_id: str, request: Request, s: Session=Depends(db)):
    require_compliance_role(request,COMPLIANCE_MANAGERS)
    evidence=s.get(EvidenceRecord,evidence_id)
    if not evidence or evidence.review_status=="Deleted": raise HTTPException(404,"Evidence not found")
    linked=s.scalar(select(ControlAssessment.id).where(ControlAssessment.evidence_ids.contains(evidence.id)).limit(1))
    if linked: raise HTTPException(409,"Evidence linked to an assessment is retained for the audit trail")
    finding_linked=s.scalar(select(ComplianceFinding.id).where(ComplianceFinding.evidence_ids.contains(evidence.id)).limit(1))
    if finding_linked: raise HTTPException(409,"Evidence linked to a finding is retained for the audit trail")
    before={"review_status":evidence.review_status,"sha256":evidence.integrity_sha256}
    storage_key=evidence.storage_key
    evidence.review_status="Deleted";audit_action(s,request.state.username,"compliance_evidence_deleted",evidence.id,json.dumps(before));s.commit()
    if storage_key:
        path=(EVIDENCE_DIR/storage_key).resolve()
        if path.is_relative_to(EVIDENCE_DIR) and path.is_file(): path.unlink()

@app.get("/api/compliance/findings")
def list_compliance_findings(request: Request, status: str|None=None, severity: str|None=None, page: int=Query(1,ge=1), page_size: int=Query(50,ge=1,le=200), s: Session=Depends(db)):
    require_compliance_role(request,COMPLIANCE_READERS)
    query=select(ComplianceFinding)
    if status: query=query.where(ComplianceFinding.status==status)
    if severity: query=query.where(ComplianceFinding.severity==severity)
    total=s.scalar(select(func.count()).select_from(query.subquery())) or 0
    findings=s.scalars(query.order_by(ComplianceFinding.created_at.desc()).offset((page-1)*page_size).limit(page_size)).all()
    return {"items":[_finding_payload(f) for f in findings],"total":total,"page":page,"page_size":page_size}

@app.post("/api/compliance/controls/{control_id}/findings",status_code=201)
def create_compliance_finding(control_id: str, payload: FindingCreate, request: Request, s: Session=Depends(db)):
    require_compliance_role(request,COMPLIANCE_ASSESSORS)
    control=s.get(InternalSecurityControl,control_id)
    if not control: raise HTTPException(404,"Internal control not found")
    if payload.severity not in {"Critical","High","Medium","Low"}: raise HTTPException(422,"Invalid finding severity")
    evidence=s.scalars(select(EvidenceRecord).where(EvidenceRecord.id.in_(payload.evidence_ids),EvidenceRecord.internal_control_id==control.id,EvidenceRecord.review_status!="Deleted")).all()
    if len(evidence)!=len(set(payload.evidence_ids)): raise HTTPException(422,"Finding evidence must belong to the linked control")
    finding=ComplianceFinding(internal_control_id=control.id,title=payload.title,severity=payload.severity,assets=json.dumps(payload.assets),evidence_ids=json.dumps(payload.evidence_ids),reproduction_notes=payload.reproduction_notes,recommendation=payload.recommendation,owner=payload.owner,due_date=payload.due_date,status="Open")
    s.add(finding);s.flush();audit_action(s,request.state.username,"compliance_finding_created",finding.id,json.dumps({"control_id":control.id,"severity":finding.severity}));s.commit()
    return _finding_payload(finding)

@app.patch("/api/compliance/findings/{finding_id}")
def update_compliance_finding(finding_id: str, payload: FindingUpdate, request: Request, s: Session=Depends(db)):
    require_compliance_role(request,COMPLIANCE_ASSESSORS)
    finding=s.get(ComplianceFinding,finding_id)
    if not finding: raise HTTPException(404,"Finding not found")
    changes=payload.model_dump(exclude_unset=True);before={k:getattr(finding,k) for k in changes}
    if changes.get("status") not in {None,"Open","Investigating","Remediating","Resolved","Accepted"}: raise HTTPException(422,"Invalid finding status")
    if changes.get("status") in {"Resolved","Accepted"}:
        require_compliance_role(request,COMPLIANCE_REVIEWERS)
        changes["closure_approval"]=request.state.username
    if changes.get("status")=="Resolved":
        ids=changes.get("verification_evidence") or []
        evidence=s.scalars(select(EvidenceRecord).where(EvidenceRecord.id.in_(ids),EvidenceRecord.internal_control_id==finding.internal_control_id,EvidenceRecord.review_status=="Verified")).all()
        if not ids or len(evidence)!=len(set(ids)): raise HTTPException(422,"Resolution requires verified closure evidence")
    if "verification_evidence" in changes: changes["verification_evidence"]=json.dumps(changes["verification_evidence"] or [])
    for key,value in changes.items(): setattr(finding,key,value)
    finding.updated_at=datetime.now(timezone.utc)
    audit_action(s,request.state.username,"compliance_finding_updated",finding.id,json.dumps({"before":before,"after":changes},default=str));s.commit()
    return _finding_payload(finding)

@app.post("/api/compliance/findings/{finding_id}/tasks",status_code=201)
def create_remediation_task(finding_id: str, payload: RemediationCreate, request: Request, s: Session=Depends(db)):
    require_compliance_role(request,COMPLIANCE_MANAGERS|{"assessor"})
    finding=s.get(ComplianceFinding,finding_id)
    if not finding: raise HTTPException(404,"Finding not found")
    task=RemediationTask(finding_id=finding.id,title=payload.title,owner=payload.owner,due_date=payload.due_date,status="Open")
    s.add(task);s.flush();audit_action(s,request.state.username,"compliance_remediation_task_created",task.id,json.dumps({"finding_id":finding.id,"owner":task.owner,"due_date":task.due_date},default=str));s.commit()
    return {"id":task.id,"finding_id":task.finding_id,"title":task.title,"owner":task.owner,"due_date":task.due_date.isoformat() if task.due_date else None,"status":task.status}

@app.patch("/api/compliance/tasks/{task_id}")
def update_remediation_task(task_id: str, payload: RemediationUpdate, request: Request, s: Session=Depends(db)):
    require_compliance_role(request,COMPLIANCE_MANAGERS|{"assessor"})
    if payload.status not in {"Open","In Progress","Blocked","Done","Cancelled"}: raise HTTPException(422,"Invalid remediation task status")
    task=s.get(RemediationTask,task_id)
    if not task: raise HTTPException(404,"Remediation task not found")
    before={"status":task.status,"owner":task.owner,"due_date":task.due_date};task.status=payload.status;task.owner=payload.owner;task.due_date=payload.due_date;task.updated_at=datetime.now(timezone.utc)
    audit_action(s,request.state.username,"compliance_remediation_task_updated",task.id,json.dumps({"before":before,"after":payload.model_dump()},default=str));s.commit()
    return {"id":task.id,"finding_id":task.finding_id,"title":task.title,"owner":task.owner,"due_date":task.due_date.isoformat() if task.due_date else None,"status":task.status}

def _report_rows(s: Session):
    overview=_compliance_overview(s)
    controls=s.scalars(select(InternalSecurityControl).where(InternalSecurityControl.active==True).order_by(InternalSecurityControl.control_key).limit(10000)).all()
    latest=_latest_approved_assessments(s,[c.id for c in controls])
    rows=[]
    for control in controls:
        assessment=latest.get(control.id)
        evidence=s.scalars(select(EvidenceRecord).where(EvidenceRecord.internal_control_id==control.id,EvidenceRecord.review_status!="Deleted").order_by(EvidenceRecord.collected_at.desc()).limit(100)).all()
        findings=s.scalars(select(ComplianceFinding).where(ComplianceFinding.internal_control_id==control.id,ComplianceFinding.status.not_in(["Resolved","Accepted"])).order_by(ComplianceFinding.created_at.desc()).limit(100)).all()
        mappings=s.scalars(select(ControlMapping).where(ControlMapping.internal_control_id==control.id,ControlMapping.status.in_(["Reviewed","Approved"]))).all()
        rows.append((control,assessment,evidence,findings,[_mapping_payload(s,m) for m in mappings]))
    return overview,rows

def _report_audit(request: Request, s: Session, report_type: str, overview: dict):
    audit_action(s,request.state.username,"compliance_report_exported",report_type,json.dumps({"score":overview["score"],"applicable":overview["applicable_controls"],"assessed":overview["assessed_controls"],"timestamp":overview["calculated_at"]}));s.commit()

@app.get("/api/compliance/reports/assessment.csv")
def export_compliance_csv(request: Request, s: Session=Depends(db)):
    require_compliance_role(request,COMPLIANCE_READERS)
    overview,rows=_report_rows(s)
    output=io.StringIO();writer=csv.writer(output)
    writer.writerow(["SentinelX internal compliance assessment report — not a certification or independent audit opinion"])
    writer.writerow(["Generated at",overview["calculated_at"]]);writer.writerow(["Assessment score (%)",overview["score"] if overview["score"] is not None else "Not available"])
    writer.writerow(["Scoring formula",overview["formula"]]);writer.writerow(["Applicable controls",overview["applicable_controls"],"Assessed controls",overview["assessed_controls"],"Unassessed controls",overview["unassessed_controls"]])
    writer.writerow(["Compliant",overview["compliant_controls"],"Partially compliant",overview["partially_compliant_controls"],"Non-compliant",overview["non_compliant_controls"],"Insufficient evidence",overview["insufficient_evidence_controls"]])
    writer.writerow(["Framework catalogs require import from an authorized source; unmapped requirements are not represented as assessed."])
    writer.writerow([]);writer.writerow(["Internal control ID","Title","Status","Owner","Priority","Scope","Assessment rationale","Assessor","Assessed at","Reviewer","Review status","Next review","Framework mappings","Evidence references and collection dates","Open findings"])
    for control,assessment,evidence,findings,mappings in rows:
        writer.writerow([control.control_key,control.title,assessment.status if assessment else "Not Assessed",control.owner or "",control.priority,control.scope,assessment.rationale if assessment else "",assessment.assessor if assessment else "",assessment.assessed_at.isoformat() if assessment else "",assessment.reviewer or "" if assessment else "",assessment.review_status if assessment else "Not submitted",assessment.next_due.isoformat() if assessment and assessment.next_due else "",json.dumps([f"{m['framework']} {m['version']} {m['requirement_id']}" for m in mappings]),json.dumps([{"id":e.id,"source":e.source,"collected_at":e.collected_at.isoformat(),"review_status":e.review_status,"sha256":e.integrity_sha256} for e in evidence]),json.dumps([{"id":f.id,"title":f.title,"severity":f.severity,"due_date":f.due_date.isoformat() if f.due_date else None} for f in findings])])
    _report_audit(request,s,"CSV",overview)
    return Response(output.getvalue(),media_type="text/csv; charset=utf-8",headers={"Content-Disposition":"attachment; filename=sentinelx-compliance-assessment.csv"})

def _pdf_text(value: str) -> str:
    value=value.encode("cp1252","replace").decode("cp1252")
    return value.replace("\\","\\\\").replace("(","\\(").replace(")","\\)").replace("\r"," ").replace("\n"," ")

def _simple_pdf(lines: list[str]) -> bytes:
    pages=[lines[i:i+48] for i in range(0,max(1,len(lines)),48)]
    objects: list[bytes]=[]
    page_ids=[4+2*i for i in range(len(pages))]
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objects.append(("<< /Type /Pages /Kids ["+" ".join(f"{i} 0 R" for i in page_ids)+"] /Count "+str(len(pages))+" >>").encode())
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    for page_number,page_lines in enumerate(pages):
        page_id=4+2*page_number;content_id=page_id+1
        stream="BT /F1 9 Tf 44 756 Td 14 TL\n"+"\n".join(f"({_pdf_text(line[:180])}) Tj T*" for line in page_lines)+"\nET"
        stream_bytes=stream.encode("cp1252","replace")
        objects.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>".encode())
        objects.append(b"<< /Length "+str(len(stream_bytes)).encode()+b" >>\nstream\n"+stream_bytes+b"\nendstream")
    pdf=bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n");offsets=[0]
    for number,obj in enumerate(objects,1):
        offsets.append(len(pdf));pdf.extend(f"{number} 0 obj\n".encode()+obj+b"\nendobj\n")
    xref=len(pdf);pdf.extend(f"xref\n0 {len(objects)+1}\n0000000000 65535 f \n".encode())
    for offset in offsets[1:]: pdf.extend(f"{offset:010d} 00000 n \n".encode())
    pdf.extend(f"trailer\n<< /Size {len(objects)+1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF".encode())
    return bytes(pdf)

@app.get("/api/compliance/reports/assessment.pdf")
def export_compliance_pdf(request: Request, s: Session=Depends(db)):
    require_compliance_role(request,COMPLIANCE_READERS)
    overview,rows=_report_rows(s)
    lines=["SentinelX internal compliance assessment report","Not a certification, independent audit opinion, or guarantee of legal compliance.",f"Calculated at: {overview['calculated_at']}",f"Score: {overview['score'] if overview['score'] is not None else 'Not available'}%",f"Formula: {overview['formula']}",f"Applicable: {overview['applicable_controls']} | Assessed: {overview['assessed_controls']} | Unassessed: {overview['unassessed_controls']}",f"Compliant: {overview['compliant_controls']} | Partial: {overview['partially_compliant_controls']} | Non-compliant: {overview['non_compliant_controls']} | Insufficient evidence: {overview['insufficient_evidence_controls']}","","Control results:"]
    for control,assessment,evidence,findings,mappings in rows:
        lines.extend([f"{control.control_key} - {control.title}",f"Status: {assessment.status if assessment else 'Not Assessed'} | Owner: {control.owner or 'Unassigned'} | Priority: {control.priority}",f"Rationale: {assessment.rationale if assessment else 'No approved assessment'}",f"Mappings: {', '.join(m['framework']+' '+m['version']+' '+m['requirement_id'] for m in mappings) or 'None reviewed'}",f"Evidence: {', '.join(e.source+' '+e.collected_at.isoformat()+' '+e.review_status for e in evidence) or 'Not collected'}",f"Open findings: {', '.join(f.title+' ('+f.severity+')' for f in findings) or 'None'}","-"])
    _report_audit(request,s,"PDF",overview)
    return Response(_simple_pdf(lines),media_type="application/pdf",headers={"Content-Disposition":"attachment; filename=sentinelx-compliance-assessment.pdf"})

@app.post("/api/v1/agents/enroll", status_code=201)
def enroll_agent(payload: EnrollIn, request: Request, x_enrollment_token: str | None = Header(default=None), s: Session = Depends(db)):
    expected = os.environ.get("AGENT_ENROLLMENT_TOKEN")
    if not expected: raise HTTPException(503, "Agent enrollment is not configured on this server")
    if not x_enrollment_token or not hmac.compare_digest(hash_secret(x_enrollment_token), hash_secret(expected)):
        s.add(AuditRecord(actor="unknown", action="agent_enrollment", target=payload.hostname, outcome="rejected")); s.commit()
        raise HTTPException(401, "Invalid enrollment token")
    if request.url.scheme != "https" and request.client and request.client.host not in {"127.0.0.1", "::1", "testclient"}:
        raise HTTPException(400, "Agent enrollment requires HTTPS outside localhost")
    secret = secrets.token_urlsafe(40)
    agent = Agent(hostname=payload.hostname, operating_system=payload.operating_system, credential_hash=hash_secret(secret), collector_version=payload.collector_version)
    s.add(agent); s.flush()
    s.add(AuditRecord(actor="enrollment-token", action="agent_enrollment", target=agent.id, outcome="created")); s.commit()
    return {"agent_id": agent.id, "credential": secret, "hostname": agent.hostname, "message": "Save this credential securely; it will not be shown again."}

def ensure_secure_agent_transport(request: Request):
    local = request.client and request.client.host in {"127.0.0.1", "::1", "testclient"}
    if request.url.scheme != "https" and not local:
        raise HTTPException(400, "Agent communication requires HTTPS outside localhost")

@app.post("/api/v1/agents/heartbeat")
def agent_heartbeat(request: Request, collector_version: str = "unknown", authorization: str | None = Header(default=None), s: Session = Depends(db)):
    ensure_secure_agent_transport(request)
    agent = require_agent(authorization, s); agent.last_seen = datetime.utcnow(); agent.collector_version = collector_version[:40]; s.commit()
    return {"agent_id": agent.id, "status": "ok", "server_time": datetime.now(timezone.utc).isoformat()}

@app.post("/api/v1/agents/events", status_code=202)
def ingest_agent_batch(payload: BatchIn, request: Request, authorization: str | None = Header(default=None), s: Session = Depends(db)):
    ensure_secure_agent_transport(request)
    agent = require_agent(authorization, s)
    batch_key = f"{agent.id}:{payload.batch_id}"
    prior = s.get(IngestBatch, batch_key)
    if prior: return {"accepted": 0, "duplicate_batch": True, "batch_id": payload.batch_id}
    # Host identity comes from the authenticated credential, never from event payload fields.
    batch_events = []
    for raw in payload.events:
        raw.hostname = agent.hostname
        raw.source_type = f"agent_{agent.operating_system.lower()}"
        event = normalize(raw); s.add(event); batch_events.append(event)
    s.flush()
    for event in batch_events: detect(s, event)
    s.add(IngestBatch(id=batch_key, agent_id=agent.id, event_count=len(payload.events)))
    agent.last_seen = datetime.utcnow()
    audit_action(s, f"agent:{agent.id}", "agent_batch_ingested", batch_key, f"accepted {len(payload.events)} events")
    s.commit()
    return {"accepted": len(payload.events), "duplicate_batch": False, "batch_id": payload.batch_id}

@app.get("/api/v1/agents")
def list_agents(authorization: str | None = Header(default=None), s: Session = Depends(db)):
    require_admin(authorization, s, "agent_inventory_viewed", "agents")
    rows = s.scalars(select(Agent).order_by(Agent.created_at.desc())).all()
    audit_action(s, "administrator-token", "agent_inventory_viewed", "agents", f"returned {len(rows)} records")
    s.commit()
    return [{"id":a.id,"hostname":a.hostname,"operating_system":a.operating_system,"active":a.active,"created_at":a.created_at.isoformat(),"last_seen":a.last_seen.isoformat() if a.last_seen else None,"collector_version":a.collector_version} for a in rows]

@app.delete("/api/v1/agents/{agent_id}")
def revoke_agent(agent_id: str, authorization: str | None = Header(default=None), s: Session = Depends(db)):
    require_admin(authorization, s, "agent_revocation", agent_id)
    agent = s.get(Agent, agent_id)
    if not agent: raise HTTPException(404, "Agent not found")
    agent.active = False
    audit_action(s, "administrator-token", "agent_revocation", agent.id, "completed"); s.commit()
    return {"agent_id": agent.id, "active": False}

@app.post("/api/events", status_code=201)
def ingest(payload: EventIn, s: Session = Depends(db)):
    ev = normalize(payload); s.add(ev); s.flush(); detect(s, ev); s.commit(); s.refresh(ev); return event_dict(ev)

def event_dict(e):
    timestamp=e.timestamp.replace(tzinfo=timezone.utc) if e.timestamp.tzinfo is None else e.timestamp.astimezone(timezone.utc)
    return {"id":e.id,"timestamp":timestamp.isoformat(),"source_type":e.source_type,"hostname":e.hostname,"username":e.username,"source_ip":e.source_ip,"destination_ip":e.destination_ip,"destination_port":e.destination_port,"category":e.category,"action":e.action,"severity":e.severity,"message":e.message,"parsed":json.loads(e.parsed)}
def alert_dict(a):
    d={k:getattr(a,k) for k in ["id","rule_id","rule_name","severity","source_ip","username","event_count","explanation","status","assignee"]}; d.update(first_seen=a.first_seen.isoformat(),last_seen=a.last_seen.isoformat(),evidence_ids=json.loads(a.evidence_ids),recommendations=a.recommendations,updated_at=a.updated_at.isoformat()); return d

@app.get("/api/events")
def events(page:int=Query(1,ge=1), page_size:int=Query(50,ge=1,le=200), search:str|None=None, severity:str|None=None, source_type:str|None=None, hostname:str|None=None, username:str|None=None, ip:str|None=None, category:str|None=None, start:str|None=None, end:str|None=None, sort:str="timestamp", order:str="desc", s:Session=Depends(db)):
    criteria=[]
    if search:
        term=search.strip()
        if term:
            if EVENT_SEARCH_FTS_AVAILABLE and len(term) >= 3:
                fts_query='"'+term.replace('"','""')+'"'
                criteria.append(text("events.id IN (SELECT event_id FROM event_search WHERE event_search MATCH :fts_query)").bindparams(fts_query=fts_query))
            else:
                criteria.append(or_(Event.message.contains(term),Event.parsed.contains(term),Event.username.contains(term),Event.source_ip.contains(term),Event.hostname.contains(term)))
    for col,val in [(Event.severity,severity),(Event.source_type,source_type),(Event.hostname,hostname),(Event.username,username),(Event.category,category)]:
        if val: criteria.append(col==val)
    if ip: criteria.append(or_(Event.source_ip.contains(ip),Event.destination_ip.contains(ip)))
    if start: criteria.append(Event.timestamp>=datetime.fromisoformat(start.replace("Z","+00:00")))
    if end: criteria.append(Event.timestamp<=datetime.fromisoformat(end.replace("Z","+00:00")))
    q=select(Event).where(*criteria)
    col=Event.severity if sort=="severity" else Event.timestamp
    total=s.scalar(select(func.count()).select_from(Event).where(*criteria)) or 0
    rows=s.scalars(q.order_by(col.asc() if order=="asc" else col.desc()).offset((page-1)*page_size).limit(page_size)).all()
    return {"items":[event_dict(x) for x in rows],"total":total,"page":page,"page_size":page_size}

@app.get("/api/events/{event_id}")
def event_detail(event_id:str,s:Session=Depends(db)):
    e=s.get(Event,event_id)
    if not e: raise HTTPException(404,"Event not found")
    return event_dict(e)

@app.get("/api/alerts")
def alerts(status:str|None=None,severity:str|None=None,search:str|None=None,s:Session=Depends(db)):
    q=select(Alert)
    if status: q=q.where(Alert.status==status)
    if severity: q=q.where(Alert.severity==severity)
    if search: q=q.where(or_(Alert.rule_name.contains(search),Alert.source_ip.contains(search),Alert.username.contains(search)))
    return [alert_dict(a) for a in s.scalars(q.order_by(Alert.last_seen.desc())).all()]

@app.get("/api/alerts/{alert_id}")
def alert_detail(alert_id:str,s:Session=Depends(db)):
    a=s.get(Alert,alert_id)
    if not a: raise HTTPException(404,"Alert not found")
    d=alert_dict(a); d["evidence"]=[event_dict(e) for e in s.scalars(select(Event).where(Event.id.in_(d["evidence_ids"]))).all()]; d["notes"]=[{"id":n.id,"analyst":n.analyst,"body":n.body,"created_at":n.created_at.isoformat()} for n in s.scalars(select(Note).where(Note.alert_id==alert_id).order_by(Note.created_at)).all()]; return d

@app.patch("/api/alerts/{alert_id}")
def update_alert(alert_id:str,p:StatusIn,request:Request,s:Session=Depends(db)):
    if p.status not in {"New","Investigating","Resolved","False Positive"}: raise HTTPException(422,"Invalid status")
    a=s.get(Alert,alert_id)
    if not a: raise HTTPException(404,"Alert not found")
    a.status=p.status; a.assignee=p.assignee; a.updated_at=datetime.now(timezone.utc); s.add(AuditRecord(actor=request.state.username,action="alert_workflow_update",target=a.id,outcome=p.status)); s.commit(); return alert_dict(a)

@app.post("/api/alerts/{alert_id}/notes",status_code=201)
def add_note(alert_id:str,p:NoteIn,request:Request,s:Session=Depends(db)):
    if not s.get(Alert,alert_id): raise HTTPException(404,"Alert not found")
    n=Note(alert_id=alert_id,analyst=request.state.username,body=p.body); s.add(n); s.add(AuditRecord(actor=request.state.username,action="analyst_note_added",target=alert_id,outcome="created")); s.commit(); return {"id":n.id,"analyst":n.analyst,"body":n.body,"created_at":n.created_at.isoformat()}

@app.get("/api/rules")
def rules(s:Session=Depends(db)):
    return [{"id":r.id,"name":r.name,"description":r.description,"severity":r.severity,"threshold":r.threshold,"window_minutes":r.window_minutes,"enabled":r.enabled,"matching_alerts":s.scalar(select(func.count()).select_from(Alert).where(Alert.rule_id==r.id))} for r in s.scalars(select(Rule)).all()]

@app.patch("/api/rules/{rule_id}")
def update_rule(rule_id:str,p:RuleIn,request:Request,s:Session=Depends(db)):
    r=s.get(Rule,rule_id)
    if not r: raise HTTPException(404,"Rule not found")
    for k,v in p.model_dump(exclude_unset=True).items(): setattr(r,k,v)
    s.add(AuditRecord(actor=request.state.username,action="detection_rule_updated",target=r.id,outcome=json.dumps(p.model_dump(exclude_unset=True)))); s.commit(); return {"id":r.id,"enabled":r.enabled,"threshold":r.threshold,"window_minutes":r.window_minutes}

@app.get("/api/sources")
def sources(s:Session=Depends(db)):
    return [{"id":x.id,"name":x.name,"source_type":x.source_type,"hostname":x.hostname,"enabled":x.enabled,"last_event_at":x.last_event_at.isoformat() if x.last_event_at else None} for x in s.scalars(select(Source)).all()]

@app.post("/api/sources",status_code=201)
def add_source(p:SourceIn,request:Request,s:Session=Depends(db)):
    x=Source(name=p.name,source_type=p.source_type,hostname=p.hostname); s.add(x); s.add(AuditRecord(actor=request.state.username,action="log_source_registered",target=p.name,outcome=p.source_type)); s.commit(); return {"id":x.id,"name":x.name,"source_type":x.source_type,"hostname":x.hostname,"enabled":x.enabled}

@app.patch("/api/sources/{source_id}")
def toggle_source(source_id:str,enabled:bool,request:Request,s:Session=Depends(db)):
    x=s.get(Source,source_id)
    if not x: raise HTTPException(404,"Source not found")
    x.enabled=enabled; s.add(AuditRecord(actor=request.state.username,action="log_source_toggled",target=x.id,outcome=str(enabled))); s.commit(); return {"id":x.id,"enabled":x.enabled}

@app.get("/api/dashboard")
def dashboard(s:Session=Depends(db)):
    now=datetime.utcnow(); cutoff=now-timedelta(hours=24)
    total_events=s.scalar(select(func.count()).select_from(Event)) or 0
    events_24h=s.scalar(select(func.count()).select_from(Event).where(Event.timestamp>=cutoff)) or 0
    total_alerts=s.scalar(select(func.count()).select_from(Alert)) or 0
    critical_high=s.scalar(select(func.count()).select_from(Alert).where(Alert.severity.in_(["Critical","High"]))) or 0
    open_incidents=s.scalar(select(func.count()).select_from(Alert).where(Alert.status.in_(["New","Investigating"]))) or 0
    recent=s.scalars(select(Event).order_by(Event.timestamp.desc()).limit(8)).all()
    recent_alerts=s.scalars(select(Alert).order_by(Alert.last_seen.desc()).limit(5)).all()

    if engine.dialect.name == "sqlite":
        hour_bucket=func.strftime("%Y-%m-%d %H",Event.timestamp)
    else:
        hour_bucket=func.date_trunc("hour",Event.timestamp)
    bucket_counts={}
    for bucket,count in s.execute(select(hour_bucket,func.count()).where(Event.timestamp>=cutoff).group_by(hour_bucket)):
        if bucket is None: continue
        key=bucket if isinstance(bucket,str) else bucket.strftime("%Y-%m-%d %H")
        bucket_counts[key]=count
    daily=[]
    for i in range(23,-1,-1):
        slot=now-timedelta(hours=i)
        daily.append({"time":slot.strftime("%H:00"),"events":bucket_counts.get(slot.strftime("%Y-%m-%d %H"),0)})

    bysev=dict(s.execute(select(Alert.severity,func.count()).group_by(Alert.severity)).all())
    top_ips=s.execute(select(Event.source_ip,func.count()).where(Event.source_ip.is_not(None)).group_by(Event.source_ip).order_by(func.count().desc()).limit(5)).all()
    top_users=s.execute(select(Event.username,func.count()).where(Event.username.is_not(None)).group_by(Event.username).order_by(func.count().desc()).limit(5)).all()
    categories=s.execute(select(Event.category,func.count()).group_by(Event.category).order_by(func.count().desc()).limit(10)).all()
    last_event_at=recent[0].timestamp.isoformat() if recent else None
    return {
        "total_events":total_events,
        "events_24h":events_24h,
        "total_alerts":total_alerts,
        "critical_high":critical_high,
        "open_incidents":open_incidents,
        "active_sources":s.scalar(select(func.count()).select_from(Source).where(Source.enabled==True)) or 0,
        "inactive_sources":s.scalar(select(func.count()).select_from(Source).where(Source.enabled==False)) or 0,
        "events_over_time":daily,
        "alerts_by_severity":[{"severity":severity,"count":bysev.get(severity,0)} for severity in ["Critical","High","Medium","Low","Info"]],
        "top_source_ips":[{"ip":ip,"count":count} for ip,count in top_ips],
        "top_usernames":[{"username":username,"count":count} for username,count in top_users],
        "category_distribution":[{"category":category,"count":count} for category,count in categories],
        "recent_events":[event_dict(e) for e in recent],
        "recent_alerts":[alert_dict(a) for a in recent_alerts],
        "last_event_at":last_event_at,
    }

