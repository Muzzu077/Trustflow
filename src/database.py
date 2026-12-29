from typing import Optional, List, Dict, Any
from sqlalchemy import create_engine, Column, Integer, String, Float, DateTime, Text, Boolean, ForeignKey, Index, UniqueConstraint, text, func
from sqlalchemy.orm import declarative_base, sessionmaker, relationship
from datetime import datetime
import os

Base = declarative_base()


# ─── Auth Models ─────────────────────────────────────────────────────────────

class User(Base):
    __tablename__ = 'users'

    id = Column(Integer, primary_key=True)
    email = Column(String, unique=True, index=True, nullable=False)
    password_hash = Column(String, nullable=False)
    display_name = Column(String, default="")
    created_at = Column(DateTime, default=datetime.utcnow)
    is_active = Column(Boolean, default=True)
    role = Column(String, default="user")  # "user" | "admin"
    mfa_enabled = Column(Boolean, default=False)
    mfa_secret = Column(String, nullable=True)
    mfa_backup_codes = Column(String, nullable=True)

    api_keys = relationship("ApiKey", back_populates="owner")


class ApiKey(Base):
    __tablename__ = 'api_keys'

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey('users.id'), nullable=False)
    application_id = Column(Integer, ForeignKey('applications.id'), nullable=True, index=True)
    name = Column(String, default="Default")
    prefix = Column(String, nullable=False)
    key_hash = Column(String, unique=True, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    last_used_at = Column(DateTime, nullable=True)
    is_active = Column(Boolean, default=True)

    owner = relationship("User", back_populates="api_keys")
    application = relationship("Application", back_populates="api_keys")


class Application(Base):
    """A tenant-owned application that ingests events into TrustFlow."""
    __tablename__ = 'applications'

    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, ForeignKey('users.id'), nullable=False, index=True)
    name = Column(String, nullable=False)
    slug = Column(String, nullable=False, index=True)
    description = Column(Text, default="")
    environment = Column(String, default="production")  # production | staging | development
    status = Column(String, default="active")  # active | paused | archived
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    api_keys = relationship("ApiKey", back_populates="application")


class RefreshToken(Base):
    __tablename__ = 'refresh_tokens'

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey('users.id'), nullable=False)
    token_hash = Column(String, unique=True, nullable=False)
    expires_at = Column(DateTime, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    revoked = Column(Boolean, default=False)


class Playbook(Base):
    """User-defined SOAR playbook: trigger + ordered list of steps."""
    __tablename__ = 'playbooks'

    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, ForeignKey('users.id'), nullable=False, index=True)
    name = Column(String, nullable=False)
    description = Column(Text, default="")
    enabled = Column(Boolean, default=True)

    # Trigger
    trigger_attack_types = Column(Text, default="")  # comma-separated
    trigger_min_risk     = Column(Float, default=70.0)
    trigger_application_id = Column(Integer, ForeignKey('applications.id'), nullable=True)

    # Steps — JSON array of {type, params}
    steps = Column(Text, default="[]")

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class NotificationPreference(Base):
    """Per-tenant alert routing — where a user's threats get sent."""
    __tablename__ = 'notification_preferences'

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey('users.id'), unique=True, nullable=False, index=True)

    # Channel destinations
    telegram_chat_id  = Column(String, default="")
    whatsapp_number   = Column(String, default="")  # E.164 format e.g. +14155552671
    email_address     = Column(String, default="")

    # Channel toggles
    enable_telegram   = Column(Boolean, default=False)
    enable_whatsapp   = Column(Boolean, default=False)
    enable_email      = Column(Boolean, default=False)

    # Filters
    min_severity      = Column(String, default="HIGH")  # CRITICAL | HIGH | MEDIUM | LOW

    # SIEM export (Phase 3)
    siem_type         = Column(String, default="")  # "splunk" | "elastic" | "datadog" | "webhook" | ""
    siem_url          = Column(String, default="")
    siem_token        = Column(String, default="")
    siem_index        = Column(String, default="trustflow")  # Splunk index / Elastic index name
    enable_siem       = Column(Boolean, default=False)

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


# ─── Core Models ─────────────────────────────────────────────────────────────

class LogEvent(Base):
    __tablename__ = 'log_events'
    __table_args__ = (
        Index('idx_log_events_tenant_app_timestamp', 'tenant_id', 'application_id', text('timestamp DESC')),
    )

    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    user = Column(String)
    role = Column(String)
    ip = Column(String)
    action = Column(String)
    status = Column(String)
    resource = Column(String)

    # Risk Data
    anomaly_score = Column(Float)
    risk_score = Column(Float)
    time_risk = Column(Float)
    role_risk = Column(Float)
    resource_risk = Column(Float)
    explanation = Column(Text)

    # ML Engine
    attack_type = Column(String, default="unknown")
    ml_confidence = Column(Float, default=0.0)

    # Threat Intelligence
    country = Column(String, default="UNKNOWN")
    threat_intel_score = Column(Float, default=0.0)
    threat_intel_reason = Column(Text, default="")

    # SOAR
    response_actions = Column(Text, default="")

    # EDR / Endpoint Telemetry Fields
    hostname = Column(String, nullable=True, index=True)
    process_name = Column(String, nullable=True)
    parent_process = Column(String, nullable=True)
    command_line = Column(Text, nullable=True)
    pid = Column(Integer, nullable=True)
    sha256 = Column(String, nullable=True)
    event_type = Column(String, nullable=True, index=True)

    # Multi-tenant
    tenant_id = Column(Integer, ForeignKey('users.id'), nullable=True, index=True)
    application_id = Column(Integer, ForeignKey('applications.id'), nullable=True, index=True)

class Incident(Base):
    __tablename__ = 'incidents'

    id = Column(Integer, primary_key=True)
    log_event_id = Column(Integer)
    timestamp = Column(DateTime, default=datetime.utcnow)
    status = Column(String, default="OPEN")
    owner = Column(String, default="Unassigned")
    note = Column(Text, default="")
    risk_score = Column(Float)
    user = Column(String)
    action = Column(String)
    response_actions = Column(Text, default="")
    attack_type = Column(String, default="unknown")
    detected_at = Column(DateTime, default=datetime.utcnow)
    responded_at = Column(DateTime, nullable=True)
    resolved_at = Column(DateTime, nullable=True)

    # Multi-tenant
    tenant_id = Column(Integer, ForeignKey('users.id'), nullable=True, index=True)
    application_id = Column(Integer, ForeignKey('applications.id'), nullable=True, index=True)

class AttackChain(Base):
    """Groups related high-risk events into kill chains."""
    __tablename__ = 'attack_chains'
    __table_args__ = (
        UniqueConstraint('tenant_id', 'chain_id', name='uq_attack_chains_tenant_chain'),
    )

    id = Column(Integer, primary_key=True)
    chain_id = Column(String, index=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    max_risk = Column(Float)
    severity = Column(String)
    involved_ips = Column(Text, default="")
    involved_users = Column(Text, default="")
    event_ids = Column(Text, default="")
    start_time = Column(DateTime)
    end_time = Column(DateTime)

    # Multi-tenant
    tenant_id = Column(Integer, ForeignKey('users.id'), nullable=True, index=True)

class IOC(Base):
    __tablename__ = 'iocs'

    id = Column(Integer, primary_key=True)
    type = Column(String, nullable=False, index=True)  # ip, domain, hash, email, url
    value = Column(String, nullable=False, index=True)
    source = Column(String, default="Manual")
    risk_score = Column(Integer, default=50)
    description = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow)
    tenant_id = Column(Integer, ForeignKey('users.id'), nullable=True, index=True)

class Asset(Base):
    __tablename__ = 'assets'
    __table_args__ = (
        UniqueConstraint('tenant_id', 'hostname', name='uq_assets_tenant_hostname'),
    )

    id = Column(Integer, primary_key=True)
    hostname = Column(String, index=True, nullable=False)
    ip_address = Column(String, index=True, nullable=False)
    owner = Column(String, default="Unknown")
    environment = Column(String, default="Production")  # Production, Staging, Development
    criticality = Column(String, default="Medium")  # Low, Medium, High, Critical
    asset_type = Column(String, default="server")  # server, endpoint, database, network
    tags = Column(String, default="")  # comma-separated tags
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow)

    # Multi-tenant
    tenant_id = Column(Integer, ForeignKey('users.id'), nullable=True, index=True)

class Vulnerability(Base):
    __tablename__ = 'vulnerabilities'

    id = Column(Integer, primary_key=True)
    asset_id = Column(Integer, ForeignKey('assets.id', ondelete='CASCADE'), nullable=False, index=True)
    cve = Column(String, index=True, nullable=False)
    cvss_score = Column(Float, default=0.0)
    severity = Column(String, default="Medium")  # Low, Medium, High, Critical
    description = Column(Text, nullable=True)
    remediation = Column(Text, nullable=True)
    published_date = Column(DateTime, default=datetime.utcnow)
    created_at = Column(DateTime, default=datetime.utcnow)
    tenant_id = Column(Integer, ForeignKey('users.id'), nullable=True, index=True)

class Case(Base):
    __tablename__ = 'cases'

    id = Column(Integer, primary_key=True)
    title = Column(String, nullable=False)
    description = Column(Text, nullable=True)
    severity = Column(String, default="Medium")  # Low, Medium, High, Critical
    status = Column(String, default="Open")  # Open, Investigating, Contained, Resolved, Closed
    assigned_to = Column(String, default="Unassigned")
    evidence = Column(Text, default="")  # JSON list or free text
    resolution_notes = Column(Text, default="")
    attachments = Column(Text, default="")  # comma-separated filenames
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow)

    # Multi-tenant
    tenant_id = Column(Integer, ForeignKey('users.id'), nullable=True, index=True)

class CaseComment(Base):
    __tablename__ = 'case_comments'

    id = Column(Integer, primary_key=True)
    case_id = Column(Integer, ForeignKey('cases.id', ondelete='CASCADE'), nullable=False, index=True)
    user = Column(String, nullable=False)
    comment = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    tenant_id = Column(Integer, ForeignKey('users.id'), nullable=True, index=True)

class AuditLog(Base):
    __tablename__ = 'audit_logs'

    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    user = Column(String, nullable=False, index=True)
    action = Column(String, nullable=False)  # e.g. "user_login", "disable_mfa", "update_case"
    ip_address = Column(String, nullable=True)
    detail = Column(Text, nullable=True)
    tenant_id = Column(Integer, nullable=True, index=True)

class UebaProfile(Base):
    __tablename__ = 'ueba_profiles'
    __table_args__ = (
        UniqueConstraint('tenant_id', 'user', name='uq_ueba_profiles_tenant_user'),
    )

    id = Column(Integer, primary_key=True)
    user = Column(String, index=True, nullable=False)
    baseline_data = Column(Text, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    tenant_id = Column(Integer, ForeignKey('users.id'), nullable=True, index=True)

class AsmScan(Base):
    __tablename__ = 'asm_scans'

    id = Column(Integer, primary_key=True)
    target_domain = Column(String, index=True, nullable=False)
    status = Column(String, default="queued")  # queued, scanning, completed, failed
    progress = Column(Integer, default=0)      # 0 to 100
    score = Column(Integer, default=100)       # 0 to 100
    grade = Column(String, default="A+")       # A+ to F
    findings_count = Column(Integer, default=0)
    started_at = Column(DateTime, default=datetime.utcnow)
    completed_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    tenant_id = Column(Integer, ForeignKey('users.id'), nullable=True, index=True)

class AsmAsset(Base):
    __tablename__ = 'asm_assets'

    id = Column(Integer, primary_key=True)
    scan_id = Column(Integer, ForeignKey('asm_scans.id', ondelete='CASCADE'), nullable=False, index=True)
    domain = Column(String, index=True, nullable=False)
    parent_domain = Column(String, index=True, nullable=True)  # for tree visualization
    ip = Column(String, index=True, nullable=True)
    technology = Column(Text, default="[]")  # JSON string representing detected technologies
    provider = Column(String, nullable=True)  # Cloud provider
    created_at = Column(DateTime, default=datetime.utcnow)
    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow)
    tenant_id = Column(Integer, ForeignKey('users.id'), nullable=True, index=True)

class AsmFinding(Base):
    __tablename__ = 'asm_findings'

    id = Column(Integer, primary_key=True)
    scan_id = Column(Integer, ForeignKey('asm_scans.id', ondelete='CASCADE'), nullable=False, index=True)
    asset_id = Column(Integer, ForeignKey('asm_assets.id', ondelete='CASCADE'), nullable=True, index=True)
    title = Column(String, nullable=False)
    severity = Column(String, default="Low")  # Critical, High, Medium, Low
    impact = Column(Text, nullable=True)
    remediation = Column(Text, nullable=True)
    cvss_score = Column(Float, default=0.0)
    cve_id = Column(String, index=True, nullable=True)
    cwe_id = Column(String, index=True, nullable=True)
    owasp_category = Column(String, nullable=True)
    tool_name = Column(String, nullable=False)
    request_raw = Column(Text, nullable=True)
    response_raw = Column(Text, nullable=True)
    headers_raw = Column(Text, nullable=True)
    tool_output = Column(Text, nullable=True)
    ai_explanation = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    tenant_id = Column(Integer, ForeignKey('users.id'), nullable=True, index=True)

class AsmSchedule(Base):
    __tablename__ = 'asm_schedules'

    id = Column(Integer, primary_key=True)
    target_domain = Column(String, nullable=False)
    frequency = Column(String, default="weekly")  # daily, weekly, monthly
    active = Column(Boolean, default=True)
    last_run = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    tenant_id = Column(Integer, ForeignKey('users.id'), nullable=True, index=True)

class Database:
    def __init__(self):
        db_url = os.getenv("DATABASE_URL")
        if not db_url:
            raise RuntimeError(
                "DATABASE_URL is not set. TrustFlow requires PostgreSQL — "
                "set DATABASE_URL=postgresql://user:pass@host:5432/dbname"
            )
        if not db_url.startswith(("postgresql://", "postgresql+psycopg2://")):
            raise RuntimeError(
                f"DATABASE_URL must point to PostgreSQL (got: {db_url.split('://')[0]}://...). "
                "SQLite is no longer supported."
            )
        self.engine = create_engine(db_url, echo=False, pool_pre_ping=True)
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine)

        # Optional dedicated time-series database for high-volume log_events.
        # Defaults to the main DATABASE_URL (single TimescaleDB instance).
        ts_url = os.getenv("TIMESERIES_DATABASE_URL", "").strip()
        if ts_url and ts_url != db_url:
            self.ts_engine = create_engine(ts_url, echo=False, pool_pre_ping=True)
            Base.metadata.create_all(self.ts_engine)
            self.TsSession = sessionmaker(bind=self.ts_engine)
        else:
            self.ts_engine = self.engine
            self.TsSession = self.Session

        self._migrate_tenant_columns()
        self._setup_timescale()

    def __getattr__(self, name):
        # Subclasses (test doubles) that override __init__ never set the
        # time-series attributes — fall back to the main engine/session.
        if name == "TsSession":
            return self.Session
        if name == "ts_engine":
            return self.engine
        raise AttributeError(name)

    def _setup_timescale(self):
        """Convert log_events into a TimescaleDB hypertable (idempotent).

        No-op when the server lacks the timescaledb extension (plain Postgres,
        SQLite in tests). The ORM model keeps an id-only primary key — a
        composite PK would break SQLite autoincrement in tests — but the DB
        gets PRIMARY KEY (id, timestamp) because hypertable unique constraints
        must include the partition column. The id sequence stays globally
        unique, so ORM lookups by id remain correct.
        """
        from sqlalchemy import text
        engine = self.ts_engine
        if engine.dialect.name != "postgresql":
            return
        try:
            with engine.connect() as conn:
                conn.execute(text("CREATE EXTENSION IF NOT EXISTS timescaledb"))
                conn.commit()
        except Exception:
            return  # extension unavailable — plain Postgres, skip silently

        try:
            with engine.connect() as conn:
                already = conn.execute(text(
                    "SELECT 1 FROM timescaledb_information.hypertables "
                    "WHERE hypertable_name = 'log_events'"
                )).fetchone()
                if not already:
                    conn.execute(text(
                        "UPDATE log_events SET timestamp = NOW() WHERE timestamp IS NULL"))
                    conn.execute(text(
                        "ALTER TABLE log_events ALTER COLUMN timestamp SET NOT NULL"))
                    conn.execute(text(
                        "ALTER TABLE log_events DROP CONSTRAINT IF EXISTS log_events_pkey"))
                    conn.execute(text(
                        "ALTER TABLE log_events ADD PRIMARY KEY (id, timestamp)"))
                    conn.execute(text(
                        "SELECT create_hypertable('log_events', 'timestamp', "
                        "if_not_exists => TRUE, migrate_data => TRUE)"))
                    conn.commit()

                compress_after = int(os.getenv("LOG_COMPRESSION_AFTER_DAYS", "7") or 7)
                conn.execute(text(
                    "ALTER TABLE log_events SET ("
                    "timescaledb.compress, "
                    "timescaledb.compress_segmentby = 'tenant_id, application_id', "
                    "timescaledb.compress_orderby = 'timestamp DESC, id')"))
                conn.execute(text(
                    f"SELECT add_compression_policy('log_events', "
                    f"INTERVAL '{compress_after} days', if_not_exists => TRUE)"))

                retention_days = os.getenv("LOG_RETENTION_DAYS", "").strip()
                if retention_days.isdigit() and int(retention_days) > 0:
                    conn.execute(text(
                        f"SELECT add_retention_policy('log_events', "
                        f"INTERVAL '{int(retention_days)} days', if_not_exists => TRUE)"))
                conn.commit()
        except Exception as e:
            print(f"[database] timescale setup skipped: {e}", flush=True)

    def _migrate_tenant_columns(self):
        from sqlalchemy import text, inspect
        inspector = inspect(self.engine)
        migrations = [
            ("log_events", "tenant_id", "INTEGER"),
            ("incidents", "tenant_id", "INTEGER"),
            ("attack_chains", "tenant_id", "INTEGER"),
            ("log_events", "application_id", "INTEGER"),
            ("incidents", "application_id", "INTEGER"),
            ("api_keys", "application_id", "INTEGER"),
            ("notification_preferences", "siem_type",   "VARCHAR"),
            ("notification_preferences", "siem_url",    "VARCHAR"),
            ("notification_preferences", "siem_token",  "VARCHAR"),
            ("notification_preferences", "siem_index",  "VARCHAR"),
            ("notification_preferences", "enable_siem", "BOOLEAN"),
        ]
        with self.engine.connect() as conn:
            for table, column, col_type in migrations:
                if table in inspector.get_table_names():
                    existing_cols = [c["name"] for c in inspector.get_columns(table)]
                    if column not in existing_cols:
                        try:
                            conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {column} {col_type}"))
                            conn.commit()
                        except Exception:
                            pass
        # Backfill: ensure every tenant with API keys / events has at least
        # one Application, and orphan rows get assigned to it.
        self._backfill_default_applications()

    def _backfill_default_applications(self):
        from sqlalchemy import text
        session = self.Session()
        try:
            # Find tenant_ids that have data but no Application
            tenant_ids = set()
            for row in session.execute(text("SELECT DISTINCT user_id FROM api_keys")).fetchall():
                if row[0] is not None:
                    tenant_ids.add(row[0])
            for row in session.execute(text("SELECT DISTINCT tenant_id FROM log_events WHERE tenant_id IS NOT NULL")).fetchall():
                if row[0] is not None:
                    tenant_ids.add(row[0])

            for tid in tenant_ids:
                existing = session.query(Application).filter(Application.tenant_id == tid).first()
                if existing:
                    default_app = existing
                else:
                    default_app = Application(
                        tenant_id=tid,
                        name="Default Application",
                        slug=f"default-{tid}",
                        description="Auto-created application for legacy data.",
                        environment="production",
                        status="active",
                    )
                    session.add(default_app)
                    session.flush()
                # Backfill orphan keys / events / incidents for this tenant
                session.execute(
                    text("UPDATE api_keys SET application_id = :aid WHERE user_id = :tid AND application_id IS NULL"),
                    {"aid": default_app.id, "tid": tid},
                )
                session.execute(
                    text("UPDATE log_events SET application_id = :aid WHERE tenant_id = :tid AND application_id IS NULL"),
                    {"aid": default_app.id, "tid": tid},
                )
                session.execute(
                    text("UPDATE incidents SET application_id = :aid WHERE tenant_id = :tid AND application_id IS NULL"),
                    {"aid": default_app.id, "tid": tid},
                )
            session.commit()
        except Exception as e:
            print(f"Backfill applications failed: {e}")
            session.rollback()
        finally:
            session.close()

    def get_session(self):
        return self.Session()

    def _apply_tenant_filter(self, query, model, tenant_id, user_role=None):
        """Apply tenant scoping. Admins see all data, users see only their own."""
        if user_role == "admin" or tenant_id is None:
            return query
        return query.filter(model.tenant_id == tenant_id)

    def insert_event(self, event_dict):
        # LogEvent goes to the time-series engine; Incident (metadata) stays
        # in the main DB. With the default single-DB setup both sessions are
        # the same factory, so behavior is unchanged.
        ts_session = self.TsSession()
        try:
            event = LogEvent(**event_dict)
            ts_session.add(event)
            ts_session.flush()
            event_id = event.id
            event_ts = event.timestamp
            ts_session.commit()
        except Exception as e:
            print(f"Error inserting event: {e}")
            ts_session.rollback()
            return None, None
        finally:
            ts_session.close()

        incident_id = None
        if event_dict.get('risk_score', 0) >= 70:
            session = self.Session()
            try:
                incident = Incident(
                    log_event_id=event_id,
                    risk_score=event_dict['risk_score'],
                    user=event_dict.get('user', ''),
                    action=event_dict.get('action', ''),
                    timestamp=event_ts,
                    attack_type=event_dict.get('attack_type', 'unknown'),
                    detected_at=datetime.utcnow(),
                    tenant_id=event_dict.get('tenant_id'),
                    application_id=event_dict.get('application_id'),
                )
                session.add(incident)
                session.flush()
                incident_id = incident.id
                session.commit()
            except Exception as e:
                print(f"Error inserting incident: {e}")
                session.rollback()
            finally:
                session.close()

        return event_id, incident_id

    def fetch_all_events(self, limit=500, tenant_id=None, user_role=None):
        session = self.TsSession()
        try:
            query = session.query(LogEvent)
            query = self._apply_tenant_filter(query, LogEvent, tenant_id, user_role)
            return query.order_by(LogEvent.timestamp.desc()).limit(limit).all()
        finally:
            session.close()

    def fetch_events_paginated(self, page=1, limit=50, min_risk=0, tenant_id=None, user_role=None,
                               user=None, ip=None, action=None, status=None, resource=None,
                               attack_type=None, country=None, start_time=None, end_time=None):
        session = self.TsSession()
        try:
            query = session.query(LogEvent)
            query = self._apply_tenant_filter(query, LogEvent, tenant_id, user_role)
            if min_risk > 0:
                query = query.filter(LogEvent.risk_score >= min_risk)
            if user:
                query = query.filter(LogEvent.user.ilike(f"%{user}%"))
            if ip:
                query = query.filter(LogEvent.ip.ilike(f"%{ip}%"))
            if action:
                query = query.filter(LogEvent.action.ilike(f"%{action}%"))
            if status:
                query = query.filter(LogEvent.status.ilike(f"%{status}%"))
            if resource:
                query = query.filter(LogEvent.resource.ilike(f"%{resource}%"))
            if attack_type:
                query = query.filter(LogEvent.attack_type == attack_type)
            if country:
                query = query.filter(LogEvent.country.ilike(f"%{country}%"))
            if start_time:
                try:
                    dt_start = datetime.fromisoformat(start_time.replace("Z", "+00:00"))
                    query = query.filter(LogEvent.timestamp >= dt_start)
                except ValueError:
                    pass
            if end_time:
                try:
                    dt_end = datetime.fromisoformat(end_time.replace("Z", "+00:00"))
                    query = query.filter(LogEvent.timestamp <= dt_end)
                except ValueError:
                    pass
            total = query.count()
            events = query.order_by(LogEvent.timestamp.desc()).offset((page - 1) * limit).limit(limit).all()
            return events, total
        finally:
            session.close()

    def fetch_incidents(self, status=None, tenant_id=None, user_role=None):
        session = self.Session()
        try:
            q = session.query(Incident)
            q = self._apply_tenant_filter(q, Incident, tenant_id, user_role)
            if status:
                q = q.filter(Incident.status == status)
            return q.order_by(Incident.timestamp.desc()).all()
        finally:
            session.close()

    def fetch_incidents_paginated(self, status: str = "all", page: int = 1, limit: int = 50, tenant_id: int = None, user_role: str = None):
        session = self.Session()
        try:
            q = session.query(Incident)
            q = self._apply_tenant_filter(q, Incident, tenant_id, user_role)
            if status not in ("all", "", None):
                q = q.filter(Incident.status == status)
            total = q.count()
            items = q.order_by(Incident.timestamp.desc()).offset((page - 1) * limit).limit(limit).all()
            return items, total
        finally:
            session.close()

    def get_event_by_id(self, event_id: int, tenant_id: int = None, user_role: str = None):
        session = self.TsSession()
        try:
            q = session.query(LogEvent).filter(LogEvent.id == event_id)
            q = self._apply_tenant_filter(q, LogEvent, tenant_id, user_role)
            ev = q.first()
            if ev:
                session.expunge(ev)
            return ev
        finally:
            session.close()

    def get_incident_by_id(self, incident_id: int, tenant_id: int = None, user_role: str = None):
        inc, _ = self.get_incident_details(incident_id, tenant_id=tenant_id, user_role=user_role)
        return inc


    def update_incident_status(self, incident_id, new_status, owner=None, tenant_id=None, user_role=None):
        session = self.Session()
        try:
            q = session.query(Incident).filter(Incident.id == incident_id)
            q = self._apply_tenant_filter(q, Incident, tenant_id, user_role)
            inc = q.first()
            if inc:
                inc.status = new_status
                if owner:
                    inc.owner = owner
                if new_status == "RESOLVED":
                    inc.resolved_at = datetime.utcnow()
                session.commit()
        finally:
            session.close()

    def update_incident_note(self, incident_id, note, tenant_id=None, user_role=None):
        session = self.Session()
        try:
            q = session.query(Incident).filter(Incident.id == incident_id)
            q = self._apply_tenant_filter(q, Incident, tenant_id, user_role)
            inc = q.first()
            if inc:
                inc.note = note
                session.commit()
        finally:
            session.close()

    def update_incident_risk_score(self, incident_id, risk_score, tenant_id=None, user_role=None):
        session = self.Session()
        try:
            q = session.query(Incident).filter(Incident.id == incident_id)
            q = self._apply_tenant_filter(q, Incident, tenant_id, user_role)
            inc = q.first()
            if inc:
                inc.risk_score = risk_score
                session.commit()
        finally:
            session.close()

    def update_incident_response(self, incident_id, response_json: str,
                                 tenant_id=None, user_role=None):
        session = self.Session()
        try:
            q = session.query(Incident).filter(Incident.id == incident_id)
            q = self._apply_tenant_filter(q, Incident, tenant_id, user_role)
            inc = q.first()
            if inc:
                inc.response_actions = response_json
                inc.responded_at = datetime.utcnow()
                session.commit()
        finally:
            session.close()

    def get_incident_details(self, incident_id, tenant_id=None, user_role=None):
        session = self.Session()
        try:
            q = session.query(Incident).filter(Incident.id == incident_id)
            q = self._apply_tenant_filter(q, Incident, tenant_id, user_role)
            incident = q.first()
            if not incident:
                return None, None
            log_event_id = incident.log_event_id
            session.expunge(incident)
        finally:
            session.close()

        log_event = self.get_event_by_id(log_event_id, tenant_id=tenant_id, user_role=user_role) if log_event_id else None
        return incident, log_event

    def get_stats(self, tenant_id=None, user_role=None):
        ts_session = self.TsSession()
        try:
            eq = ts_session.query(LogEvent)
            eq = self._apply_tenant_filter(eq, LogEvent, tenant_id, user_role)

            total_events = eq.count()
            critical_events = eq.filter(LogEvent.risk_score >= 85).count()
            high_events = eq.filter(LogEvent.risk_score >= 61, LogEvent.risk_score < 85).count()

            avg_risk_result = ts_session.query(func.avg(LogEvent.risk_score))
            avg_risk_result = self._apply_tenant_filter(avg_risk_result, LogEvent, tenant_id, user_role).scalar()
            avg_risk = round(float(avg_risk_result or 0), 1)
        finally:
            ts_session.close()

        session = self.Session()
        try:
            iq = session.query(Incident)
            iq = self._apply_tenant_filter(iq, Incident, tenant_id, user_role)
            open_incidents = iq.filter(Incident.status.in_(["OPEN", "INVESTIGATING"])).count()
            resolved_incidents = iq.filter(Incident.status == "RESOLVED").count()
        finally:
            session.close()

        return {
            "total_events": total_events,
            "open_incidents": open_incidents,
            "critical_events": critical_events,
            "high_events": high_events,
            "avg_risk": avg_risk,
            "resolved_incidents": resolved_incidents
        }

    def get_mttd_mttr_stats(self, tenant_id=None, user_role=None):
        from datetime import timedelta
        session = self.Session()
        try:
            base_q = session.query(Incident)
            base_q = self._apply_tenant_filter(base_q, Incident, tenant_id, user_role)

            incidents_with_detect = base_q.filter(
                Incident.detected_at.isnot(None),
                Incident.timestamp.isnot(None)
            ).all()

            mttd_values = []
            for inc in incidents_with_detect:
                if inc.detected_at and inc.timestamp:
                    diff = (inc.detected_at - inc.timestamp).total_seconds()
                    if diff >= 0:
                        mttd_values.append(diff)

            mttd_avg = round(sum(mttd_values) / len(mttd_values), 2) if mttd_values else 0

            incidents_with_response = [i for i in incidents_with_detect if i.responded_at]

            mttr_values = []
            for inc in incidents_with_response:
                if inc.responded_at and inc.detected_at:
                    diff = (inc.responded_at - inc.detected_at).total_seconds()
                    if diff >= 0:
                        mttr_values.append(diff)

            mttr_avg = round(sum(mttr_values) / len(mttr_values), 2) if mttr_values else 0

            incidents_resolved = [i for i in incidents_with_detect if i.resolved_at]

            resolution_values = []
            for inc in incidents_resolved:
                if inc.resolved_at and inc.detected_at:
                    diff = (inc.resolved_at - inc.detected_at).total_seconds()
                    if diff >= 0:
                        resolution_values.append(diff)

            resolution_avg = round(sum(resolution_values) / len(resolution_values), 2) if resolution_values else 0

            now = datetime.utcnow()
            mttd_trend = []
            mttr_trend = []
            for days_ago in range(6, -1, -1):
                day_start = (now - timedelta(days=days_ago)).replace(hour=0, minute=0, second=0, microsecond=0)
                day_end = day_start + timedelta(days=1)
                date_str = day_start.strftime("%Y-%m-%d")

                day_incidents = [inc for inc in incidents_with_detect
                                 if inc.detected_at and day_start <= inc.detected_at < day_end]
                day_mttd = []
                for inc in day_incidents:
                    if inc.timestamp:
                        diff = (inc.detected_at - inc.timestamp).total_seconds()
                        if diff >= 0:
                            day_mttd.append(diff)
                mttd_trend.append({
                    "date": date_str,
                    "mttd_seconds": round(sum(day_mttd) / len(day_mttd), 2) if day_mttd else 0
                })

                day_resp = [inc for inc in incidents_with_response
                            if inc.responded_at and day_start <= inc.responded_at < day_end]
                day_mttr = []
                for inc in day_resp:
                    if inc.detected_at:
                        diff = (inc.responded_at - inc.detected_at).total_seconds()
                        if diff >= 0:
                            day_mttr.append(diff)
                mttr_trend.append({
                    "date": date_str,
                    "mttr_seconds": round(sum(day_mttr) / len(day_mttr), 2) if day_mttr else 0
                })

            return {
                "mttd_avg_seconds": mttd_avg,
                "mttr_avg_seconds": mttr_avg,
                "resolution_avg_seconds": resolution_avg,
                "mttd_trend": mttd_trend,
                "mttr_trend": mttr_trend,
                "total_incidents_analyzed": len(incidents_with_detect),
                "incidents_with_response": len(incidents_with_response),
                "incidents_resolved": len(incidents_resolved),
            }
        finally:
            session.close()

    def get_recent_events_for_graph(self, limit=200, tenant_id=None, user_role=None):
        session = self.TsSession()
        try:
            query = session.query(LogEvent).filter(LogEvent.risk_score >= 50)
            query = self._apply_tenant_filter(query, LogEvent, tenant_id, user_role)
            return query.order_by(LogEvent.timestamp.desc()).limit(limit).all()
        finally:
            session.close()

    def save_attack_chain(self, chain: dict):
        import json as _json
        session = self.Session()
        try:
            existing = session.query(AttackChain).filter(AttackChain.chain_id == chain["chain_id"]).first()
            if existing:
                return

            from datetime import datetime as dt
            ac = AttackChain(
                chain_id=chain["chain_id"],
                max_risk=chain.get("max_risk", 0),
                severity=chain.get("severity", "low"),
                involved_ips=", ".join(chain.get("involved_ips", [])),
                involved_users=", ".join(chain.get("involved_users", [])),
                event_ids=_json.dumps([e.get("id", 0) for e in chain.get("events", [])]),
                start_time=dt.fromisoformat(chain["start_time"]) if chain.get("start_time") else None,
                end_time=dt.fromisoformat(chain["end_time"]) if chain.get("end_time") else None,
                tenant_id=chain.get("tenant_id"),
            )
            session.add(ac)
            session.commit()
        except Exception as e:
            print(f"Error saving attack chain: {e}")
            session.rollback()
        finally:
            session.close()

    # ─── User Management ─────────────────────────────────────────────────────

    def create_user(self, email: str, password_hash: str, display_name: str = "", role: str = "user"):
        session = self.Session()
        try:
            user = User(
                email=email,
                password_hash=password_hash,
                display_name=display_name,
                role=role,
            )
            session.add(user)
            session.commit()
            session.refresh(user)
            session.expunge(user)
            return user
        except Exception as e:
            session.rollback()
            raise e
        finally:
            session.close()

    def get_user_by_email(self, email: str):
        session = self.Session()
        try:
            user = session.query(User).filter(User.email == email).first()
            if user:
                session.expunge(user)
            return user
        finally:
            session.close()

    def get_user_by_id(self, user_id: int):
        session = self.Session()
        try:
            user = session.query(User).filter(User.id == user_id).first()
            if user:
                session.expunge(user)
            return user
        finally:
            session.close()

    def delete_user(self, user_id: int) -> bool:
        # Delete time-series LogEvent rows first (handles split TSDB setup)
        if self.TsSession is not self.Session:
            ts_session = self.TsSession()
            try:
                ts_session.query(LogEvent).filter(LogEvent.tenant_id == user_id).delete(synchronize_session=False)
                ts_session.commit()
            except Exception:
                ts_session.rollback()
                raise
            finally:
                ts_session.close()

        session = self.Session()
        try:
            session.query(ApiKey).filter(ApiKey.user_id == user_id).delete(synchronize_session=False)
            session.query(RefreshToken).filter(RefreshToken.user_id == user_id).delete(synchronize_session=False)
            session.query(NotificationPreference).filter(NotificationPreference.user_id == user_id).delete(synchronize_session=False)
            session.query(Playbook).filter(Playbook.tenant_id == user_id).delete(synchronize_session=False)
            session.query(Incident).filter(Incident.tenant_id == user_id).delete(synchronize_session=False)
            session.query(AttackChain).filter(AttackChain.tenant_id == user_id).delete(synchronize_session=False)
            if self.TsSession is self.Session:
                session.query(LogEvent).filter(LogEvent.tenant_id == user_id).delete(synchronize_session=False)
            session.query(Vulnerability).filter(Vulnerability.tenant_id == user_id).delete(synchronize_session=False)
            session.query(Asset).filter(Asset.tenant_id == user_id).delete(synchronize_session=False)
            session.query(IOC).filter(IOC.tenant_id == user_id).delete(synchronize_session=False)
            session.query(Application).filter(Application.tenant_id == user_id).delete(synchronize_session=False)
            session.query(CaseComment).filter(CaseComment.tenant_id == user_id).delete(synchronize_session=False)
            session.query(Case).filter(Case.tenant_id == user_id).delete(synchronize_session=False)

            session.query(AsmFinding).filter(AsmFinding.tenant_id == user_id).delete(synchronize_session=False)
            session.query(AsmAsset).filter(AsmAsset.tenant_id == user_id).delete(synchronize_session=False)
            session.query(AsmScan).filter(AsmScan.tenant_id == user_id).delete(synchronize_session=False)
            session.query(AsmSchedule).filter(AsmSchedule.tenant_id == user_id).delete(synchronize_session=False)
            # Preserve forensic audit trail; anonymize deleted user identity
            session.query(AuditLog).filter(AuditLog.tenant_id == user_id).update(
                {"user": f"deleted-user-{user_id}"}, synchronize_session=False
            )
            session.query(UebaProfile).filter(UebaProfile.tenant_id == user_id).delete(synchronize_session=False)
            deleted = session.query(User).filter(User.id == user_id).delete(synchronize_session=False)
            session.commit()
            return deleted > 0
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def update_user_role(self, user_id: int, role: str):
        session = self.Session()
        try:
            user = session.query(User).filter(User.id == user_id).first()
            if not user:
                return None
            user.role = role
            session.commit()
            session.refresh(user)
            session.expunge(user)
            return user
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def update_user_password(self, user_id: int, password_hash: str) -> bool:
        session = self.Session()
        try:
            user = session.query(User).filter(User.id == user_id).first()
            if not user:
                return False
            user.password_hash = password_hash
            session.commit()
            return True
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def get_saved_ml_metrics(self, tenant_id: int = None, user_role: str = None) -> dict:
        import json
        metrics_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "ml_metrics.json")
        if not os.path.exists(metrics_path):
            return {"available": False, "message": "No ML metrics available (3-tier hybrid detection active)."}
        try:
            with open(metrics_path, "r") as f:
                return json.load(f)
        except Exception:
            return {"available": False}


    def list_users(self):
        session = self.Session()
        try:
            users = session.query(User).order_by(User.id.asc()).all()
            for u in users:
                session.expunge(u)
            return users
        finally:
            session.close()


    def update_user_mfa(self, user_id: int, mfa_enabled: bool, mfa_secret: str = None, mfa_backup_codes: str = None):
        session = self.Session()
        try:
            user = session.query(User).filter(User.id == user_id).first()
            if user:
                user.mfa_enabled = mfa_enabled
                if mfa_secret is not None:
                    user.mfa_secret = mfa_secret
                if mfa_backup_codes is not None:
                    user.mfa_backup_codes = mfa_backup_codes
                session.commit()
                return True
            return False
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()


    # ─── Application Management ──────────────────────────────────────────────

    def list_applications(self, tenant_id=None, user_role=None):
        session = self.Session()
        try:
            q = session.query(Application)
            if user_role != "admin" and tenant_id is not None:
                q = q.filter(Application.tenant_id == tenant_id)
            apps = q.order_by(Application.created_at.desc()).all()
            for a in apps:
                session.expunge(a)
            return apps
        finally:
            session.close()

    def get_application(self, app_id: int, tenant_id=None, user_role=None):
        session = self.Session()
        try:
            q = session.query(Application).filter(Application.id == app_id)
            if user_role != "admin" and tenant_id is not None:
                q = q.filter(Application.tenant_id == tenant_id)
            app = q.first()
            if app:
                session.expunge(app)
            return app
        finally:
            session.close()

    def get_application_by_slug(self, slug: str, tenant_id=None, user_role=None):
        session = self.Session()
        try:
            q = session.query(Application).filter(Application.slug == slug)
            if user_role != "admin" and tenant_id is not None:
                q = q.filter(Application.tenant_id == tenant_id)
            app = q.first()
            if app:
                session.expunge(app)
            return app
        finally:
            session.close()


    def create_application(self, tenant_id: int, name: str, slug: str,
                           description: str = "", environment: str = "production"):
        session = self.Session()
        try:
            app = Application(
                tenant_id=tenant_id,
                name=name,
                slug=slug,
                description=description,
                environment=environment,
                status="active",
            )
            session.add(app)
            session.commit()
            session.refresh(app)
            session.expunge(app)
            return app
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def update_application(self, app_id: int, tenant_id: int, user_role: str, **fields):
        session = self.Session()
        try:
            q = session.query(Application).filter(Application.id == app_id)
            if user_role != "admin":
                q = q.filter(Application.tenant_id == tenant_id)
            app = q.first()
            if not app:
                return None
            for k, v in fields.items():
                if v is not None and hasattr(app, k):
                    setattr(app, k, v)
            session.commit()
            session.refresh(app)
            session.expunge(app)
            return app
        finally:
            session.close()

    def delete_application(self, app_id: int, tenant_id: int, user_role: str):
        """Soft delete — mark as archived. Keeps event history intact."""
        return self.update_application(app_id, tenant_id, user_role, status="archived")

    # ─── Custom Playbooks ────────────────────────────────────────────────────

    def list_playbooks(self, tenant_id: int):
        session = self.Session()
        try:
            pbs = session.query(Playbook).filter(Playbook.tenant_id == tenant_id) \
                .order_by(Playbook.created_at.desc()).all()
            for p in pbs:
                session.expunge(p)
            return pbs
        finally:
            session.close()

    def get_playbook(self, playbook_id: int, tenant_id: int):
        session = self.Session()
        try:
            p = session.query(Playbook).filter(
                Playbook.id == playbook_id,
                Playbook.tenant_id == tenant_id,
            ).first()
            if p:
                session.expunge(p)
            return p
        finally:
            session.close()

    def create_playbook(self, tenant_id: int, **fields):
        session = self.Session()
        try:
            app_id = fields.get("trigger_application_id")
            if app_id is not None:
                owns = session.query(Application).filter(
                    Application.id == app_id,
                    Application.tenant_id == tenant_id,
                ).first()
                if not owns:
                    raise ValueError("trigger_application_id does not belong to tenant")
            pb = Playbook(tenant_id=tenant_id, **fields)
            session.add(pb)
            session.commit()
            session.refresh(pb)
            session.expunge(pb)
            return pb
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def update_playbook(self, playbook_id: int, tenant_id: int, **fields):
        session = self.Session()
        try:
            pb = session.query(Playbook).filter(
                Playbook.id == playbook_id, Playbook.tenant_id == tenant_id,
            ).first()
            if not pb:
                return None
            app_id = fields.get("trigger_application_id")
            if app_id is not None:
                owns = session.query(Application).filter(
                    Application.id == app_id,
                    Application.tenant_id == tenant_id,
                ).first()
                if not owns:
                    raise ValueError("trigger_application_id does not belong to tenant")
            for k, v in fields.items():
                if v is not None and hasattr(pb, k):
                    setattr(pb, k, v)
            session.commit()
            session.refresh(pb)
            session.expunge(pb)
            return pb
        finally:
            session.close()

    def delete_playbook(self, playbook_id: int, tenant_id: int) -> bool:
        session = self.Session()
        try:
            pb = session.query(Playbook).filter(
                Playbook.id == playbook_id,
                Playbook.tenant_id == tenant_id,
            ).first()
            if not pb:
                return False
            session.delete(pb)
            session.commit()
            return True
        finally:
            session.close()

    # ─── Indicators of Compromise (IOCs) ──────────────────────────────────────
    def insert_ioc(self, type: str, value: str, source: str = "Manual", risk_score: int = 50, description: str = "", tenant_id: int = None):
        session = self.Session()
        try:
            # Check if it already exists for this tenant
            existing = session.query(IOC).filter(IOC.value == value, IOC.tenant_id == tenant_id).first()
            if existing:
                existing.risk_score = risk_score
                existing.description = description
                existing.last_seen = datetime.utcnow()
                ioc = existing
            else:
                ioc = IOC(type=type, value=value, source=source, risk_score=risk_score, description=description, tenant_id=tenant_id)
                session.add(ioc)
            session.commit()
            session.refresh(ioc)
            session.expunge(ioc)
            return ioc
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def match_iocs(self, ip: str = None, domain: str = None, hash_val: str = None, url: str = None, tenant_id: int = None) -> list:
        """Find matching IOCs for given criteria within tenant scope."""
        session = self.Session()
        matched = []
        try:
            filters = []
            if ip:
                filters.append((IOC.type == "ip") & (IOC.value == ip))
            if domain:
                filters.append((IOC.type == "domain") & (IOC.value == domain))
            if hash_val:
                filters.append((IOC.type == "hash") & (IOC.value == hash_val))
            if url:
                filters.append((IOC.type == "url") & (IOC.value == url))

            if not filters:
                return []

            from sqlalchemy import or_
            query = session.query(IOC).filter(or_(*filters))
            if tenant_id is not None:
                query = query.filter((IOC.tenant_id == tenant_id) | IOC.tenant_id.is_(None))
            results = query.all()
            for r in results:
                session.expunge(r)
                matched.append(r)
            return matched
        finally:
            session.close()

    def fetch_all_iocs(self, tenant_id: int = None, limit: int = 500) -> list:
        session = self.Session()
        try:
            query = session.query(IOC)
            if tenant_id is not None:
                query = query.filter((IOC.tenant_id == tenant_id) | IOC.tenant_id.is_(None))
            results = query.order_by(IOC.created_at.desc()).limit(limit).all()
            for r in results:
                session.expunge(r)
            return results
        finally:
            session.close()

    # ─── Asset Management ────────────────────────────────────────────────────
    def insert_asset(self, hostname: str, ip_address: str, owner: str = "Unknown",
                     environment: str = "Production", criticality: str = "Medium",
                     asset_type: str = "server", tags: str = "", tenant_id: int = None) -> Asset:
        session = self.Session()
        try:
            existing = session.query(Asset).filter(Asset.hostname == hostname, Asset.tenant_id == tenant_id).first()
            if existing:
                existing.ip_address = ip_address
                existing.owner = owner
                existing.environment = environment
                existing.criticality = criticality
                existing.asset_type = asset_type
                existing.tags = tags
                existing.updated_at = datetime.utcnow()
                asset = existing
            else:
                asset = Asset(
                    hostname=hostname, ip_address=ip_address, owner=owner,
                    environment=environment, criticality=criticality,
                    asset_type=asset_type, tags=tags, tenant_id=tenant_id
                )
                session.add(asset)
            session.commit()
            session.refresh(asset)
            session.expunge(asset)
            return asset
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def fetch_assets(self, tenant_id: int = None, user_role: str = None) -> list:
        session = self.Session()
        try:
            query = session.query(Asset)
            query = self._apply_tenant_filter(query, Asset, tenant_id, user_role)
            results = query.order_by(Asset.hostname.asc()).all()
            for r in results:
                session.expunge(r)
            return results
        finally:
            session.close()

    def get_asset_by_ip(self, ip_address: str, tenant_id: int = None) -> Optional[Asset]:
        session = self.Session()
        try:
            query = session.query(Asset).filter(Asset.ip_address == ip_address)
            if tenant_id is not None:
                query = query.filter(Asset.tenant_id == tenant_id)
            asset = query.first()
            if asset:
                session.expunge(asset)
            return asset
        finally:
            session.close()

    # ─── Notification Preferences ────────────────────────────────────────────

    def get_notification_preferences(self, user_id: int):
        session = self.Session()
        try:
            pref = session.query(NotificationPreference).filter(
                NotificationPreference.user_id == user_id
            ).first()
            if pref:
                session.expunge(pref)
            return pref
        finally:
            session.close()

    def upsert_notification_preferences(self, user_id: int, **fields):
        session = self.Session()
        try:
            pref = session.query(NotificationPreference).filter(
                NotificationPreference.user_id == user_id
            ).first()
            if pref is None:
                pref = NotificationPreference(user_id=user_id)
                session.add(pref)
            for k, v in fields.items():
                if v is not None and hasattr(pref, k):
                    setattr(pref, k, v)
            session.commit()
            session.refresh(pref)
            session.expunge(pref)
            return pref
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    get_notification_preference = get_notification_preferences
    save_notification_preference = upsert_notification_preferences


    def get_application_stats(self, app_id: int, tenant_id=None, user_role=None):
        from sqlalchemy import func
        session = self.Session()
        try:
            eq = session.query(LogEvent).filter(LogEvent.application_id == app_id)
            iq = session.query(Incident).filter(Incident.application_id == app_id)
            if user_role != "admin" and tenant_id is not None:
                eq = eq.filter(LogEvent.tenant_id == tenant_id)
                iq = iq.filter(Incident.tenant_id == tenant_id)

            total_events = eq.count()
            avg_q = session.query(func.avg(LogEvent.risk_score)).filter(
                LogEvent.application_id == app_id
            )
            if user_role != "admin" and tenant_id is not None:
                avg_q = avg_q.filter(LogEvent.tenant_id == tenant_id)
            avg_risk = avg_q.scalar()
            last_event = eq.order_by(LogEvent.timestamp.desc()).first()
            critical = eq.filter(LogEvent.risk_score >= 85).count()
            open_incidents = iq.filter(Incident.status.in_(["OPEN", "INVESTIGATING"])).count()

            return {
                "application_id": app_id,
                "total_events": total_events,
                "avg_risk": round(float(avg_risk or 0), 1),
                "critical_events": critical,
                "open_incidents": open_incidents,
                "last_event_at": last_event.timestamp.isoformat() if last_event and last_event.timestamp else None,
            }
        finally:
            session.close()

    # ─── Vulnerability Management ────────────────────────────────────────────
    def insert_vulnerability(self, asset_id: int, cve: str, cvss_score: float = 0.0,
                             severity: str = "Medium", description: str = "",
                             remediation: str = "", tenant_id: int = None) -> Vulnerability:
        session = self.Session()
        try:
            if tenant_id is not None:
                asset = session.query(Asset).filter(Asset.id == asset_id, Asset.tenant_id == tenant_id).first()
                if not asset:
                    raise ValueError("Asset not found or unauthorized")
            existing = session.query(Vulnerability).filter(
                Vulnerability.asset_id == asset_id, Vulnerability.cve == cve
            ).first()
            if existing:
                existing.cvss_score = cvss_score
                existing.severity = severity
                existing.description = description
                existing.remediation = remediation
                vuln = existing
            else:
                vuln = Vulnerability(
                    asset_id=asset_id, cve=cve, cvss_score=cvss_score,
                    severity=severity, description=description, remediation=remediation,
                    tenant_id=tenant_id
                )
                session.add(vuln)
            session.commit()
            session.refresh(vuln)
            session.expunge(vuln)
            return vuln
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def fetch_vulnerabilities(self, tenant_id: int = None, user_role: str = None,
                              asset_id: int = None, severity: str = None) -> list:
        session = self.Session()
        try:
            query = session.query(Vulnerability).join(Asset, Vulnerability.asset_id == Asset.id)
            if user_role != "admin" and tenant_id is not None:
                query = query.filter(Asset.tenant_id == tenant_id)
            if asset_id is not None:
                query = query.filter(Vulnerability.asset_id == asset_id)
            if severity:
                query = query.filter(func.lower(Vulnerability.severity) == severity.lower())
            results = query.order_by(Vulnerability.cvss_score.desc()).all()
            for r in results:
                session.expunge(r)
            return results
        finally:
            session.close()

    def get_vulnerabilities_by_asset(self, asset_id: int, tenant_id: int = None, user_role: str = None) -> list:
        session = self.Session()
        try:
            query = session.query(Vulnerability).filter(Vulnerability.asset_id == asset_id)
            query = self._apply_tenant_filter(query, Vulnerability, tenant_id, user_role)
            results = query.all()
            for r in results:
                session.expunge(r)
            return results
        finally:
            session.close()

    # ─── Case Management ─────────────────────────────────────────────────────
    def create_case(self, title: str, description: str = "", severity: str = "Medium",
                    assigned_to: str = "Unassigned", evidence: str = "", tenant_id: int = None) -> Case:
        session = self.Session()
        try:
            c = Case(
                title=title, description=description, severity=severity,
                assigned_to=assigned_to, evidence=evidence, tenant_id=tenant_id
            )
            session.add(c)
            session.commit()
            session.refresh(c)
            session.expunge(c)
            return c
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def update_case(self, case_id: int, status: str = None, assigned_to: str = None,
                    resolution_notes: str = None, attachments: str = None,
                    tenant_id: int = None, user_role: str = None) -> bool:
        session = self.Session()
        try:
            query = session.query(Case).filter(Case.id == case_id)
            query = self._apply_tenant_filter(query, Case, tenant_id, user_role)
            c = query.first()
            if c:
                if status is not None:
                    c.status = status
                if assigned_to is not None:
                    c.assigned_to = assigned_to
                if resolution_notes is not None:
                    c.resolution_notes = resolution_notes
                if attachments is not None:
                    c.attachments = attachments
                c.updated_at = datetime.utcnow()
                session.commit()
                return True
            return False
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def fetch_cases(self, tenant_id: int = None, user_role: str = None) -> list:
        session = self.Session()
        try:
            query = session.query(Case)
            query = self._apply_tenant_filter(query, Case, tenant_id, user_role)
            results = query.order_by(Case.created_at.desc()).all()
            for r in results:
                session.expunge(r)
            return results
        finally:
            session.close()

    def fetch_cases_paginated(self, status: str = "all", severity: str = "all", page: int = 1, limit: int = 50, tenant_id: int = None, user_role: str = None):
        session = self.Session()
        try:
            query = session.query(Case)
            query = self._apply_tenant_filter(query, Case, tenant_id, user_role)
            if status and status != "all":
                query = query.filter(Case.status.ilike(status))
            if severity and severity != "all":
                query = query.filter(Case.severity.ilike(severity))
            total = query.count()
            results = query.order_by(Case.created_at.desc()).offset((page - 1) * limit).limit(limit).all()
            for r in results:
                session.expunge(r)
            return results, total
        finally:
            session.close()


    def get_case_by_id(self, case_id: int, tenant_id: int = None, user_role: str = None) -> Optional[Case]:
        session = self.Session()
        try:
            query = session.query(Case).filter(Case.id == case_id)
            query = self._apply_tenant_filter(query, Case, tenant_id, user_role)
            c = query.first()
            if c:
                session.expunge(c)
            return c
        finally:
            session.close()

    def fetch_case_comments(self, case_id: int, tenant_id: int = None, user_role: str = None) -> list:
        session = self.Session()
        try:
            case_q = session.query(Case).filter(Case.id == case_id)
            case_q = self._apply_tenant_filter(case_q, Case, tenant_id, user_role)
            if not case_q.first():
                return []
            comments = session.query(CaseComment).filter(CaseComment.case_id == case_id).order_by(CaseComment.created_at.asc()).all()
            for cm in comments:
                session.expunge(cm)
            return comments
        finally:
            session.close()

    def get_case_details(self, case_id: int, tenant_id: int = None, user_role: str = None) -> dict:
        session = self.Session()
        try:
            query = session.query(Case).filter(Case.id == case_id)
            query = self._apply_tenant_filter(query, Case, tenant_id, user_role)
            c = query.first()
            if not c:
                return {}
            comments = session.query(CaseComment).filter(CaseComment.case_id == case_id).order_by(CaseComment.created_at.asc()).all()
            session.expunge(c)
            for cm in comments:
                session.expunge(cm)
            return {
                "case": c,
                "comments": comments
            }
        finally:
            session.close()

    def add_case_comment(self, case_id: int, user: str, comment: str, tenant_id: int = None, user_role: str = None) -> CaseComment:
        session = self.Session()
        try:
            case_q = session.query(Case).filter(Case.id == case_id)
            case_q = self._apply_tenant_filter(case_q, Case, tenant_id, user_role)
            case = case_q.first()
            if not case:
                raise ValueError("Case not found or unauthorized")
            c = CaseComment(case_id=case_id, user=user, comment=comment, tenant_id=case.tenant_id if tenant_id is None else tenant_id)
            session.add(c)
            session.commit()
            session.refresh(c)
            session.expunge(c)
            return c
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    # ─── Audit Logging ───────────────────────────────────────────────────────
    def log_audit(self, user: str, action: str, ip_address: str = None,
                  detail: str = None, tenant_id: int = None) -> AuditLog:
        session = self.Session()
        try:
            log = AuditLog(
                user=user, action=action, ip_address=ip_address,
                detail=detail, tenant_id=tenant_id
            )
            session.add(log)
            session.commit()
            session.refresh(log)
            session.expunge(log)
            return log
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def fetch_audit_logs(self, tenant_id: int = None, limit: int = 200) -> list:
        session = self.Session()
        try:
            query = session.query(AuditLog)
            if tenant_id is not None:
                query = query.filter(AuditLog.tenant_id == tenant_id)
            results = query.order_by(AuditLog.timestamp.desc()).limit(limit).all()
            for r in results:
                session.expunge(r)
            return results
        finally:
            session.close()

    # ─── UEBA Profiles ───────────────────────────────────────────────────────
    def save_ueba_profile(self, user: str, data: dict, tenant_id: int = None) -> UebaProfile:
        import json
        session = self.Session()
        try:
            q = session.query(UebaProfile).filter(UebaProfile.user == user)
            if tenant_id is not None:
                q = q.filter(UebaProfile.tenant_id == tenant_id)
            else:
                q = q.filter(UebaProfile.tenant_id.is_(None))
            existing = q.first()
            if existing:
                existing.baseline_data = json.dumps(data, default=str)
                prof = existing
            else:
                prof = UebaProfile(user=user, baseline_data=json.dumps(data, default=str), tenant_id=tenant_id)
                session.add(prof)
            session.commit()
            session.refresh(prof)
            session.expunge(prof)
            return prof
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def get_ueba_profile(self, user: str, tenant_id: int = None, user_role: str = None) -> Optional[dict]:
        import json
        session = self.Session()
        try:
            q = session.query(UebaProfile).filter(UebaProfile.user == user)
            q = self._apply_tenant_filter(q, UebaProfile, tenant_id, user_role)
            prof = q.first()
            if prof:
                try:
                    return json.loads(prof.baseline_data)
                except Exception:
                    return None
            return None
        finally:
            session.close()

    def fetch_all_ueba_profiles(self, tenant_id: int = None, user_role: str = None) -> list:
        import json
        session = self.Session()
        try:
            q = session.query(UebaProfile)
            q = self._apply_tenant_filter(q, UebaProfile, tenant_id, user_role)
            results = q.all()
            profiles = []
            for r in results:
                try:
                    profiles.append((r.user, json.loads(r.baseline_data)))
                except Exception:
                    pass
            return profiles
        finally:
            session.close()

    # ─── ASM (Attack Surface Management) Helper Methods ──────────────────────

    def insert_asm_scan(self, target_domain: str, tenant_id: int = None) -> AsmScan:
        session = self.Session()
        try:
            scan = AsmScan(
                target_domain=target_domain,
                tenant_id=tenant_id
            )
            session.add(scan)
            session.commit()
            session.refresh(scan)
            session.expunge(scan)
            return scan
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def fetch_asm_scans(self, tenant_id: int = None, user_role: str = None) -> List[AsmScan]:
        session = self.Session()
        try:
            query = session.query(AsmScan)
            query = self._apply_tenant_filter(query, AsmScan, tenant_id, user_role)
            results = query.order_by(AsmScan.created_at.desc()).all()
            for r in results:
                session.expunge(r)
            return results
        finally:
            session.close()

    def get_asm_scan(self, scan_id: int, tenant_id: int = None, user_role: str = None) -> AsmScan:
        session = self.Session()
        try:
            query = session.query(AsmScan).filter(AsmScan.id == scan_id)
            query = self._apply_tenant_filter(query, AsmScan, tenant_id, user_role)
            scan = query.first()
            if scan:
                session.expunge(scan)
            return scan
        finally:
            session.close()

    fetch_asm_scan_by_id = get_asm_scan

    list_asm_scans = fetch_asm_scans

    def get_asm_assets(self, scan_id: int = None, tenant_id: int = None, user_role: str = None) -> List[AsmAsset]:
        session = self.Session()
        try:
            query = session.query(AsmAsset)
            if scan_id is not None:
                query = query.filter(AsmAsset.scan_id == scan_id)
            query = self._apply_tenant_filter(query, AsmAsset, tenant_id, user_role)
            results = query.order_by(AsmAsset.domain.asc()).all()
            for r in results:
                session.expunge(r)
            return results
        finally:
            session.close()

    def get_asm_findings(self, scan_id: int = None, severity: str = None, tenant_id: int = None, user_role: str = None) -> List[AsmFinding]:
        session = self.Session()
        try:
            query = session.query(AsmFinding)
            if scan_id is not None:
                query = query.filter(AsmFinding.scan_id == scan_id)
            if severity is not None:
                query = query.filter(func.lower(AsmFinding.severity) == severity.lower())
            query = self._apply_tenant_filter(query, AsmFinding, tenant_id, user_role)
            results = query.order_by(AsmFinding.id.desc()).all()
            for r in results:
                session.expunge(r)
            return results
        finally:
            session.close()

    def create_asm_schedule(self, tenant_id: int, target_domain: str, frequency: str = "weekly"):
        session = self.Session()
        try:
            sched = AsmSchedule(tenant_id=tenant_id, target_domain=target_domain, frequency=frequency)
            session.add(sched)
            session.commit()
            session.refresh(sched)
            session.expunge(sched)
            return sched
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def list_asm_schedules(self, tenant_id: int = None, user_role: str = None):
        session = self.Session()
        try:
            query = session.query(AsmSchedule)
            query = self._apply_tenant_filter(query, AsmSchedule, tenant_id, user_role)
            results = query.all()
            for r in results:
                session.expunge(r)
            return results
        finally:
            session.close()

    def delete_asm_schedule(self, schedule_id: int, tenant_id: int = None) -> bool:
        session = self.Session()
        try:
            query = session.query(AsmSchedule).filter(AsmSchedule.id == schedule_id)
            if tenant_id is not None:
                query = query.filter(AsmSchedule.tenant_id == tenant_id)
            sched = query.first()
            if not sched:
                return False
            session.delete(sched)
            session.commit()
            return True
        except Exception:
            session.rollback()
            return False
        finally:
            session.close()

    def create_api_key(self, tenant_id: int, name: str = "Default Key", application_id: int = None):
        from src.api_keys import generate_api_key
        full_key, prefix, key_hash = generate_api_key()
        session = self.Session()
        try:
            if application_id is not None:
                owns = session.query(Application).filter(
                    Application.id == application_id,
                    Application.tenant_id == tenant_id,
                ).first()
                if not owns:
                    raise ValueError("application_id does not belong to tenant")
            ak = ApiKey(
                user_id=tenant_id,
                name=name,
                prefix=prefix,
                key_hash=key_hash,
                is_active=True,
                application_id=application_id
            )

            session.add(ak)
            session.commit()
            session.refresh(ak)
            session.expunge(ak)
            return ak, full_key
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def list_api_keys(self, tenant_id: int, application_id: int = None) -> List[ApiKey]:
        session = self.Session()
        try:
            query = session.query(ApiKey).filter(ApiKey.user_id == tenant_id)
            if application_id is not None:
                query = query.filter(ApiKey.application_id == application_id)
            keys = query.all()
            for k in keys:
                session.expunge(k)
            return keys
        finally:
            session.close()

    def revoke_api_key(self, key_id: int, tenant_id: int) -> bool:
        session = self.Session()
        try:
            ak = session.query(ApiKey).filter(ApiKey.id == key_id, ApiKey.user_id == tenant_id).first()
            if not ak:
                return False
            ak.is_active = False
            session.commit()
            return True
        except Exception:
            session.rollback()
            return False
        finally:
            session.close()

    def get_api_key(self, raw_key: str) -> ApiKey:
        from src.api_keys import hash_api_key
        key_hash = hash_api_key(raw_key)
        session = self.Session()
        try:
            ak = session.query(ApiKey).filter(
                ApiKey.key_hash == key_hash,
                ApiKey.is_active == True
            ).first()
            if ak:
                session.expunge(ak)
            return ak
        finally:
            session.close()

    def touch_api_key(self, key_id: int):
        session = self.Session()
        try:
            ak = session.query(ApiKey).filter(ApiKey.id == key_id).first()
            if ak:
                ak.last_used_at = datetime.utcnow()
                session.commit()
        except Exception:
            session.rollback()
        finally:
            session.close()




    def update_asm_scan_status(self, scan_id: int, status: str, progress: int, score: int = None, grade: str = None, tenant_id: int = None) -> AsmScan:
        session = self.Session()
        try:
            query = session.query(AsmScan).filter(AsmScan.id == scan_id)
            if tenant_id is not None:
                query = query.filter(AsmScan.tenant_id == tenant_id)
            scan = query.first()
            if not scan:
                raise ValueError("AsmScan not found or unauthorized")
            
            scan.status = status
            scan.progress = progress
            if score is not None:
                scan.score = score
            if grade is not None:
                scan.grade = grade
            if status in ("completed", "failed"):
                scan.completed_at = datetime.utcnow()
            
            session.commit()
            session.refresh(scan)
            session.expunge(scan)
            return scan
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def insert_asm_asset(self, scan_id: int, domain: str, parent_domain: str = None, ip: str = None, technology: str = "[]", provider: str = None, tenant_id: int = None) -> AsmAsset:
        session = self.Session()
        try:
            if tenant_id is not None:
                scan = session.query(AsmScan).filter(AsmScan.id == scan_id, AsmScan.tenant_id == tenant_id).first()
                if not scan:
                    raise ValueError("AsmScan not found or unauthorized")
            
            existing = session.query(AsmAsset).filter(
                AsmAsset.scan_id == scan_id, AsmAsset.domain == domain
            ).first()
            
            if existing:
                existing.parent_domain = parent_domain
                existing.ip = ip
                existing.technology = technology
                existing.provider = provider
                existing.last_seen = datetime.utcnow()
                if tenant_id is not None:
                    existing.tenant_id = tenant_id
                asset = existing
            else:
                asset = AsmAsset(
                    scan_id=scan_id,
                    domain=domain,
                    parent_domain=parent_domain,
                    ip=ip,
                    technology=technology,
                    provider=provider,
                    tenant_id=tenant_id
                )
                session.add(asset)
            
            session.commit()
            session.refresh(asset)
            session.expunge(asset)
            return asset
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def fetch_asm_assets(self, tenant_id: int = None, user_role: str = None) -> List[AsmAsset]:
        session = self.Session()
        try:
            query = session.query(AsmAsset)
            query = self._apply_tenant_filter(query, AsmAsset, tenant_id, user_role)
            results = query.order_by(AsmAsset.domain.asc()).all()
            for r in results:
                session.expunge(r)
            return results
        finally:
            session.close()

    def insert_asm_finding(self, scan_id: int, title: str, severity: str, tool_name: str,
                           asset_id: int = None, impact: str = None, remediation: str = None,
                           cvss_score: float = 0.0, cve_id: str = None, cwe_id: str = None,
                           owasp_category: str = None, request_raw: str = None,
                           response_raw: str = None, headers_raw: str = None,
                           tool_output: str = None, ai_explanation: str = None,
                           tenant_id: int = None) -> AsmFinding:
        session = self.Session()
        try:
            # Verify scan exists and matches tenant if tenant_id is provided
            scan_query = session.query(AsmScan).filter(AsmScan.id == scan_id)
            if tenant_id is not None:
                scan_query = scan_query.filter(AsmScan.tenant_id == tenant_id)
            scan = scan_query.first()
            if not scan:
                raise ValueError("AsmScan not found or unauthorized")

            # Verify asset exists and matches tenant if asset_id and tenant_id are provided
            if asset_id is not None:
                asset_query = session.query(AsmAsset).filter(AsmAsset.id == asset_id)
                if tenant_id is not None:
                    asset_query = asset_query.filter(AsmAsset.tenant_id == tenant_id)
                asset = asset_query.first()
                if not asset:
                    raise ValueError("AsmAsset not found or unauthorized")

            # Check if matching finding already exists in this scan
            query = session.query(AsmFinding).filter(
                AsmFinding.scan_id == scan_id,
                AsmFinding.title == title
            )
            if asset_id is not None:
                query = query.filter(AsmFinding.asset_id == asset_id)
            else:
                query = query.filter(AsmFinding.asset_id.is_(None))

            existing = query.first()

            if existing:
                existing.severity = severity
                existing.tool_name = tool_name
                existing.impact = impact
                existing.remediation = remediation
                existing.cvss_score = cvss_score
                existing.cve_id = cve_id
                existing.cwe_id = cwe_id
                existing.owasp_category = owasp_category
                existing.request_raw = request_raw
                existing.response_raw = response_raw
                existing.headers_raw = headers_raw
                existing.tool_output = tool_output
                existing.ai_explanation = ai_explanation
                if tenant_id is not None:
                    existing.tenant_id = tenant_id
                finding = existing
            else:
                finding = AsmFinding(
                    scan_id=scan_id,
                    asset_id=asset_id,
                    title=title,
                    severity=severity,
                    tool_name=tool_name,
                    impact=impact,
                    remediation=remediation,
                    cvss_score=cvss_score,
                    cve_id=cve_id,
                    cwe_id=cwe_id,
                    owasp_category=owasp_category,
                    request_raw=request_raw,
                    response_raw=response_raw,
                    headers_raw=headers_raw,
                    tool_output=tool_output,
                    ai_explanation=ai_explanation,
                    tenant_id=tenant_id
                )
                session.add(finding)
                scan.findings_count = (scan.findings_count or 0) + 1

            session.commit()
            session.refresh(finding)
            session.expunge(finding)
            return finding
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def fetch_asm_findings(self, tenant_id: int = None, user_role: str = None) -> List[AsmFinding]:
        session = self.Session()
        try:
            query = session.query(AsmFinding)
            query = self._apply_tenant_filter(query, AsmFinding, tenant_id, user_role)
            results = query.order_by(AsmFinding.created_at.desc()).all()
            for r in results:
                session.expunge(r)
            return results
        finally:
            session.close()

    def insert_asm_schedule(self, target_domain: str, frequency: str, tenant_id: int = None) -> AsmSchedule:
        session = self.Session()
        try:
            query = session.query(AsmSchedule).filter(AsmSchedule.target_domain == target_domain)
            if tenant_id is not None:
                query = query.filter(AsmSchedule.tenant_id == tenant_id)
            else:
                query = query.filter(AsmSchedule.tenant_id.is_(None))
            existing = query.first()

            if existing:
                existing.frequency = frequency
                existing.active = True
                sched = existing
            else:
                sched = AsmSchedule(
                    target_domain=target_domain,
                    frequency=frequency,
                    tenant_id=tenant_id
                )
                session.add(sched)

            session.commit()
            session.refresh(sched)
            session.expunge(sched)
            return sched
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def fetch_asm_schedules(self, tenant_id: int = None, user_role: str = None) -> List[AsmSchedule]:
        session = self.Session()
        try:
            query = session.query(AsmSchedule)
            query = self._apply_tenant_filter(query, AsmSchedule, tenant_id, user_role)
            results = query.order_by(AsmSchedule.created_at.desc()).all()
            for r in results:
                session.expunge(r)
            return results
        finally:
            session.close()


# Lazy singleton — defers DATABASE_URL check until first access so importing
# this module (e.g. in tests that patch `db`) doesn't require a live database.
_db_instance = None


def _get_db() -> "Database":
    global _db_instance
    if _db_instance is None:
        _db_instance = Database()
    return _db_instance


class _DBProxy:
    def __getattr__(self, name):
        return getattr(_get_db(), name)


db = _DBProxy()
