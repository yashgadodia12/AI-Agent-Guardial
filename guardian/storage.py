"""Durable authorization records and atomic, action-bound approvals."""

import json
import secrets
import sqlite3
import time
import uuid
from contextlib import closing, contextmanager
from pathlib import Path

from guardian.audit import AuditOperations, ZERO_HASH
from guardian.availability import AvailabilityOperations
from guardian.credentials import CredentialOperations
from guardian.identity import Principal
from guardian.models import Action
from guardian.policy import POLICY_VERSION, Decision, PolicyResult

APPROVAL_TTL_SECONDS = 300
MAX_OUTSTANDING_APPROVALS_PER_AGENT = 32
KNOWN_TOOLS = frozenset({"documents.read", "transfers.send"})


def canonical_arguments(action: Action) -> str:
    return json.dumps(action.arguments.model_dump(), sort_keys=True, separators=(",", ":"))


class Store(AuditOperations, AvailabilityOperations, CredentialOperations):
    def __init__(self, path: Path):
        self.path = path.resolve()

    def initialize(self) -> None:
        """Called only by the trusted operator, never automatically by the API."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        key_path = self.path.with_suffix(".audit-key")
        if not key_path.exists():
            with key_path.open("xb") as stream:
                key_path.chmod(0o600)
                stream.write(secrets.token_bytes(32))
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute("PRAGMA page_size=4096")
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS audit (
                    id INTEGER PRIMARY KEY,
                    timestamp REAL NOT NULL,
                    request_id TEXT NOT NULL,
                    agent_id TEXT,
                    tool TEXT,
                    decision TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    policy_version TEXT NOT NULL,
                    protocol_id_hash TEXT,
                    previous_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS approvals (
                    id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    tool TEXT NOT NULL,
                    arguments_json TEXT NOT NULL,
                    policy_version TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('pending', 'granted', 'consumed')),
                    boundary TEXT NOT NULL,
                    credential_id TEXT
                );
                CREATE TABLE IF NOT EXISTS credentials (
                    id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, token_digest TEXT UNIQUE NOT NULL,
                    boundary TEXT NOT NULL, expires_at REAL NOT NULL, revoked_at REAL
                );
                CREATE TABLE IF NOT EXISTS audit_state (
                    id INTEGER PRIMARY KEY CHECK(id=1), anchor_id INTEGER NOT NULL, anchor_hash TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS quotas (
                    agent_id TEXT, boundary TEXT, bucket INTEGER, amount INTEGER,
                    PRIMARY KEY(agent_id,boundary,bucket)
                );
                CREATE TABLE IF NOT EXISTS executions (
                    request_id TEXT PRIMARY KEY, agent_id TEXT, tool TEXT, status TEXT, timestamp REAL,
                    action_hash TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS backend_observations (
                    request_id TEXT PRIMARY KEY, tool TEXT NOT NULL, timestamp REAL NOT NULL
                );
            """)
            connection.execute("INSERT OR IGNORE INTO audit_state VALUES(1,0,?)", (ZERO_HASH,))
            connection.execute("PRAGMA max_page_count=8192")  # 32 MiB with the enforced page size.

    @contextmanager
    def _transaction(self):
        # mode=rw prevents silently creating a fresh empty DB if the file is lost.
        connection = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=3)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA synchronous=FULL")
            if connection.execute("PRAGMA page_size").fetchone()[0] != 4096:
                raise ValueError("unexpected database page size")
            connection.execute("PRAGMA max_page_count=8192")
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    def record(self, request_id: str, agent_id: str | None, tool: str | None,
               decision: str, reason: str) -> None:
        with self._transaction() as connection:
            self._event(connection, request_id, agent_id, tool, decision, reason)

    def authorize(self, request_id: str, principal: Principal, action: Action,
                  result: PolicyResult, approval_id: str | None,
                  now: float | None = None) -> tuple[Decision, str, str | None]:
        decision, reason = result.decision, result.reason
        pending_id = None
        with self._transaction() as connection:
            self._verify(connection)
            now = time.time() if now is None else now
            if not self.credential_valid(connection, principal, now):
                decision, reason = Decision.BLOCK, "credential_invalid"
            if decision == Decision.APPROVAL:
                if approval_id is None:
                    connection.execute("DELETE FROM approvals WHERE expires_at<=?", (now,))
                    existing = connection.execute(
                        "SELECT id FROM approvals WHERE agent_id=? AND tool=? AND arguments_json=? "
                        "AND policy_version=? AND boundary=? AND credential_id IS ? "
                        "AND status IN ('pending','granted') AND expires_at>?",
                        (principal.agent_id, action.tool, canonical_arguments(action), POLICY_VERSION,
                         principal.boundary, principal.credential_id, now),
                    ).fetchone()
                    count = connection.execute(
                        "SELECT COUNT(*) FROM approvals WHERE agent_id=? AND status IN ('pending','granted')",
                        (principal.agent_id,),
                    ).fetchone()[0]
                    if existing:
                        pending_id = existing["id"]
                    elif count >= MAX_OUTSTANDING_APPROVALS_PER_AGENT:
                        decision, reason = Decision.BLOCK, "approval_capacity_reached"
                    else:
                        pending_id = uuid.uuid4().hex
                        connection.execute(
                            "INSERT INTO approvals VALUES(?,?,?,?,?,?,?,?,?)",
                            (pending_id, principal.agent_id, action.tool, canonical_arguments(action),
                             POLICY_VERSION, now + APPROVAL_TTL_SECONDS, "pending", principal.boundary, principal.credential_id),
                        )
                else:
                    row = connection.execute(
                        "SELECT * FROM approvals WHERE id=?", (approval_id,)
                    ).fetchone()
                    valid = row is not None and (
                        row["agent_id"] == principal.agent_id
                        and row["tool"] == action.tool
                        and row["arguments_json"] == canonical_arguments(action)
                        and row["policy_version"] == POLICY_VERSION
                        and row["expires_at"] > now
                        and row["status"] == "granted"
                        and row["boundary"] == principal.boundary
                        and row["credential_id"] == principal.credential_id
                    )
                    if valid:
                        connection.execute("UPDATE approvals SET status='consumed' WHERE id=?", (approval_id,))
                        decision, reason = Decision.ALLOW, "valid_human_approval"
                    else:
                        decision, reason = Decision.BLOCK, "approval_invalid_or_unavailable"
            elif approval_id is not None and decision == Decision.ALLOW:
                decision, reason = Decision.BLOCK, "approval_not_applicable"
            if decision == Decision.ALLOW and not self.reserve_execution(connection, request_id, principal, action):
                if approval_id is not None and reason == "valid_human_approval":
                    connection.execute("UPDATE approvals SET status='granted' WHERE id=?", (approval_id,))
                decision, reason = Decision.BLOCK, "concurrency_limit_exceeded"
            self._event(connection, request_id, principal.agent_id, action.tool, decision.value, reason)
        return decision, reason, pending_id

    def grant(self, approval_id: str, now: float | None = None) -> None:
        """Operator-only CLI operation; never exposed through HTTP."""
        with self._transaction() as connection:
            self._verify(connection)
            now = time.time() if now is None else now
            row = connection.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
            valid = row is not None and (
                row["status"] == "pending" and row["expires_at"] > now
                and row["policy_version"] == POLICY_VERSION
                and self.credential_valid(connection, Principal(row["agent_id"], row["credential_id"], row["boundary"]), now)
            )
            self._event(connection, uuid.uuid4().hex, None, None, "admin",
                        "approval_granted" if valid else "approval_grant_rejected")
            if valid:
                connection.execute("UPDATE approvals SET status='granted' WHERE id=?", (approval_id,))
        if not valid:
            raise ValueError("Approval is missing, expired, already granted, or obsolete.")

    def approvals(self) -> list[dict]:
        with self._transaction() as connection:
            return [dict(row) for row in connection.execute("SELECT * FROM approvals ORDER BY expires_at DESC LIMIT 100")]

    def events(self, limit: int = 100) -> list[dict]:
        with self._transaction() as connection:
            return [dict(row) for row in connection.execute("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,))]
