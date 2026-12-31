"""Bounded HMAC-chained audit and explicit, export-before-prune retention."""

import hashlib
import hmac
import json
import os
import time
from contextvars import ContextVar

from guardian.policy import POLICY_VERSION

protocol_correlation = ContextVar("guardian_protocol_correlation", default=None)
ZERO_HASH = "0" * 64
EVENT_FIELDS = ("id", "timestamp", "request_id", "agent_id", "tool", "decision", "reason", "policy_version", "protocol_id_hash", "previous_hash")


def event_bytes(event):
    return json.dumps({key: event[key] for key in EVENT_FIELDS}, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


class AuditOperations:
    max_audit_rows = 10_000

    def _key(self):
        data = self.path.with_suffix(".audit-key").read_bytes()
        if len(data) != 32:
            raise ValueError("audit key unavailable")
        return data

    def _tail(self, db):
        row = db.execute("SELECT id,event_hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        if row:
            return row["id"], row["event_hash"]
        row = db.execute("SELECT anchor_id,anchor_hash FROM audit_state WHERE id=1").fetchone()
        return row["anchor_id"], row["anchor_hash"]

    def _space(self, db, needed=1, completing=False):
        count = db.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
        reserved = db.execute("SELECT COUNT(*) FROM executions WHERE status='authorized'").fetchone()[0]
        if count + reserved + needed - int(completing) > self.max_audit_rows:
            raise OSError("audit capacity exhausted; export and retain explicitly")

    def _event(self, connection, request_id, agent_id, tool, decision, reason):
        known = tool if tool in {"documents.read", "transfers.send"} else None
        completing = decision in {"executed", "tool_failed", "uncertain"} and connection.execute(
            "SELECT 1 FROM executions WHERE request_id=? AND status='authorized'", (request_id,)
        ).fetchone() is not None
        self._space(connection, completing=completing)
        sequence, previous = self._tail(connection)
        event = dict(zip(EVENT_FIELDS, (
            sequence + 1, time.time(), request_id, agent_id, known, decision, reason,
            POLICY_VERSION, protocol_correlation.get(), previous,
        )))
        digest = hmac.new(self._key(), event_bytes(event), hashlib.sha256).hexdigest()
        connection.execute(
            "INSERT INTO audit VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            tuple(event[field] for field in EVENT_FIELDS) + (digest,),
        )
        if completing:
            connection.execute("UPDATE executions SET status=? WHERE request_id=?", (decision, request_id))

    def _verify(self, db, expected_head=None):
        state = db.execute("SELECT * FROM audit_state WHERE id=1").fetchone()
        previous, sequence = state["anchor_hash"], state["anchor_id"]
        key = self._key()
        for row in db.execute("SELECT * FROM audit ORDER BY id"):
            if row["id"] != sequence + 1 or row["previous_hash"] != previous:
                raise ValueError("audit chain discontinuity")
            digest = hmac.new(key, event_bytes(row), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(digest, row["event_hash"]):
                raise ValueError("audit integrity failed")
            previous, sequence = digest, row["id"]
        head = {"id": sequence, "hash": previous}
        if expected_head is not None and head != expected_head:
            raise ValueError("audit checkpoint mismatch")
        return head

    def verify_audit(self, expected_head=None):
        with self._transaction() as db:
            return self._verify(db, expected_head)

    def verify_archive(self, path):
        with open(path, "rb") as stream:
            raw = stream.read(64 * 1024 * 1024 + 1)
        if len(raw) > 64 * 1024 * 1024:
            raise ValueError("archive limit")
        payload = json.loads(raw)
        if not isinstance(payload, dict) or payload.get("format") != "guardian-audit-v1" or not isinstance(payload.get("events"), list):
            raise ValueError("invalid archive")
        sequence, previous = payload["anchor"]["anchor_id"], payload["anchor"]["anchor_hash"]
        key = self._key()
        for event in payload["events"]:
            digest = hmac.new(key, event_bytes(event), hashlib.sha256).hexdigest()
            if event["id"] != sequence + 1 or event["previous_hash"] != previous or not hmac.compare_digest(digest, event["event_hash"]):
                raise ValueError("archive integrity failed")
            sequence, previous = event["id"], digest
        head = {"id": sequence, "hash": previous}
        if head != payload["head"]:
            raise ValueError("archive head mismatch")
        return head

    def export_audit(self, output, prune_through: int | None = None):
        """Operator-only. A durable exclusive export must succeed before deletion."""
        with self._transaction() as db:
            head = self._verify(db)
            rows = [dict(row) for row in db.execute("SELECT * FROM audit ORDER BY id")]
            if prune_through is not None and db.execute("SELECT 1 FROM executions WHERE status='authorized'").fetchone():
                raise ValueError("reconcile uncertain operations before retention")
            state = dict(db.execute("SELECT * FROM audit_state WHERE id=1").fetchone())
            executions = [dict(row) for row in db.execute("SELECT * FROM executions ORDER BY timestamp")]
            observations = [dict(row) for row in db.execute("SELECT * FROM backend_observations ORDER BY timestamp")]
            payload = {"format": "guardian-audit-v1", "anchor": state, "head": head, "events": rows,
                       "executions": executions, "backend_observations": observations}
            with open(output, "x", encoding="utf-8") as stream:
                os.chmod(output, 0o600)
                json.dump(payload, stream, sort_keys=True)
                stream.flush()
                os.fsync(stream.fileno())
            if prune_through is not None:
                prefix = [row for row in rows if row["id"] <= prune_through]
                if prefix:
                    tail = prefix[-1]
                    db.execute("UPDATE audit_state SET anchor_id=?,anchor_hash=? WHERE id=1", (tail["id"], tail["event_hash"]))
                    db.execute("DELETE FROM backend_observations WHERE request_id IN "
                               "(SELECT request_id FROM audit WHERE id<=? AND decision IN ('executed','tool_failed','uncertain'))", (tail["id"],))
                    db.execute("DELETE FROM executions WHERE status!='authorized' AND request_id IN "
                               "(SELECT request_id FROM audit WHERE id<=? AND decision IN ('executed','tool_failed','uncertain'))", (tail["id"],))
                    db.execute("DELETE FROM audit WHERE id<=?", (tail["id"],))
            return head
