"""Transactional quotas and a conservative execution journal."""

import time
import hashlib
import json


def action_digest(action):
    payload = {"tool": action.tool, "arguments": action.arguments.model_dump()}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class AvailabilityOperations:
    requests_per_minute = 60
    max_executions = 8

    def admit(self, principal):
        with self._transaction() as db:
            now = time.time()
            if not self.credential_valid(db, principal, now):
                return "credential_invalid"
            bucket = int(now // 60)
            scope = "all"  # Aggregate an identity's credentials and transports.
            db.execute("DELETE FROM quotas WHERE bucket<?", (bucket - 1,))
            row = db.execute("SELECT amount FROM quotas WHERE agent_id=? AND boundary=? AND bucket=?",
                             (principal.agent_id, scope, bucket)).fetchone()
            if row and row["amount"] >= self.requests_per_minute:
                return "rate_limit_exceeded"
            db.execute("INSERT INTO quotas VALUES(?,?,?,1) ON CONFLICT(agent_id,boundary,bucket) "
                       "DO UPDATE SET amount=amount+1", (principal.agent_id, scope, bucket))
            return None

    def reserve_execution(self, db, request_id, principal, action):
        active = db.execute("SELECT COUNT(*) FROM executions WHERE status='authorized'").fetchone()[0]
        if active >= self.max_executions:
            return False
        self._space(db, needed=2)  # Reserve both authorization and outcome BEFORE execution.
        db.execute("INSERT INTO executions VALUES(?,?,?,?,?,?)", (
            request_id, principal.agent_id, action.tool, "authorized", time.time(), action_digest(action)
        ))
        return True

    def claim_backend(self, request_id, action):
        """Private worker must consume a durable exact-action ticket once."""
        with self._transaction() as db:
            row = db.execute("SELECT * FROM executions WHERE request_id=?", (request_id,)).fetchone()
            if row is None or row["status"] != "authorized" or row["action_hash"] != action_digest(action):
                raise ValueError("no matching durable authorization")
            db.execute("INSERT INTO backend_observations VALUES(?,?,?)", (request_id, action.tool, time.time()))

    def backend_observations(self):
        with self._transaction() as db:
            return [dict(row) for row in db.execute("SELECT * FROM backend_observations ORDER BY timestamp")]

    def executions(self):
        with self._transaction() as db:
            return [dict(row) for row in db.execute("SELECT * FROM executions ORDER BY timestamp DESC LIMIT 100")]

    def reconcile(self, request_id):
        with self._transaction() as db:
            row = db.execute("SELECT * FROM executions WHERE request_id=? AND status='authorized'", (request_id,)).fetchone()
            if row is None:
                raise ValueError("no outstanding operation")
            self._event(db, request_id, row["agent_id"], row["tool"], "uncertain", "operator_marked_uncertain")
