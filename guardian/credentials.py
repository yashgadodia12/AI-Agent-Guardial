"""Trusted operator credential operations. No plaintext token is stored here."""

import secrets
import time
import uuid

from guardian.identity import Credential, Principal, token_digest

AGENTS = frozenset({"demo-agent", "reader-agent", "review-agent"})
BOUNDARIES = frozenset({"http", "mcp-stdio"})


class CredentialOperations:
    def enroll(self, credential: Credential, connection=None):
        def insert(db):
            if db.execute("SELECT COUNT(*) FROM credentials").fetchone()[0] >= 100:
                raise ValueError("credential capacity reached; archive revoked identities first")
            db.execute("INSERT INTO credentials VALUES(?,?,?,?,?,NULL)", (
                credential.credential_id, credential.agent_id, credential.token_digest,
                credential.boundary, credential.expires_at,
            ))
        if connection is not None:
            insert(connection)
        else:
            with self._transaction() as db:
                insert(db)

    def issue_credential(self, agent_id: str, boundary: str, ttl: int = 3600,
                         rotate: str | None = None) -> tuple[str, str]:
        if agent_id not in AGENTS or boundary not in BOUNDARIES or not 1 <= ttl <= 86400:
            raise ValueError("invalid credential settings")
        token = secrets.token_urlsafe(32)
        with self._transaction() as db:
            now = time.time()  # After acquiring the write transaction.
            if rotate:
                row = db.execute("SELECT * FROM credentials WHERE id=?", (rotate,)).fetchone()
                if row is None or row["agent_id"] != agent_id or row["boundary"] != boundary:
                    raise ValueError("rotation identity mismatch")
                db.execute("UPDATE credentials SET revoked_at=? WHERE id=?", (now, rotate))
            credential = Credential(agent_id=agent_id, token_digest=token_digest(token),
                                    boundary=boundary, expires_at=now + ttl)
            self.enroll(credential, db)
            self._event(db, uuid.uuid4().hex, None, None, "admin", "credential_rotated" if rotate else "credential_issued")
        return credential.credential_id, token

    def revoke_credential(self, credential_id: str):
        with self._transaction() as db:
            changed = db.execute("UPDATE credentials SET revoked_at=? WHERE id=?", (time.time(), credential_id)).rowcount
            if not changed:
                raise ValueError("unknown credential")
            self._event(db, uuid.uuid4().hex, None, None, "admin", "credential_revoked")

    @staticmethod
    def credential_valid(db, principal, now):
        if principal.credential_id is None:
            # Only trusted in-process callers/tests can construct this context.
            # Both public adapters always derive a credential-bearing Principal.
            return True
        row = db.execute("SELECT * FROM credentials WHERE id=?", (principal.credential_id,)).fetchone()
        return row is not None and row["agent_id"] == principal.agent_id and (
            row["boundary"] == principal.boundary and row["revoked_at"] is None and row["expires_at"] > now
        )

    def authenticate_digest(self, digest: str, boundary: str) -> Principal | None:
        with self._transaction() as db:
            row = db.execute("SELECT * FROM credentials WHERE token_digest=? AND boundary=?", (digest, boundary)).fetchone()
            now = time.time()
            if row is None or row["revoked_at"] is not None or row["expires_at"] <= now:
                return None
            return Principal(row["agent_id"], row["id"], row["boundary"])

    def credentials(self):
        with self._transaction() as db:
            return [dict(row) for row in db.execute("SELECT id,agent_id,boundary,expires_at,revoked_at FROM credentials")]
