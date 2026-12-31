"""Verify high-entropy bearer tokens using an immutable trusted registry."""

import hashlib
import hmac
import time
import uuid
from dataclasses import dataclass

from pydantic import Field, model_validator

from guardian.models import StrictModel


class Credential(StrictModel):
    agent_id: str = Field(pattern=r"^[a-z][a-z0-9-]{0,63}$")
    token_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    credential_id: str = Field(default_factory=lambda: uuid.uuid4().hex, pattern=r"^[a-f0-9]{32}$")
    boundary: str = Field(default="http", pattern=r"^(http|mcp-stdio)$")
    expires_at: float = Field(default_factory=lambda: time.time() + 3600, gt=0)


class Configuration(StrictModel):
    schema_version: int = Field(default=2, ge=2, le=2)
    credentials: list[Credential] = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def unique_credentials(self):
        digests = [entry.token_digest for entry in self.credentials]
        if len(set(digests)) != len(digests):
            raise ValueError("duplicate credentials")
        return self


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Principal:
    agent_id: str
    credential_id: str | None = None
    boundary: str = "http"


def bearer_token(authorization: str | None) -> str | None:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization[7:]
    return token if 32 <= len(token) <= 128 and token.isascii() else None


class LiveIdentityRegistry:
    """Adapters use the live SQLite registry, never the bootstrap JSON snapshot."""

    def __init__(self, store, boundary: str = "http"):
        self.store, self.boundary = store, boundary

    def authenticate(self, authorization: str | None) -> Principal | None:
        token = bearer_token(authorization)
        return self.store.authenticate_digest(token_digest(token), self.boundary) if token else None


class IdentityRegistry:
    """Offline bootstrap snapshot helper. Public adapters use LiveIdentityRegistry."""
    def __init__(self, configuration: Configuration):
        self._entries = tuple(
            (entry.token_digest, Principal(entry.agent_id), entry.expires_at, entry.boundary)
            for entry in configuration.credentials
        )

    def authenticate(self, authorization: str | None) -> Principal | None:
        if not authorization or not authorization.startswith("Bearer "):
            return None
        token = authorization[7:]
        if not 32 <= len(token) <= 128 or not token.isascii():
            return None
        candidate = token_digest(token)
        match = None
        for digest, principal, expires_at, boundary in self._entries:
            if hmac.compare_digest(candidate, digest) and expires_at > time.time() and boundary == "http":
                match = principal
        return match
