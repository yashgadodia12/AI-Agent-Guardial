"""Verify high-entropy bearer tokens using an immutable trusted registry."""

import hashlib
import hmac
from dataclasses import dataclass

from pydantic import Field, model_validator

from guardian.models import StrictModel


class Credential(StrictModel):
    agent_id: str = Field(pattern=r"^[a-z][a-z0-9-]{0,63}$")
    token_digest: str = Field(pattern=r"^[a-f0-9]{64}$")


class Configuration(StrictModel):
    schema_version: int = Field(default=1, ge=1, le=1)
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


class IdentityRegistry:
    def __init__(self, configuration: Configuration):
        self._entries = tuple(
            (entry.token_digest, Principal(entry.agent_id))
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
        for digest, principal in self._entries:
            if hmac.compare_digest(candidate, digest):
                match = principal
        return match
