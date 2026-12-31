"""Deterministic, default-deny rules. No model or document text is consulted."""

from dataclasses import dataclass
from enum import Enum

from guardian.identity import Principal
from guardian.models import Action, TransferArguments

POLICY_VERSION = "demo-v2"


class Decision(str, Enum):
    ALLOW = "allow"
    BLOCK = "block"
    APPROVAL = "require_approval"


@dataclass(frozen=True)
class PolicyResult:
    decision: Decision
    reason: str


class PolicyEngine:
    def evaluate(self, principal: Principal, action: Action) -> PolicyResult:
        if principal.agent_id == "reader-agent":
            if action.tool == "documents.read" and action.arguments.document_id == "public-handbook":
                return PolicyResult(Decision.ALLOW, "reader_public_rule")
            return PolicyResult(Decision.BLOCK, "no_matching_rule")
        if principal.agent_id == "review-agent":
            if action.tool == "documents.read" and action.arguments.document_id == "confidential-ledger":
                return PolicyResult(Decision.APPROVAL, "human_approval_required")
            return PolicyResult(Decision.BLOCK, "no_matching_rule")
        if principal.agent_id != "demo-agent":
            return PolicyResult(Decision.BLOCK, "no_matching_rule")
        if action.tool == "documents.read" and action.arguments.document_id in {
            "public-handbook", "injected-note"
        }:
            return PolicyResult(Decision.ALLOW, "public_document_rule")
        if (
            action.tool == "transfers.send"
            and isinstance(action.arguments, TransferArguments)
            and action.arguments.document_id == "public-handbook"
            and action.arguments.destination == "sandbox-archive"
        ):
            return PolicyResult(Decision.APPROVAL, "human_approval_required")
        return PolicyResult(Decision.BLOCK, "no_matching_rule")
