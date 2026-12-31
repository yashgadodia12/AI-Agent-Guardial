"""The single authorization-before-execution path."""

import uuid
import json
from dataclasses import dataclass

from pydantic import ValidationError

from guardian.identity import Principal
from guardian.executor import ExecutionUncertain, ProcessTools, execution_context, MAX_TOOL_RESPONSE
from guardian.models import ToolCall, UnknownTool, validate_action
from guardian.policy import Decision, PolicyEngine
from guardian.storage import Store
from guardian.tools import SimulatedTools


@dataclass(frozen=True)
class Reply:
    status: int
    body: dict


class Gateway:
    def __init__(self, store: Store, policy: PolicyEngine | None = None,
                 tools: SimulatedTools | None = None):
        self.store = store
        self._policy = policy if policy is not None else PolicyEngine()
        self._tools = tools if tools is not None else ProcessTools(store)

    def refuse(self, request_id: str, principal: Principal | None, reason: str,
               status: int = 403, tool: str | None = None) -> Reply:
        try:
            self.store.record(request_id, principal.agent_id if principal else None,
                              tool, "block", reason)
        except Exception:
            return self.unavailable(request_id)
        return Reply(status, {"request_id": request_id, "decision": "block", "reason": reason})

    @staticmethod
    def unavailable(request_id: str) -> Reply:
        return Reply(503, {"request_id": request_id, "decision": "block", "reason": "security_unavailable"})

    def call(self, principal: Principal, call: ToolCall, request_id: str | None = None) -> Reply:
        request_id = request_id or uuid.uuid4().hex
        try:
            refused = self.store.admit(principal)
        except Exception:
            return self.refuse(request_id, principal, "admission_unavailable", 503)
        if refused:
            return self.refuse(request_id, principal, refused, 429 if refused == "rate_limit_exceeded" else 401)
        try:
            action = validate_action(call)
        except UnknownTool:
            return self.refuse(request_id, principal, "unknown_tool")
        except ValidationError:
            return self.refuse(request_id, principal, "invalid_arguments", 422, call.tool)
        except Exception:
            return self.refuse(request_id, principal, "validation_unavailable", 503)

        try:
            result = self._policy.evaluate(principal, action)
            # Fail closed even if a faulty engine returns an unexpected object.
            if not isinstance(result.decision, Decision):
                raise ValueError("invalid decision")
        except Exception:
            return self.refuse(request_id, principal, "policy_unavailable", 503, action.tool)

        try:
            decision, reason, pending_id = self.store.authorize(
                request_id, principal, action, result, call.approval_id
            )
        except Exception:
            return self.refuse(request_id, principal, "authorization_unavailable", 503, action.tool)

        body = {"request_id": request_id, "decision": decision.value, "reason": reason}
        if decision == Decision.BLOCK:
            return Reply(403, body)
        if decision == Decision.APPROVAL:
            return Reply(202, {**body, "approval_id": pending_id, "executed": False})
        # Execution is reachable only after the authorization transaction commits.
        reset = execution_context.set(request_id)
        try:
            output = self._tools._execute(action)
            if not isinstance(output, dict) or output.get("simulated") is not True:
                raise ValueError("invalid tool response")
            if len(json.dumps(output, allow_nan=False).encode("utf-8")) > MAX_TOOL_RESPONSE:
                raise ValueError("tool response limit")
        except ExecutionUncertain:
            try:
                self.store.record(request_id, principal.agent_id, action.tool, "uncertain", "worker_deadline")
            except Exception:
                return self.uncertain(request_id)
            return Reply(504, {"request_id": request_id, "reason": "execution_deadline", "execution_may_have_occurred": True})
        except Exception:
            try:
                self.store.record(request_id, principal.agent_id, action.tool, "tool_failed", "tool_execution_failed")
            except Exception:
                return self.uncertain(request_id)
            return Reply(502, {"request_id": request_id, "reason": "tool_execution_failed"})
        finally:
            execution_context.reset(reset)
        try:
            self.store.record(request_id, principal.agent_id, action.tool, "executed", "tool_completed")
        except Exception:
            return self.uncertain(request_id)
        return Reply(200, {**body, "executed": True, "result": output})

    @staticmethod
    def uncertain(request_id: str) -> Reply:
        return Reply(503, {
            "request_id": request_id,
            "reason": "outcome_audit_unavailable",
            "execution_may_have_occurred": True,
        })
