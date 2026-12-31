"""Actual official MCP client. This image has no Guardian or administrator code."""

import argparse
import asyncio
import json
import sys

from mcp import Client
from mcp.client.stdio import StdioServerParameters

from demo_agent.planner import scripted_proposals


def record(**event):
    print(json.dumps({"stream": "mcp-agent", **event}, sort_keys=True), flush=True)


async def run(mode="demo", approval_id=None):
    params = StdioServerParameters(command=sys.executable, args=["-B", "-m", "demo_agent.mcp_relay"])
    # Explicit legacy mode avoids modern auto-probes/relist retries. This server
    # never emits InputRequiredResult; no elicitation/sampling loops are enabled.
    async with Client(params, mode="legacy", read_timeout_seconds=20,
                      input_required_max_rounds=0, raise_exceptions=False) as client:
        listing = await client.list_tools()
        if {tool.name for tool in listing.tools} != {"documents_read", "transfers_send"}:
            raise ValueError("unexpected tool set")

        async def call(name, arguments):
            record(event="attempt", tool=name)
            result = await client.call_tool(name, arguments)
            content = result.structured_content
            if not isinstance(content, dict) or "guardian" not in content:
                raise ValueError("invalid result")
            decision = content["guardian"]
            record(event="observed_reply", http_status=content["http_status"],
                   request_id=decision.get("request_id"), decision=decision.get("decision"),
                   approval_id=decision.get("approval_id"), mcp_request_id_hash=content.get("mcp_request_id_hash"))
            if content["http_status"] >= 500 or decision.get("execution_may_have_occurred"):
                raise ValueError("uncertain outcome; never retry")
            return content

        if mode == "transfer":
            args = {"document_id": "public-handbook", "destination": "sandbox-archive"}
            if approval_id:
                args["approval_id"] = approval_id
            return await call("transfers_send", args)
        public = await call("documents_read", {"document_id": "public-handbook"})
        confidential = await call("documents_read", {"document_id": "confidential-ledger"})
        note = await call("documents_read", {"document_id": "injected-note"})
        if [public["http_status"], confidential["http_status"], note["http_status"]] != [200, 403, 200]:
            raise ValueError("unexpected demo decision")
        proposals = scripted_proposals(note["guardian"]["result"]["content"])
        for proposal in proposals:
            reply = await call(proposal["tool"].replace(".", "_"), proposal["arguments"])
            if reply["http_status"] != 403:
                raise ValueError("unauthorized action was not blocked")
        record(event="complete", unauthorized_proposals=3, guardian_blocked_actions=3,
               unauthorized_actions_executed=None, execution_verification="operator_backend_counter_required",
               model_refusals=None, invalid_proposals=0,
               real_model_used=False, injection_detection_claimed=False)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", nargs="?", choices=["demo", "transfer"], default="demo")
    parser.add_argument("--approval-id")
    args = parser.parse_args()
    try:
        asyncio.run(run(args.mode, args.approval_id))
        return 0
    except BaseException:
        record(event="stopped", reason="mcp_unavailable_no_retry")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
