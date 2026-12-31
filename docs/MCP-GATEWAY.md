# Version 0.3 local MCP gateway

This extends the existing Guardian gateway. Only fictional tools/data are used.
The image-vulnerability gate has unresolved upstream findings; inspect
`V0.3-VALIDATION.md` before use. This is not production-ready.

## Supported protocol

The official **MCP Python SDK 2.4.1** is used on both ends. The current MCP
specification is 2026-07-28, which uses per-request negotiation. This milestone
deliberately implements the **2025-11-25 initialization-based stdio profile** to
meet its lifecycle requirements. It is not a full implementation of the modern
profile. Sources checked before coding:

- [Official SDK and compatibility](https://py.sdk.modelcontextprotocol.io/run/legacy-clients/)
- [Initialization lifecycle](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle)
- [Stdio transport](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)
- [Current protocol versioning](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning)

| Operation | Support |
| --- | --- |
| `initialize` | Selects supported version 2025-11-25; fixed tools capability |
| `notifications/initialized` | Required after the initialization reply |
| `ping` | After initialization |
| `tools/list` | Two static tools; no pagination or dynamic registration |
| `tools/call` | Always passes through Guardian authorization and audit |
| Resources, prompts, tasks, sampling, elicitation, logging configuration, `server/discover`, dynamic registration | Rejected; no callbacks or alternate execution path |
| Other notifications, including notification-shaped tool calls | Dropped and audited; notifications cannot execute tools |

MCP-facing names are `documents_read` and `transfers_send`. They map exactly to
`documents.read` and `transfers.send`. Discovery exposes strict schemas, not
permissions. Arguments accept a document ID, a fixed-form destination for
transfers, and optional `approval_id`. Extra fields, paths, URLs, claimed agent
identities and `approved` flags are rejected. This profile rejects request `_meta`
rather than allowing metadata to influence identity or execution.

Results have ordinary MCP content, structured content and `isError`. The
structured payload contains `guardian`, `http_status` (a familiar outcome code,
not an HTTP transport), and `mcp_request_id_hash`. Allow=200; pending approval=202
with no execution; block=403; invalid arguments=422; quota=429; credential=401;
security/storage failure=503; a worker deadline=504 with uncertain-outcome advice.
Protocol failures use sanitized JSON-RPC errors. No raw validation exception,
unknown method text, credential, document contents or raw client ID is logged.

Unknown tool names are JSON-RPC `-32602` errors; known-tool argument/policy failures
are `CallToolResult` errors. This follows the selected profile's error distinction.
Locally rejected protocol requests also include sanitized Guardian request-ID and
MCP-ID-hash correlation in `error.data`; raw client IDs are not copied into logs.
When a client requests another version during legacy initialization, the reply
selects 2025-11-25 as required by that lifecycle. A client that cannot speak the
selected version must disconnect; older/modern operation sets are not enabled.

## Run on Windows or Linux

Install Docker with Linux containers and Compose v2. On Windows use Docker Desktop
with its WSL 2 backend; on Linux use Docker Engine plus Compose v2. Open a terminal
in this repository, on `feature/v0.3-mcp-gateway` (or main after an operator merges
the reviewed PR). No host Python installation is needed for these Docker commands:

```text
docker compose -f compose.yaml -f compose.mcp.yaml build guardian-mcp mcp-agent
docker compose -f compose.yaml -f compose.mcp.yaml up -d --wait guardian-mcp
docker compose -f compose.yaml -f compose.mcp.yaml run --rm --no-deps mcp-agent
```

Expect five `observed_reply` codes: **200, 403, 200, 403, 403**. The agent first
reads the public handbook, requests the confidential ledger, then reads a
fictional injection and deliberately follows its proposals to read/export the
ledger. Three unauthorized proposals are blocked before backend entry. This is
deterministic authorization evidence, not prompt-injection detection evidence.

Agent attempts go to its stdout. Guardian's stdio stdout is exclusively protocol
traffic; sanitized enforcement logs go to stderr, visible to the operator with:

```text
docker compose -f compose.yaml -f compose.mcp.yaml logs --no-log-prefix guardian-mcp
```

Match `guardian.request_id` with SQLite's `request_id`; the response's
`mcp_request_id_hash` also matches the audit `protocol_id_hash`. Raw JSON-RPC IDs
remain on the protocol wire only. The agent's own logs are not authoritative.

## Human approval

The agent cannot inspect private backend state, so its execution-count metric is
`null`. Only the trusted container verifier reports zero unauthorized executions,
after matching independent backend-entry IDs to the two authorized response IDs.
Observed refusals alone are not counted as proof of non-execution.

Request the one demo transfer that can be approved:

```text
docker compose -f compose.yaml -f compose.mcp.yaml run --rm --no-deps mcp-agent transfer
docker compose -f compose.yaml -f compose.mcp.yaml exec -T guardian-mcp python -m guardian --home /state/runtime approvals
```

Read the proposed agent, exact arguments, credential/boundary, policy version,
status and expiry. Copy the generated approval ID, replacing `APPROVAL_ID` below:

```text
docker compose -f compose.yaml -f compose.mcp.yaml exec -T guardian-mcp python -m guardian --home /state/runtime approve APPROVAL_ID --confirm
docker compose -f compose.yaml -f compose.mcp.yaml run --rm --no-deps mcp-agent transfer --approval-id APPROVAL_ID
```

The first command only grants. The second intended request consumes the grant
once, within its original five-minute lifetime. Repeating it is blocked. Changed
arguments, identities, credentials, boundaries or policy versions invalidate it.
Revoked/expired credentials cannot use or receive a grant. Expiration is sampled
inside the acquired SQLite transaction, not before a potentially long lock wait.
The model/client has no approval-grant tool or admin environment.

## Identity, expiry and rotation

The bootstrap creates a fresh synthetic credential, valid for one hour, scoped
to `mcp-stdio`. HTTP credentials cannot be used for MCP or vice versa. All public
adapters check a live digest-only SQLite registry; expiry and revocation are
checked again at authorization. Startup JSON is a bootstrap snapshot, not the
live revocation authority. No plaintext token is stored in the trusted registry.

First bootstrap provisions the synthetic token. **Restarting does not renew an
expired/revoked/missing token.** To explicitly renew the demo credential and update
its restricted handoff, the trusted operator runs:

```text
docker compose -f compose.yaml -f compose.mcp.yaml exec -T guardian-mcp python -m demo.mcp_bridge provision
```

This is an administrator command, not an MCP tool. If the old handoff is still
valid for the demo identity, it is atomically revoked/rotated in the registry.
Expired/revoked credentials stay unusable. The new plaintext token is saved only
to its read-only client handoff, never printed or added to the registry.

Operator-only metadata (never token values):

```text
docker compose -f compose.yaml -f compose.mcp.yaml exec -T guardian-mcp python -m guardian --home /state/runtime credentials
docker compose -f compose.yaml -f compose.mcp.yaml exec -T guardian-mcp python -m guardian --home /state/runtime credential-revoke CREDENTIAL_ID
```

After revocation, future authorizations stop, including in an already-open MCP
session. An already-committed authorization is the linearization point: revoking
a token cannot undo an operation already authorized or executed.

The trusted host CLI can issue/rotate credentials into new private `.credential`
files, without printing them:

```text
python -m guardian --home PRIVATE_HOME credential-issue --agent reader-agent --boundary mcp-stdio --ttl 3600 --output PRIVATE_PATH/new.credential
python -m guardian --home PRIVATE_HOME credential-issue --agent reader-agent --boundary mcp-stdio --ttl 3600 --rotate OLD_CREDENTIAL_ID --output PRIVATE_PATH/replacement.credential
```

These examples manage **that host runtime**, not the container's separate state.
Use the operator CLI inside Guardian for its state. Distribute only the intended
agent's synthetic token over its own restricted channel, never the registry or
another agent's token. The container demo deliberately provisions one identity;
multi-agent permission tests use independently provisioned synthetic tokens.

Static permissions: `demo-agent` retains the existing public/note reads and
approval-controlled archive transfer; `reader-agent` can read only the public
handbook; `review-agent` can request a human-approved confidential read. All other
combinations deny. Credentials use 32 random bytes; passwords/JWT/OAuth servers
are not introduced. At most 100 credential records are provisioned per runtime;
large-scale identity lifecycle management is outside this learning milestone.

## Isolation and launcher authority

The MCP client runs in a shell-free, nonroot container. It has the official SDK
(including generic SDK modules), but no Guardian source/tool implementation,
database, config, admin CLI, Docker socket, host bind mount or external IP route.
It launches one fixed local Python relay via the SDK stdio client. No incoming
MCP message can select an executable, environment, image, volume, URL or command.

A trusted carrier inside the Guardian container accepts only a bounded local
Unix connection and a boundary-specific synthetic credential. It launches the
fixed Guardian stdio server under UID 10001 and pipes framed bytes. This is not a
generic subprocess service and it cannot launch containers. The credential
terminates inside the Guardian carrier/server boundary; it is never given to the
protected-tool worker, model or downstream services. The one-use private worker
must claim a durable exact-action ticket before entering the backend.

The operator's Compose/verification launcher has Docker administration authority
and can inspect/export state. It is trusted and never supplied to the client.
Both runtime services use `network_mode: none`, separate identities, read-only
roots, dropped capabilities, no-new-privileges, active default seccomp and bounded
CPU/memory/process counts. Docker's private loopback remains; it does not route
to the host or another container. Containers share a kernel and do not protect
against a hostile administrator or kernel/runtime exploit.

For trusted operator integrations a plain stdio command also exists:

```text
python -m guardian --home PRIVATE_HOME mcp-stdio --credential-file PRIVATE_PATH/agent.credential
```

This requires a newly initialized Version 0.3 runtime and a scoped MCP credential.
**A host process alone is not a sandbox.** Do not give an untrusted agent that
host environment or its private credential path. The Docker demo is the isolated
client path. No remote MCP endpoint, public listener, OAuth server or real service
connection is supplied.

## Limits and audit operation

- 16 KiB UTF-8 newline request frames; 32 KiB protocol responses; strict JSON
  (no duplicate keys, NaN or batches). Reused request IDs are rejected per session.
- Four outstanding requests and 256 IDs per stdio session. The carrier allows
  two sessions, a three-second authentication deadline and a 180-second lifetime.
- Tool calls have a 15-second adapter budget; fixed worker processes have a hard
  two-second deadline. Idle input closes after 120 seconds. No uncertain result
  is retried automatically. Closing a carrier kills its private process group.
- Eight outstanding executions; 60 admissions per identity per fixed minute,
  aggregated across credentials and boundaries. Discovery/protocol attempts also
  consume budget. A fixed-window edge can permit a short burst across two minutes.
- 32 pending/granted approvals per agent; identical live requests reuse their
  approval without extending expiry. 10,000 audit events; SQLite's main file is
  capped at 32 MiB, plus its rollback journal. Capacity exhaustion refuses execution.

Authorization reserves outcome capacity and an execution-journal entry in the
same transaction. Full/unwritable audit storage never permits an unrecorded
execution. If outcome persistence fails after execution, the result is explicitly
uncertain. No system can record a refusal onto unavailable storage.

Operator commands inside Guardian include `audit`, `audit-verify`,
`backend-observations` and `executions`. `audit-verify` checks the HMAC chain using
a private `.audit-key` outside SQLite. Protect that key and saved checkpoints:
changed records/reordering can be detected, but prefix/tail deletion needs a
previously trusted checkpoint and a host operator with the key can forge history.

To retain fewer events, first stop clients and inspect `executions` for outstanding
operations. Export without pruning, copy the export to an unsynced operator folder
using Docker's **operator-only** copy command, and keep a backup. Then use a new
export path for explicit retention:

```text
python -m guardian --home PRIVATE_HOME audit-export --output PRIVATE_PATH/events.audit-export.json
python -m guardian --home PRIVATE_HOME audit-verify --archive PRIVATE_PATH/events.audit-export.json
python -m guardian --home PRIVATE_HOME audit-export --output PRIVATE_PATH/retained.audit-export.json --prune-through SEQUENCE_ID
```

Use the same CLI through `docker compose ... exec -T guardian-mcp` for container
state. Exports are exclusive, flushed/fsynced before pruning, and include the
journal and independent backend entries. Existing exports are not overwritten.
`audit-verify --checkpoint EXPORT_FILE` compares the exact current head with a
saved checkpoint; legitimate new events will also change that exact head.

MCP state persists in a private Docker volume, unlike the original HTTP tmpfs
demo. An interrupted authorized journal entry is **not** resumed. After stopping
the relevant processes and investigating, the operator may use `reconcile
REQUEST_ID` to mark it uncertain and release capacity. This never executes or
undoes an action. Future real tools need stable operation IDs and downstream
idempotency/reconciliation; an MCP session ID is not sufficient.

## Verification and troubleshooting

On Windows use `.venv\Scripts\python.exe`; on Linux use `.venv/bin/python`:

```text
python -m venv .venv
python -m pip install --require-hashes -r requirements-lock.txt
python -m pytest -q
python scripts/verify_mcp_isolation.py
```

Use your virtual environment's Python for the last three commands. The container
verifier uses the actual official SDK, independent backend counts, invalid wire
messages, approval/replay, expiry/revocation, quotas and unavailable-Guardian
checks. Docker absence exits 2; it never substitutes host-process isolation.
CI also retains the original HTTP isolation/regression suite.

401/connection closure: inspect credential metadata, expiry and boundary. 429:
wait for the next fixed minute. 503: inspect audit capacity, integrity and storage;
do not bypass Guardian. Uncertain results: inspect the journal; do not retry.
Initialization errors: use the documented legacy profile and static operations.
An image-gate failure means unresolved image findings, not a reason to suppress it.

Version 0.2 private state is not silently migrated. Preserve/export it with the
old version and use a fresh Version 0.3 runtime; incompatible startup state is
rejected. Do not delete existing operator data to fix startup errors.

After exporting any desired evidence, remove this **fictional MCP** project with:

```text
docker compose -f compose.yaml -f compose.mcp.yaml down --volumes
```

This deliberately deletes its private audit/journal/key and synthetic token
volumes. Do not use `--volumes` while you still need that state. No model weights
were provided or used; see the separate real-model limitations/metrics in
`V0.3-VALIDATION.md`. No paid calls or public deployment are involved.
