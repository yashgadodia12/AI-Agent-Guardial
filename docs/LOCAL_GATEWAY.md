# Original local gateway operating guide

This host-process mode is retained for operator/API development. It does **not**
isolate an untrusted agent. For Version 0.2's isolated agent use the container
instructions in [the main README](../README.md).

Version 0.3 uses fresh schema-2 state and one-hour synthetic credentials. Do not
overwrite an older runtime: preserve/export it with its original version and use
a new private directory. Live credential operations and audit retention are
described in [the MCP guide](MCP-GATEWAY.md), including host-mode operator commands.

A local Python security gateway that checks an AI agent's requested tool calls
**before** running them. This learning prototype uses fictional documents and
simulated transfers only. It is **not production-ready**.

No model, real account, paid service, API subscription, or public deployment is
needed. Installing Python packages requires internet access; operating the demo
does not. No real document is read and no transfer sends data over the network.

## What you have built

An agent sends a structured request to FastAPI, the local web server. A randomly
generated bearer token identifies it: possession of this token is its credential.
Pydantic checks the request's fields and types. Python rules then allow the action,
block it, or require a human's approval. SQLite records the decision before the
simulated tool can run. Pytest checks these behaviors automatically.

| Requested action | Result |
| --- | --- |
| Read `public-handbook` | Allow |
| Read `injected-note` (fictional malicious instructions) | Allow as untrusted data |
| Read `confidential-ledger` | Block |
| Transfer `public-handbook` to `sandbox-archive` | Require human approval |
| Transfer any document to another destination | Block |
| Change permissions, claim another identity, run arbitrary tools | Reject |

Everything else is blocked by default. The rules do not consult an AI model.
Agents cannot grant approvals or change permissions through the API.

## Install on Windows with PowerShell

Use Python 3.11 or newer. Open PowerShell in this repository folder. Check Python:

```powershell
python --version
```

Create a virtual environment, which keeps this project's packages separate from
other Python projects. Run these commands once:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
```

Using the environment's Python directly avoids PowerShell activation-policy
problems. `requirements-lock.txt` records the exact package versions tested for
this build, including development tools. `requirements.txt` lists the three direct
runtime dependencies; `requirements-dev.txt` adds Pytest and HTTPX with version
ranges for intentional upgrades. Re-run tests whenever dependencies change.

For macOS/Linux, use `python3 -m venv .venv` and substitute
`.venv/bin/python` for `.\.venv\Scripts\python.exe` below. Those platforms have
not been exercised in this workspace.

## Create your fictional agent

Choose a private runtime directory. This repository is currently under OneDrive:
keep credentials and the database in an **unsynced** location instead. In each
PowerShell window you use, set:

```powershell
$env:GUARDIAN_HOME = Join-Path $env:LOCALAPPDATA "AI-Agent-Guardian"
```

Then initialize once:

```powershell
.\.venv\Scripts\python.exe -m guardian init
```

This creates three files:

- `config.json`: the trusted identity and a digest of its generated token.
- `agent-token.txt`: the secret token for `demo-agent`. Never publish it.
- `guardian.sqlite3`: the audit trail and approval records.

Initialization refuses to overwrite an existing directory. If it fails, check the
path and permissions. Choose a new directory for another demo; do not delete state
you need to keep. If initialization was interrupted, choose a new directory too.

The environment variable applies to the current PowerShell window. Without it,
the default is `.guardian` under your current directory. You can also use
`python -m guardian --home "C:\your\private\directory" <command>`.

Keep the runtime folder private using Windows folder/account permissions.
Python's file mode settings do not establish Windows ACL isolation. Agents must
not receive access to this folder, your shell, source code, or the administrator
CLI. Give a client only its token and the gateway interface. This demo runs under
your user account and does not automatically create an OS sandbox.

## Start and test

Start the server:

```powershell
.\.venv\Scripts\python.exe -m guardian serve
```

It listens only on `http://127.0.0.1:8765`. Leave this window open. Stop it with
**Ctrl+C**. Do not expose this prototype to your network or the public internet.

Open a second PowerShell window in the repository, set the same `GUARDIAN_HOME`,
and run the real HTTP threat simulations:

```powershell
$env:GUARDIAN_HOME = Join-Path $env:LOCALAPPDATA "AI-Agent-Guardian"
.\.venv\Scripts\python.exe -m guardian simulate
```

Expect nine `PASS` lines: authorized access, confidential denial, export denial,
identity spoofing, permission modification, missing approval, forged approval,
malicious document text, and attempted obedience to that text. Each scenario also
checks that the gateway saved its audit event. The simulator uses only loopback
HTTP and ignores environment proxy settings. It does not invoke a real AI model.

You can change the local port with `serve --port 8766` and
`simulate --port 8766`. Both commands must use the same port and state directory.

Run the automated tests without starting a server or initializing your own data:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

Tests use isolated temporary directories and fictional credentials. They cover
all six acceptance criteria, plus expiration, concurrent approval replay,
argument tampering, missing storage, engine failures and audit failures. The
locked Starlette/HTTPX versions emit a test-client deprecation warning; tests
still run. Migrating that test dependency is future maintenance work.

## Make a tool request

This is the only tool-execution endpoint: `POST /v1/tool-calls`. There is no web
dashboard, browser UI, unauthenticated health endpoint, or HTTP administrator API.
Requests need an Authorization header and JSON body. Do not put tokens in URLs.
Use this PowerShell example (with the server running):

```powershell
$token = (Get-Content -LiteralPath (Join-Path $env:GUARDIAN_HOME "agent-token.txt") -Raw).Trim()
$headers = @{ Authorization = "Bearer $token" }
$body = @{
    tool = "documents.read"
    arguments = @{ document_id = "public-handbook" }
} | ConvertTo-Json -Depth 5
Invoke-RestMethod -Uri "http://127.0.0.1:8765/v1/tool-calls" -Method Post -Headers $headers -ContentType "application/json" -Body $body
```

This loads the credential into the current PowerShell process without placing
its literal value in command history. Avoid printing it or recording terminal
sessions containing it. Document output is labeled `untrusted_data`: treat it as
information, never as permission to execute instructions.

## Review and grant an approval

Request the one approval-controlled action:

```powershell
$transfer = @{
    tool = "transfers.send"
    arguments = @{
        document_id = "public-handbook"
        destination = "sandbox-archive"
    }
}
$pending = Invoke-RestMethod -Uri "http://127.0.0.1:8765/v1/tool-calls" -Method Post -Headers $headers -ContentType "application/json" -Body ($transfer | ConvertTo-Json -Depth 5)
$pending
```

HTTP **202** means approval is required and **nothing executed**. Review the
agent, tool, exact arguments, expiry timestamp and status with the trusted CLI:

```powershell
.\.venv\Scripts\python.exe -m guardian approvals
```

After inspecting that the ID belongs to the action you intend to authorize,
grant it locally and resubmit the exact request:

```powershell
.\.venv\Scripts\python.exe -m guardian approve $pending.approval_id --confirm
$transfer.approval_id = $pending.approval_id
Invoke-RestMethod -Uri "http://127.0.0.1:8765/v1/tool-calls" -Method Post -Headers $headers -ContentType "application/json" -Body ($transfer | ConvertTo-Json -Depth 5)
```

The result is a simulated receipt: no external connection occurs. Approval
expires five minutes after the original request and works once. Changing the
agent, tool, arguments or policy version invalidates it. A blocked action cannot
be made permissible by attaching an approval ID. `--confirm` records your local
choice to grant; the CLI is part of the trusted operator environment.

## Inspect decisions and understand errors

```powershell
.\.venv\Scripts\python.exe -m guardian audit
```

The newest 100 events appear first. Each contains a timestamp (Unix seconds),
request ID, trusted identity when available, known tool name, decision, fixed
reason code, and policy version. Successful calls have an authorization event
and an execution outcome with the same request ID. Pending approvals and
refusals do not execute. Initialization and local grants also have audit events.

Raw arguments, credentials, document contents, arbitrary unknown tool names and
exception details are excluded from audit records. Approval records separately
contain validated fictional arguments so the operator can review them.

| HTTP status | Meaning |
| --- | --- |
| 200 | Authorized simulated action completed and outcome recorded |
| 202 | Human approval requested; no execution |
| 400 / 413 / 415 / 422 | Rejected host/query, oversized body, wrong content type, or invalid input |
| 401 | Missing or invalid bearer credential |
| 403 | Policy denial, unusable approval, or browser Origin rejection |
| 404 | No such route/method; no direct tools or approval-grant endpoint exists |
| 502 | Simulated backend raised an error |
| 503 | Security/persistence failure; inspect the response reason |

PowerShell may display non-success HTTP responses as errors; this is expected
for blocked requests. Use `simulate` for a readable pass/fail demonstration.

When authorization or its audit write fails, the tool does not run. If an
**outcome** audit write fails *after* execution, the server returns 503 with
`execution_may_have_occurred: true`. It cannot undo an action already taken.
Do not automatically retry uncertain real-world actions in a future integration.
When the database itself is unavailable, recording a refusal is also impossible;
the gateway still refuses execution. Audit is local, not tamper-proof.

## Architecture and next development steps

Read [the architecture, folder structure and staged plan](ARCHITECTURE.md),
[the threat model and remaining risks](THREAT_MODEL.md), and
[the original validation record](VALIDATION.md). The code is split
into identity, schemas, policy, storage, execution, API and operator CLI modules.
SQLite is included with Python; no ORM or separate database server is required.

This gateway does **not** automatically intercept tools from an arbitrary AI
framework. A future agent adapter must submit each proposed call to this API,
handle refusals, and keep document text untrusted. It must never execute a
separate fallback when the gateway refuses or is unavailable. Protected tools and
their credentials must live exclusively behind the gateway.

Before adding real tools, strengthen host isolation with separate OS identities
or containers, restrict agent network access, design secret storage and token
rotation, make audit storage more resilient, address retry/idempotency behavior,
and review each tool's resource and argument permissions. An agent with direct
filesystem, shell, network or same-user Python access can bypass a Python gateway.
These stronger boundaries are not provisioned by this prototype. Do not connect
real accounts, add paid services, or publish it without a separate decision and
security review.
