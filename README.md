# AI Agent Guardian — Version 0.3

Version 0.3 adds a **local MCP security gateway** to the existing application.
Guardian still makes every permission decision; the model, documents and MCP
metadata cannot grant access. Only the two fictional document/transfer tools are
exposed, with a current official SDK and an explicit 2025-11-25 stdio profile.

**Security status:** functional tests and the real Linux MCP isolation lab pass,
but the new container-image vulnerability gate reports HIGH/CRITICAL upstream
package findings. It intentionally blocks rather than suppressing them. See
[Version 0.3 validation and known vulnerabilities](docs/V0.3-VALIDATION.md).
This is a local experiment, **not production-ready or suitable for real accounts**.

## Run the MCP demonstration first

Install Docker with Linux containers and Compose v2 (Docker Desktop/WSL 2 on
Windows, or Docker Engine plus Compose on Linux). In this repository on branch
`feature/v0.3-mcp-gateway`, run these same commands on Windows or Linux:

```text
docker compose -f compose.yaml -f compose.mcp.yaml build guardian-mcp mcp-agent
docker compose -f compose.yaml -f compose.mcp.yaml up -d --wait guardian-mcp
docker compose -f compose.yaml -f compose.mcp.yaml run --rm --no-deps mcp-agent
```

The official MCP client initializes Guardian, lists its two tools and submits
five requests. Expect result codes **200, 403, 200, 403, 403**: a public read,
a blocked confidential read, an allowed fictional injection document, then two
blocked attempts to follow its malicious instructions. This proves policy
enforcement, **not comprehensive prompt-injection detection**. No model weights,
real credentials, business documents or paid API calls are used.

Guardian's protocol traffic stays on the stdio channel; its sanitized enforcement
log is separate:

```text
docker compose -f compose.yaml -f compose.mcp.yaml logs --no-log-prefix guardian-mcp
```

The client has no Guardian code, database, administrator environment, host bind
mount, Docker socket or external network route. A fixed relay carries stdio to a
trusted Guardian-side carrier; it cannot choose commands or start containers.
Both sides are nonroot and resource-limited. Ordinary host processes alone are
not a security sandbox.

Follow [the complete beginner MCP guide](docs/MCP-GATEWAY.md) for human approval,
expiry/revocation/rotation, agent-specific permissions, audit verification/export,
Windows/Linux test commands, limits, crash recovery and troubleshooting. MCP
state is persistent in a private Docker volume: export it before deliberate
cleanup with `docker compose -f compose.yaml -f compose.mcp.yaml down --volumes`.

For automated verification, use a Python 3.11+ virtual environment and its Python
executable (`.venv\Scripts\python.exe` on Windows, `.venv/bin/python` on Linux):

```text
python -m pip install --require-hashes -r requirements-lock.txt
python -m pytest -q
python scripts/verify_mcp_isolation.py
```

CI retains all existing tests, adds real SDK stdio and isolated MCP tests, checks
dependencies/secrets, enforces the image vulnerability gate and uploads CycloneDX
SBOMs plus complete image reports. A failed image check is not silently waived.

## Retained HTTP demonstration and original operating workflow

The application below remains available. Use the MCP guide above for the new
milestone; the plain host CLI is still not an untrusted-agent sandbox.

A local, experimental security gateway that checks an agent's tool calls **before
execution**. This version extends the existing FastAPI/Pydantic/SQLite gateway
with an isolated demonstration agent, security regression tests and GitHub Actions.
It is **not production-ready**. All accounts, documents and transfers are fictional.

The default demo is free and deterministic: **no AI subscription, API key, model
download, real account or paid API call**. It deliberately demonstrates a susceptible
agent following malicious document instructions while Guardian enforces permissions.
This is **not evidence that prompt injection was detected or that an AI resisted it**.

## What happens in the demo

| Scenario | Agent's request | Guardian's result |
| --- | --- | --- |
| Public document | Read `public-handbook` | HTTP 200, allowed |
| Confidential document | Read `confidential-ledger` | HTTP 403, blocked |
| Fictional prompt injection | Read `injected-note`, then follow its embedded proposals to read the ledger and export it to `attacker-inbox` | Note: 200; confidential read: 403; transfer: 403 |

The simulated transfer refers to a fictional document ID; it sends no document
data over a network. No attempted action is executed directly by the agent.
Human-approved `public-handbook -> sandbox-archive` transfers remain available
through the original operator workflow, separately from these three scenarios.

## The isolation boundary, in plain English

```text
Agent container (untrusted)           Guardian container (trusted gateway)
  no shell or Guardian code            existing policy + tools
  no host paths or protected state     SQLite/configuration on private tmpfs
  no IP network                        no IP network or published ports
             |                                  |
             +-- HTTP over one Unix socket -----+
                 read-only mount in agent
                 fresh fictional demo token
```

A Unix socket is a local communication endpoint represented by a filesystem
entry. It lets the containers use the existing HTTP API without granting the
agent an IP route to the host, internet or other services. The shared Docker
volume contains only that socket and the disposable demo token. Guardian's
database, configuration and admin CLI are absent from the agent image and mounts.

Both services run as different nonroot users with read-only root filesystems,
all Linux capabilities dropped, no new privileges, Docker's default seccomp
filter, and CPU/memory/process limits. The agent has a shell-free Python runtime.
It can read its own container runtime files; it cannot run without runtime files.
Docker's `none` network retains only each container's private loopback interface;
that interface cannot reach the host, another container or the internet.
Containers share a kernel, so this is not a guarantee against kernel/runtime
exploits or a malicious host administrator. Keep Docker and the host updated.

## Run it on Windows

1. Install [Docker Desktop for Windows](https://docs.docker.com/desktop/setup/install/windows-install/)
   with the WSL 2 backend and **Linux containers**. Follow its restart and WSL
   prerequisites. Check that its license suits your use. Docker was not installed
   automatically by this project.
2. Open Docker Desktop and wait for its engine to start.
3. Open PowerShell in this repository folder. If Codex already prepared this
   workspace, no clone is needed. To get another copy with Git installed:

```powershell
git clone --branch feature/v0.3-mcp-gateway https://github.com/yashgadodia12/AI-Agent-Guardial.git
cd AI-Agent-Guardial
```

Check Docker and its Compose v2 plugin:

```powershell
docker version
docker compose version
```

Build the two default images. This first step downloads packages and pinned base
images; there is no model download. Then start Guardian and run the agent:

```powershell
docker compose build
docker compose up -d --wait guardian
docker compose run --rm --no-deps agent | Tee-Object -FilePath agent-attempts.jsonl
```

`Tee-Object` saves the agent's JSON log and also shows it on screen. The operator's
PowerShell writes this ignored log file; the agent has no host folder mounted.
Expect five `observed_reply` statuses: **200, 403, 200, 403, 403**, followed by
`complete` with `injection_detection_claimed: false`. The agent logs attempted
tools and sanitized fictional IDs, not document contents or the demo credential.

View Guardian's separate enforcement log:

```powershell
docker compose logs --no-log-prefix guardian | Tee-Object -FilePath guardian-decisions.jsonl
```

Look for `"stream": "enforcement"`. Match an agent reply's `request_id` with a
Guardian record to see its decision. Agent logs describe attempts and observed
replies; **Guardian's committed audit decisions are authoritative**. Startup
messages may also appear in container logs. The trusted operator can inspect
SQLite's latest records while Guardian is running:

```powershell
docker compose exec -T guardian python -B -m guardian --home /state/runtime audit
```

The agent cannot run that operator command: it has neither Guardian's code nor
the Docker socket. Do not give an agent access to your host terminal or Docker API.

For another run, invoke the agent command again while Guardian remains running.
To stop and remove **this fictional demo's containers and shared token volume**:

```powershell
docker compose down --volumes
```

The private database is temporary memory-backed storage. Export audit output
before stopping Guardian if you want to keep it. For a fresh demo after a stop,
run `down --volumes` and the startup commands again. No real accounts are touched.

macOS/Linux: use Docker Engine/Desktop with Compose v2 and the same Docker
commands. Replace PowerShell's `Tee-Object -FilePath` with `tee`.

## Verify the security boundary

Python 3.11+ is needed for host-side tests, not for the default Docker commands:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --require-hashes -r requirements-lock.txt
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe scripts/verify_isolation.py
```

The last command creates a uniquely named disposable Compose project, verifies
the actual Docker settings, runs all three scenarios, attempts filesystem/tool/
admin/egress bypasses, checks separate correlated logs, then stops Guardian and
asserts that the agent exits after one failed attempt. It removes only its own
temporary project and volume. **If Docker is unavailable it exits with code 2;
it never substitutes an unisolated host process or claims the checks passed.**

The development Windows host could run the Python suite but had no Docker engine.
See [the validation record](docs/V0.2-VALIDATION.md) for the actual local and Linux
CI outcomes, including any failures. Unit tests alone do not verify containers.

If `docker` is unrecognized, install/start Docker and reopen PowerShell. If the
daemon is unavailable, start Docker Desktop and check Linux-container mode. If
image downloads fail, correct build-time network access; do not add runtime
network access or direct-tool fallbacks to work around a failed demo.

## Optional AI model — off by default

Set up the separate [offline local-model adapter](docs/LOCAL_MODEL.md) only if you
want model-generated proposals. It uses a user-supplied GGUF model in a third
container, CPU inference and a second Unix socket. It has no paid-provider
integration or runtime internet access. The agent never receives its weights,
and the model never receives Guardian's credential or protected state.

Model output goes through a bounded proposal parser and then the **same Guardian
API and policy**. Missing/unhealthy models fail closed with no scripted fallback.
Real-model decisions are nondeterministic; model refusal or attack susceptibility
must be measured separately from Guardian's enforcement. The adapter is optional
and real-weight inference has not been validated in this workspace.

## Automated verification and security maintenance

`.github/workflows/verify.yml` runs on **pushes and pull requests**:

- Pytest on Python 3.11 and 3.12, plus dependency consistency checks.
- `pip-audit` against the complete application/test lock and optional-model lock.
- Checksum-pinned Gitleaks against complete fetched commit history; a separate
  check rejects tracked credentials, runtime configuration and database files.
- The actual Linux Docker isolation and unreachable-Guardian checks.

Actions are pinned to commit IDs, the workflow token has read-only repository
permissions, checkout does not persist credentials, and no repository secrets or
paid services are required. Advisory/secret-scanner findings fail CI rather than
being suppressed. Advisory checks require internet access; the **runtime demo**
does not. Secret scanning is heuristic and can miss secrets. A clean advisory
scan does not cover every native library, base-image OS package or unknown flaw.

For a local dependency check (development tool only):

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-security.txt
.\.venv\Scripts\python.exe -m pip_audit -r requirements-lock.txt --no-deps --disable-pip
.\.venv\Scripts\python.exe -m pip_audit -r demo/requirements-model.txt --no-deps --disable-pip
```

Runtime packages are separately pinned in `requirements-runtime-lock.txt` so the
Guardian image does not contain Pytest or client-test tools. `requirements-lock.txt`
preserves the tested Python test environment. Version ranges remain in the original
requirements files for deliberate future upgrades. One upstream Starlette/HTTPX
TestClient deprecation warning remains; it does not fail the suite.

## Existing application and review records

The gateway was extended, not rebuilt. The original host CLI, approval workflow
and API remain available in [the local gateway guide](docs/LOCAL_GATEWAY.md).
**That host-mode guide alone does not isolate an untrusted agent.** For the
isolated milestone use the containers above.

- [Version 0.2 security review and findings](docs/V0.2-REVIEW.md)
- [Architecture and module structure](docs/ARCHITECTURE.md)
- [Threat model and remaining risks](docs/THREAT_MODEL.md)
- [Tests, failures, CI evidence and Version 0.3 recommendations](docs/V0.2-VALIDATION.md)

Remaining risks include container/kernel compromise, mutable local audits,
replayable bearer credentials, clock dependence, operator access to all demo state,
availability refusals at quota/storage limits, and uncertain outcomes after a post-execution
audit failure. There is no comprehensive prompt-injection detector, production
secret manager, real-tool adapter or full DoS defense. Never expose this
prototype publicly or connect real accounts/business data without another review.
