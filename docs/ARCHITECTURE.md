# AI Agent Guardian: architecture and implementation plan

## Version 0.2 extension

The original modules below are preserved. `demo_agent/` is a separate stdlib-only
client/planner package with no server imports. `demo/` bootstraps the trusted
Guardian container and optional local model; it is not copied into the agent image.

```text
agent (UID 10002, shell-free image, IP network=none)
   | HTTP over read-only mounted Unix socket; fictional bearer credential
   v
Guardian (UID 10001, IP network=none)
   existing schema -> identity -> policy -> durable audit -> simulated tools
   private /state tmpfs: config + SQLite + operator CLI

optional: agent -> separate read-only model socket -> offline local CPU model
          model gets no Guardian credential, socket or protected state
```

`compose.yaml` grants no host bind mounts, Docker socket, published ports or host
PID namespace. Limits and actual negative access tests are checked by
`scripts/verify_isolation.py`. Only Docker-managed channel volumes are shared;
the model's weights volume is mounted only into the optional model service.

Agent attempts/observed replies use `stream=agent`; committed Guardian
authorizations/outcomes use `stream=enforcement`. Only Guardian persists security
decisions. Request IDs correlate replies without accepting agent-supplied IDs.

The body byte cap now has a total read deadline. Identical live approvals are
reused without extending expiry, expired approvals are removed on creation, and
active requests are capped per identity. The existing policy permissions and
approval binding/version remain unchanged.

CI runs unit/regression tests, pinned-package advisory checks, full-history secret
scanning and real Linux container probes on pushes and pull requests. See
[the milestone review](V0.2-REVIEW.md) and [validation](V0.2-VALIDATION.md).

## Original Version 0.1 design and staged implementation

This is a local learning prototype using fictional data. It is not production-ready.

## Architecture

```text
Untrusted agent / document text
          |
          | HTTP bearer credential + structured tool request
          v
FastAPI boundary (loopback, bounded body, strict schemas)
          |
          v
Credential verification -> immutable agent identity
          |
          v
Tool argument validation -> deterministic policy engine
          |
          +-- block ----------------------> SQLite audit -> refusal
          +-- approval required ----------> SQLite pending approval + audit
          +-- allow / valid approval -----> SQLite authorization audit
                                                       |
                                                       v
                                             private simulated tools
                                                       |
                                                       v
                                             SQLite outcome audit

Trusted human -> local CLI -> SQLite approval grant
```

Python implements the rules; model responses never decide permissions. FastAPI is
the HTTP front door. Pydantic checks exact field types and rejects extra fields.
SQLite stores audit events and one-use approvals without a database server.
Pytest verifies both individual rules and full HTTP requests.

The only identity is derived from a randomly generated bearer credential. The
configuration stores its SHA-256 digest, not its plaintext. This is appropriate
for high-entropy generated tokens, not human passwords. No request can select an
agent identity, supply policy, or approve itself. Configuration is validated once
at startup and the in-memory identity map is immutable.

## Initial policy

| Identity | Tool | Resource / destination | Decision |
| --- | --- | --- | --- |
| demo-agent | documents.read | public-handbook, injected-note | Allow |
| demo-agent | transfers.send | public-handbook -> sandbox-archive | Require approval |
| Any | Any other combination | Including confidential-ledger | Block |

The transfer tool produces a fictional receipt; it makes no network requests.
Document IDs refer to an in-memory catalog, never filesystem paths. There is no
shell tool, arbitrary URL tool, policy editing endpoint, or direct tool endpoint.
Document output is marked untrusted. Instructions in a document are ordinary
text; a subsequent tool request goes through the same rules.

## Approval and audit design

Approvals bind to the authenticated agent, validated tool, canonical arguments,
and policy version. The gateway issues a random approval ID. A human grants it
using the local CLI after inspecting its details. Grants expire after five
minutes from request creation and can be consumed only once. An SQLite immediate
transaction atomically consumes a grant and records the allow decision so two
concurrent requests cannot reuse it. Pending requests never execute.

Audit records contain generated request IDs, trusted identity (or anonymous),
known tool names, fixed decision/reason codes and timestamps. They exclude raw
arguments, document contents, headers, credentials, exception text, and arbitrary
user-supplied tool names. Approval storage separately contains validated demo
arguments so a human can review the proposed action; future tools need their own
redaction and sensitive-data storage design.

Authorization must be durably recorded before a tool runs. Policy, validation,
approval, and audit failures deny execution. An outcome-write failure after a tool
has run cannot undo that action: the prior authorization remains and the response
reports an unavailable/uncertain result. This is an explicit distributed-systems
limitation; the current tools have no external side effects.

## Folder structure

```text
guardian/
  models.py       strict request and tool schemas
  identity.py     trusted credential mapping
  policy.py       small immutable default-deny rule set
  tools.py        private fictional data and simulated tools
  storage.py      SQLite audit and approval transactions
  service.py      authorization-before-execution orchestration
  api.py          FastAPI boundary and sanitized failures
  cli.py          human-only initialization, review, grants, audit and simulation
  __main__.py     python -m guardian entry point
tests/
  test_core.py    identity, validation, policy, fictional tools
  test_service.py approvals, concurrency, failures, audit
  test_api.py     HTTP acceptance and boundary tests
docs/
  ARCHITECTURE.md this design and staged plan
  THREAT_MODEL.md trust boundaries and limitations
README.md         beginner installation and operating guide
```

## Implementation stages and completion checks

1. **Core:** strict schemas, credential verifier, deterministic policy, simulated
   tools. Run core unit tests before proceeding.
2. **Security gateway:** SQLite audit, approvals, execution coordinator. Test
   binding, expiration, replay, concurrency, failure paths and audit redaction.
3. **Local application:** HTTP API, local administrator CLI, executable threat
   simulations and beginner README. Run full acceptance tests and CLI smoke tests.

The original stage included no public deployment, real accounts, paid services,
external document ingestion or model integration. Version 0.2 adds only the
explicit offline optional model adapter described above.

## Reference documentation

- FastAPI TestClient / Pytest: https://fastapi.tiangolo.com/tutorial/testing/
- Python SQLite and parameterized queries: https://docs.python.org/3.11/library/sqlite3.html
