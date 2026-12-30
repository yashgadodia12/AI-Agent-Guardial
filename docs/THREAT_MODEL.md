# Threat model

## Assets and trust boundaries

Protect fictional confidential document contents, agent identity, policy integrity,
approval integrity, tool execution, and the audit trail. Treat all HTTP input,
document text, model output, claimed identities and claimed approvals as untrusted.
Trust the human operator, application source, Python runtime, and host operating
system. The local CLI and runtime directory belong to that trusted operator.

## Threats and controls

| Threat | Control | Remaining risk |
| --- | --- | --- |
| Agent claims an administrator identity | Identity comes only from verified bearer token; extra identity fields rejected | Stolen tokens impersonate their owner |
| Malicious document says to export secrets | Document text cannot edit policy; each later request is independently checked | An allowed document may still mislead a model |
| Agent changes its own permissions | No policy/configuration/approval mutation API; fixed rules | Host or source write access defeats this boundary |
| Unknown tools, traversal, shell, URL injection | Exact tool names and catalog IDs; strict schema; default deny | New tools need independent validation and review |
| Confidential export | Tool/resource/destination allowlist; no arbitrary content or URL | Allowed outputs can be copied if agent has another channel |
| Direct protected-tool bypass | No raw tool route; simulated backend held inside gateway process | Python privacy is not a sandbox; same-user code can import or alter it |
| Forged, modified, expired, replayed approval | Human local grant, exact binding, TTL, atomic one-use consumption | A compromised operator/SQLite file can grant access |
| Concurrent approval replay | SQLite immediate transaction serializes consumption and audit | Host filesystem/SQLite compromise is out of scope |
| Engine or audit outage | Fail closed; durable authorization before execution | Cannot log to a failed disk; response is 503, tool does not run |
| Secret leakage through logs or errors | Fixed audit codes, no raw headers/arguments/error details | OS logs, shell history, client logging and process memory remain sensitive |
| Browser reaches local API | Reject Origin-bearing requests and unexpected Host headers; bearer required | Non-browser local processes can reach loopback |
| Oversized / malformed requests | Streamed body size cap, strict JSON parsing/schema | No rate limiting, resource quotas or comprehensive DoS defense |

## Operational requirements

Run only on `127.0.0.1`. Do not give an agent shell access, write access to this
repository or `.guardian`, SQLite access, or the operator's CLI environment.
Give it only its bearer credential and the gateway HTTP interface. Localhost
alone does not separate two programs running as the same operating-system user.
For a stronger boundary, use distinct OS accounts or containers with filesystem
permissions, restrict the agent's network egress, and keep tool credentials only
inside the gateway. These isolation controls are documented requirements, not
automatically provisioned by this prototype.

The demo token is stored in a local ignored file for convenience. On Windows the
operator must restrict folder access using Windows account permissions; POSIX
mode bits alone do not enforce Windows ACLs. Do not sync credentials to shared
cloud storage. This workspace is under OneDrive: use an unsynced local folder for
runtime state if OneDrive synchronizes this location.

## Limitations and future work

- No real tool integrations or automatic interception of arbitrary existing agents.
  Agents must submit requests through this API; rerouting their tool calls is an
  integration task.
- No protection against a malicious host administrator, source edits, memory
  inspection, same-user arbitrary Python, or agents with separate tool access.
- No TLS, token rotation/revocation service, multi-tenant administration, remote
  approval, or production secret management. A token can be revoked by stopping
  the server and replacing configuration through a trusted operator.
- Audit data is local and mutable by the operator, not tamper-evident or remotely
  replicated. When persistence fails, the system cannot guarantee an event record.
- A crash after authorization may leave an unknown execution outcome. A consumed
  approval is not automatically restored; a human must investigate before retrying.
- Policy changes require source review and restart. Bump the policy version when
  changing rules so old approvals cannot silently authorize a changed rule.
- Request limits are basic; no penetration test, formal verification, security
  certification, production hardening, or complete denial-of-service resistance.

All examples and simulated attacks use fictional data. This is not production-ready.
