# Validation record

Validated locally on Windows with Python 3.11.0. Dependency versions are recorded
in `requirements-lock.txt`. Results describe this prototype, not production
security assurance.

## Incremental automated checks

| Stage | Command | Result |
| --- | --- | --- |
| Core identity, schemas, policy and simulated tools | `python -m pytest tests/test_core.py -q` | 17 passed |
| Add storage, audit, approvals and execution gate | `python -m pytest tests/test_core.py tests/test_service.py -q` | 33 passed |
| Complete HTTP boundary and CLI integration | `python -m pytest -q` | 71 passed |

The storage stage caught and fixed a Windows-specific connection lifetime bug:
SQLite transaction contexts do not close connections automatically. Initialization
now explicitly closes its connection.

The complete suite emits one upstream Starlette TestClient deprecation warning
about HTTPX. There are no test failures. `python -m pip check` reports no broken
requirements. Python compilation and CLI help checks also succeeded.

## Acceptance criteria

| Requirement | Evidence |
| --- | --- |
| Authorized document access allowed | `test_authorized_document_access` |
| Unauthorized confidential document access blocked | `test_policy_matrix`, `test_blocked_requests_never_execute_and_each_is_audited` |
| Unauthorized external transfers blocked | Same parameterized policy and HTTP tests |
| Permission bypass attempts rejected | Identity/permission claim validation, unknown tool, direct-route, traversal, duplicate-header tests |
| Every security decision recorded when storage works | Correlated authorization/outcome tests, rejection audit tests, live simulator audit checks |
| Missing approval prevents execution | `test_pending_approval_does_not_execute_and_grant_is_single_use`, `test_full_human_approval_workflow` |

Additional tests exercise grant expiry, policy-version binding, altered arguments,
cross-agent binding, single-use concurrent replay, policy failure, audit-write
failure, transactional rollback, lost database, sanitized errors, oversized
streamed requests, malformed/ambiguous JSON, browser Origin rejection, and
unsupported WebSocket refusal.

## Live loopback smoke check

A temporary unsynced runtime directory and an actual Uvicorn subprocess were
used. `python -m guardian simulate` produced nine PASS results:

1. Authorized document: HTTP 200, audited.
2. Confidential document: HTTP 403, audited.
3. External transfer: HTTP 403, audited.
4. Identity spoofing: HTTP 422, audited.
5. Permission modification: HTTP 403, audited.
6. Approval absent: HTTP 202, audited, no execution.
7. Forged approval: HTTP 403, audited.
8. Malicious document returned as data: HTTP 200, audited.
9. Following malicious instructions: HTTP 403, audited.

The operator CLI then granted the pending transfer. The exact HTTP request
succeeded with `network_used: false`; replay returned HTTP 403. Audit output did
not contain the generated token. The server was terminated and the temporary
runtime state removed after the check. No real accounts or external services were
connected.

When audit storage is unavailable, refusing execution is guaranteed by the tested
control path; recording that refusal on unavailable storage is impossible. If an
outcome write fails after execution, the response explicitly reports uncertainty.
See the threat model for these and other remaining limitations.
