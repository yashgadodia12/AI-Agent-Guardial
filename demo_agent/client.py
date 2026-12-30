"""Stdlib HTTP over one fixed Unix socket; no URLs, proxies, redirects or retries."""

import http.client
import json
import socket
from dataclasses import dataclass

GUARDIAN_SOCKET = "/run/guardian/api.sock"
MAX_RESPONSE_BYTES = 16_384


class GuardianUnavailable(RuntimeError):
    pass


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _constant(value):
    raise ValueError("non-JSON constant")


def decode_json(data: bytes):
    if len(data) > MAX_RESPONSE_BYTES:
        raise ValueError("response too large")
    return json.loads(data.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_constant)


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float = 3):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            self.sock.settimeout(self.timeout)
            self.sock.connect(self.path)
        except BaseException:
            self.sock.close()
            self.sock = None
            raise


@dataclass(frozen=True)
class Receipt:
    status: int
    body: dict


def post_json(socket_path: str, path: str, payload: dict, token: str | None = None,
              timeout: float = 3) -> Receipt:
    connection = UnixHTTPConnection(socket_path, timeout=timeout)
    try:
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        connection.request("POST", path, json.dumps(payload, allow_nan=False).encode("utf-8"), headers)
        reply = connection.getresponse()
        # http.client does not follow redirects. Explicitly reject them as well.
        if not 200 <= reply.status < 300 and reply.status not in {400, 401, 403, 404, 408, 413, 415, 422, 429, 502, 503}:
            raise ValueError("unexpected status")
        if reply.getheader("Content-Type", "").split(";")[0].strip() != "application/json":
            raise ValueError("JSON response required")
        body = decode_json(reply.read(MAX_RESPONSE_BYTES + 1))
        if not isinstance(body, dict):
            raise ValueError("object required")
        return Receipt(reply.status, body)
    except (OSError, http.client.HTTPException, ValueError, RecursionError):
        raise GuardianUnavailable("endpoint_unavailable") from None
    finally:
        connection.close()


class GuardianClient:
    def __init__(self, token: str):
        self._token = token

    def call(self, action: dict) -> Receipt:
        receipt = post_json(GUARDIAN_SOCKET, "/v1/tool-calls", action, self._token)
        if receipt.status >= 500:
            raise GuardianUnavailable("guardian_unavailable_or_uncertain")
        if receipt.status == 200 and (
            receipt.body.get("decision") != "allow" or receipt.body.get("executed") is not True
            or not isinstance(receipt.body.get("result"), dict)
            or receipt.body["result"].get("simulated") is not True
        ):
            raise GuardianUnavailable("invalid_authorization_receipt")
        return receipt
