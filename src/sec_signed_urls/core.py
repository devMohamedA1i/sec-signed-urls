"""HMAC-SHA256 expiring signed URLs with scope and IP binding."""

from __future__ import annotations

import hashlib
import hmac
import time
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlparse


@dataclass(frozen=True, slots=True)
class VerifyResult:
    ok: bool
    reason: str = ""
    expires_at: int = 0
    scope: str = ""

    def to_dict(self):
        return {
            "ok": self.ok,
            "reason": self.reason,
            "expires_at": self.expires_at,
            "scope": self.scope,
        }


def _canonical(method, path, expires, scope, ip):
    return "\n".join([method.upper(), path, str(expires), scope, ip or ""])


def sign_url(secret, method, url, expires_at, scope="", ip=""):
    parsed = urlparse(str(url))
    path = parsed.path or "/"
    signature = hmac.new(
        secret.encode(),
        _canonical(method, path, expires_at, scope, ip).encode(),
        hashlib.sha256,
    ).hexdigest()
    params = dict(parse_qsl(parsed.query))
    params.update({"expires": str(int(expires_at)), "scope": scope, "signature": signature})
    if ip:
        params["ip"] = ip
    return f"{parsed.scheme}://{parsed.netloc}{path}?{urlencode(params)}"


def verify_url(secret, method, signed_url, scope="", ip="", now=None):
    now = time.time() if now is None else float(now)
    parsed = urlparse(str(signed_url))
    params = dict(parse_qsl(parsed.query))
    try:
        expires = int(params.get("expires", "0"))
    except ValueError:
        return VerifyResult(False, "invalid expires")
    if expires <= now:
        return VerifyResult(False, "expired", expires, scope)
    if params.get("scope", "") != scope:
        return VerifyResult(False, "scope mismatch", expires, params.get("scope", ""))
    bound_ip = params.get("ip", "")
    if bound_ip and bound_ip != ip:
        return VerifyResult(False, "ip mismatch", expires, scope)
    expected = hmac.new(
        secret.encode(),
        _canonical(method, parsed.path or "/", expires, scope, bound_ip).encode(),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected, params.get("signature", "")):
        return VerifyResult(False, "invalid signature", expires, scope)
    return VerifyResult(True, "", expires, scope)
