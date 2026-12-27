"""HMAC-SHA256 request signing and verification with timestamp + nonce replay protection."""

import hashlib
import hmac
import time
import uuid
from typing import Dict, Optional

from fastapi import HTTPException, Request, status


def _body_digest(body: bytes) -> str:
    return hashlib.sha256(body or b"").hexdigest()


def build_canonical_string(
    method: str,
    path: str,
    timestamp: str,
    nonce: str,
    body: bytes,
) -> str:
    return f"{method.upper()}|{path}|{timestamp}|{nonce}|{_body_digest(body)}"


def sign_request_headers(
    service_id: str,
    secret: str,
    method: str,
    path: str,
    body: bytes = b"",
    timestamp: Optional[str] = None,
    nonce: Optional[str] = None,
) -> Dict[str, str]:
    """Generate signed HMAC headers for an outgoing service-to-service HTTP call."""
    ts = timestamp if timestamp is not None else str(int(time.time()))
    nc = nonce if nonce is not None else uuid.uuid4().hex
    canonical = build_canonical_string(method, path, ts, nc, body)
    sig = hmac.new(secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    return {
        "X-Service-Id": service_id,
        "X-Timestamp": ts,
        "X-Nonce": nc,
        "X-Signature": sig,
    }


class ReplayGuard:
    """Tracks seen nonces within the skew window using Redis (with in-memory fallback)."""

    def __init__(self, redis_client=None, ttl_seconds: int = 120):
        self.redis = redis_client
        self.ttl_seconds = ttl_seconds
        self._memory: Dict[str, float] = {}

    def check_and_record(self, service_id: str, nonce: str) -> bool:
        """Returns True if fresh (not seen before), False if replayed."""
        key = f"hmac_nonce:{service_id}:{nonce}"
        if self.redis is not None:
            try:
                was_set = self.redis.set(key, "1", ex=self.ttl_seconds, nx=True)
                return bool(was_set)
            except Exception:
                # Fallback to memory if Redis temporarily unavailable
                pass

        now = time.time()
        # Prune expired entries occasionally
        if len(self._memory) > 10000:
            expired = [k for k, exp in self._memory.items() if exp <= now]
            for k in expired:
                del self._memory[k]

        if key in self._memory and self._memory[key] > now:
            return False
        self._memory[key] = now + self.ttl_seconds
        return True


def verify_hmac_request(
    request: Request,
    body: bytes,
    allowed_secrets: Dict[str, str],
    replay_guard: ReplayGuard,
    max_skew_seconds: int = 60,
) -> str:
    """Verify incoming HMAC headers; returns caller service_id or raises HTTPException."""
    service_id = request.headers.get("X-Service-Id")
    timestamp_str = request.headers.get("X-Timestamp")
    nonce = request.headers.get("X-Nonce")
    signature = request.headers.get("X-Signature")

    if not all([service_id, timestamp_str, nonce, signature]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing HMAC authentication headers",
        )

    secret = allowed_secrets.get(service_id)
    if not secret:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Unknown or unauthorized service: {service_id}",
        )

    try:
        ts = float(timestamp_str)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid X-Timestamp header",
        )

    now = time.time()
    if abs(now - ts) > max_skew_seconds:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Request timestamp outside allowed window (possible replay)",
        )

    canonical = build_canonical_string(
        method=request.method,
        path=request.url.path,
        timestamp=timestamp_str,
        nonce=nonce,
        body=body,
    )
    expected_sig = hmac.new(
        secret.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    if not hmac.compare_digest(expected_sig, signature):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid HMAC signature",
        )

    if not replay_guard.check_and_record(service_id, nonce):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Replayed request nonce detected",
        )

    return service_id

