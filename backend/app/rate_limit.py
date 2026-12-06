"""
Simple in-memory rate limiter for login attempts.
Tracks per-IP failed attempts with a sliding window.
For production, swap the dict with Redis via aioredis.
"""
import time
from collections import defaultdict
from fastapi import Request, HTTPException

# Max N failed attempts per window
MAX_ATTEMPTS = 10
WINDOW_SECONDS = 900  # 15 minutes lockout window

_attempts: dict[str, list[float]] = defaultdict(list)


def get_client_ip(request: Request) -> str:
    """Extract real IP, respecting X-Forwarded-For from a trusted proxy."""
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def check_rate_limit(ip: str) -> None:
    """Raises HTTP 429 if the IP has exceeded MAX_ATTEMPTS in the window."""
    now = time.time()
    window_start = now - WINDOW_SECONDS
    # Remove timestamps outside the window
    _attempts[ip] = [t for t in _attempts[ip] if t > window_start]
    if len(_attempts[ip]) >= MAX_ATTEMPTS:
        raise HTTPException(
            status_code=429,
            detail=(
                f"Too many failed login attempts from this IP. "
                f"Access blocked for {WINDOW_SECONDS // 60} minutes. "
                f"Contact your administrator if you believe this is an error."
            ),
            headers={"Retry-After": str(WINDOW_SECONDS)},
        )


def record_failure(ip: str) -> None:
    """Record a failed login attempt."""
    _attempts[ip].append(time.time())


def clear_attempts(ip: str) -> None:
    """Clear attempts after a successful login."""
    _attempts.pop(ip, None)
