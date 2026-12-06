"""
Resolves a Target's AuthConfig into a ready-to-use set of headers/cookies/params
that scan modules and the manual repeater attach to every outgoing request.

Supports:
- none
- api_key                     (static key in a header or query param)
- bearer_static                (static bearer token)
- cookie_static                (static cookie)
- basic                        (HTTP Basic auth)
- login_flow                   (POST credentials to the target's own login endpoint, extract
                                 a token/cookie from the response, and inject it on every
                                 subsequent request - refreshed once per scan)
- jwt_bearer                   (generate a JWT locally from a shared secret + payload -
                                 no network call, useful when the target validates JWTs
                                 signed with a symmetric secret you already have, e.g.
                                 an internal service-to-service key)
- oauth2_client_credentials    (OAuth2 client_credentials grant against the target's
                                 token endpoint - refreshed once per scan)
"""
from typing import Optional
import base64
import json
import time
import httpx
from jose import jwt as jose_jwt

from ..models import TargetAuthConfig, AuthType


class AuthFlowError(Exception):
    """Raised when a login_flow/oauth2 auth resolution itself fails (bad URL,
    unreachable host, timeout, ...) - distinct from "login succeeded but no
    token was found in the response", which is not an error, just means the
    target returned no usable credential (handled by returning empty auth)."""


class ResolvedAuth:
    def __init__(self):
        self.headers: dict = {}
        self.cookies: dict = {}
        self.query_params: dict = {}
        self.httpx_auth = None  # tuple for basic auth


async def resolve_auth(auth_config: Optional[TargetAuthConfig]) -> ResolvedAuth:
    resolved = ResolvedAuth()
    if auth_config is None or auth_config.auth_type == AuthType.none:
        return resolved

    if auth_config.auth_type == AuthType.api_key:
        if auth_config.api_key_location == "query":
            resolved.query_params[auth_config.api_key_name] = auth_config.api_key_value
        else:
            resolved.headers[auth_config.api_key_name] = auth_config.api_key_value

    elif auth_config.auth_type == AuthType.bearer_static:
        resolved.headers["Authorization"] = f"Bearer {auth_config.static_token}"

    elif auth_config.auth_type == AuthType.cookie_static:
        resolved.cookies[auth_config.cookie_name] = auth_config.static_token

    elif auth_config.auth_type == AuthType.basic:
        resolved.httpx_auth = (auth_config.basic_username, auth_config.basic_password)

    elif auth_config.auth_type == AuthType.login_flow:
        resolved = await _run_login_flow(auth_config)

    elif auth_config.auth_type == AuthType.jwt_bearer:
        resolved = _generate_jwt_bearer(auth_config)

    elif auth_config.auth_type == AuthType.oauth2_client_credentials:
        resolved = await _run_oauth2_client_credentials(auth_config)

    return resolved


def _generate_jwt_bearer(cfg: TargetAuthConfig) -> ResolvedAuth:
    resolved = ResolvedAuth()
    secret = cfg.jwt_secret or ""
    if cfg.jwt_secret_base64:
        try:
            secret = base64.b64decode(secret)
        except Exception:
            pass  # fall back to raw secret if it isn't valid base64

    payload = dict(cfg.jwt_payload or {})
    payload.setdefault("iat", int(time.time()))
    payload.setdefault("exp", int(time.time()) + 3600)

    token = jose_jwt.encode(payload, secret, algorithm=cfg.jwt_algorithm or "HS256")
    resolved.headers[cfg.jwt_inject_header_name or "Authorization"] = f"Bearer {token}"
    return resolved


async def _run_oauth2_client_credentials(cfg: TargetAuthConfig) -> ResolvedAuth:
    resolved = ResolvedAuth()
    data = {
        "grant_type": "client_credentials",
        "client_id": cfg.oauth2_client_id,
        "client_secret": cfg.oauth2_client_secret,
    }
    if cfg.oauth2_scope:
        data["scope"] = cfg.oauth2_scope

    if not cfg.oauth2_token_url:
        raise AuthFlowError("oauth2_client_credentials is selected but no Token URL is configured for this target.")
    try:
        async with httpx.AsyncClient(timeout=15, verify=False) as client:
            resp = await client.post(cfg.oauth2_token_url, data=data)
    except httpx.TimeoutException:
        raise AuthFlowError(f"OAuth2 token request to {cfg.oauth2_token_url} timed out after 15 seconds.")
    except httpx.ConnectError as e:
        raise AuthFlowError(f"Could not connect to the OAuth2 token URL {cfg.oauth2_token_url}: {e}")
    except httpx.HTTPError as e:
        raise AuthFlowError(f"OAuth2 token request to {cfg.oauth2_token_url} failed: {e}")

    try:
        token_data = resp.json()
        access_token = token_data.get("access_token")
    except Exception:
        access_token = None

    if access_token:
        prefix = cfg.oauth2_header_prefix or "Bearer"
        resolved.headers["Authorization"] = f"{prefix} {access_token}".strip()

    return resolved


async def _run_login_flow(cfg: TargetAuthConfig) -> ResolvedAuth:
    resolved = ResolvedAuth()
    body = {}
    for key, template in (cfg.login_body_template or {}).items():
        if isinstance(template, str):
            value = template.replace("{{user}}", cfg.login_username).replace("{{pass}}", cfg.login_password)
        else:
            value = template
        body[key] = value

    if not cfg.login_url:
        raise AuthFlowError("login_flow is selected but no Login URL is configured for this target.")

    try:
        async with httpx.AsyncClient(timeout=15, verify=False) as client:
            method = (cfg.login_method or "POST").upper()
            resp = await client.request(method, cfg.login_url, json=body if body else None)
    except httpx.TimeoutException:
        raise AuthFlowError(f"Login request to {cfg.login_url} timed out after 15 seconds.")
    except httpx.ConnectError as e:
        raise AuthFlowError(f"Could not connect to the login URL {cfg.login_url}: {e}")
    except httpx.HTTPError as e:
        raise AuthFlowError(f"Login request to {cfg.login_url} failed: {e}")

    token_value = None
    source_cookie_name = None
    extract_path = (cfg.token_extract_path or "").strip()

    if extract_path.lower() == "set-cookie":
        # Read via the parsed cookie jar (httpx merges every Set-Cookie header
        # here), not the raw header text - a login response commonly sets more
        # than one cookie (session + CSRF, say), and naive raw-header parsing
        # only ever sees the first of them.
        cookie_jar = dict(resp.cookies)
        if cookie_jar:
            source_cookie_name, token_value = next(iter(cookie_jar.items()))

    elif extract_path.lower().startswith("header:"):
        # Some APIs return the token directly on the login response's own headers
        # (e.g. "Authorization: Bearer <jwt>") rather than in the JSON body.
        header_name = extract_path.split(":", 1)[1].strip()
        raw = resp.headers.get(header_name, "") if header_name else ""
        token_value = raw[7:].strip() if raw.lower().startswith("bearer ") else (raw or None)

    else:
        try:
            data = resp.json()
            token_value = _dig(data, extract_path) if extract_path else None
        except json.JSONDecodeError:
            token_value = None

    if not token_value:
        return resolved

    # Where to put the extracted value is always the user's explicit choice
    # (token_inject_as), regardless of where it was extracted FROM. A server
    # that hands back a token via Set-Cookie still often expects it back as an
    # "Authorization: Bearer ..." header on API calls (common split between a
    # web-session cookie and an API bearer token) - forcing cookie-in,
    # cookie-out silently breaks that very common case.
    if cfg.token_inject_as == "bearer":
        resolved.headers["Authorization"] = f"Bearer {token_value}"
    elif cfg.token_inject_as == "cookie":
        resolved.cookies[cfg.token_inject_header_name or source_cookie_name or "session"] = token_value
    else:
        resolved.headers[cfg.token_inject_header_name or "Authorization"] = token_value

    return resolved


def _dig(data: dict, dotted_path: str):
    """Fetch a nested value via a dotted path like 'data.access_token'."""
    current = data
    for part in dotted_path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None
    return current
