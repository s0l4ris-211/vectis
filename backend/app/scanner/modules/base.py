import re
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional
import httpx

# Matches both OpenAPI-style {name} and Postman-variable-style {{name}} path
# placeholders - and tolerates a mismatched brace count on either side
# ({{name} / {name}}), which real-world exports occasionally produce. Must be
# shared by every piece of code that walks a path's placeholders (build_url,
# the BOLA module, the cross-endpoint BOLA pass in engine.py) so an endpoint
# imported with "{{vehicle_id}}" (crAPI's own Postman collection uses this)
# is resolved identically everywhere instead of being mangled into a stray
# '}' character by naive single-brace string replacement.
_PLACEHOLDER_RE = re.compile(r"\{\{?\s*([A-Za-z0-9_.\-]+)\s*\}?\}")


@dataclass
class ScanContext:
    base_url: str
    headers: Dict[str, str]
    cookies: Dict[str, str]
    query_params: Dict[str, str]
    httpx_auth: Optional[tuple]
    client: httpx.AsyncClient


@dataclass
class ModuleFinding:
    title: str
    severity: str  # Critical | High | Medium | Low | Informational
    owasp_category: str
    description: str
    impact: str
    remediation: str
    endpoint_method: str
    endpoint_path: str
    references: List[str] = field(default_factory=list)
    cvss_score: str = ""
    evidence_request: str = ""
    evidence_response: str = ""


class ScanModule:
    key: str = "base"
    name: str = "Base Module"
    owasp_category: str = ""

    async def run(self, ctx: ScanContext, endpoint) -> List[ModuleFinding]:
        raise NotImplementedError

    @staticmethod
    def build_url(base_url: str, path: str, path_params_override: Optional[Dict[str, Any]] = None) -> str:
        override = {str(k): v for k, v in (path_params_override or {}).items()}

        def _sub(m: "re.Match") -> str:
            name = m.group(1)
            if name in override:
                return str(override[name])
            return "1"  # unresolved placeholder with no override -> benign sample value

        resolved_path = _PLACEHOLDER_RE.sub(_sub, path)
        return base_url.rstrip("/") + "/" + resolved_path.lstrip("/")

    @staticmethod
    def build_url_replacing_last_segment(base_url: str, path: str, new_value: str) -> str:
        """Companion to guess_trailing_id_param: that fallback identifies a path with NO
        {placeholder} at all (a literal captured example), so build_url's placeholder
        substitution has nothing to match - the last path segment is swapped directly."""
        segments = [s for s in (path or "").split("/") if s]
        if not segments:
            return base_url.rstrip("/") + "/" + str(new_value)
        segments[-1] = str(new_value)
        return base_url.rstrip("/") + "/" + "/".join(segments)

    @staticmethod
    def extract_placeholder_names(path: str) -> List[str]:
        """Every {name} / {{name}} placeholder in a path, in order, de-duplicated."""
        seen: List[str] = []
        for m in _PLACEHOLDER_RE.finditer(path or ""):
            if m.group(1) not in seen:
                seen.append(m.group(1))
        return seen

    @classmethod
    def first_placeholder_name(cls, path: str) -> str:
        names = cls.extract_placeholder_names(path)
        return names[0] if names else "id"

    # Common fixed/static trailing path segments across REST-ish APIs - used to avoid
    # mistaking a genuinely fixed route ending (".../login", ".../search") for an
    # identifier. Deliberately conservative: a false "this looks static" costs a missed
    # test, a false "this looks like an ID" against a truly static route just wastes one
    # harmless extra request, so this list only needs to cover the common cases.
    _STATIC_TRAILING_SEGMENTS = {
        "api", "v1", "v2", "v3", "login", "logout", "register", "signup", "profile", "me",
        "self", "search", "scores", "scoreboard", "leaderboard", "challenges", "challenge",
        "solves", "tickets", "notes", "note", "upload", "uploads", "health", "status", "ping",
        "version", "docs", "swagger", "openapi", "graphql", "admin", "auth", "token", "refresh",
        "password", "settings", "config", "home", "index", "list", "all", "create", "update",
        "delete", "edit", "new", "add", "remove", "export", "import", "download", "submit",
        "validate", "verify", "confirm", "process", "execute", "run", "apply", "activate",
        "deactivate", "enable", "disable", "join", "leave", "subscribe", "unsubscribe",
        "upvote", "downvote", "like", "unlike", "report", "flag", "start", "stop", "pause",
        "resume", "sync", "merge", "clone", "copy", "move", "preview", "render", "reset",
        "forgot-password", "forget-password", "check-otp", "verify-email-token",
    }

    # Endpoint-NAME segments ("getTicket", "addNote", "allChallenges") read as an action
    # verb + noun, not as a value - excluded regardless of the static-keyword list above,
    # since new ones show up constantly and can't all be enumerated.
    _ACTION_VERB_PREFIX_RE = re.compile(
        r"^(get|add|create|update|delete|remove|submit|check|validate|list|fetch|set|reset"
        r"|send|upload|download|export|import|register|verify|confirm|cancel|approve|reject"
        r"|close|open|all|find|search|save|edit|change|generate|request)[A-Z_-]",
        re.IGNORECASE,
    )

    @classmethod
    def guess_trailing_id_param(cls, path: str):
        """When a path has NO declared or {placeholder} parameter at all - because the
        source collection hard-coded an example value instead of parameterizing it, e.g.
        Postman's "/api/user/user" captured from a real "/api/user/:username" call - the
        last path segment is often still an identifier being tested on. Returns
        {"name": "id", "literal_value": <segment>} to use as a substitutable slot, or None
        when the last segment looks like a fixed route/action name rather than a value.
        Only used as a last-resort fallback after real parameter info is unavailable."""
        if cls.extract_placeholder_names(path):
            return None  # already has a real placeholder, no guessing needed
        segments = [s for s in (path or "").split("/") if s]
        if not segments:
            return None
        last = segments[-1]
        if last.lower() in cls._STATIC_TRAILING_SEGMENTS:
            return None
        if not re.match(r"^[A-Za-z0-9_.\-]{1,64}$", last):
            return None  # not a plain value (query string leaked in, etc.)
        if cls._ACTION_VERB_PREFIX_RE.match(last):
            return None  # e.g. "getTicket", "addNote" - an action name, not a value
        # Infer the identifier's SHAPE from its parent segment where possible, so callers can
        # pick sensible probe values (e.g. real-looking usernames for ".../user/<x>" rather
        # than meaningless numeric guesses for a field that was never actually numeric).
        parent = segments[-2].lower() if len(segments) >= 2 else ""
        inferred_name = "username" if parent in ("user", "users", "profile", "profiles", "account", "accounts") else "id"
        return {"name": inferred_name, "literal_value": last, "replace_last_segment": True}

    @staticmethod
    def format_evidence(request_desc: str, response: httpx.Response) -> tuple:
        req_evidence = request_desc
        try:
            body_preview = response.text[:1000]
        except Exception:
            body_preview = "<unreadable body>"
        resp_evidence = f"HTTP {response.status_code}\n{dict(response.headers)}\n\n{body_preview}"
        return req_evidence, resp_evidence

    @staticmethod
    def declared_query_defaults(params: Optional[List[Dict[str, Any]]], exclude: Optional[str] = None) -> Dict[str, Any]:
        """Values for the query parameters an endpoint declares, except `exclude`.

        When a module fuzzes one query parameter it must still send the others
        the endpoint needs to do any work - e.g. a form-style GET that only
        runs its query when `Submit=Submit` is present. Only parameters with an
        explicit example/default/enum value, or marked required, are included,
        so optional parameters are never invented.
        """
        out: Dict[str, Any] = {}
        for p in params or []:
            if not isinstance(p, dict) or p.get("in") != "query":
                continue
            name = p.get("name")
            if not name or name == exclude:
                continue
            schema = p.get("schema") or {}
            val = p.get("example")
            if val in (None, ""):
                val = schema.get("example")
            if val in (None, ""):
                val = p.get("default", schema.get("default"))
            if val in (None, "") and schema.get("enum"):
                val = schema["enum"][0]
            if val in (None, "") and p.get("required"):
                val = 1 if schema.get("type") in ("integer", "number") else "test"
            if val not in (None, ""):
                out[name] = val
        return out

    @staticmethod
    def build_sample_body(request_body_schema: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        """Produces a realistic sample request body regardless of where the
        endpoint came from:
        - Postman imports store a real captured example body as a flat
          {field: example_value} dict (see scanner/importer.py::_parse_postman) -
          used as-is, since real example values (e.g. crAPI's
          {"title": "ACP", "content": "Maharandua"}) are better fuzzing seeds
          than synthesized placeholders.
        - OpenAPI imports store a JSON-Schema-shaped dict with a top-level
          "properties" key - a sample value is synthesized per declared type.
        """
        schema = request_body_schema or {}
        if not isinstance(schema, dict):
            return {}
        if "properties" in schema and isinstance(schema.get("properties"), dict):
            return {name: ScanModule._sample_value_for_schema(prop) for name, prop in schema["properties"].items()}
        return {k: v for k, v in schema.items() if k != "_meta"}  # flat example dict (Postman); _meta is import bookkeeping, not a body field

    @staticmethod
    def body_meta(request_body_schema: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        """Import-time bookkeeping stashed under a reserved "_meta" key by the Postman
        importer for body shapes build_sample_body can't represent as plain field:value
        pairs - currently just multipart/form-data uploads (mode + which fields are files).
        Never part of the actual request body sent to the target."""
        schema = request_body_schema or {}
        if not isinstance(schema, dict):
            return {}
        meta = schema.get("_meta")
        return meta if isinstance(meta, dict) else {}

    @staticmethod
    def _sample_value_for_schema(prop: Dict[str, Any]) -> Any:
        t = (prop or {}).get("type", "string")
        if t == "integer":
            return 1
        if t == "number":
            return 1.0
        if t == "boolean":
            return False
        if t == "array":
            return []
        if t == "object":
            return {}
        return "test"

    @staticmethod
    def body_field_names(request_body_schema: Optional[Dict[str, Any]]) -> List[str]:
        return list(ScanModule.build_sample_body(request_body_schema).keys())

    # Field-name hints reused by any module that wants to spot ID-like body
    # fields (BOLA-via-body, etc.) without duplicating the list everywhere.
    ID_FIELD_HINTS = ("id", "_id", "uuid", "guid", "userid", "user_id", "username", "accountid",
                       "account_id", "orderid", "order_id", "vehicleid", "vehicle_id", "postid",
                       "post_id", "ticketid", "ticket_id", "ticketno", "ticket_no", "reportid",
                       "report_id", "reportno", "report_no", "invoiceid", "invoice_id",
                       "customerid", "customer_id", "profileid", "profile_id", "sessionid",
                       "session_id", "noteid", "note_id", "slug")

    @classmethod
    def is_id_like_field(cls, field_name: str) -> bool:
        lowered = (field_name or "").lower()
        return any(hint in lowered for hint in cls.ID_FIELD_HINTS)
