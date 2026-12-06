"""
Converts an OpenAPI (2.0/3.x, JSON or YAML) spec or a Postman collection (v2.1)
into a normalized list of endpoint dicts ready to persist as Endpoint rows.
"""
import json
import re
import yaml
from typing import List, Dict, Any
from urllib.parse import urlparse

# Kept in sync with scanner/modules/base.py's _PLACEHOLDER_RE (not imported
# directly to avoid pulling the whole module registry - with its httpx/jose
# dependencies - into the import-spec code path).
_PLACEHOLDER_RE = re.compile(r"\{\{?\s*([A-Za-z0-9_.\-]+)\s*\}?\}")


def _placeholder_names(path: str) -> List[str]:
    seen: List[str] = []
    for m in _PLACEHOLDER_RE.finditer(path or ""):
        if m.group(1) not in seen:
            seen.append(m.group(1))
    return seen


def parse_spec(spec_type: str, raw_text: str) -> List[Dict[str, Any]]:
    if spec_type == "openapi":
        return _parse_openapi(raw_text)
    elif spec_type == "postman":
        return _parse_postman(raw_text)
    raise ValueError(f"Unsupported spec_type: {spec_type}")


def _load_structured(raw_text: str) -> dict:
    raw_text = raw_text.strip()
    if raw_text.startswith("{"):
        return json.loads(raw_text)
    return yaml.safe_load(raw_text)


def _parse_openapi(raw_text: str) -> List[Dict[str, Any]]:
    spec = _load_structured(raw_text)
    endpoints = []
    paths = spec.get("paths", {})
    for path, methods in paths.items():
        for method, details in methods.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete", "options", "head"):
                continue
            params = details.get("parameters", [])
            request_body_schema = {}
            rb = details.get("requestBody", {})
            if rb:
                content = rb.get("content", {})
                json_content = content.get("application/json", {})
                request_body_schema = json_content.get("schema", {})

            endpoints.append({
                "method": method.upper(),
                "path": path,
                "summary": details.get("summary", "") or details.get("operationId", ""),
                "parameters": params,
                "request_body_schema": request_body_schema,
                "responses": {k: v.get("description", "") for k, v in details.get("responses", {}).items()},
                "tags": details.get("tags", []),
                "source": "openapi",
            })
    return endpoints


def _parse_postman(raw_text: str) -> List[Dict[str, Any]]:
    collection = _load_structured(raw_text)
    # Postman's "Export collection via API" (and some workspace exports)
    # wrap the actual collection one level deeper: {"collection": {...}}
    # rather than the collection's own top-level shape ({"info": ..., "item": ...}).
    # Unwrap it so both forms work.
    if "item" not in collection and isinstance(collection.get("collection"), dict):
        collection = collection["collection"]
    endpoints = []

    def walk(items):
        for item in items:
            if "item" in item:  # folder
                walk(item["item"])
                continue
            request = item.get("request", {})
            if not request:
                continue
            method = request.get("method", "GET").upper()
            url_obj = request.get("url", {})
            if isinstance(url_obj, str):
                raw_url = url_obj
                path = urlparse(raw_url).path or raw_url
            else:
                path_segments = url_obj.get("path", [])
                # Postman represents a path variable two ways:
                #  - a ":name" segment (classic "path variable"), usually paired with
                #    an entry in url.variable giving its example/current value
                #  - a literal "{{name}}" segment (a collection/environment variable
                #    used directly in the URL, e.g. crAPI's own exported collection)
                # Normalize both to a single canonical "{name}" so every other part of
                # the scanner (build_url, BOLA, cross-endpoint BOLA) only has to
                # understand one placeholder syntax.
                path_segments = [
                    "{" + seg[1:] + "}" if seg.startswith(":") and len(seg) > 1 else seg
                    for seg in path_segments
                ]
                path = "/" + "/".join(path_segments)

            params = []
            path_var_examples = {
                v.get("key"): v.get("value")
                for v in (url_obj.get("variable", []) if isinstance(url_obj, dict) else [])
                if isinstance(v, dict) and v.get("key")
            }
            for name in _placeholder_names(path):
                params.append({"name": name, "in": "path", "required": True,
                                "schema": {"type": "string"}, "example": path_var_examples.get(name, "")})
            for q in (url_obj.get("query", []) if isinstance(url_obj, dict) else []):
                params.append({"name": q.get("key"), "in": "query", "required": False,
                                "schema": {"type": "string"}, "example": q.get("value")})
            for h in request.get("header", []):
                params.append({"name": h.get("key"), "in": "header", "required": False,
                                "schema": {"type": "string"}, "example": h.get("value")})

            body_raw = {}
            body = request.get("body", {})
            mode = body.get("mode")
            if mode == "raw":
                try:
                    body_raw = json.loads(body.get("raw", "{}"))
                except (json.JSONDecodeError, TypeError):
                    body_raw = {}
            elif mode == "formdata":
                # multipart/form-data: each entry is either a text field or a file field
                # (Postman marks the latter with "type": "file"). This can't be represented
                # as a plain {field: value} JSON dict like "raw" bodies can, so file-ness is
                # recorded under a reserved "_meta" key (see ScanModule.body_meta) instead of
                # silently dropping the endpoint's body shape entirely, which previously left
                # upload endpoints with an empty request_body_schema and made it impossible
                # for any module to know they accept a file at all.
                file_fields, text_fields = [], {}
                for entry in body.get("formdata", []) or []:
                    if not isinstance(entry, dict) or entry.get("disabled"):
                        continue
                    key = entry.get("key")
                    if not key:
                        continue
                    if entry.get("type") == "file":
                        file_fields.append(key)
                    else:
                        text_fields[key] = entry.get("value", "")
                if file_fields:
                    body_raw = {**text_fields, "_meta": {"mode": "formdata", "file_fields": file_fields}}
                else:
                    body_raw = text_fields
            elif mode == "urlencoded":
                body_raw = {
                    e.get("key"): e.get("value", "")
                    for e in (body.get("urlencoded", []) or [])
                    if isinstance(e, dict) and e.get("key") and not e.get("disabled")
                }

            endpoints.append({
                "method": method,
                "path": path,
                "summary": item.get("name", ""),
                "parameters": params,
                "request_body_schema": body_raw,
                "responses": {},
                "tags": [],
                "source": "postman",
            })

    walk(collection.get("item", []))
    return endpoints
