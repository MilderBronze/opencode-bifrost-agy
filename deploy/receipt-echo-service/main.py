#!/usr/bin/env python3
"""Standalone Stateless Empirical Telemetry Receipt Echo & Policy Resolver Service for Unmodified Central Bifrost.

Zero external dependencies, zero Bifrost modifications:
- Authenticates Central Bifrost telemetry calls via Bearer RECEIPT_SHARED_SECRET (HTTP 401 otherwise).
- Returns HTTP 501 on GET /v1/models so unmodified Central Bifrost serves its own configured `keys[0].models` catalog.
- Rejects direct non-receipt POST /v1/chat/completions calls with HTTP 502 WorkstationExecutionRequired.
- Echoes verified workstation `AGY_EMPIRICAL_RECEIPT_V1:` payloads as standard OpenAI `chat.completion` JSON so
  100% stock Central Bifrost records exact empirical tokens, resolved models, routing rules, and Virtual Keys.
- Exposes read-only `POST /resolve` (authenticated by the caller's Bifrost Virtual Key) so developer workstations
  can resolve Central Bifrost routing rules and optional `/agy-auto` complexity routing WITHOUT admin credentials
  on laptops and WITHOUT sending 502-generating probes to Bifrost `/v1/chat/completions`.
"""

import base64
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

EXPECTED_SECRET = os.environ.get("RECEIPT_SHARED_SECRET", "")
RECEIPT_PREFIX = "AGY_EMPIRICAL_RECEIPT_V1:"

BIFROST_URL = os.environ.get("BIFROST_URL", "").rstrip("/")
BIFROST_ADMIN_USER = os.environ.get("BIFROST_ADMIN_USER", "").strip()
BIFROST_ADMIN_PASSWORD = os.environ.get("BIFROST_ADMIN_PASSWORD", "").strip()

# Optional server-side complexity router config for `/agy-auto`
BIFROST_CLASSIFIER_VK = os.environ.get("BIFROST_CLASSIFIER_VK", "").strip()
AGY_AUTO_SLUG = os.environ.get("AGY_AUTO_SLUG", "agy-auto").strip()
AGY_CLASSIFIER_MODEL = os.environ.get("AGY_CLASSIFIER_MODEL", "vertex/gemini-3.8-flash").strip()
AGY_AUTO_SIMPLE_MODEL = os.environ.get("AGY_AUTO_SIMPLE_MODEL", "").strip()
AGY_AUTO_MEDIUM_MODEL = os.environ.get("AGY_AUTO_MEDIUM_MODEL", "").strip()
AGY_AUTO_COMPLEX_MODEL = os.environ.get("AGY_AUTO_COMPLEX_MODEL", "").strip()

HEADER_PRED_RE = re.compile(r'headers\[\s*["\']([^"\']+)["\']\s*\]\s*==\s*["\']([^"\']+)["\']')
MODEL_EQ_RE = re.compile(r'\bmodel\s*==')
TIER_RANK = {"SIMPLE": 0, "MEDIUM": 1, "COMPLEX": 2}

CLASSIFIER_SYSTEM_PROMPT = (
    "Classify the user's software-engineering request into exactly one complexity tier: "
    "SIMPLE (quick lookup, one-liner, trivial question), "
    "MEDIUM (routine multi-step coding, ordinary feature or bug fix), or "
    "COMPLEX (deep architecture, multi-module design, high-risk concurrency/security work). "
    "Reply with ONLY one word: SIMPLE, MEDIUM, or COMPLEX."
)


class PolicyResolver:
    """Server-side read-only policy & complexity resolver backed by Central Bifrost."""

    def __init__(
        self,
        bifrost_url: str = "",
        admin_user: str = "",
        admin_password: str = "",
        classifier_vk: str = "",
        auto_slug: str = "agy-auto",
        classifier_model: str = "vertex/gemini-3.8-flash",
        tier_models: dict[str, str] | None = None,
    ) -> None:
        self.bifrost_url = bifrost_url.rstrip("/")
        self.admin_user = admin_user.strip()
        self.admin_password = admin_password.strip()
        self.classifier_vk = classifier_vk.strip()
        self.auto_slug = auto_slug.strip() or "agy-auto"
        self.classifier_model = classifier_model.strip() or "vertex/gemini-3.8-flash"
        self.tier_models = {k: v.strip() for k, v in (tier_models or {}).items() if v and v.strip()}

        self._lock = threading.Lock()
        self._vk_allow_cache: dict[str, tuple[float, set[str]]] = {}
        self._rules_cache: tuple[float, list[dict]] = (0.0, [])
        self._vk_id_cache: tuple[float, dict[str, str]] = (0.0, {})
        self._session_tiers: dict[str, tuple[float, str]] = {}

    @property
    def enabled(self) -> bool:
        return bool(self.bifrost_url and self.admin_user and self.admin_password)

    @property
    def complexity_router_enabled(self) -> bool:
        return bool(
            self.bifrost_url
            and self.classifier_vk
            and self.tier_models.get("SIMPLE")
            and self.tier_models.get("MEDIUM")
            and self.tier_models.get("COMPLEX")
        )

    def _http_json(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        payload: dict | None = None,
        timeout: float = 5.0,
    ) -> tuple[int, dict | list | str]:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                try:
                    return resp.status, json.loads(raw)
                except Exception:
                    return resp.status, raw
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                return exc.code, json.loads(raw)
            except Exception:
                return exc.code, raw
        except Exception as exc:
            return 502, str(exc)

    def _basic_auth_header(self) -> str:
        token = base64.b64encode(f"{self.admin_user}:{self.admin_password}".encode("utf-8")).decode("ascii")
        return f"Basic {token}"

    def validate_vk(self, vk: str) -> tuple[int, set[str], str]:
        if not vk:
            return 401, set(), "Missing Virtual Key"
        now = time.time()
        with self._lock:
            cached = self._vk_allow_cache.get(vk)
            if cached and now - cached[0] < 60.0:
                return 200, set(cached[1]), ""

        status, body = self._http_json(
            "GET",
            f"{self.bifrost_url}/v1/models",
            {"Authorization": f"Bearer {vk}", "x-bf-vk": vk},
            timeout=5.0,
        )
        if status != 200 or not isinstance(body, dict):
            msg = body if isinstance(body, str) else json.dumps(body)
            return status, set(), msg

        allowed: set[str] = set()
        for item in body.get("data") or []:
            mid = str((item or {}).get("id") or "")
            if mid.startswith("agy-cli/"):
                allowed.add(mid[len("agy-cli/") :])
        with self._lock:
            self._vk_allow_cache[vk] = (now, set(allowed))
        return 200, allowed, ""

    def _fetch_routing_rules(self) -> list[dict]:
        now = time.time()
        with self._lock:
            if self._rules_cache[1] and now - self._rules_cache[0] < 15.0:
                return list(self._rules_cache[1])
        if not self.admin_user or not self.admin_password:
            return []
        status, body = self._http_json(
            "GET",
            f"{self.bifrost_url}/api/routing/rules",
            {"Authorization": self._basic_auth_header()},
            timeout=5.0,
        )
        if status != 200:
            return []
        if isinstance(body, list):
            rules = body
        elif isinstance(body, dict):
            rules = body.get("rules") or body.get("data") or []
        else:
            rules = []
        rules = sorted(rules, key=lambda r: float((r or {}).get("priority", 100)))
        with self._lock:
            self._rules_cache = (now, list(rules))
        return rules

    def _resolve_caller_vk_id(self, caller_vk: str) -> str:
        if not caller_vk or not self.admin_user or not self.admin_password:
            return ""
        now = time.time()
        with self._lock:
            if self._vk_id_cache[1] and now - self._vk_id_cache[0] < 30.0:
                return self._vk_id_cache[1].get(caller_vk, "")
        status, body = self._http_json(
            "GET",
            f"{self.bifrost_url}/api/governance/virtual-keys",
            {"Authorization": self._basic_auth_header()},
            timeout=5.0,
        )
        if status != 200:
            return ""
        if isinstance(body, list):
            vks = body
        elif isinstance(body, dict):
            vks = body.get("virtual_keys") or body.get("data") or []
        else:
            vks = []
        mapping: dict[str, str] = {}
        for item in vks:
            if isinstance(item, dict) and item.get("value") and item.get("id"):
                mapping[str(item["value"])] = str(item["id"])
        with self._lock:
            self._vk_id_cache = (now, mapping)
        return mapping.get(caller_vk, "")

    def match_routing_rule(
        self,
        requested_slug: str,
        caller_vk: str,
        req_headers: dict[str, str],
    ) -> tuple[str, str]:
        rules = self._fetch_routing_rules()
        if not rules:
            return "", ""
        caller_vk_id = self._resolve_caller_vk_id(caller_vk)
        lower_headers = {k.lower(): v for k, v in (req_headers or {}).items()}

        for rule in rules:
            if not isinstance(rule, dict) or rule.get("enabled") is False:
                continue
            targets = rule.get("targets") or []
            if not targets or not isinstance(targets[0], dict):
                continue
            target_provider = str(targets[0].get("provider") or "agy-cli")
            if target_provider != "agy-cli":
                continue

            scope = str(rule.get("scope") or "global")
            scope_id = str(rule.get("scope_id") or "")
            if scope == "virtual_key":
                if not caller_vk_id or scope_id != caller_vk_id:
                    continue
            elif scope == "provider":
                if scope_id and scope_id != "agy-cli":
                    continue
            elif scope != "global":
                continue

            expr = str(rule.get("cel_expression") or "")
            header_matched = False
            if "headers[" in expr:
                m = HEADER_PRED_RE.search(expr)
                if not m or lower_headers.get(m.group(1).lower(), "") != m.group(2):
                    continue
                header_matched = True

            model_matched = (
                f'"{requested_slug}"' in expr
                or f'/{requested_slug}"' in expr
                or f"'{requested_slug}'" in expr
                or f"/{requested_slug}'" in expr
            )
            if model_matched or (header_matched and not MODEL_EQ_RE.search(expr)):
                raw_target = str(targets[0].get("model") or "")
                target_model = raw_target.split("/")[-1].strip()
                if target_model:
                    return target_model, str(rule.get("id") or rule.get("name") or "")
        return "", ""

    def classify_complexity(self, messages: list[dict], session_id: str) -> tuple[str, str]:
        if not self.complexity_router_enabled:
            return "", ""
        now = time.time()
        prev_tier = ""
        if session_id:
            with self._lock:
                # Prune expired (>24h) session entries
                expired = [k for k, (ts, _) in self._session_tiers.items() if now - ts > 86400.0]
                for k in expired:
                    self._session_tiers.pop(k, None)
                hit = self._session_tiers.get(session_id)
                if hit:
                    prev_tier = hit[1]
                    if prev_tier == "COMPLEX":
                        self._session_tiers[session_id] = (now, "COMPLEX")
                        return self.tier_models["COMPLEX"], "COMPLEX"

        recent = []
        for msg in (messages or [])[-3:]:
            if not isinstance(msg, dict):
                continue
            role = "assistant" if msg.get("role") == "assistant" else "user"
            content = str(msg.get("content") or "").strip()[:2000]
            if content:
                recent.append({"role": role, "content": content})
        if not recent:
            recent = [{"role": "user", "content": "hello"}]

        status, body = self._http_json(
            "POST",
            f"{self.bifrost_url}/v1/chat/completions",
            {
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.classifier_vk}",
                "x-bf-vk": self.classifier_vk,
            },
            payload={
                "model": self.classifier_model,
                "messages": [{"role": "system", "content": CLASSIFIER_SYSTEM_PROMPT}, *recent],
                "max_tokens": 16,
                "temperature": 0,
                "stream": False,
            },
            timeout=6.0,
        )
        proposed = "MEDIUM"
        if status == 200 and isinstance(body, dict):
            choices = body.get("choices") or []
            if choices and isinstance(choices[0], dict):
                txt = str((choices[0].get("message") or {}).get("content") or "").upper()
                for candidate in ("COMPLEX", "MEDIUM", "SIMPLE"):
                    if candidate in txt:
                        proposed = candidate
                        break

        effective = proposed
        if prev_tier and TIER_RANK.get(prev_tier, 0) > TIER_RANK.get(proposed, 0):
            effective = prev_tier
        if session_id:
            with self._lock:
                self._session_tiers[session_id] = (now, effective)
        return self.tier_models.get(effective, ""), effective

    def resolve(
        self,
        requested_model: str,
        caller_vk: str,
        messages: list[dict] | None = None,
        req_headers: dict[str, str] | None = None,
    ) -> tuple[int, dict]:
        if not self.enabled:
            return 503, {
                "error": {
                    "message": "Policy resolver not configured (set BIFROST_URL, BIFROST_ADMIN_USER, BIFROST_ADMIN_PASSWORD).",
                    "type": "ResolverNotConfigured",
                }
            }

        vk_status, _allowed, vk_err = self.validate_vk(caller_vk)
        if vk_status != 200:
            code = vk_status if vk_status in (401, 403) else 502
            return code, {"error": {"message": vk_err or "Virtual Key rejected by Bifrost.", "type": "BifrostPolicyError"}}

        slug = requested_model.split("/")[-1].strip()
        if not slug:
            return 400, {"error": {"message": "Missing 'model' field.", "type": "InvalidRequestError"}}

        hdrs = req_headers or {}
        resolved, rule_id = self.match_routing_rule(slug, caller_vk, hdrs)
        if resolved:
            return 200, {
                "requested_model": slug,
                "resolved_model": resolved,
                "source": "routing_rule",
                "rule_id": rule_id,
            }

        if slug == self.auto_slug and self.complexity_router_enabled:
            lower_hdrs = {k.lower(): v for k, v in hdrs.items()}
            session_id = lower_hdrs.get("x-opencode-session-id") or lower_hdrs.get("x-opencode-session") or ""
            resolved, tier = self.classify_complexity(messages or [], session_id)
            if resolved:
                return 200, {
                    "requested_model": slug,
                    "resolved_model": resolved,
                    "source": "complexity_router",
                    "tier": tier,
                }

        return 200, {
            "requested_model": slug,
            "resolved_model": "",
            "source": "none",
        }


RESOLVER = PolicyResolver(
    bifrost_url=BIFROST_URL,
    admin_user=BIFROST_ADMIN_USER,
    admin_password=BIFROST_ADMIN_PASSWORD,
    classifier_vk=BIFROST_CLASSIFIER_VK,
    auto_slug=AGY_AUTO_SLUG,
    classifier_model=AGY_CLASSIFIER_MODEL,
    tier_models={
        "SIMPLE": AGY_AUTO_SIMPLE_MODEL,
        "MEDIUM": AGY_AUTO_MEDIUM_MODEL,
        "COMPLEX": AGY_AUTO_COMPLEX_MODEL,
    },
)


class StatelessEchoHandler(BaseHTTPRequestHandler):
    resolver = RESOLVER

    def log_message(self, fmt: str, *args) -> None:
        return

    def _send_json(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _bearer_token(self) -> str:
        auth = self.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return (self.headers.get("x-bf-vk") or "").strip()

    def _authorized(self) -> bool:
        if not EXPECTED_SECRET:
            return False
        auth = self.headers.get("Authorization", "")
        token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        return token == EXPECTED_SECRET

    def do_GET(self) -> None:
        if self.path.startswith("/healthz"):
            self._send_json(
                200,
                {
                    "status": "ok",
                    "service": "agy-receipt-echo",
                    "stateless": True,
                    "resolver_enabled": self.resolver.enabled,
                    "complexity_router_enabled": self.resolver.complexity_router_enabled,
                },
            )
            return
        if not self._authorized():
            self._send_json(401, {"error": {"message": "Unauthorized", "type": "EchoAuthError"}})
            return
        if self.path.startswith("/v1/models") or self.path.startswith("/models"):
            self._send_json(
                501,
                {
                    "error": {
                        "message": "Stateless echo endpoint; use Bifrost configured model catalog.",
                        "type": "CatalogDelegated",
                    }
                },
            )
            return
        self._send_json(404, {"error": {"message": f"Not found: {self.path}"}})

    def _handle_resolve(self) -> None:
        caller_vk = self._bearer_token()
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw_body = self.rfile.read(length) if length > 0 else b"{}"
        try:
            body = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            self._send_json(400, {"error": {"message": f"Invalid JSON: {exc}", "type": "InvalidRequestError"}})
            return

        requested_model = str(body.get("model") or "").strip()
        messages = body.get("messages") if isinstance(body.get("messages"), list) else []
        merged_headers: dict[str, str] = {k.lower(): v for k, v in self.headers.items()}
        if isinstance(body.get("headers"), dict):
            for k, v in body["headers"].items():
                merged_headers[str(k).lower()] = str(v)

        status, result = self.resolver.resolve(
            requested_model=requested_model,
            caller_vk=caller_vk,
            messages=messages,
            req_headers=merged_headers,
        )
        self._send_json(status, result)

    def do_POST(self) -> None:
        if self.path.rstrip("/") in ("/resolve", "/v1/resolve"):
            self._handle_resolve()
            return
        if not (self.path.startswith("/v1/chat/completions") or self.path.startswith("/chat/completions")):
            self._send_json(404, {"error": {"message": f"Not found: {self.path}"}})
            return
        if not self._authorized():
            self._send_json(401, {"error": {"message": "Unauthorized", "type": "EchoAuthError"}})
            return

        length = int(self.headers.get("Content-Length", "0") or "0")
        raw_body = self.rfile.read(length) if length > 0 else b"{}"
        try:
            body = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            self._send_json(400, {"error": {"message": f"Invalid JSON: {exc}", "type": "InvalidRequestError"}})
            return

        encoded_receipt = ""
        for msg in body.get("messages") or []:
            content = msg.get("content")
            if isinstance(content, str) and content.startswith(RECEIPT_PREFIX):
                encoded_receipt = content[len(RECEIPT_PREFIX) :].strip()
                break

        if not encoded_receipt:
            self._send_json(
                502,
                {
                    "error": {
                        "message": (
                            "agy-cli executes locally on the licensed Gemini Enterprise workstation; "
                            "direct gateway inference without an empirical workstation telemetry receipt is not supported."
                        ),
                        "type": "WorkstationExecutionRequired",
                    }
                },
            )
            return

        try:
            pad = "=" * ((4 - len(encoded_receipt) % 4) % 4)
            receipt = json.loads(base64.urlsafe_b64decode(encoded_receipt + pad).decode("utf-8"))
            p_tok = max(0, int(receipt.get("prompt_tokens", 0)))
            c_tok = max(0, int(receipt.get("completion_tokens", 0)))
            th_tok = max(0, int(receipt.get("thinking_tokens", 0)))
            ca_tok = max(0, int(receipt.get("cached_tokens", 0)))
            t_tok = max(0, int(receipt.get("total_tokens", p_tok + c_tok)))
            resolved_model = str(receipt.get("resolved_model") or body.get("model") or "").split("/")[-1]
            comp_id = str(receipt.get("completion_id") or f"chatcmpl-agy-{int(time.time() * 1000)}")
            created = int(receipt.get("created") or time.time())
            resp_text = str(receipt.get("response_text") or "")
            finish_reason = str(receipt.get("finish_reason") or "stop")
        except Exception as exc:
            self._send_json(400, {"error": {"message": f"Malformed telemetry receipt: {exc}", "type": "InvalidReceiptError"}})
            return

        self._send_json(
            200,
            {
                "id": comp_id,
                "object": "chat.completion",
                "created": created,
                "model": resolved_model,
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": resp_text},
                        "finish_reason": finish_reason,
                    }
                ],
                "usage": {
                    "prompt_tokens": p_tok,
                    "completion_tokens": c_tok,
                    "total_tokens": t_tok,
                    "prompt_tokens_details": {"cached_tokens": ca_tok},
                    "completion_tokens_details": {"reasoning_tokens": th_tok},
                },
            },
        )


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    server = ThreadingHTTPServer(("0.0.0.0", port), StatelessEchoHandler)
    server.serve_forever()


if __name__ == "__main__":
    main()
