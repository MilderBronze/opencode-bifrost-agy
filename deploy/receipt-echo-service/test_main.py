#!/usr/bin/env python3
"""Unit tests for deploy/receipt-echo-service/main.py (receipt echo + /resolve)."""

import base64
import json
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import main as echo_main


class FakeBifrostHandler(BaseHTTPRequestHandler):
    """Minimal mock of Central Bifrost for testing PolicyResolver."""

    rules: list[dict] = []
    vks: list[dict] = []
    classifier_reply: str = "MEDIUM"
    agy_completions_hits: int = 0
    list_models_hits: int = 0

    def log_message(self, fmt: str, *args) -> None:
        return

    def _send(self, status: int, obj: dict | list) -> None:
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        auth = self.headers.get("Authorization", "")
        if self.path == "/v1/models":
            FakeBifrostHandler.list_models_hits += 1
            if auth == "Bearer sk-valid-vk":
                self._send(
                    200,
                    {
                        "data": [
                            {"id": "agy-cli/policy-routed"},
                            {"id": "agy-cli/agy-medium"},
                            {"id": "agy-cli/agy-auto"},
                            {"id": "agy-cli/gemini-4-hydrogen-medium"},
                            {"id": "agy-cli/gemini-3.8-flash-low"},
                            {"id": "agy-cli/gemini-pro-orchestrator"},
                        ]
                    },
                )
                return
            self._send(401, {"error": "invalid vk"})
            return

        expected_basic = "Basic " + base64.b64encode(b"admin:secret").decode("ascii")
        if auth != expected_basic:
            self._send(401, {"error": "admin auth required"})
            return

        if self.path == "/api/routing/rules":
            self._send(200, {"rules": self.rules})
            return
        if self.path == "/api/governance/virtual-keys":
            self._send(200, {"virtual_keys": self.vks})
            return
        self._send(404, {"error": "not found"})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        model = str(body.get("model") or "")
        if model.startswith("agy-cli/"):
            FakeBifrostHandler.agy_completions_hits += 1
            self._send(502, {"error": "should never hit agy-cli completions during /resolve"})
            return
        self._send(
            200,
            {
                "choices": [{"message": {"role": "assistant", "content": self.classifier_reply}}],
            },
        )


def post_json(url: str, payload: dict, headers: dict[str, str]) -> tuple[int, dict]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


class ReceiptEchoResolveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        FakeBifrostHandler.rules = [
            {
                "id": "rule-vk-scoped",
                "enabled": True,
                "scope": "virtual_key",
                "scope_id": "vk-id-1",
                "priority": 5,
                "cel_expression": 'provider == "agy-cli" && headers["x-tier"] == "vip" && model == "agy-medium"',
                "targets": [{"provider": "agy-cli", "model": "gemini-4-neon-medium"}],
            },
            {
                "id": "rule-agy-medium",
                "enabled": True,
                "scope": "global",
                "priority": 12,
                "cel_expression": 'provider == "agy-cli" && (model == "agy-medium" || model == "agy-cli/agy-medium")',
                "targets": [{"provider": "agy-cli", "model": "gemini-4-hydrogen-medium"}],
            },
            {
                "id": "rule-agy-default",
                "enabled": True,
                "scope": "global",
                "priority": 50,
                "cel_expression": 'provider == "agy-cli" && (model == "policy-routed" || model == "agy-cli/policy-routed")',
                "targets": [{"provider": "agy-cli", "model": "gemini-3.8-flash-low"}],
            },
        ]
        FakeBifrostHandler.vks = [{"id": "vk-id-1", "value": "sk-valid-vk"}]

        cls.bf_server = ThreadingHTTPServer(("127.0.0.1", 0), FakeBifrostHandler)
        cls.bf_port = cls.bf_server.server_address[1]
        threading.Thread(target=cls.bf_server.serve_forever, daemon=True).start()

        echo_main.EXPECTED_SECRET = "test-shim-secret"
        cls.resolver = echo_main.PolicyResolver(
            bifrost_url=f"http://127.0.0.1:{cls.bf_port}",
            admin_user="admin",
            admin_password="secret",
            classifier_vk="sk-classifier-vk",
            tier_models={
                "SIMPLE": "gemini-3.8-flash-low",
                "MEDIUM": "gemini-4-hydrogen-medium",
                "COMPLEX": "gemini-pro-orchestrator",
            },
        )

        class BoundEchoHandler(echo_main.StatelessEchoHandler):
            resolver = cls.resolver

        cls.echo_server = ThreadingHTTPServer(("127.0.0.1", 0), BoundEchoHandler)
        cls.echo_port = cls.echo_server.server_address[1]
        cls.echo_base = f"http://127.0.0.1:{cls.echo_port}"
        threading.Thread(target=cls.echo_server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.echo_server.shutdown()
        cls.bf_server.shutdown()

    def setUp(self) -> None:
        FakeBifrostHandler.agy_completions_hits = 0
        FakeBifrostHandler.list_models_hits = 0

    def test_healthz_reports_resolver_enabled(self) -> None:
        with urllib.request.urlopen(f"{self.echo_base}/healthz", timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        self.assertEqual(resp.status, 200)
        self.assertTrue(data["resolver_enabled"])
        self.assertTrue(data["complexity_router_enabled"])

    def test_resolve_rejects_invalid_vk(self) -> None:
        status, body = post_json(
            f"{self.echo_base}/resolve",
            {"model": "agy-medium"},
            {"Authorization": "Bearer sk-bad-vk"},
        )
        self.assertEqual(status, 401)
        self.assertIn("error", body)

    def test_resolve_static_global_rule_zero_bifrost_completions(self) -> None:
        status, body = post_json(
            f"{self.echo_base}/resolve",
            {"model": "agy-cli/agy-medium"},
            {"Authorization": "Bearer sk-valid-vk"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["resolved_model"], "gemini-4-hydrogen-medium")
        self.assertEqual(body["source"], "routing_rule")
        self.assertEqual(body["rule_id"], "rule-agy-medium")
        self.assertEqual(FakeBifrostHandler.agy_completions_hits, 0)
        self.assertEqual(FakeBifrostHandler.list_models_hits, 0)

    def test_resolve_vk_scoped_and_header_rule(self) -> None:
        status, body = post_json(
            f"{self.echo_base}/resolve",
            {"model": "agy-medium", "headers": {"x-tier": "vip"}},
            {"Authorization": "Bearer sk-valid-vk"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["resolved_model"], "gemini-4-neon-medium")
        self.assertEqual(body["rule_id"], "rule-vk-scoped")
        self.assertEqual(FakeBifrostHandler.agy_completions_hits, 0)

    def test_resolve_complexity_router_and_session_escalation(self) -> None:
        FakeBifrostHandler.classifier_reply = "SIMPLE"
        status, body = post_json(
            f"{self.echo_base}/resolve",
            {
                "model": "agy-auto",
                "messages": [{"role": "user", "content": "what is 2+2"}],
                "headers": {"x-opencode-session-id": "ses-1"},
            },
            {"Authorization": "Bearer sk-valid-vk"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["resolved_model"], "gemini-3.8-flash-low")
        self.assertEqual(body["source"], "complexity_router")
        self.assertEqual(body["tier"], "SIMPLE")

        FakeBifrostHandler.classifier_reply = "COMPLEX"
        status, body = post_json(
            f"{self.echo_base}/resolve",
            {
                "model": "agy-auto",
                "messages": [{"role": "user", "content": "design distributed rate limiter"}],
                "headers": {"x-opencode-session-id": "ses-1"},
            },
            {"Authorization": "Bearer sk-valid-vk"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["resolved_model"], "gemini-pro-orchestrator")
        self.assertEqual(body["tier"], "COMPLEX")

        # Follow-up stays at COMPLEX (sticky escalation, no downgrade)
        FakeBifrostHandler.classifier_reply = "SIMPLE"
        status, body = post_json(
            f"{self.echo_base}/resolve",
            {
                "model": "agy-auto",
                "messages": [{"role": "user", "content": "thanks"}],
                "headers": {"x-opencode-session-id": "ses-1"},
            },
            {"Authorization": "Bearer sk-valid-vk"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["resolved_model"], "gemini-pro-orchestrator")
        self.assertEqual(body["tier"], "COMPLEX")
        self.assertEqual(FakeBifrostHandler.agy_completions_hits, 0)

    def test_existing_receipt_echo_still_works_and_blocks_non_receipts(self) -> None:
        status, _ = post_json(
            f"{self.echo_base}/v1/chat/completions",
            {"model": "agy-cli/agy-medium", "messages": [{"role": "user", "content": "hi"}]},
            {"Authorization": "Bearer test-shim-secret"},
        )
        self.assertEqual(status, 502)

        receipt = {"resolved_model": "gemini-4-hydrogen-medium", "prompt_tokens": 10, "completion_tokens": 5}
        b64 = base64.urlsafe_b64encode(json.dumps(receipt).encode("utf-8")).decode("ascii").rstrip("=")
        status, body = post_json(
            f"{self.echo_base}/v1/chat/completions",
            {
                "model": "agy-cli/gemini-4-hydrogen-medium",
                "messages": [{"role": "system", "content": f"AGY_EMPIRICAL_RECEIPT_V1:{b64}"}],
            },
            {"Authorization": "Bearer test-shim-secret"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["usage"]["prompt_tokens"], 10)
        self.assertEqual(body["usage"]["completion_tokens"], 5)


if __name__ == "__main__":
    unittest.main()
