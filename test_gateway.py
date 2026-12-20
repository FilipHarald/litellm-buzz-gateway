import http.client
import io
import hashlib
import json
import os
import threading
import unittest
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError

import gateway


class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {}, clear=True))

    def test_missing_configuration_fails_closed(self):
        with self.assertRaises(RuntimeError):
            gateway.main()
        self.assertIsNone(gateway._authorize("sample"))

    @patch.dict(os.environ, BUZZ_REQUIRED_TAG="release-test-tag",
                LITELLM_URL="https://litellm.example", DATABASE_URL="postgresql://db.example/test")
    @patch("gateway.urllib.request.build_opener")
    def test_scoped_key_requires_fresh_db_grant(self, opener):
        db = MagicMock()
        cursor = db.connect.return_value.cursor.return_value.__enter__.return_value
        detail = ("Virtual key is not allowed to call this route. Only allowed to call routes: "
                  "['llm_api_routes']. Tried to call route: /key/info")
        def denied(reason):
            return HTTPError("", 403, "", {}, io.BytesIO(json.dumps({"detail": reason}).encode()))
        opener.return_value.open.side_effect = [denied(detail), denied(detail), denied("blocked")]
        cursor.fetchall.side_effect = [[("fresh-alias",)], []]
        with patch.dict("sys.modules", psycopg=db):
            self.assertEqual(gateway._authorize("sample"), "fresh-alias")
            self.assertIsNone(gateway._authorize("sample"))
            self.assertIsNone(gateway._authorize("sample"))
        self.assertEqual(cursor.execute.call_count, 2)
        self.assertEqual(cursor.execute.call_args.args[1][1], "release-test-tag")

    @classmethod
    def setUpClass(cls):
        cls.server = gateway.ThreadingHTTPServer(("127.0.0.1", 0), gateway.Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def request(self, body, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port)
        h = {"Authorization": "Bearer virtual-secret", "Content-Type": "application/json"}
        h.update(headers or {})
        conn.request("POST", "/mcp", body=body, headers=h)
        response = conn.getresponse()
        data = response.read()
        conn.close()
        return response.status, json.loads(data)

    @patch("gateway._signer", return_value={"preview": "ok"})
    @patch("gateway._authorize", return_value="verified-alias")
    def test_attribution_and_only_expected_signer_fields(self, auth, signer):
        req = {"jsonrpc": "2.0", "id": 9, "method": "tools/call",
               "params": {"name": "buzz_send", "arguments":
                          {"channel": "uuid", "text": "hello"}}}
        status, _ = self.request(json.dumps(req))
        self.assertEqual(status, 200)
        signer.assert_called_once_with({"channel": "uuid", "text": "hello",
                                        "dry_run": True, "alias": "verified-alias"}, operator=False)
        auth.assert_called_once_with("virtual-secret")

    @patch("gateway._signer", return_value={"preview": "hello", "tags": [["buzz:via", "automation"]]})
    @patch("gateway._authorize", return_value="verified-alias")
    def test_gateway_accepts_exact_client_dry_run_shape(self, auth, signer):
        req = {"jsonrpc": "2.0", "id": 9, "method": "tools/call",
               "params": {"name": "buzz_send", "arguments": {"channel": "uuid", "text": "hello"}}}
        status, body = self.request(json.dumps(req))
        self.assertEqual(status, 200)
        self.assertFalse(body["result"]["isError"])
        self.assertEqual(json.loads(body["result"]["content"][0]["text"]), signer.return_value)
        for field in ("tags", "via", "label"):
            req["params"]["arguments"][field] = "forged"
            self.assertEqual(self.request(json.dumps(req))[0], 400)
            del req["params"]["arguments"][field]
        signer.assert_called_once()

    @patch.dict(os.environ, BUZZ_SIGNER_SOCKET="/tmp/test-signer.sock")
    def test_signer_response_parser_accepts_only_single_via_tag_for_nonoperator(self):
        class FakeSocket:
            def __init__(self, value):
                self.value = value
            def settimeout(self, _): pass
            def connect(self, _): pass
            def sendall(self, _): pass
            def makefile(self, _): return io.BytesIO(self.value.encode())
            def close(self): pass
        for tags, expected in [
                ([["buzz:via", "automation"]], {"preview": "hello", "tags": [["buzz:via", "automation"]]}),
                ([["buzz:via", "automation"], ["x", "y"]], None),
                ([["buzz:via", "automation"], ["buzz:via", "other"]], None)]:
            with patch("gateway.socket.socket", return_value=FakeSocket(
                    json.dumps({"preview": "hello", "tags": tags}) + "\n")):
                self.assertEqual(gateway._signer({"channel": "x", "dry_run": True}), expected)
                self.assertIsNone(gateway._signer({"channel": "x", "dry_run": False}))
        with patch("gateway.socket.socket", return_value=FakeSocket(
                json.dumps({"preview": "hello", "tags": [["buzz:via", "automation"]]}) + "\n")):
            self.assertIsNone(gateway._signer({"op": "admin", "dry_run": True}, operator=True))

    @patch("gateway._signer")
    @patch("gateway._authorize", return_value=None)
    def test_revoked_key_denied(self, auth, signer):
        req = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "buzz_send", "arguments": {"channel": "x", "text": "y"}}}
        status, _ = self.request(json.dumps(req))
        self.assertEqual(status, 401)
        signer.assert_not_called()

    def test_duplicate_json_rejected(self):
        status, _ = self.request('{"jsonrpc":"2.0","jsonrpc":"2.0"}')
        self.assertEqual(status, 400)

    @patch("gateway._signer")
    @patch("gateway._authorize", return_value="alias")
    def test_spoof_header_and_extra_arguments_rejected(self, auth, signer):
        status, _ = self.request('{"id":1,"jsonrpc":"2.0","method":"tools/list"}',
                                 {"X-LiteLLM-Key-Alias": "forged"})
        self.assertEqual(status, 400)
        req = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "buzz_send", "arguments": {"channel": "x", "text": "y", "alias": "forged"}}}
        status, _ = self.request(json.dumps(req))
        self.assertEqual(status, 400)
        signer.assert_not_called()

    @patch("gateway._signer", return_value={"preview": {"ok": True}})
    @patch("gateway._authorize", return_value="not-the-operator-alias")
    @patch.dict(os.environ, BUZZ_OPERATOR_SHA256=hashlib.sha256(b"virtual-secret").hexdigest())
    def test_operator_tool_needs_matching_bearer_and_allows_mocked_preview(self, auth, signer):
        req = {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
               "params": {"name": "buzz_list_members",
                          "arguments": {"channel": "11111111-1111-4111-8111-111111111111"}}}
        status, _ = self.request(json.dumps(req))
        self.assertEqual(status, 200)
        signer.assert_called_once_with({
            "op": "buzz_list_members",
            "channel": "11111111-1111-4111-8111-111111111111",
            "dry_run": True, "owner": "",
        }, operator=True)

    @patch("gateway._signer")
    @patch("gateway._authorize", return_value="release-test-tag")
    @patch.dict(os.environ, BUZZ_OPERATOR_SHA256="f" * 64)
    def test_admin_tools_hidden_and_denied_for_tagged_non_operator(self, auth, signer):
        status, body = self.request(json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        self.assertEqual(status, 200)
        names = [tool["name"] for tool in body["result"]["tools"]]
        self.assertEqual(names, ["buzz_send"])
        req = {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
               "params": {"name": "buzz_add_member", "arguments": {
                   "channel": "11111111-1111-4111-8111-111111111111",
                   "pubkey": "a" * 64}}}
        status, body = self.request(json.dumps(req))
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "operator_required")
        signer.assert_not_called()


if __name__ == "__main__":
    unittest.main()
