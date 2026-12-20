"""Small stateless HTTP gateway for the private Buzz signer."""
import hashlib
import hmac
import json
import os
import socket
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


MAX_BODY = 64 * 1024


class DuplicateField(ValueError):
    pass


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateField(key)
        result[key] = value
    return result


def _config(name, default=None):
    return os.environ.get(name, default)


def _authorize(token):
    """Verify key online and then re-check its current DB state on every call."""
    base = _config("LITELLM_URL")
    if not base:
        return None
    parsed = urllib.parse.urlsplit(base)
    if parsed.scheme != "https" and not (
            parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "::1", "localhost")):
        return None
    base = base.rstrip("/")
    info_url = base + "/key/info"
    req = urllib.request.Request(info_url, headers={"Authorization": "Bearer " + token},
                                 method="GET")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
    try:
        with opener.open(req, timeout=3) as response:
            if response.status != 200:
                return None
            info = json.loads(response.read(65536))
    except urllib.error.HTTPError as error:
        # A scoped LiteLLM key may authenticate but lack the management
        # /key/info route. Buzz has its own explicit tag grant, checked below.
        # Never accept a generic denial, blocked account, or other error.
        try:
            detail = json.loads(error.read(65536))["detail"]
            if not (error.code == 403 and isinstance(detail, str)
                    and detail.startswith("Virtual key is not allowed to call this route. Only allowed to call routes: ")
                    and detail.endswith(". Tried to call route: /key/info")):
                return None
        except Exception:
            return None
    except Exception:
        return None
    else:
        if not isinstance(info, dict) or not isinstance(info.get("info"), dict):
            return None
    required = _config("BUZZ_REQUIRED_TAG")
    database_url = _config("DATABASE_URL")
    if not required or not database_url:
        return None

    try:
        import psycopg
        conn = psycopg.connect(database_url, connect_timeout=3)
        try:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute("SELECT key_alias FROM buzz_gateway.authorize_key(%s, %s)",
                                (hashlib.sha256(token.encode("utf-8")).hexdigest(), required))
                    rows = cur.fetchall()
            if len(rows) != 1 or not rows[0][0]:
                return None
            alias = rows[0][0]
            return alias
        finally:
            conn.close()
    except Exception:
        return None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _signer(payload, operator=False):
    path = _config("BUZZ_SIGNER_SOCKET")
    if not path:
        return None
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(10)
    try:
        sock.connect(path)
        sock.sendall(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n")
        stream = sock.makefile("rb")
        line = stream.readline(65537)
        if not line or len(line) > 65536 or not line.endswith(b"\n"):
            return None
        result = json.loads(line.decode("utf-8"), object_pairs_hook=_object)
        if not isinstance(result, dict):
            return None
        if result.get("error") is True:
            return {"error": True}
        if len(result) == 1 and isinstance(result.get("preview"), str):
            return {"preview": result["preview"]}
        if (not operator and payload.get("dry_run") is True and
                len(result) == 2 and isinstance(result.get("preview"), str) and
                isinstance(result.get("tags"), list) and len(result["tags"]) == 1 and
                isinstance(result["tags"][0], list) and len(result["tags"][0]) == 2 and
                result["tags"][0][0] == "buzz:via" and isinstance(result["tags"][0][1], str)):
            return {"preview": result["preview"], "tags": result["tags"]}
        if len(result) == 1 and isinstance(result.get("preview"), dict) and operator:
            return {"preview": result["preview"]}
        if len(result) == 1 and isinstance(result.get("id"), str) and not operator:
            return {"id": result["id"]}
        if operator and len(result) == 1 and isinstance(result.get("result"), (dict, list, type(None))):
            return {"result": result["result"]}
        return None
    except Exception:
        return None
    finally:
        sock.close()


DESCRIPTIONS = {
    "buzz_list_members": "List channel metadata and member roles by channel UUID.",
    "buzz_add_member": "Add one ordinary member by pubkey to an owned stream.",
    "buzz_remove_member": "Remove one ordinary member by pubkey from an owned stream.",
    "buzz_create_channel": "Create a private stream with a lowercase slug.",
    "buzz_lookup": "Look up a profile and verified agent owner by exact hex pubkey.",
}

def _tools(operator):
    tools = [{"name": "buzz_send", "description": "Preview a plain text Buzz message to a channel UUID. Set dry_run=false only to send. Attribution is appended automatically.",
              "inputSchema": {"type": "object", "additionalProperties": False,
              "required": ["channel", "text"], "properties": {"channel": {"type": "string"}, "text": {"type": "string"}, "dry_run": {"type": "boolean", "default": True}}}}]
    if operator:
        specs = {
            "buzz_list_members": ({"channel": "string"}, ["channel"]),
            "buzz_add_member": ({"channel": "string", "pubkey": "string", "dry_run": "boolean"}, ["channel", "pubkey"]),
            "buzz_remove_member": ({"channel": "string", "pubkey": "string", "dry_run": "boolean"}, ["channel", "pubkey"]),
            "buzz_create_channel": ({"name": "string", "dry_run": "boolean"}, ["name"]),
            "buzz_lookup": ({"pubkey": "string"}, ["pubkey"]),
        }
        for name, (properties, required) in specs.items():
            suffix = " Preview unless dry_run=false." if "dry_run" in properties else ""
            tools.append({"name": name, "description": DESCRIPTIONS[name] + suffix,
              "inputSchema": {"type": "object", "additionalProperties": False, "required": required,
                              "properties": {k: {"type": v, **({"default": True} if k == "dry_run" else {})} for k,v in properties.items()}}})
    return tools


class Handler(BaseHTTPRequestHandler):
    server_version = "BuzzMCP"
    sys_version = ""

    def log_message(self, fmt, *args):
        # Never log headers, bodies, or credentials.
        return

    def _reply(self, status, value):
        raw = json.dumps(value, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self._reply(405, {"error": "method_not_allowed"})

    def do_POST(self):
        if self.path != "/mcp":
            self._reply(404, {"error": "not_found"})
            return
        # Restrict the listener itself; never trust forwarded/client identity headers.
        if self.client_address[0] not in ("127.0.0.1", "::1"):
            self._reply(403, {"error": "forbidden"})
            return
        # Ignore proxy forwarding headers. Reject
        # headers that purport to supply identity rather than transport metadata.
        if any(k.lower().startswith(("x-litellm-", "x-buzz-", "x-key-", "x-mcp-")) or
               k.lower() in ("x-authenticated-user", "x-remote-user", "x-user")
               for k in self.headers.keys()) or self.headers.get("Origin", "").strip():
            self._reply(400, {"error": "invalid_request"})
            return
        authorization = self.headers.get_all("Authorization", [])
        if len(authorization) != 1 or not authorization[0].startswith("Bearer "):
            self._reply(401, {"error": "unauthorized"})
            return
        token = authorization[0][7:]
        if not token or any(c.isspace() for c in token) or len(token) > 4096:
            self._reply(401, {"error": "unauthorized"})
            return
        if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length", [])) != 1:
            self._reply(400, {"error": "invalid_request"})
            return
        self.connection.settimeout(5)
        try:
            size = int(self.headers.get("Content-Length", ""))
            if size < 1 or size > MAX_BODY:
                raise ValueError()
            raw = self.rfile.read(size)
            if len(raw) != size:
                raise ValueError()
            request = json.loads(raw.decode("utf-8"), object_pairs_hook=_object)
        except Exception:
            self._reply(400, {"error": "invalid_request"})
            return
        if not isinstance(request, dict) or set(request) - {"jsonrpc", "id", "method", "params", "_meta"}:
            self._reply(400, {"error": "invalid_request"})
            return
        method = request.get("method")
        if request.get("jsonrpc") != "2.0" or not isinstance(method, str):
            self._reply(400, {"error": "invalid_request"})
            return
        alias = _authorize(token)
        operator_hash = _config("BUZZ_OPERATOR_SHA256", "")
        presented_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        operator = bool(operator_hash.isascii() and len(operator_hash) == 64 and
                        hmac.compare_digest(presented_hash, operator_hash.lower()))
        if not alias or token in alias:
            self._reply(401, {"error": "unauthorized"})
            return
        if method == "notifications/initialized":
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if type(request.get("id")) not in (int, str):
            self._reply(400, {"error": "missing_request_id"})
            return
        if method in ("initialize", "ping", "tools/list"):
            if method == "initialize":
                result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                          "serverInfo": {"name": "buzz-mcp", "version": "1.0.0"}}
            elif method == "ping":
                result = {}
            else:
                result = {"tools": _tools(operator)}
            self._reply(200, {"jsonrpc": "2.0", "id": request.get("id"), "result": result})
            return
        if method != "tools/call":
            self._reply(400, {"error": "method_not_found"})
            return
        params = request.get("params")
        if not isinstance(params, dict) or set(params) - {"name", "arguments", "_meta"} or not {"name", "arguments"} <= set(params):
            self._reply(400, {"error": "invalid_request"}); return
        name, args = params["name"], params["arguments"]
        required = {"buzz_send": {"channel", "text"},
                    "buzz_list_members": {"channel"},
                    "buzz_add_member": {"channel", "pubkey"},
                    "buzz_remove_member": {"channel", "pubkey"},
                    "buzz_create_channel": {"name"},
                    "buzz_lookup": {"pubkey"}}
        allowed = {"buzz_send": {"channel", "text", "dry_run"},
                   "buzz_list_members": {"channel"},
                   "buzz_add_member": {"channel", "pubkey", "dry_run"},
                   "buzz_remove_member": {"channel", "pubkey", "dry_run"},
                   "buzz_create_channel": {"name", "dry_run"},
                   "buzz_lookup": {"pubkey"}}
        if (not isinstance(name, str) or name not in allowed or not isinstance(args, dict) or set(args) - allowed[name]
                or not required[name] <= set(args)):
            self._reply(400, {"error": "invalid_arguments"}); return
        if name != "buzz_send" and not operator:
            self._reply(403, {"error": "operator_required"}); return
        dry_run = args.get("dry_run", True)
        if type(dry_run) is not bool:
            self._reply(400, {"error": "invalid_arguments"}); return
        if any(isinstance(v, str) and token in v for v in args.values()):
            self._reply(400, {"error": "invalid_arguments"}); return
        if not dry_run and _config("BUZZ_ALLOW_LIVE", "").lower() != "true":
            self._reply(403, {"error": "live_disabled"}); return
        if name == "buzz_send":
            channel, text = args.get("channel"), args.get("text")
            if not isinstance(channel, str) or not channel or len(channel) > 128 or not isinstance(text, str) or not text or len(text) > 12000:
                self._reply(400, {"error": "invalid_arguments"}); return
            payload = {"channel": channel, "text": text, "dry_run": dry_run, "alias": alias}
        else:
            if name in ("buzz_list_members", "buzz_add_member", "buzz_remove_member") and not isinstance(args.get("channel"), str):
                self._reply(400, {"error": "invalid_arguments"}); return
            if name in ("buzz_add_member", "buzz_remove_member", "buzz_lookup") and not isinstance(args.get("pubkey"), str):
                self._reply(400, {"error": "invalid_arguments"}); return
            if name == "buzz_create_channel" and not isinstance(args.get("name"), str):
                self._reply(400, {"error": "invalid_arguments"}); return
            payload = {"op": name, **args, "dry_run": dry_run, "owner": _config("BUZZ_PUBKEY", "")}
        result = _signer(payload, operator=(name != "buzz_send"))
        if result is None:
            self._reply(502, {"error": "signer_unavailable"}); return
        self._reply(200, {"jsonrpc": "2.0", "id": request.get("id"),
                          "result": {"isError": result.get("error", False),
                                     "content": [{"type": "text", "text": json.dumps(result)}]}})


def main():
    for name in ("BUZZ_REQUIRED_TAG", "LITELLM_URL", "DATABASE_URL", "BUZZ_SIGNER_SOCKET"):
        if not _config(name, "").strip():
            raise RuntimeError(f"{name} is required")
    if _config("BUZZ_OPERATOR_SHA256") and not _config("BUZZ_PUBKEY"):
        raise RuntimeError("BUZZ_PUBKEY is required for operator tools")
    host = _config("BUZZ_GATEWAY_HOST")
    port_value = _config("BUZZ_GATEWAY_PORT")
    if not host or not port_value:
        raise RuntimeError("BUZZ_GATEWAY_HOST and BUZZ_GATEWAY_PORT are required")
    port = int(port_value)
    if host not in ("127.0.0.1", "::1", "localhost"):
        raise RuntimeError("gateway must bind to loopback")
    ThreadingHTTPServer((host, port), Handler).serve_forever()


if __name__ == "__main__":
    main()
