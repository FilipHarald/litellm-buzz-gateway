# LiteLLM Buzz Gateway

A small Python MCP-over-HTTP gateway and Node.js Nostr signer. Requests are authenticated against LiteLLM and a current PostgreSQL key/tag grant before reaching the signer.

## Setup

Use a Unix host with Node.js 20.19+ (prefer current LTS) and Python 3.11–3.13. In a virtual environment:

```sh
npm ci --ignore-scripts --no-audit --no-fund
python -m pip install -r requirements.txt
```

Export separate environment variables for **each process** using `.env.example` as a reference. Neither process loads `.env` automatically.

- Gateway: `BUZZ_GATEWAY_HOST` (use `127.0.0.1`), `BUZZ_GATEWAY_PORT`, `LITELLM_URL` (HTTPS, or HTTP on loopback), `DATABASE_URL`, `BUZZ_REQUIRED_TAG`, and `BUZZ_SIGNER_SOCKET`.
- Signer: `BUZZ_RELAY` (HTTPS origin only), `BUZZ_PUBKEY` (64 lowercase hex characters), `BUZZ_CHANNELS` (comma-separated lowercase UUIDs without spaces), and the same `BUZZ_SIGNER_SOCKET`. For live signing only, set `BUZZ_SIGNER_SECRET_FILE` to a mode-0600 file outside the checkout containing the matching Nostr `nsec`. Never put the signing key itself in the environment.
- Create a private directory (0700) for the socket. The socket is 0600; use the same dedicated UID for both processes, preferably with isolated filesystems so only the signer sees the key file.

Run `auth.sql` as a PostgreSQL DBA. It creates a narrowly granted function for checking LiteLLM-compatible token, user/team state, expiry, blocked status, alias and required key tag. Replace the example DB role in the SQL before granting access. The database role should have no direct table privileges. Run the gateway (`python gateway.py`) and signer (`node signer.mjs`) as separate processes with their respective environment values and access to the shared Unix socket. Keep the listener loopback-only and provide external HTTPS transport/authentication at a trusted reverse proxy.

Use a dedicated non-superuser function owner with only necessary reads. Provision `buzz_gateway_role` before running the SQL. Check that the LiteLLM proxy and database refer to the same installation, with the three `public."LiteLLM_*"` tables named in `auth.sql`, SHA-256 token hashes, and an administrator-controlled `metadata.tags` array containing the configured tag. Each key needs a unique alias. `/key/info` must return an `info` object or the specific scoped-key 403 recognized in `gateway.py`; that exception still requires the database grant. This is version-sensitive and does not enforce model budgets.

Point an MCP client at `http://127.0.0.1:8787/mcp` (adjust the port) with `Authorization: Bearer <LiteLLM virtual key>`. This is a stateless JSON-RPC POST subset, not SSE or browser transport. Try `buzz_send` with `{"channel":"11111111-1111-4111-8111-111111111111","text":"Hello"}` using an allowed UUID. The default preview for alias `demo` is:

```text
🤖 Hello
🤖 from "demo" via lite-llm MCP 🤖
```

Sending requires `dry_run: false`, `BUZZ_ALLOW_LIVE=true` in the gateway and `BUZZ_SIGNER_LIVE=1` in the signer. Admin tools are hidden and denied unless the gateway has `BUZZ_OPERATOR_SHA256` (SHA-256 hex of the exact authorized virtual key without a newline) and the signer's `BUZZ_PUBKEY`. Member listing, lookup and membership previews require live signed relay queries even when publishing is disabled at the gateway. Channel creation requires explicitly setting `BUZZ_CHANNELS` to `*`, which also allows **all** channels for all authorized senders. Prefer explicit UUIDs.

### Optional client attribution

Signer-only `BUZZ_ATTRIBUTION` defaults to `legacy`, preserving the exact existing body and preview. Set it to `client` in the signer only to publish kind-9 text as `trimEnd()` text with exactly one `["buzz:via", label]` tag alongside `h` and `ms`. Configure signer-only `BUZZ_VIA_LABELS` as a JSON object explicitly mapping verified key aliases to operator-approved **public** labels, for example `{"demo":"Example Bot"}`. Aliases are never exposed automatically; unmapped aliases produce `automation`. Malformed mapping configuration fails closed at signer construction. Labels must match ASCII `^[A-Za-z0-9][A-Za-z0-9 ._-]{0,47}$`, have no surrounding whitespace or secret-like content, otherwise `automation` is used. This public metadata is an unverified claim, not proof of authorship. Older clients may ignore the tag and display only the unmarked body.

Client-mode dry run returns the exact body preview and via tag as JSON. For manual inspection, ` Hello  ` with `{"demo":"Example Bot"}` previews body ` Hello` and tag `["buzz:via","Example Bot"]`.

## Relay protocol

The signer uses NIP-98 authenticated HTTPS POST requests: `/query` accepts an array of Nostr filters and returns verified events; `/events` accepts a signed event and returns an acceptance result. Message events use kind 9 and channel `h` tags. Channel metadata/roster queries use kinds 39000/39002; create/add/remove operations publish kinds 9007/9000/9001. Use a trusted relay that implements this protocol and accepts the corresponding event kinds.

## Trust and limits

Every message is signed by one shared identity. In legacy mode, the visible alias is text supplied by the gateway, not proof of an individual author's identity; client mode publishes only explicitly mapped public labels, not the underlying aliases. Trust the gateway, database administrators and anyone who can access the socket: socket clients can bypass gateway authorization, supply arbitrary aliases and invoke operator actions. Do not let key holders edit their own grants or aliases. Message text and public attribution labels are visible to the relay; input filters cannot reliably detect all secrets or impersonation.

The gateway trusts LiteLLM for bearer-key verification, then checks the authoritative DB grant on every request. TLS, network isolation, credential rotation, database schema compatibility and relay availability remain operator responsibilities. The local signer socket is a security boundary: restrict its parent directory and process access. Admin capability is digest-based and optional. This project does not provide deployment manifests, TLS termination, rate limiting, auditing, key issuance or abuse protection. Review the code and adapt the DB query to your LiteLLM version before production use.

Tests use generated keys, synthetic identifiers and mocked fetch/socket behavior; they do not contact a live relay or send live messages.

## Tests

```sh
node --test signer.test.mjs
python -B -m unittest -v test_gateway
node --check signer.mjs
```

MIT licensed; see [LICENSE](LICENSE).
