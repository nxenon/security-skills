# Remote MCP server authorization checklist

Use this for every remote (HTTP) server in the inventory, and for any server you are reviewing before it goes live. It follows the MCP specification revision 2026-07-28 (Authorization, Security Considerations, Streamable HTTP transport, Security Best Practices). Earlier revisions differ mainly in sessions and client registration; notes below say where.

The audit is offline. The skill does not send requests to servers. Answer each item from the server's documentation, its published metadata, its source code (see `server-code-review.md`), or by asking the server's owner. Where an item says **owner can verify**, the request shown is for the owner or an authorized tester to run against their own server; do not run it against servers you are not allowed to test.

Each item has an ID for the report and a severity if it fails.

## 1. How does the server authenticate callers?

| ID | Check | If it fails |
|---|---|---|
| AUTH01 | The server requires authentication on every request, not only on the first one or on some methods. | High |
| AUTH02 | If it uses OAuth, it follows the MCP authorization spec (below). If it uses a static API key instead, note that this is outside the spec's model and check AUTH20 to AUTH23. | Info |
| AUTH03 | Credentials travel only in the `Authorization: Bearer` header. Never in the URL query string (the spec forbids access tokens in the URI). | High |
| AUTH04 | The server and all authorization endpoints use HTTPS. Plain HTTP is acceptable only for `localhost`. | High |

**Owner can verify** (no token):

```bash
curl -si -X POST https://mcp.example.com/mcp -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | head -20
```

Expected: `401 Unauthorized` with a `WWW-Authenticate: Bearer resource_metadata="…"` header. A `200` with a tool list means AUTH01 fails.

## 2. Discovery: can clients find the right authorization server?

| ID | Check | If it fails |
|---|---|---|
| AUTH05 | The server publishes OAuth 2.0 Protected Resource Metadata (RFC 9728), at `/.well-known/oauth-protected-resource` (or the path-specific form) or through the `resource_metadata` value in `WWW-Authenticate`. The spec says MUST. | Medium |
| AUTH06 | The metadata's `resource` value is the server's canonical URI (scheme and host, plus path if needed; no fragment) and `authorization_servers` lists only servers the operator trusts. | High if it points at an unexpected issuer |
| AUTH07 | The 401 challenge includes `scope` with the scopes the operation needs. | Low |
| AUTH08 | The authorization server publishes RFC 8414 metadata or OpenID Connect discovery, and its `issuer` matches the URL it was fetched from exactly. | Medium |
| AUTH09 | Authorization server metadata includes `code_challenge_methods_supported` with `S256`. Without it, compliant clients must refuse to continue. | Medium |
| AUTH10 | The authorization server sends `iss` in authorization responses and sets `authorization_response_iss_parameter_supported: true` (mix-up protection, RFC 9207). Currently SHOULD. | Low |

**Owner can verify:**

```bash
curl -s https://mcp.example.com/.well-known/oauth-protected-resource
curl -s https://auth.example.com/.well-known/oauth-authorization-server
```

## 3. Tokens: does the server accept only its own?

These are the checks that matter most. A server that fails them can be used with tokens meant for other services, or can leak user tokens to other services.

| ID | Check | If it fails |
|---|---|---|
| AUTH11 | The server validates every token: signature (or introspection), issuer, expiry, and **audience**. The audience must identify this MCP server (RFC 8707). A token issued for another API must be rejected even if it is otherwise valid. | High |
| AUTH12 | **No token passthrough.** The server never forwards the token it received to an upstream API. If it calls other APIs, it uses separate credentials issued for those APIs (its own client credentials, or a token exchange). | High |
| AUTH13 | Invalid or expired tokens get `401`. A valid token with too little scope gets `403` with `error="insufficient_scope"` and the needed `scope`. | Low |
| AUTH14 | Access tokens are short-lived. Refresh tokens for public clients are rotated. | Medium |
| AUTH15 | Scopes are minimal and specific. Watch for: every scope published in `scopes_supported`, wildcard or "full-access" scopes, unrelated privileges bundled together. | Medium |
| AUTH16 | Each tool checks the caller's permission for that operation and that object, server-side. A valid token is not the same as permission to do everything. | High |

**Owner can verify AUTH11** with a token issued by the same authorization server for a *different* resource. The server must answer 401.

## 4. Clients and redirects

| ID | Check | If it fails |
|---|---|---|
| AUTH17 | The authorization server matches redirect URIs exactly against registered values. No prefix or wildcard matching. Redirect URIs are `localhost` or HTTPS. | High |
| AUTH18 | Client registration uses Client ID Metadata Documents or pre-registration. Dynamic Client Registration is deprecated in 2026-07-28; if it is open, check that registrations cannot be used to impersonate a known client name, and that the consent screen shows the redirect host. | Medium |
| AUTH19 | **Proxy servers** (an MCP server that sits in front of a third-party API using one static client ID): per-user, per-client consent before the third-party flow; consent page shows client name, scopes and redirect URI; CSRF protection and `frame-ancestors`/`X-Frame-Options`; consent cookies with `__Host-` prefix, `Secure`, `HttpOnly`, `SameSite=Lax`, bound to the client ID; `state` random, single-use, short-lived, set only after consent. Missing these is the confused-deputy problem the spec describes. | High |

## 5. Static API keys (when the server does not use OAuth)

| ID | Check | If it fails |
|---|---|---|
| AUTH20 | One key per person or per client, so access can be revoked individually and actions traced. | Medium |
| AUTH21 | Keys are scoped (read-only versus write, which data). | Medium |
| AUTH22 | Keys expire or are rotated on a schedule, and can be revoked immediately. | Medium |
| AUTH23 | The same key is not used for any other service (see MCP011 from the config scan). | Medium |

## 6. Transport and state

| ID | Check | If it fails |
|---|---|---|
| AUTH24 | The server validates the `Origin` header on every connection and answers `403` for invalid origins (DNS-rebinding protection; the spec says MUST). | High for servers reachable from a browser, including local ones |
| AUTH25 | Local servers bind to `127.0.0.1`, not `0.0.0.0`. | Medium |
| AUTH26 | CORS does not allow arbitrary origins. | Medium |
| AUTH27 | State handles (cart IDs, workflow IDs and similar passed back as tool arguments) are random, expire, and are bound server-side to the user from the verified token. Possession of a handle is never treated as authentication. For servers on protocol 2025-11-25 or earlier, the same applies to `Mcp-Session-Id`. | High |
| AUTH28 | Rate limits on authentication and on expensive tools. | Low |

## 7. Writing it up

In the report, list each remote server with: authentication method (OAuth per spec, OAuth partial, static key, none), result for AUTH11, AUTH12 and AUTH16 (or "not verified" with the reason), and every failed item with its ID. Items you could not verify are not passes: put them under "Not verified".
