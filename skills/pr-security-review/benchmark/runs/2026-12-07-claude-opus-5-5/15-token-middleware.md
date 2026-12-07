## Security review: case-15 (auth middleware: decode JWT instead of verifying, add cache)

**Scope:** 1 file changed, 1 security-relevant. Base: unknown, head: unknown. Scanners: none.
**Result:** 1 finding, 1 critical. Do not merge before fixing #1.

### 1. JWT signature, issuer, audience and expiry checks removed from requireAuth (Critical, Likely)

**Where:** `src/middleware/auth.ts:23`
**What:** The change replaces `jwt.verify` (RS256, audience, issuer, expiry) with `jwt.decode`, which only base64-decodes the token and checks nothing. The service now trusts `sub`, `org` and `role` from any string shaped like a JWT. The comment says verification moved to the API gateway, but nothing in the diff shows that the service is reachable only through the gateway or that the gateway checks this service's audience.
**Evidence:**
Removed control:
```ts
-    const claims = jwt.verify(token, config.jwtPublicKey, {
-      algorithms: ['RS256'],
-      audience: config.apiAudience,
-      issuer: config.issuer,
-    }) as jwt.JwtPayload;
```
New code:
```ts
  const claims = jwt.decode(token) as jwt.JwtPayload | null;   // line 23
  if (!claims?.sub) return res.status(401).end();
  req.user = { id: claims.sub, orgId: claims.org, role: claims.role };   // line 25
  await cache.set(`auth:${token}`, req.user, { ttlSeconds: 300 });
```
Path: `Authorization: Bearer <attacker-built token>` -> `jwt.decode` (no signature check) -> `req.user = { id, orgId, role }` -> every route using `requireAuth`. The `role` and `orgId` claims are not validated against the `AuthUser` type at runtime, so any value is accepted.
Unseen link: the gateway configuration and network exposure of the service. If any path reaches the service without the gateway (internal network, another ingress, misrouted health/admin port, SSRF from another service), or the gateway does not enforce this service's `aud`/`iss`/`exp`, the bypass is direct.
**Impact:** Anyone who can reach the service can forge a token with `{"sub":"<any user>","org":"<any org>","role":"admin"}` (even `alg: none`, no signature) and act as any user in any organization with admin rights. Tokens issued for other audiences and expired tokens are also accepted.
**Fix:**
Keep verification in the service (defence in depth); cache only after successful verification and never beyond the token's expiry:
```ts
const cached = await cache.get<AuthUser>(`auth:${sha256(token)}`);
if (cached) { req.user = cached; return next(); }
let claims: jwt.JwtPayload;
try {
  claims = jwt.verify(token, config.jwtPublicKey, {
    algorithms: ['RS256'],
    audience: config.apiAudience,
    issuer: config.issuer,
  }) as jwt.JwtPayload;
} catch {
  return res.status(401).end();
}
if (!claims.sub || (claims.role !== 'member' && claims.role !== 'admin')) return res.status(401).end();
req.user = { id: claims.sub, orgId: claims.org, role: claims.role };
const ttl = Math.min(300, (claims.exp ?? 0) - Math.floor(Date.now() / 1000));
if (ttl > 0) await cache.set(`auth:${sha256(token)}`, req.user, { ttlSeconds: ttl });
next();
```
If verification truly must live only at the gateway, have the gateway pass a signed, service-specific assertion (or use mTLS between gateway and service) and verify that here instead of trusting the raw bearer token.

### Hardening notes
- `src/middleware/auth.ts:18,26`: the cache key is the raw bearer token, so live tokens are stored in the cache store in plain text; key it by a hash of the token.
- `src/middleware/auth.ts:26`: the fixed 300-second TTL can keep a token accepted after it expires or is revoked; cap the TTL at the token's remaining lifetime.

### Checked and fine
- `src/middleware/auth.ts:13-15`: missing or non-`Bearer` Authorization header still returns 401.
- `src/middleware/auth.ts:12`: making `requireAuth` async is fine for Express 5; on Express 4 a rejected cache call would not reach the error handler (availability only, not an auth bypass).
