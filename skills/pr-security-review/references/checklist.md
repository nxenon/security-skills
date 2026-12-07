# Checklist by category

Use this as a reminder of what to look for in Step 4 of `SKILL.md`. It is not a list to copy into the report. Every item still needs the three questions: attacker-controlled input, no other control, concrete impact.

## Entry points and access control

- New route or handler: which middleware applies? Is it inside the authenticated router or registered outside it?
- Authorization is checked on the object, not only on the role: `GET /invoices/:id` must check that the invoice belongs to the caller's account or tenant (IDOR).
- Tenancy filters on every query that reads or writes shared tables, including bulk, export, search and count endpoints.
- Mass assignment: request bodies bound directly to models (role, is_admin, owner_id, price, status fields).
- Debug, admin or test endpoints that ship to production.
- Removed or loosened checks: see Step 2 of `SKILL.md`.

## Authentication and sessions

- Login, signup, password reset and email change: user enumeration in messages or timing, reset tokens that are guessable, long-lived, reusable or not bound to the user, reset links built from the `Host` header.
- MFA: can a step be skipped by calling the next endpoint directly? Are recovery codes single-use?
- Sessions: rotated on login and privilege change, invalidated on logout and password change, reasonable expiry.
- Cookies: `HttpOnly` and `Secure` on session cookies, `SameSite` not set to `None` without need, no session data in readable cookies, `__Host-` prefix where possible.
- JWT: signature verified (not only decoded), algorithm fixed (no `none`, no RS256/HS256 confusion), `exp`, `iss` and `aud` checked, secret not weak or shared across environments.
- Rate limiting and lockout on login, reset, OTP verification and any endpoint that checks a secret.

## OAuth and OpenID Connect

- `state` generated per request, stored, and compared at the callback; missing state allows login CSRF and account linking attacks.
- Redirect URIs matched exactly; no prefix, wildcard or open `redirect_uri`.
- PKCE with `S256` for public clients.
- ID tokens verified: signature, issuer, audience equal to this client, nonce, expiry.
- Accounts linked by verified email only; an unverified email from an identity provider must not take over an existing account.
- Access tokens sent only to the API they were issued for (audience), never forwarded to other services.

## Browser-facing issues

- CSRF: state-changing requests that rely on cookies need a token, a strict `SameSite` policy, or an origin check. Watch for state changes on `GET`.
- CORS: `Access-Control-Allow-Origin` reflecting the request origin or `*` with credentials; wildcard subdomain matching.
- XSS: disabled auto-escaping, `dangerouslySetInnerHTML`, `|safe`, `v-html`, `innerHTML`, Markdown rendered without sanitising, user content in `href` (`javascript:` URLs), SVG and HTML uploads served from the main origin.
- Security headers and CSP weakened (`unsafe-inline`, `unsafe-eval`, wildcard sources), `X-Frame-Options` or `frame-ancestors` removed.
- Open redirects to user-supplied URLs, including `next`, `return_to` and `redirect` parameters after login.

## Untrusted data to sinks

- SQL built with string formatting or concatenation, including ORDER BY and LIMIT parts and raw query helpers in ORMs.
- NoSQL filters built from request bodies (`{"$ne": null}` operator injection in MongoDB).
- Shell: `exec`, `system`, `subprocess(..., shell=True)`, backticks, `child_process.exec`, string-built arguments to `spawn`; option injection when a user value starts with `-`.
- Paths: user input joined into file paths without normalisation and a base-directory check; archive extraction (zip slip); symlinks.
- Templates: server-side template injection (user input used as the template, not as data).
- Outbound requests to user-supplied URLs (SSRF): internal hosts, `169.254.169.254`, `localhost`, IPv6 and decimal IP forms, DNS rebinding, redirects followed. Webhooks, URL previews, image fetchers and PDF renderers are common sources.
- XML: external entities and DTDs enabled (XXE) in `DocumentBuilderFactory`, `SAXParser`, `XMLInputFactory`, `lxml` with `resolve_entities`, `libxml` options; also SVG, DOCX and XLSX parsing.
- Deserialization of untrusted data: `pickle`, `yaml.load` without a safe loader, Java native serialization, `BinaryFormatter`, PHP `unserialize`.
- Regular expressions built from input, or catastrophic backtracking on input (ReDoS).
- JavaScript prototype pollution: deep merge, `Object.assign` or path setters (`set(obj, userPath, value)`) on user-controlled keys such as `__proto__` and `constructor`.
- Log lines that include secrets, tokens or personal data; log injection through newlines.

## File uploads

- Type checked by content, not by the client's `Content-Type` or the file extension alone.
- Size and count limits.
- Stored outside the web root, under a generated name; the original filename never used as a path.
- Served with `Content-Disposition: attachment` or from a separate domain, so HTML, SVG and PDF uploads cannot run script on the main origin.
- Images and documents processed by libraries with known parser bugs (ImageMagick, Ghostscript, PDF and Office parsers) in a sandbox.
- Archives: extraction paths checked, total size limited (zip bombs).

## Business logic, money and concurrency

- Prices, totals, discounts and currency taken from the client instead of the server.
- Negative or zero quantities and amounts, integer overflow, rounding that favours the user.
- Coupons, credits, referral bonuses and trials that can be applied twice or by the same person with several accounts.
- Read-check-write sequences without a transaction, lock or conditional update: balance checks before withdrawals, stock checks before orders, "use once" tokens. Two parallel requests can both pass the check.
- Missing idempotency keys on payment and transfer endpoints.
- Workflow steps that can be skipped or replayed (pay, then cancel, then ship).

## APIs: GraphQL, WebSockets, RPC

- GraphQL: authorization on every resolver and field, not only at the top query; sensitive fields added to existing types; introspection in production if the schema is private; depth, complexity and batching limits.
- WebSockets: authentication on connect and authorization on every message, `Origin` checked on the handshake, no trust in client-sent user IDs.
- gRPC and internal RPC: services exposed beyond the internal network, missing authentication between services, reflection enabled in production.
- Responses returning more fields than needed (`SELECT *`, whole ORM objects serialised), including hashes, tokens and other users' personal data.
- Error responses that leak stack traces, SQL, internal paths or upstream error messages.

## Secrets and cryptography

- Hard-coded keys, tokens, passwords or connection strings, including in tests and example files that ship.
- Secrets passed through command-line arguments or written to logs.
- Weak or homemade cryptography, static IVs, ECB mode, MD5 or SHA-1 for passwords, missing constant-time comparison for tokens and signatures.
- Random values for security purposes from non-cryptographic generators.
- Webhook signatures not verified, or verified over a re-serialised body instead of the raw body.

## Dependencies

- New dependency: is it the package you think it is (typosquatting), is it maintained, does it need install scripts?
- Version ranges widened, lockfile changes not matching the manifest change.
- Registry or source changed (git URLs, alternative registries).
- A version with a published advisory (use `osv-scanner` if installed).

## CI/CD

- `pull_request_target` or `workflow_run` workflows that check out and run code from the pull request head.
- `permissions:` missing (defaults may be write) or broader than needed.
- Third-party actions referenced by tag or branch instead of a full commit SHA.
- Untrusted input (`github.event.pull_request.title`, branch names, issue bodies) interpolated into `run:` scripts with `${{ }}`.
- Secrets exposed to steps that run untrusted code, or printed.
- Self-hosted runners used for public pull requests.
- Caches and artifacts shared between untrusted and trusted workflows (cache poisoning).

## Infrastructure

- Containers: `privileged`, host network, host PID, Docker socket mounts, running as root without need.
- Dockerfiles: base images without a fixed tag or digest, `curl ... | sh` or `wget ... | bash` during build, secrets in `ARG`, `ENV` or copied files (they stay in image layers).
- Kubernetes: new Services of type LoadBalancer or NodePort, missing NetworkPolicy, broad RBAC, secrets in ConfigMaps, `hostPath` volumes.
- Terraform and other IaC: security groups or firewall rules open to `0.0.0.0/0` or `::/0` on admin or database ports, public buckets or snapshots, encryption turned off, IAM wildcards in actions or resources, new public endpoints, state files with secrets.

## LLM and agent integrations

- Untrusted content (user input, web pages, documents, tickets, emails, tool results) placed into a prompt that also controls tool use.
- Tools with more reach than the task needs: unrestricted file access, shell, arbitrary HTTP, database writes.
- Model output used directly as a query, command, path, URL or HTML.
- Irreversible actions (send, delete, pay, deploy) without a human approval step.
- Rendering model output as Markdown with images or links (data exfiltration through URLs).
- MCP servers added without a pinned version, or with tokens in plain configuration; hooks or helper commands added to agent settings in the repository.
- Instructions in tool descriptions or system prompts that can be changed by a third party.
- One shared credential for the agent across users, so a low-privilege user reaches high-privilege data through it.

## Framework notes

- **Django:** `raw()`, `extra()` and `RawSQL` with formatting; `mark_safe` and `|safe`; `@csrf_exempt`; `DEBUG = True`; `ALLOWED_HOSTS = ["*"]`; querysets not filtered by the request user.
- **Flask and FastAPI:** `render_template_string` with user input; missing `Depends` for auth on new routes; `send_file` with user paths; CORS middleware with `allow_origins=["*"]` and credentials.
- **Express and Node:** routes registered before the auth middleware; `res.redirect(req.query...)`; `express.static` on upload folders; `child_process.exec`; `eval`, `vm`; body parsers without size limits.
- **Next.js and React:** server actions and API routes without auth checks; secrets in variables with the `NEXT_PUBLIC_` prefix; `dangerouslySetInnerHTML`.
- **Spring:** `permitAll()` added or matchers reordered in the security config; `@PreAuthorize` missing on new methods; XML parsers without XXE protection; actuator endpoints exposed; SpEL with user input.
- **Rails:** `permit!` and missing strong parameters; `html_safe` and `raw`; `find` without scoping to the current user; `skip_before_action` for authentication or CSRF.
- **PHP and Laravel:** `unserialize`, `include` or `require` with user input; `$guarded = []` mass assignment; raw queries with interpolation; `{!! !!}` unescaped output.
- **Go:** `text/template` instead of `html/template` for HTML; `filepath.Join` without a prefix check; `InsecureSkipVerify`; missing `http.MaxBytesReader`.
