# Checklist by category

Use this as a reminder of what to look for in Step 3 of `SKILL.md`. It is not a list to copy into the report.

## Entry points and access control

- New route or handler: which middleware applies? Is it inside the authenticated router or registered outside it?
- Authorization is checked on the object, not only on the role: `GET /invoices/:id` must check that the invoice belongs to the caller's account or tenant.
- Tenancy filters on every query that reads or writes shared tables.
- Mass assignment: request bodies bound directly to models (role, is_admin, owner_id, price fields).
- Changes to session or token handling: expiry, rotation, signature verification, `alg` handling for JWT, cookie flags.
- Debug, admin or test endpoints that ship to production.

## Untrusted data to sinks

- SQL built with string formatting or concatenation, including ORDER BY and LIMIT parts and raw query helpers in ORMs.
- Shell: `exec`, `system`, `subprocess(..., shell=True)`, backticks, `child_process.exec`, string-built arguments to `spawn`.
- Paths: user input joined into file paths without normalisation and a base-directory check; archive extraction (zip slip).
- Templates and HTML: disabled auto-escaping, `dangerouslySetInnerHTML`, `|safe`, `v-html`, server-side template injection.
- Redirects to user-supplied URLs.
- Outbound requests to user-supplied URLs (SSRF): internal hosts, `169.254.169.254`, `localhost`, DNS rebinding, redirects followed.
- Deserialization of untrusted data: `pickle`, `yaml.load` without a safe loader, Java native serialization, `BinaryFormatter`.
- Regular expressions built from input, or catastrophic backtracking on input.
- Log lines that include secrets, tokens or personal data.

## Secrets and cryptography

- Hard-coded keys, tokens, passwords or connection strings, including in tests and example files that ship.
- Secrets passed through command-line arguments or written to logs.
- Weak or homemade cryptography, static IVs, ECB mode, MD5 or SHA-1 for passwords, missing constant-time comparison for tokens.
- Random values for security purposes from non-cryptographic generators.

## Dependencies

- New dependency: is it the package you think it is (typosquatting), is it maintained, does it need install scripts?
- Version ranges widened, lockfile changes not matching the manifest change.
- Registry or source changed (git URLs, alternative registries).

## CI/CD

- `pull_request_target` or `workflow_run` workflows that check out and run code from the pull request head.
- `permissions:` missing (defaults may be write) or broader than needed.
- Third-party actions referenced by tag or branch instead of a full commit SHA.
- Untrusted input (`github.event.pull_request.title`, branch names, issue bodies) interpolated into `run:` scripts with `${{ }}`.
- Secrets exposed to steps that run untrusted code, or printed.
- Self-hosted runners used for public pull requests.

## Infrastructure

- Containers: `privileged`, host network, host PID, Docker socket mounts, running as root without need.
- Kubernetes: new Services of type LoadBalancer or NodePort, missing NetworkPolicy, broad RBAC, secrets in ConfigMaps.
- Cloud IAM: wildcards in actions or resources, public buckets, new public endpoints.

## LLM and agent integrations

- Untrusted content (user input, web pages, documents, tickets, emails, tool results) placed into a prompt that also controls tool use.
- Tools with more reach than the task needs: unrestricted file access, shell, arbitrary HTTP, database writes.
- Model output used directly as a query, command, path, URL or HTML.
- Irreversible actions (send, delete, pay, deploy) without a human approval step.
- Rendering model output as Markdown with images or links (data exfiltration through URLs).
- MCP servers added without a pinned version, or with tokens in plain configuration.
- Instructions in tool descriptions or system prompts that can be changed by a third party.
