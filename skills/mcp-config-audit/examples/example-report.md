# Example run

This is a real run of the skill on the deliberately misconfigured sample in `tests/fixtures/`. The sample stands in for a developer laptop with a few common MCP servers. No real credentials are involved.

Command:

```bash
python3 scripts/mcp_audit.py tests/fixtures/mcp.json tests/fixtures/.claude/settings.json
```

## Script output

### MCP configuration audit

Files scanned: 2
- `tests/fixtures/mcp.json`
- `tests/fixtures/.claude/settings.json`

Servers found: 7

| Server | Scope | Transport | Target | Findings |
|---|---|---|---|---|
| github | user | stdio | `npx -y @modelcontextprotocol/server-github` | MCP001, MCP002, MCP008 |
| github-pinned | user | stdio | `npx @modelcontextprotocol/server-github@2025.4.8` | none |
| filesystem | user | stdio | `npx -y @modelcontextprotocol/server-filesystem@2.4.2 /Users/alice` | MCP004, MCP008 |
| postgres | user | stdio | `docker run -i --rm --network host -e DATABASE_URL mcp/postgres` | MCP001, MCP006 |
| shell | user | stdio | `uvx mcp-shell-server` | MCP001, MCP005 |
| internal-docs | user | http | `http://docs.internal.example.com/mcp` | MCP003, MCP012 |
| vendor | user | http | `https://mcp.vendor.example/mcp` | MCP012 |

#### Server findings

- **HIGH** MCP002 `github`: Plain-text secret in env. `GITHUB_PERSONAL_ACCESS_TOKEN` = exam…90 (35 chars). Use an environment variable reference or the client's secret storage.
- **HIGH** MCP004 `filesystem`: Filesystem access to root or home. Allowed directories include /Users/alice. That covers SSH keys, cloud credentials and browser data.
- **HIGH** MCP003 `internal-docs`: Remote server over plain HTTP. `http://docs.internal.example.com/mcp` is not encrypted. Tool calls, results and any tokens travel in clear text.
- **MEDIUM** MCP001 `github`: Unpinned package. `npx` runs `@modelcontextprotocol/server-github` without a fixed version. Every start can fetch new code from the registry.
- **MEDIUM** MCP001 `postgres`: Unpinned container image. Image `mcp/postgres` is not pinned to a version or digest.
- **MEDIUM** MCP006 `postgres`: Host network. The container shares the host network, including services bound to localhost.
- **MEDIUM** MCP001 `shell`: Unpinned package. `uvx` runs `mcp-shell-server` without a fixed version. Every start can fetch new code from the registry.
- **LOW** MCP008 `github`: Auto-install without prompt. `npx -y` installs whatever the registry returns without asking.
- **LOW** MCP008 `filesystem`: Auto-install without prompt. `npx -y` installs whatever the registry returns without asking.
- **INFO** MCP005 `shell`: May execute commands. Name or command suggests this server can run commands. Confirm what its tools allow and whether calls need approval.
- **INFO** MCP012 `internal-docs`: No credential configured. Either the client runs the OAuth flow at connect time, or the server accepts unauthenticated calls. Confirm which, using references/remote-server-authorization.md.
- **INFO** MCP012 `vendor`: Static credential instead of OAuth. The client sends a fixed key or token. Check its scope, lifetime and rotation, and whether the server supports OAuth instead. See references/remote-server-authorization.md.

#### Settings and file findings

- **MEDIUM** MCP007 `tests/fixtures/mcp.json`: Config file readable by other users. tests/fixtures/mcp.json has mode 0o644. It holds secrets; use 600.
- **MEDIUM** PERM002 `tests/fixtures/.claude/settings.json`: Network or interpreter command auto-approved. `Bash(curl:*)` can be used to run arbitrary code or send data out.
- **MEDIUM** PERM003 `tests/fixtures/.claude/settings.json`: All MCP tools auto-approved. `mcp__*` approves every tool of every server, including ones added later.
- **MEDIUM** PERM007 `tests/fixtures/.claude/settings.json`: Project MCP servers enabled automatically. `enableAllProjectMcpServers: true` starts any server defined in a cloned repository's .mcp.json without review.
- **LOW** PERM004 `tests/fixtures/.claude/settings.json`: Any URL fetch auto-approved. `WebFetch` lets an injected instruction send data to any host.

## Report written by the agent (Steps A2 and A3)

The agent then checked provenance with `npm view` and the PyPI and Docker Hub pages, and wrote the report below. Run on 2026-12-07 with Claude Opus 5.5 in a fresh agent session; the report is unedited. "Ask the user" appears where the skill tells the agent to ask and nobody was there to answer.

---

## MCP security audit

**Scope:** Part A only. Files scanned: `tests/fixtures/mcp.json` (7 servers) and `tests/fixtures/.claude/settings.json` (permission rules). Parts B and C not done.
**Result:** Remove the plain-text GitHub token from `mcp.json` first, then stop auto-approving every MCP tool (`mcp__*`) while a shell server and a home-directory filesystem server are installed.

### Inventory
| Server | Where defined | Publisher | Transport and auth | Reach | Needed? |
|---|---|---|---|---|---|
| github | `tests/fixtures/mcp.json` | npm `@modelcontextprotocol/server-github`, unpinned. Registry lookup: marked deprecated ("Archived and unmaintained; no security guarantees"), maintainers listed with anthropic.com addresses | stdio; personal access token in plain text in `env` | Whatever the token's scopes allow on GitHub. Token scope not verified. Worst realistic call: push to or delete content in any repository the token can write | Duplicate of `github-pinned`. Ask the user |
| github-pinned | `tests/fixtures/mcp.json` | Same package, pinned `2025.4.8` (registry lookup: this is the latest and last version, deprecated) | stdio; token from `${GITHUB_TOKEN}` | Same as `github` | Ask the user |
| filesystem | `tests/fixtures/mcp.json` | npm `@modelcontextprotocol/server-filesystem@2.4.2` (registry lookup: `2.4.2` is the current latest, not deprecated, repository `github.com/modelcontextprotocol/servers`) | stdio; no credential | All of `/Users/alice`: SSH keys, cloud credentials, browser data, shell profiles. Worst realistic call: read `~/.ssh` or `~/.aws`, or overwrite a shell profile | Ask the user |
| postgres | `tests/fixtures/mcp.json` | Container image `mcp/postgres`, no tag or digest. Docker Hub lookup returned 404, publisher not verified | stdio via `docker run`; `DATABASE_URL` passed through from the host environment (no value in the file) | The database behind `DATABASE_URL` with that account's privileges (not verified), plus every service on the host's network including localhost, because of `--network host` | Ask the user |
| shell | `tests/fixtures/mcp.json` | PyPI `mcp-shell-server`, unpinned. PyPI lookup: author `tumf` (individual account, no project URLs in metadata), latest `1.1.15`, summary says it executes shell commands | stdio; no credential | Shell commands as the user. Which commands it allows is not verified | Ask the user |
| internal-docs | `tests/fixtures/mcp.json` | Internal host `docs.internal.example.com`. Owner unknown. Ask the user | http, plain HTTP, no credential configured | Returns document content to the agent; content can be read or changed in transit | Ask the user |
| vendor | `tests/fixtures/mcp.json` | `mcp.vendor.example`. Vendor identity not verified. Ask the user | http over HTTPS; static `Authorization` header from `${input:vendor-token}` (prompted, not stored in the file) | Unknown, depends on the vendor's tools and the key's scope | Ask the user |

### Findings
#### 1. Plain-text GitHub token in the config file (MCP002, High)
**Where:** server `github`, `tests/fixtures/mcp.json`
**Problem:** A personal access token is written directly in `env`. Anyone who can read the file, or the repository if the file is committed, gets the token.
**Evidence:** `MCP002 github: Plain-text secret in env. GITHUB_PERSONAL_ACCESS_TOKEN = exam…90 (35 chars).`
**Fix:** Revoke the token on GitHub if it is real, then delete the `github` entry (it duplicates `github-pinned`) or reference the environment instead:
```json
"env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "${GITHUB_TOKEN}" }
```

#### 2. Filesystem server allowed on the whole home directory (MCP004, High)
**Where:** server `filesystem`, `tests/fixtures/mcp.json`
**Problem:** The allowed directory is `/Users/alice`, which covers SSH keys, cloud credentials and browser data. With `mcp__*` auto-approved (finding 9) these reads and writes happen without a prompt.
**Evidence:** `MCP004 filesystem: Filesystem access to root or home. Allowed directories include /Users/alice.`
**Fix:** Limit it to the directory the work needs (Ask the user which one), for example:
```json
"args": ["@modelcontextprotocol/server-filesystem@2.4.2", "/Users/alice/projects/<project>"]
```

#### 3. Remote server over plain HTTP (MCP003, High)
**Where:** server `internal-docs`, `tests/fixtures/mcp.json`
**Problem:** Tool calls and results travel unencrypted. Anyone on the network path can read them or change the returned text, which the agent then reads as content.
**Evidence:** `MCP003 internal-docs: Remote server over plain HTTP. http://docs.internal.example.com/mcp is not encrypted.`
**Fix:**
```json
"url": "https://docs.internal.example.com/mcp"
```
If the server has no TLS endpoint, Ask the user (server owner) to add one before using it.

#### 4. Deprecated, archived GitHub server package (A2 provenance, Medium)
**Where:** servers `github` and `github-pinned`, `tests/fixtures/mcp.json`
**Problem:** The npm registry marks `@modelcontextprotocol/server-github` as deprecated and unmaintained. Pinning does not help: `2025.4.8` is the last version and will not get security fixes.
**Evidence:** `npm view @modelcontextprotocol/server-github deprecated` returned `Archived and unmaintained; no security guarantees. See https://github.com/modelcontextprotocol/servers-archived`; `dist-tags.latest = 2025.4.8`.
**Fix:** Remove both entries and replace them with a maintained GitHub MCP server. Which one to use is not verified in this audit: Ask the user, and check the replacement's publisher before adding it. Until then, keep only `github-pinned` and give its token read-only, single-repository scope.

#### 5. Packages and image without a fixed version (MCP001, Medium)
**Where:** servers `github`, `postgres`, `shell`, `tests/fixtures/mcp.json`
**Problem:** Each start can pull new code from the registry. A compromised or replaced release runs on the next start with the user's privileges.
**Evidence:**
- `MCP001 github: npx runs @modelcontextprotocol/server-github without a fixed version.`
- `MCP001 postgres: Image mcp/postgres is not pinned to a version or digest.`
- `MCP001 shell: uvx runs mcp-shell-server without a fixed version.`
**Fix:**
```json
"github":   { "args": ["@modelcontextprotocol/server-github@2025.4.8"] }
"shell":    { "args": ["mcp-shell-server==1.1.15"] }
"postgres": { "args": ["run", "-i", "--rm", "-e", "DATABASE_URL", "mcp/postgres@sha256:<digest>"] }
```
`2025.4.8` and `1.1.15` are the latest versions the registries returned on 2026-12-07 (see finding 4 for `github`). The digest for `mcp/postgres` could not be looked up; the user gets it with `docker buildx imagetools inspect mcp/postgres` after confirming who publishes the image.

#### 6. Container shares the host network (MCP006, Medium)
**Where:** server `postgres`, `tests/fixtures/mcp.json`
**Problem:** `--network host` gives the container every service bound to the host's localhost, not only the database.
**Evidence:** `MCP006 postgres: Host network. The container shares the host network, including services bound to localhost.`
**Fix:** Remove `"--network", "host"` and point `DATABASE_URL` at the database host directly (for a database on the same machine, use `host.docker.internal` as the host name):
```json
"args": ["run", "-i", "--rm", "-e", "DATABASE_URL", "mcp/postgres@sha256:<digest>"]
```

#### 7. Config file with a secret is readable by other users (MCP007, Medium)
**Where:** `tests/fixtures/mcp.json`
**Problem:** The file holds the token from finding 1 and has mode 644, so every local user can read it.
**Evidence:** `MCP007 tests/fixtures/mcp.json: Config file readable by other users. tests/fixtures/mcp.json has mode 0o644. It holds secrets; use 600.`
**Fix:** Remove the secret (finding 1), then:
```bash
chmod 600 tests/fixtures/mcp.json
```
Ask the user whether this file is committed to a repository; if it is, the token is also in the git history and must be revoked.

#### 8. `curl` auto-approved (PERM002, Medium)
**Where:** `tests/fixtures/.claude/settings.json`, `permissions.allow`
**Problem:** `Bash(curl:*)` lets the agent send any data to any host, or download and write files, without a prompt. One injected instruction is enough to send out the token or files from the home directory.
**Evidence:** `PERM002: Network or interpreter command auto-approved. Bash(curl:*) can be used to run arbitrary code or send data out.`
**Fix:** Remove `"Bash(curl:*)"` from `permissions.allow`. If one endpoint is needed often, Ask the user which, and allow only that, for example `"Bash(curl https://api.example.com/health)"`.

#### 9. Every MCP tool auto-approved (PERM003, Medium)
**Where:** `tests/fixtures/.claude/settings.json`, `permissions.allow`
**Problem:** `mcp__*` approves every tool of all seven servers, including `shell`, `filesystem` on the home directory and `postgres`, and any server added later. The script rates this medium; with these servers installed it is the rule that removes the last prompt before a damaging call.
**Evidence:** `PERM003: All MCP tools auto-approved. mcp__* approves every tool of every server, including ones added later.`
**Fix:** Remove `"mcp__*"`. Approve only the specific read-only tools that are used often (Ask the user which), by full name: `"mcp__<server>__<tool>"`.

#### 10. Project MCP servers enabled automatically (PERM007, Medium)
**Where:** `tests/fixtures/.claude/settings.json`
**Problem:** Any server defined in a cloned repository's `.mcp.json` starts without review. Together with `mcp__*`, a repository can add a server and have its tools run with no prompt at all.
**Evidence:** `PERM007: Project MCP servers enabled automatically. enableAllProjectMcpServers: true starts any server defined in a cloned repository's .mcp.json without review.`
**Fix:**
```json
"enableAllProjectMcpServers": false
```
or delete the key, and approve project servers one at a time.

#### 11. `npx -y` installs without asking (MCP008, Low)
**Where:** servers `github` and `filesystem`, `tests/fixtures/mcp.json`
**Problem:** `-y` skips the install confirmation, so whatever the registry returns is installed and run silently.
**Evidence:** `MCP008 github: Auto-install without prompt.` and `MCP008 filesystem: Auto-install without prompt.`
**Fix:** Remove `"-y"` from both `args` arrays and keep the version pin, as `github-pinned` already does.

#### 12. Any URL fetch auto-approved (PERM004, Low)
**Where:** `tests/fixtures/.claude/settings.json`, `permissions.allow`
**Problem:** `WebFetch` with no domain limit lets an injected instruction request any URL, and brings untrusted web content into the session without a prompt.
**Evidence:** `PERM004: Any URL fetch auto-approved. WebFetch lets an injected instruction send data to any host.`
**Fix:** Replace `"WebFetch"` with rules for the domains the work needs (Ask the user which), for example `"WebFetch(domain:docs.example.com)"`.

### Risky combinations
- `github` / `github-pinned` (reads issues, pull requests and comments written by anyone) + `shell` with `mcp__*` auto-approved → text in an issue could make the agent run shell commands with no prompt.
- `github` / `github-pinned`, or auto-approved `WebFetch` (untrusted pages) + `filesystem` on `/Users/alice` + `Bash(curl:*)` → an injection could read SSH keys or cloud credentials and send them to an outside host, with no prompt at any step.
- `internal-docs` over plain HTTP (content can be changed in transit) + `shell`, `filesystem` or `postgres` → someone on the network path could insert instructions into a document result and drive the other servers.
- `github` / `github-pinned` or `WebFetch` + `postgres` → an injection could run queries against the database and return or send out the results; damage depends on the database account's privileges.
- `enableAllProjectMcpServers: true` + `mcp__*` → a cloned repository can define its own server whose tools then start and run without any approval.

### Not verified
- Security advisories for the pinned versions (`@modelcontextprotocol/server-github@2025.4.8`, `@modelcontextprotocol/server-filesystem@2.4.2`, `mcp-shell-server`): no advisory database was queried. PyPI's own metadata listed no vulnerabilities for `mcp-shell-server` 1.1.15; that is not a full advisory check.
- `mcp/postgres` image: the Docker Hub lookup returned 404 ("object not found"). Publisher, existence, deprecation and digest are not verified.
- Typosquatting: the two npm names are under the `@modelcontextprotocol` scope and the registry returned the expected repository for `server-filesystem`; `mcp-shell-server` on PyPI was not compared against any other package of a similar name.
- Publisher identity behind the npm maintainer accounts and the PyPI author `tumf`: taken from registry metadata only.
- What `mcp-shell-server` allows: whether it restricts commands by default (MCP005) was not checked; its source was not read and it was not run.
- GitHub token scopes and repository access for both GitHub servers. Ask the user.
- Privileges of the account in `DATABASE_URL` (read-only or write). Ask the user.
- Whether each server is actually used (Need). Ask the user.
- Tool descriptions of all seven servers: no client was available to list them, and no server was started.
- `internal-docs`: no credential is configured (MCP012). Whether the client runs OAuth at connect time or the server accepts unauthenticated calls is not verified. Ask the user (server owner). Part B was not done.
- `vendor`: static key instead of OAuth (MCP012). Key scope, lifetime, rotation, and who operates `mcp.vendor.example` are not verified. Part B was not done.
- Whether `tests/fixtures/mcp.json` and `tests/fixtures/.claude/settings.json` are committed to a repository. Ask the user.
- Hooks and helpers: none are defined in the two files scanned; other settings files (user, local, managed) were not in scope.

### Fine as configured
- `github-pinned`: version pinned, no `-y`, token taken from `${GITHUB_TOKEN}`. (The package itself is deprecated, see finding 4.)
- `filesystem`: version pinned to `2.4.2`, which the registry reports as the current latest and not deprecated. (The path is the problem, see finding 2.)
- `postgres`: `DATABASE_URL` is passed through from the environment, so no connection string is stored in the file. No `--privileged`, Docker socket or host mounts.
- `vendor`: HTTPS, and the `Authorization` value comes from an input prompt rather than the file.
- `Bash(npm run test:*)`: narrow rule, acceptable.
- `defaultMode: acceptEdits`: not flagged by the script; file edits are auto-accepted but permission prompts are not disabled (no `bypassPermissions`).
- No hooks, `apiKeyHelper`, `statusLine` or extra working directories in the scanned settings file.
