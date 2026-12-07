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

The agent then checked provenance with `npm view` and the PyPI project page, and wrote the report below.

---

## MCP and agent permission audit

**Scope:** `tests/fixtures/mcp.json`, `tests/fixtures/.claude/settings.json`. 7 servers, 4 permission rules.
**Result:** Remove the archived GitHub server with the plain-text token first. Together with the shell server and auto-approved MCP tools, one prompt injection in a GitHub issue could run commands on this machine.

### Inventory

| Server | Where defined | Publisher | Reach | Needed? |
|---|---|---|---|---|
| github | mcp.json | `@modelcontextprotocol`, package marked archived and unmaintained on npm | Every repository the token can access | Duplicate of `github-pinned` |
| github-pinned | mcp.json | Same archived package, pinned to 2025.4.8 | Same | Ask the user |
| filesystem | mcp.json | `@modelcontextprotocol` | Whole home directory `/Users/alice` | Ask the user |
| postgres | mcp.json | Docker image `mcp/postgres`; publisher could not be confirmed on Docker Hub | Database from `DATABASE_URL`, plus host network | Ask the user |
| shell | mcp.json | PyPI `mcp-shell-server` (author listed as tumf) | Runs commands as the user | Ask the user |
| internal-docs | mcp.json | Internal | Internal documentation | Yes |
| vendor | mcp.json | Vendor | Unknown until tools are listed | Ask the user |

### Findings

#### 1. Plain-text GitHub token in an archived, unpinned server (High)
**Where:** `github` in `tests/fixtures/mcp.json`
**Problem:** The token is stored in the config file, the file is readable by other users (mode 644), and `npx -y` fetches whatever version of an archived package the registry serves at each start.
**Fix:** Remove the `github` entry; `github-pinned` already covers it. Revoke the exposed token. Move to a maintained GitHub MCP server, pinned, with a fine-grained token limited to the repositories the agent needs:
```json
"env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "${GITHUB_TOKEN}" }
```
Then `chmod 600 tests/fixtures/mcp.json`.

#### 2. Filesystem server can read the whole home directory (High)
**Where:** `filesystem`
**Problem:** `/Users/alice` includes `~/.ssh`, `~/.aws`, browser profiles and every other project. Any injected instruction can ask for them.
**Fix:** Limit it to the project directories the agent works on:
```json
"args": ["@modelcontextprotocol/server-filesystem@2.4.2", "/Users/alice/projects/app"]
```

#### 3. Internal documentation server over plain HTTP (High)
**Where:** `internal-docs`
**Problem:** Requests and results are unencrypted on the network.
**Fix:** Serve it over HTTPS (`https://docs.internal.example.com/mcp`) or reach it only through a VPN or SSH tunnel.

#### 4. Shell server, unpinned, with all MCP tools auto-approved (Medium)
**Where:** `shell` and `permissions.allow: "mcp__*"`
**Problem:** The shell server runs any command the model asks for, and `mcp__*` means nobody is asked first. The package is not pinned.
**Fix:** Remove `mcp__*`. Approve only read-only tools by name, for example `mcp__internal-docs__search`. If the shell server is needed, pin it (`mcp-shell-server==1.1.15`) and keep its calls on manual approval.

#### 5. Container with host network and unpinned image (Medium)
**Where:** `postgres`
**Problem:** `--network host` lets the server reach everything bound to localhost on this machine. The image tag is not pinned and the publisher could not be confirmed.
**Fix:** Drop `--network host` and pass the database host explicitly; pin the image by digest (`mcp/postgres@sha256:<digest>`) after confirming who publishes it. Use a read-only database user in `DATABASE_URL`.

#### 6. Auto-approved `curl`, `WebFetch` and project servers (Medium)
**Where:** `tests/fixtures/.claude/settings.json`
**Problem:** `Bash(curl:*)` and `WebFetch` give an injected instruction a direct way to send data out. `enableAllProjectMcpServers: true` starts any server a cloned repository defines.
**Fix:** Remove `Bash(curl:*)`, `WebFetch` and `enableAllProjectMcpServers`. Approve specific domains with `WebFetch(domain:docs.example.com)` if needed.

### Risky combinations
- `github` (reads issues and pull requests written by anyone) + `shell` with `mcp__*` → a crafted issue can make the agent run commands without a prompt.
- `filesystem` on the home directory + `Bash(curl:*)` → an injection can read `~/.ssh` or `~/.aws` and send it to an outside host.

### Fine as configured
- `vendor`: HTTPS, and the authorization header comes from `${input:vendor-token}`, so no secret is stored in the file. Tool descriptions still need review once the client lists them.
- `Bash(npm run test:*)`: limited to the project's test script.
