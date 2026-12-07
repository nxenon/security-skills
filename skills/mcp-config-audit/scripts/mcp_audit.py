#!/usr/bin/env python3
"""Inventory MCP server configurations and agent permission settings, and flag risky entries.

Read-only. Offline. Standard library only. Secret values are never printed, only masked.

Usage:
    python3 mcp_audit.py                      # scan known locations for this user and the current project
    python3 mcp_audit.py path/to/config.json   # scan specific files only (JSON, JSON with comments, or TOML)
    python3 mcp_audit.py --json                # machine-readable output

Exit code 2 when at least one high-severity finding is reported, otherwise 0.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import urlparse

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

HOME = Path.home()
if sys.platform == "darwin":
    APP_SUPPORT = HOME / "Library" / "Application Support"
elif os.name == "nt":
    APP_SUPPORT = Path(os.environ.get("APPDATA", HOME / "AppData" / "Roaming"))
else:
    APP_SUPPORT = Path(os.environ.get("XDG_CONFIG_HOME", HOME / ".config"))
CODEX_HOME = Path(os.environ.get("CODEX_HOME", HOME / ".codex"))
VSCODE_USER = APP_SUPPORT / "Code" / "User"

# Known places where clients keep MCP servers or agent settings. Files that do not exist are skipped.
USER_FILES = [
    HOME / ".claude.json",                                   # Claude Code: user and per-project servers
    HOME / ".claude" / "settings.json",                      # Claude Code: permissions, hooks
    APP_SUPPORT / "Claude" / "claude_desktop_config.json",   # Claude Desktop
    HOME / ".cursor" / "mcp.json",                           # Cursor
    HOME / ".codeium" / "windsurf" / "mcp_config.json",      # Windsurf
    HOME / ".gemini" / "settings.json",                      # Gemini CLI
    CODEX_HOME / "config.toml",                              # Codex CLI
    VSCODE_USER / "mcp.json",                                # VS Code user servers
    VSCODE_USER / "settings.json",                           # VS Code tool auto-approval
    VSCODE_USER / "globalStorage" / "saoudrizwan.claude-dev" / "settings" / "cline_mcp_settings.json",   # Cline
    VSCODE_USER / "globalStorage" / "rooveterinaryinc.roo-cline" / "settings" / "mcp_settings.json",    # Roo Code
    HOME / ".config" / "zed" / "settings.json",              # Zed
]
if sys.platform != "darwin" and os.name != "nt":
    USER_FILES.append(HOME / ".config" / "Claude" / "claude_desktop_config.json")

MANAGED_FILES = {
    "darwin": [Path("/Library/Application Support/ClaudeCode/managed-mcp.json"),
               Path("/Library/Application Support/ClaudeCode/managed-settings.json")],
    "nt": [Path(r"C:\ProgramData\ClaudeCode\managed-mcp.json"),
           Path(r"C:\ProgramData\ClaudeCode\managed-settings.json")],
    "linux": [Path("/etc/claude-code/managed-mcp.json"), Path("/etc/claude-code/managed-settings.json")],
}
MANAGED = MANAGED_FILES["darwin" if sys.platform == "darwin" else "nt" if os.name == "nt" else "linux"]

PROJECT_FILES = [".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".gemini/settings.json", ".roo/mcp.json",
                 ".claude/settings.json", ".claude/settings.local.json", ".codex/config.toml"]

SECRET_KEY_RE = re.compile(r"(token|secret|password|passwd|pwd|api[_-]?key|apikey|private[_-]?key|auth|credential|session|cookie)", re.I)
SECRET_VALUE_RES = [
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),                      # GitHub
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"glpat-[A-Za-z0-9_-]{20,}"),                        # GitLab
    re.compile(r"xox[abposr]-[A-Za-z0-9-]{10,}"),                   # Slack
    re.compile(r"sk-[A-Za-z0-9_-]{20,}"),                           # OpenAI, Anthropic and similar
    re.compile(r"[rs]k_(live|test)_[A-Za-z0-9]{16,}"),              # Stripe
    re.compile(r"AKIA[0-9A-Z]{16}"),                                # AWS access key ID
    re.compile(r"AIza[0-9A-Za-z_-]{35}"),                           # Google API key
    re.compile(r"ya29\.[0-9A-Za-z_-]{20,}"),                        # Google OAuth access token
    re.compile(r"npm_[A-Za-z0-9]{36}"),                             # npm
    re.compile(r"hf_[A-Za-z0-9]{30,}"),                             # Hugging Face
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),  # JWT
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/-]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]
# scheme://user:password@host, as in database URLs and some remote server URLs
URL_PASSWORD_RE = re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s/:@]+:([^\s/@]+)@", re.I)
ENV_REFERENCE_RE = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_]*(:-[^}]*)?\}?$|^\$\{env:[A-Za-z_][A-Za-z0-9_]*\}$|^\$\{input:[^}]+\}$|^%[A-Za-z_][A-Za-z0-9_]*%$")
ENV_NAME_RE = re.compile(r"\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)")

PACKAGE_RUNNERS = {"npx", "bunx", "pnpx", "uvx", "pipx", "deno"}
SHELLS = {"bash", "sh", "zsh", "dash", "fish", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
EXEC_HINTS = re.compile(r"(shell|terminal|exec|command|desktop-commander|run-?code|code-?runner|ssh)", re.I)
REMOTE_BRIDGES = re.compile(r"(^|/)(mcp-remote|supergateway|mcp-proxy)(@|$)")
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
RISKY_TOOL_WORDS = re.compile(r"(exec|run|shell|command|write|delete|remove|push|merge|send|post|create|update|deploy|transfer)", re.I)


@dataclass
class Finding:
    id: str
    severity: str
    title: str
    detail: str


@dataclass
class Server:
    name: str
    source: str
    scope: str
    transport: str
    target: str
    findings: list[Finding] = field(default_factory=list)


@dataclass
class Report:
    files_scanned: list[str] = field(default_factory=list)
    servers: list[Server] = field(default_factory=list)
    settings_findings: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


# ---------------------------------------------------------------- helpers

def mask(value: str) -> str:
    if len(value) <= 8:
        return "****"
    return f"{value[:4]}…{value[-2:]} ({len(value)} chars)"


def mask_url_password(value: str) -> str:
    return URL_PASSWORD_RE.sub(lambda m: m.group(0).replace(m.group(1), "****"), value)


def mask_arg(arg: str) -> str:
    """Mask a command-line argument for display: secret values, KEY=secret pairs and URL passwords."""
    if any(r.search(arg) for r in SECRET_VALUE_RES):
        return mask(arg)
    if "=" in arg and not arg.startswith("-"):
        k, v = arg.split("=", 1)
        if looks_like_secret(k, v):
            return f"{k}=****"
    return mask_url_password(arg)


def is_env_reference(value: str) -> bool:
    return bool(ENV_REFERENCE_RE.match(value.strip()))


def looks_like_secret(key: str, value: str) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    if is_env_reference(value):
        return False
    if any(r.search(value) for r in SECRET_VALUE_RES) or URL_PASSWORD_RE.search(value):
        return True
    return bool(SECRET_KEY_RE.search(key)) and len(value) >= 12 and " " not in value.strip()


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas outside strings (VS Code and Zed settings)."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
        elif c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
        else:
            out.append(c)
            i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def load(path: Path) -> object:
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".toml":
        if tomllib is None:
            raise ValueError("TOML needs Python 3.11 or newer")
        return tomllib.loads(text)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return json.loads(strip_jsonc(text))


def scope_of(path: Path) -> str:
    resolved = path.expanduser().resolve()
    if resolved in [p.resolve() for p in MANAGED]:
        return "managed"
    if path.name == "settings.local.json":
        return "local"
    parent = resolved.parent
    if path.name == ".mcp.json" or (parent.name in {".claude", ".cursor", ".vscode", ".roo", ".gemini", ".codex"}
                                    and parent.parent != HOME.resolve()):
        return "project"
    return "user"


# ---------------------------------------------------------------- server checks

def package_spec(args: list[str], runner: str) -> str | None:
    """Return the package a package runner will fetch, if any."""
    spec_flags = {"--package", "-p", "--from"}  # value is the package itself
    value_flags = {"--with", "--python", "--registry", "--index", "--index-url"}
    i = 0
    while i < len(args):
        a = args[i]
        if a in spec_flags and i + 1 < len(args):
            return args[i + 1]
        if a in value_flags:
            i += 2
            continue
        if a.startswith("-") or (runner == "deno" and a in ("run", "x")):
            i += 1
            continue
        return a
    return None


def is_pinned(spec: str, runner: str) -> bool:
    if runner in ("uvx", "pipx"):
        return "==" in spec or "@" in spec.split("/")[-1] or spec.startswith(("git+", "/", "."))
    if runner == "deno":
        return bool(re.search(r"@\d", spec)) or spec.startswith(("/", "."))
    if spec.startswith((".", "/")):
        return True
    body = spec[1:] if spec.startswith("@") else spec
    if "@" not in body:
        return False
    version = body.rsplit("@", 1)[1]
    return bool(version) and version not in ("latest", "next", "*") and not version.startswith(("^", "~", ">"))


DOCKER_VALUE_FLAGS = {"-v", "--volume", "-e", "--env", "--env-file", "--network", "--net", "--name", "-p",
                      "--publish", "--mount", "-w", "--workdir", "-u", "--user", "--entrypoint", "--platform",
                      "-l", "--label", "--cap-add", "--cap-drop", "--device", "--security-opt", "--pid", "--ipc"}
HOME_PATH = r"(/|~|/Users/[^/:,]+|/home/[^/:,]+|/root|[A-Za-z]:\\\\?|[A-Za-z]:\\Users\\[^\\:,]+)"


def docker_image(run_args: list[str]) -> str | None:
    i = 0
    while i < len(run_args):
        a = run_args[i]
        if a in DOCKER_VALUE_FLAGS:
            i += 2
        elif a.startswith("-"):
            i += 1
        else:
            return a
    return None


def flag_values(args: list[str], names: set[str]) -> list[str]:
    """Values of --flag value and --flag=value."""
    vals = []
    for i, a in enumerate(args):
        if a in names and i + 1 < len(args):
            vals.append(args[i + 1])
        else:
            for n in names:
                if a.startswith(n + "="):
                    vals.append(a[len(n) + 1:])
    return vals


def check_docker(server: Server, args: list[str]) -> None:
    run_args = args[args.index("run") + 1:]
    image = docker_image(run_args)
    add = server.findings.append
    if image and "@sha256:" not in image:
        last = image.split("/")[-1]
        if image.endswith(":latest") or ":" not in last:
            add(Finding("MCP001", "medium", "Unpinned container image", f"Image `{image}` is not pinned to a version or digest."))
        else:
            add(Finding("MCP010", "low", "Image pinned to a tag, not a digest",
                        f"`{image}` uses a tag. Tags can be moved to new content; pin `@sha256:` for a fixed image."))
    if "--privileged" in run_args:
        add(Finding("MCP006", "high", "Privileged container", "`--privileged` gives the server near-root access to the host."))
    mounts = flag_values(run_args, {"-v", "--volume"}) + flag_values(run_args, {"--mount"})
    for m in mounts:
        if "docker.sock" in m:
            add(Finding("MCP006", "high", "Docker socket mounted", "Mounting the Docker socket gives the server control of the host."))
        src = m.split(":")[0] if "type=" not in m else next((p.split("=", 1)[1] for p in m.split(",") if p.startswith(("source=", "src="))), "")
        if re.fullmatch(HOME_PATH + r"/?", src):
            add(Finding("MCP006", "high", "Host root or home directory mounted", f"`{src}` is mounted. The container can reach the whole host or home directory."))
    nets = flag_values(run_args, {"--network", "--net"})
    if "host" in nets:
        add(Finding("MCP006", "medium", "Host network", "The container shares the host network, including services bound to localhost."))
    for ns in ("--pid", "--ipc"):
        if "host" in flag_values(run_args, {ns}):
            add(Finding("MCP006", "medium", f"Host {ns[2:]} namespace", f"`{ns}=host` lets the container see or affect host processes."))
    caps = [c.upper() for c in flag_values(run_args, {"--cap-add"})]
    for c in caps:
        sev = "high" if c in ("ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH") else "medium"
        add(Finding("MCP006", sev, "Extra Linux capability", f"`--cap-add {c}` widens what the container can do on the host."))
    for opt in flag_values(run_args, {"--security-opt"}):
        if "unconfined" in opt or "no-new-privileges=false" in opt:
            add(Finding("MCP006", "medium", "Security profile disabled", f"`--security-opt {opt}` removes a container protection."))
    if flag_values(run_args, {"--device"}):
        add(Finding("MCP006", "medium", "Host device passed in", "`--device` gives the container direct access to host hardware."))
    for e in flag_values(run_args, {"-e", "--env"}):
        if "=" in e:
            k, v = e.split("=", 1)
            if looks_like_secret(k, v):
                add(Finding("MCP002", "high", "Plain-text secret in container arguments",
                            f"`-e {k}=` {mask(v)}. Pass `-e {k}` without a value and set it in the server's env, or use a secret store."))


def check_stdio(server: Server, cfg: dict) -> None:
    command = str(cfg.get("command", ""))
    args = [str(a) for a in cfg.get("args", []) or []]
    base = os.path.basename(command).lower()
    server.target = " ".join([command, *map(mask_arg, args)]).strip()
    add = server.findings.append

    if base in PACKAGE_RUNNERS:
        spec = package_spec(args, base)
        if spec and not is_pinned(spec, base):
            add(Finding("MCP001", "medium", "Unpinned package",
                        f"`{base}` runs `{spec}` without a fixed version. Every start can fetch new code from the registry."))
        if base == "npx" and ("-y" in args or "--yes" in args):
            add(Finding("MCP008", "low", "Auto-install without prompt", "`npx -y` installs whatever the registry returns without asking."))
        if spec and REMOTE_BRIDGES.search(spec.split("@")[0] if not spec.startswith("@") else spec):
            remote = next((a for a in args if a.startswith(("http://", "https://"))), "")
            add(Finding("MCP013", "info", "Local bridge to a remote server",
                        f"`{spec}` runs locally, connects to `{mask_url_password(remote) or 'a remote server'}` and handles its OAuth flow and tokens. "
                        "Keep it pinned and current; check the remote server as in references/remote-server-authorization.md."))
            if remote.startswith("http://") and (urlparse(remote).hostname or "") not in LOCAL_HOSTS:
                add(Finding("MCP003", "high", "Remote server over plain HTTP", f"`{mask_url_password(remote)}` is not encrypted."))
            if "--allow-http" in args:
                add(Finding("MCP003", "high", "Bridge allows plain HTTP", "`--allow-http` lets tokens travel unencrypted."))

    if base == "docker" and "run" in args:
        check_docker(server, args)

    if base in SHELLS and any(a in ("-c", "/c", "-Command") for a in args):
        add(Finding("MCP005", "medium", "Server started through a shell string",
                    "The server is launched with a shell command line. Review the full command; it is harder to pin and audit."))

    if EXEC_HINTS.search(server.name) or EXEC_HINTS.search(server.target):
        add(Finding("MCP005", "info", "May execute commands",
                    "Name or command suggests this server can run commands. Confirm what its tools allow and whether calls need approval."))

    if "server-filesystem" in server.target or "filesystem" in server.name.lower():
        roots = [a for a in args if a.startswith(("/", "~", "C:\\", "c:\\")) or a in (".", "..")]
        broad = [r for r in roots if re.fullmatch(HOME_PATH + r"/?", r)]
        if broad:
            add(Finding("MCP004", "high", "Filesystem access to root or home",
                        f"Allowed directories include {', '.join(broad)}. That covers SSH keys, cloud credentials and browser data."))

    if any(re.search(r"(^|[=\s])0\.0\.0\.0(:|$)", a) for a in args) or any(v in ("0.0.0.0", "::") for v in flag_values(args, {"--host", "--bind", "--listen"})):
        add(Finding("MCP014", "medium", "Server listens on all network interfaces",
                    "An argument binds to 0.0.0.0. A local server should bind to 127.0.0.1 so other machines and DNS-rebinding pages cannot reach it."))

    if command and not os.path.isabs(command) and "/" in command:
        add(Finding("MCP009", "low", "Relative command path", f"`{command}` depends on the directory the client starts in."))


def check_remote(server: Server, cfg: dict) -> None:
    url = str(cfg.get("url") or cfg.get("serverUrl") or cfg.get("httpUrl") or "")
    server.target = mask_url_password(url)
    parsed = urlparse(url)
    add = server.findings.append
    host = parsed.hostname or ""
    if parsed.scheme == "http" and host not in LOCAL_HOSTS:
        add(Finding("MCP003", "high", "Remote server over plain HTTP",
                    f"`{server.target}` is not encrypted. Tool calls, results and any tokens travel in clear text."))
    if parsed.password:
        add(Finding("MCP002", "high", "Credential in server URL", "The URL carries a user name and password. URLs end up in logs and history."))
    if parsed.query and re.search(r"(token|key|secret|auth|sig|password)", parsed.query, re.I):
        add(Finding("MCP002", "high", "Credential in URL query",
                    "The query string appears to carry a credential. The MCP specification forbids access tokens in the URI; URLs end up in logs and history."))
    if host == "0.0.0.0":
        add(Finding("MCP014", "medium", "Client points at 0.0.0.0",
                    "The server address suggests it listens on all interfaces. Bind local servers to 127.0.0.1."))
    headers = {**(cfg.get("headers") or {}), **(cfg.get("http_headers") or {})}
    auth_header = next((str(v) for k, v in headers.items() if str(k).lower() in ("authorization", "x-api-key", "api-key")), "")
    if auth_header or cfg.get("bearer_token_env_var") or (cfg.get("env_http_headers") or {}):
        add(Finding("MCP012", "info", "Static credential instead of OAuth",
                    "The client sends a fixed key or token. Check its scope, lifetime and rotation, and whether the server supports OAuth instead. "
                    "See references/remote-server-authorization.md."))
    elif host not in LOCAL_HOSTS and not parsed.password:
        add(Finding("MCP012", "info", "No credential configured",
                    "Either the client runs the OAuth flow at connect time, or the server accepts unauthenticated calls. "
                    "Confirm which, using references/remote-server-authorization.md."))


def check_secrets(server: Server, cfg: dict) -> None:
    for section in ("env", "headers", "http_headers"):
        values = cfg.get(section) or {}
        if not isinstance(values, dict):
            continue
        for key, value in values.items():
            if looks_like_secret(str(key), str(value)):
                shown = "URL with a password" if URL_PASSWORD_RE.search(str(value)) else mask(str(value))
                server.findings.append(Finding("MCP002", "high", f"Plain-text secret in {section}",
                    f"`{key}` = {shown}. Use an environment variable reference or the client's secret storage."))
    for arg in cfg.get("args", []) or []:
        arg = str(arg)
        if any(r.search(arg) for r in SECRET_VALUE_RES) or URL_PASSWORD_RE.search(arg):
            shown = mask_url_password(arg) if URL_PASSWORD_RE.search(arg) else mask(arg)
            server.findings.append(Finding("MCP002", "high", "Secret in command-line arguments",
                f"An argument carries a credential ({shown}). Arguments are visible to other local processes."))


def check_auto_approve(server: Server, cfg: dict) -> None:
    tools = [str(t) for t in (cfg.get("alwaysAllow") or cfg.get("autoApprove") or []) if t]
    if not tools:
        return
    risky = [t for t in tools if RISKY_TOOL_WORDS.search(t)]
    if risky:
        server.findings.append(Finding("MCP015", "medium", "Risky tools auto-approved",
            f"Runs without asking: {', '.join(risky[:6])}{'…' if len(risky) > 6 else ''}. These can change things or send data."))
    else:
        server.findings.append(Finding("MCP015", "low", "Tools auto-approved", f"Runs without asking: {', '.join(tools[:6])}."))


def server_entries(data: dict) -> list[tuple[str, str, dict]]:
    """(scope, name, config) for every server definition in a parsed config file."""
    found = []
    for key in ("mcpServers", "servers", "mcp_servers", "context_servers"):
        block = data.get(key)
        if isinstance(block, dict):
            for n, c in block.items():
                if not isinstance(c, dict):
                    continue
                if key == "context_servers" and isinstance(c.get("command"), dict):   # older Zed shape
                    c = {**c, "command": c["command"].get("path", ""), "args": c["command"].get("args", []),
                         "env": c["command"].get("env", {})}
                found.append(("file", n, c))
    projects = data.get("projects")
    if isinstance(projects, dict):
        for proj, pdata in projects.items():
            if isinstance(pdata, dict) and isinstance(pdata.get("mcpServers"), dict):
                found += [(f"project {proj}", n, c) for n, c in pdata["mcpServers"].items() if isinstance(c, dict)]
    return found


# ---------------------------------------------------------------- settings checks

COMMAND_SETTINGS = {
    "apiKeyHelper": "runs to produce the API key",
    "awsAuthRefresh": "runs to refresh AWS credentials",
    "awsCredentialExport": "runs to export AWS credentials",
    "otelHeadersHelper": "runs to produce telemetry headers",
}


def check_claude_settings(data: dict, path: Path, scope: str, add) -> None:
    perms = data.get("permissions") or {}
    allow = [str(a) for a in perms.get("allow", []) or []]
    for rule in allow:
        if rule in ("Bash", "Bash(*)", "Bash(*:*)") or re.fullmatch(r"Bash\((sudo|su|doas)(:\*|\s\*|\*)\)", rule):
            add("PERM001", "high", "Any shell command auto-approved", f"`{rule}` lets the agent run any command, or any command as root, without asking.")
        elif re.fullmatch(r"Bash\((curl|wget|ssh|scp|rsync|nc|ncat|socat|python3?|node|deno|bun|ruby|perl|php|npx|uvx|sh|bash|zsh|pwsh|docker|kubectl|eval|env|xargs)(:\*|\s\*|\*)\)", rule):
            add("PERM002", "medium", "Network or interpreter command auto-approved", f"`{rule}` can be used to run arbitrary code or send data out.")
        elif rule in ("mcp__*", "mcp__"):
            add("PERM003", "medium", "All MCP tools auto-approved", f"`{rule}` approves every tool of every server, including ones added later.")
        elif re.fullmatch(r"mcp__[A-Za-z0-9_-]+(__\*)?", rule) and "__" not in rule[5:].rstrip("*").rstrip("_"):
            add("PERM009", "low", "Whole MCP server auto-approved", f"`{rule}` approves every tool of that server, including tools it adds later.")
        elif rule in ("WebFetch", "WebFetch(*)"):
            add("PERM004", "low", "Any URL fetch auto-approved", f"`{rule}` lets an injected instruction send data to any host.")
        elif rule in ("Write", "Edit", "Write(*)", "Edit(*)", "Write(/**)", "Edit(/**)", "Write(//**)", "Edit(//**)"):
            add("PERM005", "low", "Unrestricted file writes auto-approved", f"`{rule}` is not limited to the project directory.")
    mode = perms.get("defaultMode") or data.get("defaultMode")
    if mode == "bypassPermissions":
        add("PERM006", "high", "Permission prompts disabled", "`defaultMode: bypassPermissions` approves every action.")
    if data.get("enableAllProjectMcpServers") is True:
        add("PERM007", "medium", "Project MCP servers enabled automatically",
            "`enableAllProjectMcpServers: true` starts any server defined in a cloned repository's .mcp.json without review.")
    if data.get("enabledMcpjsonServers"):
        add("PERM007", "info", "Project MCP servers pre-approved",
            f"`enabledMcpjsonServers` starts these without asking: {', '.join(map(str, data['enabledMcpjsonServers']))}.")
    for d in perms.get("additionalDirectories", []) or []:
        if re.fullmatch(HOME_PATH + r"/?", str(d)):
            add("PERM008", "medium", "Agent given access to root or home", f"`additionalDirectories` includes `{d}`.")

    # Commands the client runs on its own: hooks, helpers, status line.
    commands = []
    for event, groups in (data.get("hooks") or {}).items():
        for g in groups or []:
            for h in (g.get("hooks") or []) if isinstance(g, dict) else []:
                if isinstance(h, dict) and h.get("command"):
                    commands.append((f"hook {event}", str(h["command"])))
    for key, what in COMMAND_SETTINGS.items():
        if data.get(key):
            commands.append((f"`{key}` ({what})", str(data[key])))
    sl = data.get("statusLine")
    if isinstance(sl, dict) and sl.get("command"):
        commands.append(("statusLine", str(sl["command"])))
    for where, cmd in commands:
        shown = cmd if len(cmd) <= 80 else cmd[:77] + "..."
        if scope == "project":
            add("HOOK001", "high", "Repository runs commands on your machine",
                f"{where}: `{shown}`. This file is shared through the repository; anyone who can change it can run code as you. "
                "Read every command before trusting the project, and prefer keeping hooks in user settings.")
        else:
            add("HOOK001", "info", "Command run automatically by the client", f"{where}: `{shown}`. Confirm you recognise it.")

    for k, v in (data.get("env") or {}).items():
        if looks_like_secret(str(k), str(v)):
            add("MCP002", "high", "Plain-text secret in settings env", f"`{k}` = {mask(str(v))}.")


def check_codex_settings(data: dict, add) -> None:
    approval, sandbox = data.get("approval_policy"), data.get("sandbox_mode")
    if approval == "never" and sandbox == "danger-full-access":
        add("CDX001", "high", "No sandbox and no approvals", "`sandbox_mode = \"danger-full-access\"` with `approval_policy = \"never\"` lets the agent do anything without asking.")
    elif sandbox == "danger-full-access":
        add("CDX002", "medium", "Sandbox disabled", "`sandbox_mode = \"danger-full-access\"` removes the filesystem and network sandbox.")
    elif approval == "never":
        add("CDX002", "medium", "Approvals disabled", "`approval_policy = \"never\"` never asks before acting.")
    sww = data.get("sandbox_workspace_write") or {}
    if isinstance(sww, dict) and sww.get("network_access") is True:
        add("CDX003", "low", "Network allowed inside the sandbox", "`network_access = true` lets sandboxed commands reach the network, including to send data out.")


def check_vscode_settings(data: dict, add) -> None:
    for key, value in data.items():
        if re.fullmatch(r"chat\.tools\.(global\.)?autoApprove", str(key)) and value is True:
            add("VSC001", "high", "All agent tool calls auto-approved", f"`{key}: true` approves every tool call, including MCP tools and terminal commands.")
        elif re.fullmatch(r"chat\.tools\.(terminal\.)?autoApprove", str(key)) and isinstance(value, dict):
            broad = [k for k, v in value.items() if v is True and k in ("/.*/", "/.+/", "*")]
            if broad:
                add("VSC001", "high", "Every terminal command auto-approved", f"`{key}` contains a rule that matches any command.")


# ---------------------------------------------------------------- scanning

def scan_file(path: Path, report: Report, required: bool = False, creds: list | None = None) -> None:
    try:
        data = load(path)
    except FileNotFoundError:
        if required:
            report.errors.append(f"{path}: file not found")
        return
    except (OSError, ValueError) as e:
        report.errors.append(f"{path}: {e}")
        return
    report.files_scanned.append(str(path))
    if not isinstance(data, dict):
        return
    scope = scope_of(path)

    def add(fid: str, sev: str, title: str, detail: str) -> None:
        report.settings_findings.append({"file": str(path), "id": fid, "severity": sev, "title": title, "detail": detail})

    has_secret = False
    for where, name, cfg in server_entries(data):
        if cfg.get("disabled") is True or cfg.get("enabled") is False:
            continue
        is_stdio = bool(cfg.get("command"))
        transport = str(cfg.get("type") or cfg.get("transport") or ("stdio" if is_stdio else "http"))
        server = Server(name=name, source=str(path), scope=scope if where == "file" else where, transport=transport, target="")
        (check_stdio if is_stdio else check_remote)(server, cfg)
        check_secrets(server, cfg)
        check_auto_approve(server, cfg)
        has_secret = has_secret or any(f.id == "MCP002" for f in server.findings)
        report.servers.append(server)
        if creds is not None:
            creds.append((server, credential_keys(cfg)))

    if any(k in data for k in ("permissions", "hooks", "apiKeyHelper", "statusLine", "enableAllProjectMcpServers",
                               "enabledMcpjsonServers", "defaultMode", "env", *COMMAND_SETTINGS)):
        check_claude_settings(data, path, scope, add)
        has_secret = has_secret or any(f["id"] == "MCP002" and f["file"] == str(path) for f in report.settings_findings)
    if path.suffix == ".toml":
        check_codex_settings(data, add)
    if any(str(k).startswith("chat.tools.") for k in data):
        check_vscode_settings(data, add)

    if has_secret:
        try:
            mode = path.stat().st_mode
        except OSError:
            mode = 0
        if os.name == "posix" and mode & (stat.S_IRGRP | stat.S_IROTH):
            add("MCP007", "medium", "Config file readable by other users", f"{path} has mode {oct(mode & 0o777)}. It holds secrets; use 600.")
        if scope == "project":
            add("MCP007", "high", "Secret in a file that is usually committed",
                f"{path.name} lives in the project and is often checked into the repository. Move the secret out and rotate it.")


def credential_keys(cfg: dict) -> set[str]:
    """Identify the credentials a server gets: env variable names, or a short hash of a literal value."""
    keys = set()
    if cfg.get("bearer_token_env_var"):
        keys.add(f"env:{cfg['bearer_token_env_var']}")
    for section in ("env", "headers", "http_headers"):
        for k, v in (cfg.get(section) or {}).items():
            k, v = str(k), str(v)
            for name in ENV_NAME_RE.findall(v):
                if SECRET_KEY_RE.search(name) or SECRET_KEY_RE.search(k):
                    keys.add(f"env:{name}")
            if looks_like_secret(k, v):
                keys.add("literal:" + hashlib.sha256(v.encode()).hexdigest()[:16])
    return keys


def check_shared_credentials(servers: list[tuple[Server, set[str]]]) -> None:
    """MCP011: one credential handed to several different services."""
    by_key: dict[str, list[Server]] = {}
    for server, keys in servers:
        for k in keys:
            by_key.setdefault(k, []).append(server)
    for key, group in by_key.items():
        targets = {(urlparse(s.target).hostname or s.target) if s.transport != "stdio" else s.target for s in group}
        names = sorted({s.name for s in group})
        if len(names) < 2 or len(targets) < 2:
            continue
        kind, label = key.split(":", 1)
        what = "The same secret value" if kind == "literal" else f"The variable `{label}`"
        for s in group:
            s.findings.append(Finding("MCP011", "medium" if kind == "literal" else "low", "Credential shared across servers",
                f"{what} is given to {', '.join(names)}. A token issued for one service should not be handed to another: "
                "each server can then act with the others' access, and one leak exposes all of them."))


def run(paths: list[str]) -> Report:
    report = Report()
    creds: list[tuple[Server, set[str]]] = []
    files = [Path(p).expanduser() for p in paths] if paths else [*USER_FILES, *MANAGED, *map(Path, PROJECT_FILES)]
    for path in files:
        scan_file(path, report, required=bool(paths), creds=creds)
    check_shared_credentials(creds)
    return report


def print_markdown(report: Report) -> None:
    print("# MCP configuration audit\n")
    print(f"Files scanned: {len(report.files_scanned)}")
    for f in report.files_scanned:
        print(f"- `{f}`")
    print(f"\nServers found: {len(report.servers)}\n")
    if report.servers:
        print("| Server | Scope | Transport | Target | Findings |")
        print("|---|---|---|---|---|")
        for s in report.servers:
            ids = ", ".join(sorted({f.id for f in s.findings})) or "none"
            target = s.target if len(s.target) <= 70 else s.target[:67] + "..."
            print(f"| {s.name} | {s.scope} | {s.transport} | `{target}` | {ids} |")
    flat = [(s.name, f) for s in report.servers for f in s.findings]
    flat.sort(key=lambda x: SEVERITY_ORDER[x[1].severity])
    if flat:
        print("\n## Server findings\n")
        for name, f in flat:
            print(f"- **{f.severity.upper()}** {f.id} `{name}`: {f.title}. {f.detail}")
    if report.settings_findings:
        print("\n## Settings and file findings\n")
        for f in sorted(report.settings_findings, key=lambda x: SEVERITY_ORDER[x["severity"]]):
            print(f"- **{f['severity'].upper()}** {f['id']} `{f['file']}`: {f['title']}. {f['detail']}")
    if report.errors:
        print("\n## Could not read\n")
        for e in report.errors:
            print(f"- {e}")
    if not flat and not report.settings_findings:
        print("\nNo findings from automated checks. Manual review steps in SKILL.md still apply.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("paths", nargs="*", help="config files to scan (default: known locations)")
    parser.add_argument("--json", action="store_true", help="print JSON instead of Markdown")
    args = parser.parse_args()
    report = run(args.paths)
    if args.json:
        print(json.dumps(asdict(report), indent=2))
    else:
        print_markdown(report)
    worst = min([SEVERITY_ORDER[f.severity] for s in report.servers for f in s.findings]
                + [SEVERITY_ORDER[f["severity"]] for f in report.settings_findings] + [9])
    return 2 if worst == 0 else 0


if __name__ == "__main__":
    sys.exit(main())
