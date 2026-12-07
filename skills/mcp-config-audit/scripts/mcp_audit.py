#!/usr/bin/env python3
"""Inventory MCP server configurations and agent permission settings, and flag risky entries.

Read-only. Standard library only. Secret values are never printed, only masked.

Usage:
    python3 mcp_audit.py                     # scan known locations for this user and the current project
    python3 mcp_audit.py path/to/config.json  # scan specific files only
    python3 mcp_audit.py --json               # machine-readable output
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import urlparse

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

# Known places where MCP clients keep server definitions. (path, key holding the servers)
HOME = Path.home()
USER_CONFIGS = [
    HOME / ".claude.json",
    HOME / ".cursor" / "mcp.json",
    HOME / ".codeium" / "windsurf" / "mcp_config.json",
    HOME / ".gemini" / "settings.json",
    HOME / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
    HOME / ".config" / "Claude" / "claude_desktop_config.json",
]
if os.environ.get("APPDATA"):
    USER_CONFIGS.append(Path(os.environ["APPDATA"]) / "Claude" / "claude_desktop_config.json")

PROJECT_CONFIGS = [".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".gemini/settings.json"]

# Claude Code permission settings.
SETTINGS_FILES = [
    HOME / ".claude" / "settings.json",
    Path(".claude") / "settings.json",
    Path(".claude") / "settings.local.json",
]

SECRET_KEY_RE = re.compile(r"(token|secret|password|passwd|api[_-]?key|apikey|private[_-]?key|auth|credential|session|cookie)", re.I)
SECRET_VALUE_RES = [
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"glpat-[A-Za-z0-9_-]{20,}"),
    re.compile(r"xox[abposr]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"AIza[0-9A-Za-z_-]{35}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._-]{20,}"),
]
ENV_REFERENCE_RE = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_]*(:-[^}]*)?\}?$|^\$\{env:[A-Za-z_][A-Za-z0-9_]*\}$|^\$\{input:[^}]+\}$")

PACKAGE_RUNNERS = {"npx", "bunx", "pnpx", "uvx", "pipx", "deno"}
SHELLS = {"bash", "sh", "zsh", "dash", "fish", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
EXEC_HINTS = re.compile(r"(shell|terminal|exec|command|desktop-commander|run-?code|code-?runner|ssh)", re.I)
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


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


def mask(value: str) -> str:
    if len(value) <= 8:
        return "****"
    return f"{value[:4]}…{value[-2:]} ({len(value)} chars)"


def looks_like_secret(key: str, value: str) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    if ENV_REFERENCE_RE.match(value.strip()):
        return False
    if any(r.search(value) for r in SECRET_VALUE_RES):
        return True
    return bool(SECRET_KEY_RE.search(key)) and len(value) >= 12 and " " not in value.strip()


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
    # npm style: name@version or @scope/name@version
    if spec.startswith((".", "/")):
        return True
    body = spec[1:] if spec.startswith("@") else spec
    if "@" not in body:
        return False
    version = body.rsplit("@", 1)[1]
    return bool(version) and version not in ("latest", "next", "*") and not version.startswith(("^", "~", ">"))


DOCKER_VALUE_FLAGS = {"-v", "--volume", "-e", "--env", "--env-file", "--network", "--net", "--name", "-p",
                      "--publish", "--mount", "-w", "--workdir", "-u", "--user", "--entrypoint", "--platform", "-l", "--label"}


def docker_image(run_args: list[str]) -> str | None:
    """First positional argument after `docker run` and its options."""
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


def check_stdio(server: Server, cfg: dict) -> None:
    command = str(cfg.get("command", ""))
    args = [str(a) for a in cfg.get("args", []) or []]
    base = os.path.basename(command).lower()
    server.target = " ".join([command, *args]).strip()

    if base in PACKAGE_RUNNERS:
        spec = package_spec(args, base)
        if spec and not is_pinned(spec, base):
            server.findings.append(Finding("MCP001", "medium", "Unpinned package",
                f"`{base}` runs `{spec}` without a fixed version. Every start can fetch new code from the registry."))
        if base == "npx" and ("-y" in args or "--yes" in args):
            server.findings.append(Finding("MCP008", "low", "Auto-install without prompt",
                "`npx -y` installs whatever the registry returns without asking."))

    if base == "docker" and "run" in args:
        image = docker_image(args[args.index("run") + 1:])
        if image and "@sha256:" not in image and (image.endswith(":latest") or ":" not in image.split("/")[-1]):
            server.findings.append(Finding("MCP001", "medium", "Unpinned container image",
                f"Image `{image}` is not pinned to a version or digest."))
        joined = " ".join(args)
        if "--privileged" in args:
            server.findings.append(Finding("MCP006", "high", "Privileged container", "`--privileged` gives the server near-root access to the host."))
        if "docker.sock" in joined:
            server.findings.append(Finding("MCP006", "high", "Docker socket mounted", "Mounting the Docker socket gives the server control of the host."))
        if re.search(r"(-v|--volume)\s+/:", joined) or re.search(r"(-v|--volume)\s+~?(/Users/[^/:]+|/home/[^/:]+|~):", joined):
            server.findings.append(Finding("MCP006", "high", "Host root or home directory mounted", "The container can read and write the whole host or home directory."))
        if "--network host" in joined or "--net=host" in joined or "--network=host" in joined:
            server.findings.append(Finding("MCP006", "medium", "Host network", "The container shares the host network, including services bound to localhost."))

    if base in SHELLS and any(a in ("-c", "/c", "-Command") for a in args):
        server.findings.append(Finding("MCP005", "medium", "Server started through a shell string",
            "The server is launched with a shell command line. Review the full command; it is harder to pin and audit."))

    if EXEC_HINTS.search(server.name) or EXEC_HINTS.search(server.target):
        server.findings.append(Finding("MCP005", "info", "May execute commands",
            "Name or command suggests this server can run commands. Confirm what its tools allow and whether calls need approval."))

    if "server-filesystem" in server.target or "filesystem" in server.name.lower():
        roots = [a for a in args if a.startswith(("/", "~", "C:\\", "c:\\")) or a in (".", "..")]
        broad = [r for r in roots if r in ("/", "~", "C:\\", "c:\\") or re.fullmatch(r"(/Users/[^/]+|/home/[^/]+|~)/?", r)]
        if broad:
            server.findings.append(Finding("MCP004", "high", "Filesystem access to root or home",
                f"Allowed directories include {', '.join(broad)}. That covers SSH keys, cloud credentials and browser data."))

    if command and not os.path.isabs(command) and "/" in command:
        server.findings.append(Finding("MCP009", "low", "Relative command path",
            f"`{command}` depends on the directory the client starts in."))


def check_remote(server: Server, cfg: dict) -> None:
    url = str(cfg.get("url") or cfg.get("serverUrl") or cfg.get("httpUrl") or "")
    server.target = url
    parsed = urlparse(url)
    if parsed.scheme == "http" and (parsed.hostname or "") not in LOCAL_HOSTS:
        server.findings.append(Finding("MCP003", "high", "Remote server over plain HTTP",
            f"`{url}` is not encrypted. Tool calls, results and any tokens travel in clear text."))
    if parsed.query and SECRET_KEY_RE.search(parsed.query):
        server.findings.append(Finding("MCP002", "high", "Credential in URL",
            "The URL query string appears to carry a credential. URLs end up in logs and history."))


def check_secrets(server: Server, cfg: dict) -> None:
    for section in ("env", "headers"):
        values = cfg.get(section) or {}
        if not isinstance(values, dict):
            continue
        for key, value in values.items():
            if looks_like_secret(str(key), str(value)):
                server.findings.append(Finding("MCP002", "high", f"Plain-text secret in {section}",
                    f"`{key}` = {mask(str(value))}. Use an environment variable reference or the client's secret storage."))
    for arg in cfg.get("args", []) or []:
        arg = str(arg)
        if any(r.search(arg) for r in SECRET_VALUE_RES):
            server.findings.append(Finding("MCP002", "high", "Secret in command-line arguments",
                f"An argument looks like a credential ({mask(arg)}). Arguments are visible to other local processes."))


def file_mode_finding(path: Path) -> Finding | None:
    try:
        mode = path.stat().st_mode
    except OSError:
        return None
    if os.name == "posix" and mode & (stat.S_IRGRP | stat.S_IROTH):
        return Finding("MCP007", "medium", "Config file readable by other users",
            f"{path} has mode {oct(mode & 0o777)}. It holds secrets; use 600.")
    return None


def servers_in(data: dict, path: Path) -> list[tuple[str, str, dict]]:
    """Yield (scope, name, config) for every server definition in a parsed config file."""
    found = []
    for key in ("mcpServers", "servers"):
        block = data.get(key)
        if isinstance(block, dict):
            found += [("file", n, c) for n, c in block.items() if isinstance(c, dict)]
    # ~/.claude.json keeps per-project servers under "projects".
    projects = data.get("projects")
    if isinstance(projects, dict):
        for proj, pdata in projects.items():
            if isinstance(pdata, dict) and isinstance(pdata.get("mcpServers"), dict):
                found += [(f"project {proj}", n, c) for n, c in pdata["mcpServers"].items() if isinstance(c, dict)]
    return found


def scan_config(path: Path, report: Report, required: bool = False) -> None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        if required:
            report.errors.append(f"{path}: file not found")
        return
    except (OSError, json.JSONDecodeError) as e:
        report.errors.append(f"{path}: {e}")
        return
    report.files_scanned.append(str(path))
    entries = servers_in(data, path) if isinstance(data, dict) else []
    has_secret = False
    for scope, name, cfg in entries:
        if cfg.get("disabled") is True:
            continue
        transport = str(cfg.get("type") or cfg.get("transport") or ("stdio" if "command" in cfg else "http"))
        server = Server(name=name, source=str(path), scope=scope, transport=transport, target="")
        if "command" in cfg:
            check_stdio(server, cfg)
        else:
            check_remote(server, cfg)
        check_secrets(server, cfg)
        if any(f.id == "MCP002" for f in server.findings):
            has_secret = True
        report.servers.append(server)
    if has_secret:
        f = file_mode_finding(path)
        if f:
            report.settings_findings.append({"file": str(path), **asdict(f)})


def scan_settings(path: Path, report: Report, required: bool = False) -> None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        if required:
            report.errors.append(f"{path}: file not found")
        return
    except (OSError, json.JSONDecodeError) as e:
        report.errors.append(f"{path}: {e}")
        return
    report.files_scanned.append(str(path))
    if not isinstance(data, dict):
        return

    def add(fid: str, sev: str, title: str, detail: str) -> None:
        report.settings_findings.append({"file": str(path), "id": fid, "severity": sev, "title": title, "detail": detail})

    perms = data.get("permissions") or {}
    allow = [str(a) for a in perms.get("allow", []) or []]
    for rule in allow:
        if rule in ("Bash", "Bash(*)", "Bash(*:*)"):
            add("PERM001", "high", "Any shell command auto-approved", f"`{rule}` lets the agent run any command without asking.")
        elif re.fullmatch(r"Bash\((curl|wget|ssh|scp|nc|python3?|node|sh|bash|zsh)(:\*|\s\*|\*)\)", rule):
            add("PERM002", "medium", "Network or interpreter command auto-approved", f"`{rule}` can be used to run arbitrary code or send data out.")
        elif rule in ("mcp__*", "mcp__"):
            add("PERM003", "medium", "All MCP tools auto-approved", f"`{rule}` approves every tool of every server, including ones added later.")
        elif rule in ("WebFetch", "WebFetch(*)"):
            add("PERM004", "low", "Any URL fetch auto-approved", f"`{rule}` lets an injected instruction send data to any host.")
        elif rule in ("Write", "Edit", "Write(*)", "Edit(*)", "Write(/**)", "Edit(/**)"):
            add("PERM005", "low", "Unrestricted file writes auto-approved", f"`{rule}` is not limited to the project directory.")
    mode = perms.get("defaultMode") or data.get("defaultMode")
    if mode == "bypassPermissions":
        add("PERM006", "high", "Permission prompts disabled", "`defaultMode: bypassPermissions` approves every action.")
    if data.get("enableAllProjectMcpServers") is True:
        add("PERM007", "medium", "Project MCP servers enabled automatically",
            "`enableAllProjectMcpServers: true` starts any server defined in a cloned repository's .mcp.json without review.")


def run(paths: list[str]) -> Report:
    report = Report()
    if paths:
        for p in paths:
            path = Path(p).expanduser()
            if path.name.startswith("settings") and path.parent.name == ".claude":
                scan_settings(path, report, required=True)
            else:
                scan_config(path, report, required=True)
        return report
    for path in USER_CONFIGS:
        scan_config(path, report)
    for rel in PROJECT_CONFIGS:
        scan_config(Path(rel), report)
    for path in SETTINGS_FILES:
        scan_settings(path, report)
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
