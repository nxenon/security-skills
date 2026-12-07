#!/usr/bin/env python3
"""Find places in an MCP server's source code that need a security look.

Read-only. Offline. Standard library only. It never runs the code it reads.

The output is a list of leads, not findings: each one is a line that matches a risky pattern and
needs a person or agent to read the surrounding code and confirm or dismiss it, following
references/server-code-review.md. Python, TypeScript, JavaScript and Go files are scanned.

Usage:
    python3 mcp_server_scan.py path/to/server/repo
    python3 mcp_server_scan.py path/to/server/repo --json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

EXTENSIONS = {".py", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".go"}
SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "env", "dist", "build", "out", "vendor", "__pycache__",
             ".next", "coverage", "site-packages", ".tox", ".mypy_cache"}
MAX_FILE_BYTES = 1_000_000
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


@dataclass
class Lead:
    id: str
    severity: str
    file: str
    line: int
    code: str
    check: str


@dataclass
class Result:
    root: str
    files_scanned: int = 0
    leads: list[Lead] = field(default_factory=list)
    notes: list[dict] = field(default_factory=list)  # repository-level observations


# (id, severity, pattern, what to verify). Patterns are matched per line, case-sensitive unless marked (?i).
LINE_RULES = [
    # Authorization
    ("SRV001", "high", r"(?i)(headers?(\.get)?\(?\s*\[?['\"]authorization['\"]|\.authorization\b|getheader\(['\"]authorization)",
     "Incoming Authorization header is read here. Confirm the token is validated (signature, issuer, audience = this server, expiry) "
     "and is never forwarded to an upstream API. The MCP spec forbids token passthrough; upstream calls need their own token."),
    ("SRV002", "high", r"(?i)(verify_signature['\"]?\s*:\s*false|verify\s*=\s*false.*jwt|jwt\.decode\([^)]*verify\s*=\s*false|algorithms\s*=\s*\[\s*['\"]none['\"]|ignoreexpiration\s*:\s*true|verify_exp['\"]?\s*:\s*false)",
     "Token checks are switched off. A token that is not fully verified must not grant access."),
    ("SRV003", "high", r"(?i)verify_aud['\"]?\s*:\s*false",
     "Audience check is switched off. The MCP spec requires the server to accept only tokens issued for itself."),
    ("SRV004", "medium", r"(?<![\w.])jwt\.decode\(|jwtDecode\(|decodeJwt\(|jose\.decodeJwt\(",
     "Token is decoded here. Decoding is not verifying: confirm a verify call checks signature, issuer, audience and expiry before any claim is trusted."),
    ("SRV005", "medium", r"(?i)(jwt\.verify\(|jwtVerify\(|jwt\.decode\([^)]*key|validate_token\(|verify_token\(|introspect)",
     "Token validation happens here. Confirm the audience is checked against this server's own URL (RFC 8707), and that the issuer is pinned."),
    ("SRV006", "medium", r"(?i)(query(_params)?(\.get)?\(?\s*\[?['\"](access_)?token['\"]|searchParams\.get\(['\"](access_)?token|req\.query\.(access_)?token|request\.args\.get\(['\"](access_)?token)",
     "A token is read from the URL query string. The MCP spec forbids access tokens in the URI: they leak into logs, history and Referer headers."),
    ("SRV007", "info", r"(?i)mcp-session-id",
     "Legacy session IDs (protocol 2025-11-25 and earlier). Confirm they are random, bound to the authenticated user, and never accepted as proof of identity."),
    ("SRV008", "medium", r"(?i)(handle|cart|workflow|job|state)_?id\b.*(=|:)\s*(f?['\"`].*\{|.*\+\+|.*counter|.*len\()",
     "A state handle may be built from predictable parts. Handles must be random and bound server-side to the user from the verified token."),
    ("SRV009", "medium", r"(Math\.random\(\)|random\.(random|randint|choice|choices)\(|uuid\.uuid1\(|rand\.Intn\()",
     "Non-cryptographic randomness. Fine for jitter; not for handles, state values, codes or tokens. Use secrets / crypto.randomUUID / crypto/rand."),
    ("SRV010", "medium", r"(?i)(client_id|clientId)\s*[:=]\s*['\"][^'\"]{6,}['\"]",
     "Static OAuth client ID. If this server is a proxy to a third-party API, it must ask each user for consent per client (confused-deputy rule in the MCP spec)."),
    ("SRV011", "medium", r"(?i)redirect_uri.*(startswith|startsWith|includes\(|in\s+\[|match\(|re\.)",
     "Redirect URI compared loosely. The MCP spec requires exact string match against the registered value."),
    # Transport
    ("SRV020", "medium", r"(['\"]0\.0\.0\.0['\"]|host\s*=\s*['\"]?0\.0\.0\.0|listen\([^)]*0\.0\.0\.0|['\"]::['\"]\s*[,)])",
     "Listens on all interfaces. A local server should bind to 127.0.0.1; a remote one needs authentication on every request."),
    ("SRV021", "high", r"(?i)(enableDnsRebindingProtection\s*:\s*false|enable_dns_rebinding_protection\s*=\s*False)",
     "DNS-rebinding protection is turned off. The spec requires Origin validation, with 403 for invalid origins."),
    ("SRV022", "medium", r"(?i)(access-control-allow-origin['\"]?\s*[:,]\s*['\"]\*|allow_origins\s*=\s*\[\s*['\"]\*|origin\s*:\s*['\"]\*['\"]|origin\s*:\s*true|cors\(\s*\))",
     "CORS allows any origin. Any web page the user visits can then call this server from the browser."),
    ("SRV023", "high", r"(?i)(verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED|InsecureSkipVerify\s*:\s*true|CERT_NONE)",
     "TLS certificate checks are disabled for an outbound connection."),
    # Tool implementations
    ("SRV030", "high", r"(shell\s*=\s*True|os\.system\(|os\.popen\(|child_process|execSync\(|\bexec\(\s*[`'\"]|\bexec\(\s*\w|shell\s*:\s*true|exec\.Command\(\s*\"(sh|bash|cmd)\")",
     "Command execution. Confirm no tool argument reaches a shell string; pass arguments as a list, and guard against option injection (`--` and leading dashes)."),
    ("SRV031", "high", r"(?<![\w.])(eval\(|new Function\(|pickle\.loads?\(|marshal\.loads\(|yaml\.load\((?!.*SafeLoader)|vm\.runIn)",
     "Dynamic code or unsafe deserialization. Confirm no tool argument or fetched content reaches it."),
    ("SRV032", "high", r"(?i)(f['\"]\s*(select|insert|update|delete)\s.*\{|['\"`]\s*(select|insert|update|delete)\s[^'\"`]*['\"`]\s*\+|`\s*(select|insert|update|delete)\s[^`]*\$\{|(select|insert|update|delete)\s.*['\"]\.format\(|execute\(\s*f['\"])",
     "SQL built from strings. Use parameterized queries; tool arguments come from the model and may come from an attacker."),
    ("SRV033", "medium", r"(requests\.(get|post|put|request)\(\s*[a-z_]+|httpx\.(get|post|request|AsyncClient)\(|urlopen\(\s*[a-z_]+|fetch\(\s*[a-zA-Z_][\w.]*\s*[,)]|axios(\.(get|post|request))?\(\s*[a-zA-Z_]|http\.Get\(\s*[a-zA-Z_])",
     "Outbound request to a URL held in a variable. If a tool argument or fetched content controls it, check SSRF: block private, loopback and "
     "link-local addresses (including 169.254.169.254), re-check after redirects and DNS resolution."),
    ("SRV034", "medium", r"(open\(\s*[a-z_]+|readFile(Sync)?\(\s*[a-zA-Z_]|writeFile(Sync)?\(\s*[a-zA-Z_]|os\.(Open|ReadFile|WriteFile)\(\s*[a-zA-Z_]|send_file\(|sendFile\()",
     "File access with a path from a variable. Confirm the path is resolved (realpath, symlinks followed) and checked against an allowed root before use."),
    # Secrets and logging
    ("SRV040", "medium", r"(?i)(log(ger)?\.(info|debug|warn|warning|error)|console\.(log|error|warn)|print)\(.*\b(token|authorization|password|secret|api_?key|cookie)\b",
     "A secret may be written to logs. Logs are read by more people and systems than the server itself."),
    ("SRV041", "low", r"(?i)\bprint\(",
     "print() in a server file. For stdio servers, anything on stdout that is not an MCP message breaks the protocol; also check nothing sensitive is printed."),
]

SECRET_RES = [
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"sk-[A-Za-z0-9_-]{20,}"), re.compile(r"[rs]k_(live|test)_[A-Za-z0-9]{16,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"), re.compile(r"xox[abposr]-[A-Za-z0-9-]{10,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]

SERVER_HINT = re.compile(r"(FastMCP|McpServer|mcp\.server|@modelcontextprotocol/sdk|modelcontextprotocol/go-sdk|mark3labs/mcp-go|Server\(\s*\{\s*name)")
HTTP_HINT = re.compile(r"(?i)(StreamableHTTP|streamable_http|sse_app|http_app|express\(\)|createServer\(|uvicorn|Starlette\(|FastAPI\(|Hono\(|http\.ListenAndServe|transport\s*=\s*['\"](streamable-http|sse|http))")
AUTH_HINT = re.compile(r"(?i)(authorization|bearer|verify_token|TokenVerifier|requireBearerAuth|auth_settings|AuthSettings|jwt)")
PRM_HINT = re.compile(r"(?i)oauth-protected-resource")
WWW_AUTH_HINT = re.compile(r"(?i)www-authenticate")
ORIGIN_HINT = re.compile(r"(?i)(\borigin\b|allowedOrigins|allowed_origins|DnsRebinding|dns_rebinding|TransportSecuritySettings|allowedHosts)")
UPSTREAM_HINT = re.compile(r"(requests\.|httpx\.|fetch\(|axios|urlopen|http\.(Get|Post|NewRequest)|aiohttp)")
SCOPE_HINT = re.compile(r"(?i)(scopes?\b.*(in|includes|has|contains)|required_scopes|requiredScopes|insufficient_scope)")


def iter_files(root: Path):
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts[:-1]):
            continue
        if path.is_file() and path.suffix in EXTENSIONS and not path.name.endswith((".min.js", ".d.ts")):
            try:
                if path.stat().st_size <= MAX_FILE_BYTES:
                    yield path
            except OSError:
                continue


def is_test_file(rel: str) -> bool:
    return bool(re.search(r"(^|/)(tests?|__tests__|spec)/|(_test|\.test|\.spec)\.\w+$|(^|/)test_[^/]+$", rel))


def scan(root: Path) -> Result:
    root = root.resolve()
    result = Result(root=str(root))
    seen = {"server": False, "http": False, "auth": False, "prm": False, "www": False, "origin": False,
            "upstream": False, "scope": False}
    compiled = [(i, s, re.compile(p), c) for i, s, p, c in LINE_RULES]
    for path in iter_files(root):
        rel = str(path.relative_to(root))
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        result.files_scanned += 1
        test = is_test_file(rel)
        for key, rx in (("server", SERVER_HINT), ("http", HTTP_HINT), ("auth", AUTH_HINT), ("prm", PRM_HINT),
                        ("www", WWW_AUTH_HINT), ("origin", ORIGIN_HINT), ("upstream", UPSTREAM_HINT), ("scope", SCOPE_HINT)):
            if not test and rx.search(text):
                seen[key] = True
        python_server = path.suffix == ".py" and SERVER_HINT.search(text)
        for n, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//", "*", "/*")):
                continue
            for rid, sev, rx, check in compiled:
                if rid == "SRV041" and not python_server:
                    continue
                if rx.search(line):
                    result.leads.append(Lead(rid, "low" if test else sev, rel, n, stripped[:160], check + (" (test file)" if test else "")))
            if any(r.search(line) for r in SECRET_RES):
                result.leads.append(Lead("SRV042", "high", rel, n, "[secret-shaped value, not shown]",
                                         "Credential-shaped literal in source. Remove it, rotate it, and load it from the environment or a secret store."))

    def note(nid: str, sev: str, text: str) -> None:
        result.notes.append({"id": nid, "severity": sev, "check": text})

    if not seen["server"]:
        note("SRV090", "info", "No MCP SDK usage recognised. Check the path, or review the code by hand with references/server-code-review.md.")
    if seen["http"]:
        if not seen["auth"]:
            note("SRV091", "high", "HTTP transport found but no sign of authentication. Unless the server is local-only and bound to 127.0.0.1, "
                                   "anyone who can reach it can call every tool.")
        else:
            if not seen["prm"]:
                note("SRV092", "medium", "Authentication found, but no Protected Resource Metadata (`/.well-known/oauth-protected-resource`). "
                                         "The MCP spec requires it (RFC 9728) so clients can find the authorization server. Static API keys are outside the spec's OAuth model.")
            if not seen["www"]:
                note("SRV093", "low", "No `WWW-Authenticate` header found. On 401 the server should send one with `resource_metadata` (and `scope`).")
            if not seen["scope"]:
                note("SRV094", "medium", "No per-operation scope or permission check found. Confirm each tool checks what the caller may do, "
                                         "not only that the token is valid.")
        if not seen["origin"]:
            note("SRV095", "high", "HTTP transport found but no Origin validation. The MCP spec requires checking the `Origin` header on every "
                                   "connection and returning 403 for invalid origins, to stop DNS-rebinding attacks from web pages.")
        if seen["auth"] and seen["upstream"]:
            note("SRV096", "high", "The server both receives tokens and calls other HTTP APIs. Confirm it never forwards the token it received "
                                   "(token passthrough) and that upstream calls use their own credentials.")
    result.leads.sort(key=lambda lead: (SEVERITY_ORDER[lead.severity], lead.file, lead.line))
    return result


def print_markdown(result: Result) -> None:
    print("# MCP server source scan\n")
    print(f"Root: `{result.root}`  \nFiles scanned: {result.files_scanned}  \nLeads: {len(result.leads)}\n")
    print("These are places to read, not confirmed issues. Confirm each one against the surrounding code.\n")
    if result.notes:
        print("## Repository-level observations\n")
        for n in sorted(result.notes, key=lambda x: SEVERITY_ORDER[x["severity"]]):
            print(f"- **{n['severity'].upper()}** {n['id']}: {n['check']}")
        print()
    if result.leads:
        print("## Leads\n")
        by_rule: dict[str, list[Lead]] = {}
        for lead in result.leads:
            by_rule.setdefault(lead.id, []).append(lead)
        for rid, leads in sorted(by_rule.items(), key=lambda kv: (SEVERITY_ORDER[kv[1][0].severity], kv[0])):
            print(f"### {rid} ({leads[0].severity}): {leads[0].check}\n")
            for lead in leads[:25]:
                print(f"- `{lead.file}:{lead.line}` `{lead.code}`")
            if len(leads) > 25:
                print(f"- … {len(leads) - 25} more")
            print()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("path", help="directory of the MCP server source code")
    parser.add_argument("--json", action="store_true", help="print JSON instead of Markdown")
    args = parser.parse_args()
    root = Path(args.path).expanduser()
    if not root.is_dir():
        print(f"{root}: not a directory", file=sys.stderr)
        return 1
    result = scan(root)
    if args.json:
        print(json.dumps(asdict(result), indent=2))
    else:
        print_markdown(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
