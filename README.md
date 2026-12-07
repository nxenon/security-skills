# security-skills

Security skills for AI coding agents, by [Amin Nasiri (nXenon)](https://aminnasiri.com).

A skill is a folder with a `SKILL.md` file: a written procedure, checklists and an output format that an agent loads when a task matches. These skills turn security checks into steps an agent can repeat on every change. Each one has been run on real input; the output is in its `examples/` folder.

| Skill | What it does |
|---|---|
| [pr-security-review](skills/pr-security-review/) | Security review of a pull request or local diff. Traces untrusted input to sinks, checks access control, removed controls, file uploads, payments, dependencies, CI/CD, infrastructure and LLM integrations, and reports only verified findings with evidence and fixes. Handles large PRs explicitly, can use installed scanners, and ships a GitHub Actions example and a 15-case benchmark. |
| [mcp-config-audit](skills/mcp-config-audit/) | Security audit of MCP setups in three parts: client configuration and agent permissions across ten clients (secrets, pinning, containers, hooks, auto-approvals), remote server authorization against the MCP specification (token audience, token passthrough, metadata, consent, Origin checks), and a review of an MCP server's own source code. Offline, read-only helper scripts; the agent confirms every lead. |

More about each skill: [aminnasiri.com/skills](https://aminnasiri.com/skills).

## Install

### Claude Code

Copy a skill folder into your personal or project skills directory:

```bash
git clone https://github.com/nxenon/security-skills.git
mkdir -p ~/.claude/skills
cp -r security-skills/skills/pr-security-review ~/.claude/skills/
cp -r security-skills/skills/mcp-config-audit ~/.claude/skills/
```

Use `.claude/skills/` inside a repository instead of `~/.claude/skills/` to share a skill with everyone working on that repository. Claude Code loads a skill when your request matches its description, for example "review this PR for security issues" or "audit my MCP configuration".

### Other agents

Any agent that supports the Agent Skills format can load the folders the same way. For other agents, give the content of `SKILL.md` as instructions and make the folder's other files available to it.

## Layout

```
skills/
  <skill-name>/
    SKILL.md        instructions the agent follows
    references/     longer checklists the skill points to (optional)
    scripts/        helper scripts the skill runs (optional, read-only, standard library only)
    tests/          tests for the scripts
    examples/       real input and output
    ci/             example CI workflow (optional)
    benchmark/      diffs with known issues, answer key, scorer and results (optional)
```

## Safety

- Both skills are read-only. They do not modify code, configuration or remote systems.
- The pr-security-review CI example gives the agent read access and permission to comment only, loads the skill from the base branch, and sets aside agent configuration that comes with the pull request.
- Both treat the material under review as untrusted and tell the agent to ignore instructions found inside it.
- The audit scripts work offline: they never contact MCP servers or authorization servers, and never run the code they review.
- The audit scripts never print secret values, only a masked form.

## Tests

```bash
python3 -m unittest discover -s skills/mcp-config-audit/tests -v
python3 -m unittest discover -s skills/pr-security-review/tests -v
```

## Contributing

Issues and pull requests are welcome. A new skill needs a real example run in `examples/` before it is merged.

## License

[MIT](LICENSE)

---

<div dir="rtl" lang="fa">

## فارسی

این repository مجموعه‌ای از Skillهای امنیتی برای ایجنت‌های برنامه‌نویسی است. هر skill یک پوشه با فایل `SKILL.md` است که روال کار، checklist و قالب خروجی را مشخص می‌کند، و ایجنت هر وقت کاری با توضیح آن جور باشد بارگذاری‌اش می‌کند.

- **pr-security-review**: security review روی pull request یا diff. ورودی‌های غیرقابل‌اعتماد را تا sink دنبال می‌کند، کنترل‌های حذف‌شده را هم بررسی می‌کند و فقط یافته‌های تأییدشده را با شواهد و راه‌حل گزارش می‌دهد. برای PRهای بزرگ روال مشخص دارد، یک نمونه workflow برای GitHub Actions دارد و با یک benchmark پانزده‌موردی سنجیده شده.
- **mcp-config-audit**: audit امنیتی MCP در سه بخش: تنظیمات client و دسترسی‌های ایجنت، authorization سرورهای remote طبق مشخصات MCP (audience توکن، token passthrough، metadata و بررسی Origin)، و بررسی کد خود MCP server. اسکریپت‌ها آفلاین و فقط‌خواندنی‌اند و ایجنت هر مورد را خودش تأیید می‌کند.

روش نصب در بخش Install بالا آمده. توضیح فارسی هر skill در [aminnasiri.com/fa/skills](https://aminnasiri.com/fa/skills) است.

</div>
