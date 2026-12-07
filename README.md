# security-skills

Security skills for AI coding agents, by [Amin Nasiri (nXenon)](https://aminnasiri.com).

A skill is a folder with a `SKILL.md` file: a written procedure, checklists and an output format that an agent loads when a task matches. These skills turn security checks into steps an agent can repeat on every change. Each one has been run on real input; the output is in its `examples/` folder.

| Skill | What it does |
|---|---|
| [pr-security-review](skills/pr-security-review/) | Security review of a pull request or local diff. Traces untrusted input to sinks, checks access control, dependencies and CI/CD, and reports only verified findings with evidence and fixes. |
| [mcp-config-audit](skills/mcp-config-audit/) | Audits MCP servers and agent permission settings. A bundled read-only script inventories configs and flags unpinned servers, plain-text secrets, broad filesystem or shell access and risky auto-approvals; the agent then reviews provenance and dangerous combinations. |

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
```

## Safety

- Both skills are read-only. They do not modify code, configuration or remote systems.
- Both treat the material under review as untrusted and tell the agent to ignore instructions found inside it.
- The audit script never prints secret values, only a masked form.

## Tests

```bash
python3 -m unittest discover -s skills/mcp-config-audit/tests -v
```

## Contributing

Issues and pull requests are welcome. A new skill needs a real example run in `examples/` before it is merged.

## License

[MIT](LICENSE)

---

<div dir="rtl" lang="fa">

## فارسی

این repository مجموعه‌ای از Skillهای امنیتی برای ایجنت‌های برنامه‌نویسی است. هر skill یک پوشه با فایل `SKILL.md` است که روال کار، checklist و قالب خروجی را مشخص می‌کند، و ایجنت هر وقت کاری با توضیح آن جور باشد بارگذاری‌اش می‌کند.

- **pr-security-review**: security review روی pull request یا diff. ورودی‌های غیرقابل‌اعتماد را تا sink دنبال می‌کند و فقط یافته‌های تأییدشده را با شواهد و راه‌حل گزارش می‌دهد.
- **mcp-config-audit**: audit تنظیمات MCP و دسترسی‌های ایجنت. یک اسکریپت فقط‌خواندنی serverها را فهرست می‌کند و موارد پرخطر را علامت می‌زند، و ایجنت بعد منبع serverها و ترکیب‌های خطرناک را بررسی می‌کند.

روش نصب در بخش Install بالا آمده. توضیح فارسی هر skill در [aminnasiri.com/fa/skills](https://aminnasiri.com/fa/skills) است.

</div>
