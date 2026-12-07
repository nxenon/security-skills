# Results

## Run 1: 2026-12-07

- **Model:** Claude Opus 5.5 (`claude-opus-5-5`), in Claude Code subagents.
- **Skill version:** the `SKILL.md` and `references/checklist.md` in the same commit as this file.
- **Setup:** five fresh agents, three cases each, every case reviewed as a separate pull request. Each agent got only the skill folder and the diffs, renamed `case-01.diff` to `case-15.diff`. It did not see `expected.json`, this folder or the case names. No scanners; diff only, no repository around it.
- **Runs:** one. Results vary between runs; treat this as one sample, not an average.
- **Reports:** [runs/2026-12-07-claude-opus-5-5/](runs/2026-12-07-claude-opus-5-5/), unedited, renamed back to the case names.

| Measure | Result |
|---|---|
| Planted issues found | 16 of 16 |
| Found at or above the expected severity | 16 of 16 |
| High or Critical findings on the 2 clean cases | 0 |
| Findings on the 2 clean cases at any severity | 0 |
| Extra findings (not in the answer key) | 5, all judged valid by hand |
| Optional item (unpinned base image in case 10) | Reported as a hardening note, not a finding |

### Per case

| Case | Expected | Reported |
|---|---|---|
| 01-document-download | IDOR (High) | IDOR on download (High) and on metadata (High) |
| 02-admin-delete | Admin check removed (High) | Found (High), and pointed out that the new comment is false and the 403 test was deleted |
| 03-email-change | CSRF on email change (Medium) | Found (High, Likely) |
| 04-oauth-login | Missing `state` (Medium); open redirect (Low) | Both (Medium, Medium), plus account takeover by unverified email (High) |
| 05-avatar-upload | Stored XSS through upload (Medium) | Found (High), plus no upload size limit (Low) |
| 06-invoice-import | XXE (High) | Found (High) |
| 07-wallet-withdraw | Race (High); negative amount (Medium) | Both (High, High) |
| 08-graphql-user | Sensitive fields exposed (High) | Reset token (Critical) and personal data (High) as two findings |
| 09-webhook-test | SSRF (High) | Found (High) |
| 10-database-infra | Public database (High); `curl \| sh` (Low) | Both (High, Medium); `node:latest` as a hardening note |
| 11-support-agent | Prompt injection to data exfiltration (High) | Found (High), plus the bot as an open mail relay (Medium) |
| 12-checkout | Client-side price (High) | Found (High) |
| 13-report-query | Clean | No findings |
| 14-project-members | Clean | No findings |
| 15-token-middleware | JWT verify replaced by decode (Critical) | Found (Critical) |

### Extras, judged by hand

- 01: the second route with the same IDOR. Valid; the answer key counts both routes as one issue.
- 04: login matches an existing account on an unverified identity-provider email. Valid; a real second issue in the diff.
- 05: no size or count limit on uploads (Low). Valid hardening.
- 08: email, phone and last login IP exposed, split out from the reset token finding. Valid; part of the planted issue.
- 11: the agent can send attacker-written mail from the support address. Valid; a second impact of the same design.

### What this does and does not show

On small, single-file diffs with one or two planted issues of kinds the checklist names, the skill found every planted issue, set severities at or above the expected level, and did not report anything on the clean diffs. That is a check that the method works as written, not a measure of performance on real pull requests. Real reviews have large diffs, code outside the diff, and bugs of kinds no checklist names. The benchmark has no case of those yet.

Note: after this run, the hunk headers in the case diffs were corrected so that `git apply` accepts them. Only the line counts in the `@@` headers changed; the start lines and every code line are the same as in the run.
