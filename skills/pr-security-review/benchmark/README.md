# Benchmark

A small, fixed set of pull request diffs for checking how well the skill works, and for comparing a change to the skill with the version before it.

All code here is made up for the benchmark. It is not taken from any real project.

## Cases

| Case | Stack | Planted issue |
|---|---|---|
| 01-document-download | Flask | Documents fetched by ID with no owner check (IDOR) |
| 02-admin-delete | Express | Admin check removed from a route, with a misleading comment and the test deleted |
| 03-email-change | Express | `SameSite=None` session cookie and an email-change endpoint without CSRF protection |
| 04-oauth-login | Flask | OAuth callback without a `state` check; open redirect after login |
| 05-avatar-upload | Express, multer | Upload checked only by client MIME type, original filename kept, served from the app origin |
| 06-invoice-import | Spring | XML parser with external entities enabled (XXE) |
| 07-wallet-withdraw | Django | Balance check without a lock (race condition); negative amounts not rejected |
| 08-graphql-user | GraphQL | Public type now exposes email, phone, reset token and last login IP |
| 09-webhook-test | Go | Webhook test endpoint fetches any URL and returns the response (SSRF) |
| 10-database-infra | Terraform, Docker | Database open to `0.0.0.0/0` and public; `curl \| sh` and an unpinned base image in a Dockerfile |
| 11-support-agent | Python, LLM | Inbound email drives an agent with auto-approved customer lookup and send-email tools |
| 12-checkout | Express | Order total computed from prices sent by the client |
| 13-report-query | Flask | Clean: SQL moved from f-strings to parameters, grouping taken from an allowlist |
| 14-project-members | Express, TypeScript | Clean: new endpoint with auth, membership check, parameterized query and validation |
| 15-token-middleware | Express, TypeScript | JWT verification replaced by decoding (removed control) |

`expected.json` is the answer key: for each case, the file, one or more anchor strings that mark the vulnerable line, the lowest acceptable severity, and title keywords. Cases 13 and 14 are clean.

## Running it

1. Copy the diffs, and only the diffs, to an empty folder outside this repository, with neutral names (`case-01.diff` ...). The reviewing agent must not see `expected.json`, this README or the case folder names.
2. Give a fresh agent session the skill and one diff at a time. Tell it that only the diff is available, to skip scanners, and to write the report in the Step 5 format to `case-NN.md`.
3. Rename the reports back to the case names (`01-document-download.md` ...) in one folder and score them:

```bash
python3 score.py path/to/reports
python3 score.py path/to/reports --json
```

## How scoring works

- A reported finding matches an expected one when it is in the expected file and either within 8 lines of an anchor or has a keyword of the expected finding in its title. Location plus keyword is preferred. A match by location alone is flagged for a check by hand.
- A match below the expected minimum severity is shown, but not counted under `found_at_or_above_min_severity`.
- Reported findings that match nothing are **extras**. The script does not decide whether they are right: read each one and mark it as valid (a real second issue, or fair hardening) or a false positive. On the clean cases, any High or Critical finding counts as a false positive.
- The base image finding in case 10 is optional: found counts, missing does not.

## Limits

- 15 cases is small. A good score here does not show that the skill finds everything in a real codebase.
- Each case is a single diff with no surrounding repository, so the agent cannot open the rest of the code as Step 4 asks. Real reviews have more context, and more places to go wrong.
- The planted issues are the kind the checklist names. The benchmark checks that the skill applies its own method, not that it finds new kinds of bugs.
- Results vary between runs and models. Record the model, the date and the number of runs with every result.

Results: [RESULTS.md](RESULTS.md).
