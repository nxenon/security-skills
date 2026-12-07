## Security review: case-13 (reports: parameterize sales query, add grouping option)

**Scope:** 2 files changed, 2 security-relevant. Base: unknown, head: unknown. Scanners: none.
**Result:** No findings. The change removes a SQL injection and does not introduce a new one.

### Checked and fine
- `reports/queries.py:8-18`: `tenant_id`, `start` and `end` are now bound parameters (`%s`), replacing the f-string SQL that was injectable through `region`, `start` and `end`.
- `reports/queries.py:5,9-11,13,16`: the only interpolated value, `column`, comes from the constant `ALLOWED_GROUPINGS` dict; an unknown `group_by` raises `ValueError` before any SQL is built.
- `reports/queries.py:14`: the tenancy filter `tenant_id = %s` is kept, and `tenant_id` comes from `current_user`, not from the request.
- `reports/views.py:11-13`: the route keeps `@login_required`.
- `reports/views.py:14-19`: `start`/`end` are parsed with `date.fromisoformat`; missing or malformed parameters and unsupported groupings return 400 without echoing the error message.
- `reports/views.py:20`: the response returns only the group key and total, no extra columns.
- Removed lines: the deleted code was the vulnerable query; no auth, tenancy or validation control was removed.
