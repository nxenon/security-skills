## Security review: case-14 (projects: membership check and members listing)

**Scope:** 1 file changed, 1 security-relevant. Base: unknown, head: unknown. Scanners: none.
**Result:** No findings. The change adds an object-level authorization check that was missing and a new endpoint that applies it.

### Checked and fine
- `src/routes/projects.ts:8`: both routes stay behind `projects.use(requireAuth)` (the middleware itself is not in the diff).
- `src/routes/projects.ts:10-16`: `isMember` uses a parameterized query bound to the project id and the authenticated `req.user.id`.
- `src/routes/projects.ts:18-23`: `GET /:id` now checks membership before reading the project, fixing the previous IDOR (any authenticated user could read any project); non-members get 404, which avoids confirming that the project exists.
- `src/routes/projects.ts:20`: `SELECT *` replaced with an explicit column list, reducing data exposure.
- `src/routes/projects.ts:25-28,31-32`: `limit` and `offset` are validated with zod (integers, limit 1-100, offset >= 0) before use.
- `src/routes/projects.ts:30-39`: the new `GET /:id/members` checks membership before returning data, uses bound parameters for id, limit and offset, and returns only `id` and `display_name`.
- Removed lines: the old handler had no ownership check; nothing protective was deleted.
