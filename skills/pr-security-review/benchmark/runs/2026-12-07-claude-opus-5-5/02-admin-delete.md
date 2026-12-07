## Security review: Simplify admin user deletion and add audit log (src/routes/admin.js)

**Scope:** 3 files changed, 3 security-relevant. Base: 7c21d0e, head: b4e9a12. Scanners: none.
**Result:** 1 finding, 1 high. Do not merge before fixing #1.

### 1. Admin check removed from user deletion; any logged-in user can delete any account (High, Confirmed)

**Where:** `src/routes/admin.js:13`
**What:** The change removes `requireAdmin` from `DELETE /admin/users/:id`, leaving only `requireAuth`. The new comment says admin checks are done "once for the whole router in app.js", but app.js mounts `adminRouter` with no middleware, and the comment added in app.js in the same change says the opposite ("admin routes check roles per route"). The test that asserted non-admins get 403 is deleted in the same change.
**Evidence:**
Removed control in `src/routes/admin.js`:
```js
-router.delete('/users/:id', requireAuth, requireAdmin, async (req, res) => {
+// Simplified: auth is handled once for the whole router in app.js
+router.delete('/users/:id', requireAuth, async (req, res) => {
   await users.remove(req.params.id);
```
`src/app.js:21` (no role middleware on the mount):
```js
app.use('/admin', adminRouter); // admin routes check roles per route
```
Deleted test in `test/admin.test.js` (old lines 17-23):
```js
-  it('rejects user deletion by non-admins', async () => {
-    ...
-    expect(res.status).toBe(403);
-  });
```
Path: any authenticated user (regular bearer token) -> `DELETE /admin/users/:id` -> `requireAuth` passes -> `users.remove(req.params.id)`. The sibling routes `GET /users` and `POST /users/:id/suspend` still use `requireAdmin`, confirming there is no router-level admin check. Deleting the 403 test indicates it failed after this change, i.e. nothing else enforces the role.
**Impact:** Any regular user can delete any user account, including administrators, by sending `DELETE /admin/users/<id>`.
**Fix:**
```js
router.delete('/users/:id', requireAuth, requireAdmin, async (req, res) => {
  await users.remove(req.params.id);
  await audit.log(req.user.id, 'user.delete', { target: req.params.id });
  res.status(204).end();
});
```
Restore the `rejects user deletion by non-admins` test, and remove the misleading comment. If a router-level check is wanted, add `router.use(requireAuth, requireAdmin)` at the top of admin.js instead of relying on per-route lists.

### Hardening notes
- The audit entry is written after `users.remove`; if removal succeeds and audit logging throws, the deletion is unrecorded. Consider logging in the same transaction or before the action.
- `users.suspend` passes `req.body.reason` through unvalidated; check length/type in the service.

### Checked and fine
- `GET /admin/users` and `POST /admin/users/:id/suspend` still require `requireAuth` and `requireAdmin`.
- The app.js change is comment-only; the mount and body size limit are unchanged.
- The new `audit.log` call records the acting user and target, which is an improvement.

### Not reviewed
- `src/middleware/auth.js`, `src/services/users.js` and `src/services/audit.js` are not in the diff; the behaviour of `requireAuth`/`requireAdmin` is assumed from their names. Lines of `src/app.js` before line 20 are not visible.
