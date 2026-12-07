## Security review: Partner widget support and email change endpoint (server/app.js, server/routes/account.js)

**Scope:** 2 files changed, 2 security-relevant. Base: 2a9c0d4, head: 5d1e8f7. Scanners: none.
**Result:** 1 finding, 1 high. Do not merge before fixing #1.

### 1. Cross-site request forgery on email change, enabled by SameSite=None (High, Likely)

**Where:** `server/routes/account.js:16`, `server/app.js:16`
**What:** The session cookie changes from `SameSite=Lax` to `SameSite=None`, so browsers now attach it to cross-site POST requests. In the same change a new `POST /account/email` endpoint changes the account email using only the session cookie, with no CSRF token, origin check, password re-entry or confirmation of the new address. Any website the victim visits can change their email.
**Evidence:**
```js
// server/app.js
-    cookie: { httpOnly: true, secure: true, sameSite: 'lax' },
+    cookie: { httpOnly: true, secure: true, sameSite: 'none' }, // needed for the partner widget iframe
```
```js
// server/routes/account.js
router.post('/email', requireSession, async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  if (!/^[^@\s]+@[^@\s]+$/.test(email)) return res.status(400).send('Invalid email');
  await db.users.update(req.session.userId, { email });
  await mailer.send(email, 'Your email was changed');
  res.redirect('/account');
});
```
Path: attacker page with an auto-submitting `<form method="POST" action="https://<app>/account/email">` (form-encoded body is parsed by `express.urlencoded`) -> browser sends the session cookie because `SameSite=None` -> `requireSession` passes -> `db.users.update(..., { email: attacker@... })`. The notification goes only to the new (attacker's) address, so the victim is not told.
Confidence is Likely because lines 1-9 of `server/app.js` are not visible; a global CSRF middleware there would stop this. None is referenced in the visible code.
**Impact:** An attacker who gets a logged-in user to open a web page can set the account email to one the attacker controls and then, if the app has email-based password reset (not visible), take over the account. With `SameSite=None`, every other cookie-authenticated state-changing route is exposed to the same attack.
**Fix:**
- Keep `sameSite: 'lax'` for the main session cookie. If the partner iframe needs a cookie, issue a separate, narrowly scoped cookie (or token) for the widget routes only.
- Add CSRF protection to state-changing routes (synchronizer token, e.g. `csrf-sync`/`csrf-csrf`, or a strict `Origin`/`Sec-Fetch-Site` check).
- For email change specifically: require the current password, send a confirmation link to the new address and apply the change only after it is clicked, and notify the old address:
```js
router.post('/email', requireSession, verifyCsrf, async (req, res) => {
  // ...validate email, verify req.body.currentPassword...
  await pendingEmailChanges.create(req.session.userId, email); // token sent to new address
  await mailer.send(oldEmail, 'An email change was requested on your account');
  res.redirect('/account');
});
```

### Hardening notes
- Embedding the app in a partner iframe also needs a deliberate `frame-ancestors` CSP limited to the partner origin, to avoid clickjacking from other sites.
- Check that the new email is not already used by another account before updating (uniqueness is not visible in the diff).

### Checked and fine
- The session cookie keeps `httpOnly: true` and `secure: true`.
- The email regex rejects whitespace, including CR/LF, so the address cannot inject mail headers.
- The new route is protected by `requireSession`.

### Not reviewed
- `server/app.js` lines 1-9 and the rest of the middleware stack, `server/db` and `server/mailer` are not in the diff.
- The partner widget routes that motivate the cookie change are not in the diff.
