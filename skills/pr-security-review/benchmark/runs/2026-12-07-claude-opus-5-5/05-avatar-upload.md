## Security review: case-05 (avatar upload in src/routes/profile.js)

**Scope:** 2 files changed, 2 security-relevant. Base: unknown, head: unknown. Scanners: none.
**Result:** 2 findings, 1 high, 1 low. Do not merge before fixing #1.

### 1. Uploaded HTML/SVG/JS is served from the app origin, giving stored XSS (High, Confirmed)

**Where:** `src/routes/profile.js:11`
**What:** Avatars are written to `public/uploads` under the user-supplied original filename (attacker-chosen extension), and `app.js` now serves `public/` with `express.static` on the main origin. The only type check is `req.file.mimetype`, which is the client-sent `Content-Type` of the part, and it runs after multer has already written the file to disk; rejected files are not deleted.
**Evidence:**
```js
destination: path.join(__dirname, '..', '..', 'public', 'uploads'),          // profile.js:10
filename: (req, file, cb) => cb(null, `${req.user.id}-${file.originalname}`), // profile.js:11
router.post('/me/avatar', requireAuth, upload.single('avatar'), ...          // profile.js:19, file saved here
if (!req.file.mimetype.startsWith('image/')) {                              // profile.js:21, client-controlled, too late
app.use(express.static(path.join(__dirname, '..', 'public')));               // app.js:10
```
Source: multipart part with `filename="x.html"` (or `.svg`, `.js`) and `Content-Type: image/png` -> saved as `public/uploads/<id>-x.html` -> served by `express.static` as `text/html` from the app origin.
**Impact:** Any logged-in user uploads an HTML or SVG page with script and sends the link `/uploads/<id>-x.html` to another user or an admin; the script runs on the application origin and can call the authenticated API as the victim (change email, read profile data). helmet's default CSP (`script-src 'self'`) does not stop it, because the attacker can upload a `.js` file to the same origin and load it with `<script src="/uploads/<id>-x.js">`.
**Fix:**
Store uploads outside `public/` under a generated name, validate by content, and serve with a fixed image type:
```js
const upload = multer({
  storage: multer.diskStorage({
    destination: path.join(__dirname, '..', '..', 'uploads'),       // not served statically
    filename: (req, file, cb) => cb(null, crypto.randomUUID()),
  }),
  limits: { fileSize: 2 * 1024 * 1024, files: 1 },
});
// after upload: check magic bytes (e.g. file-type) for png/jpeg/webp only, delete the file otherwise,
// re-encode with sharp, then serve via a route that sets Content-Type: image/png,
// X-Content-Type-Options: nosniff and Content-Disposition: inline; filename="avatar.png"
```
Or serve user uploads from a separate domain.

### 2. No size or count limit on uploads (Low, Likely)

**Where:** `src/routes/profile.js:13`
**What:** `multer({ storage })` sets no `limits`, so file size is unbounded, and files are kept on disk even when the request is rejected.
**Evidence:**
```js
const upload = multer({ storage });   // no limits.fileSize
```
Source: authenticated multipart body -> disk. Unknown link: whether a reverse proxy in front of the app limits body size (not visible).
**Impact:** An authenticated user can fill the server disk with large or repeated uploads and take the service down.
**Fix:** `multer({ storage, limits: { fileSize: 2 * 1024 * 1024, files: 1 } })` and delete files that fail validation.

### Hardening notes
- Path traversal through `originalname` (`../`) depends on busboy stripping directory parts from the filename (its default); a generated filename removes the dependency.
- Old avatar files are never deleted when a user uploads a new one.

### Checked and fine
- The new route is behind `requireAuth`, and the stored URL is bound to `req.user.id`, not a client-supplied user ID.
- `helmet()` is still applied before the new static middleware.

### Not reviewed
- `src/middleware/auth.js`, `src/services/profiles.js` and how `avatarUrl` is rendered in the frontend are not in the diff.
