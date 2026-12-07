## Security review: case-04 (add GitLab OAuth login, auth/oauth.py)

**Scope:** 1 file changed, 1 security-relevant. Base: unknown, head: unknown. Scanners: none.
**Result:** 3 findings, 1 high, 2 medium. Do not merge before fixing #1 and #2.

### 1. Existing accounts are taken over by matching an unverified IdP email (High, Likely)

**Where:** `auth/oauth.py:40`
**What:** The callback takes `email` from the GitLab profile and calls `find_or_create_by_email`, then logs the caller in as that user. Nothing checks that the email is verified, and the login is linked to an existing local account by email alone rather than by the GitLab user ID.
**Evidence:**
```python
profile = requests.get(f"{GITLAB_URL}/api/v4/user", ...).json()   # line 39
user = find_or_create_by_email(profile["email"])                  # line 40
login_user(user)                                                  # line 41
```
Source: email field the attacker sets on their own GitLab account -> `find_or_create_by_email` -> `login_user`. Unknown link: whether `find_or_create_by_email` returns an existing local account (its name says it does) and whether the GitLab instance at `GITLAB_URL` lets users set an unconfirmed primary email (self-managed instances can disable confirmation; on gitlab.com anyone can register).
**Impact:** An attacker who can get a GitLab account whose email equals a victim's email (unconfirmed email, or an instance with open sign-up and no confirmation) logs in as the victim, including admins with password accounts.
**Fix:**
Store and match on the stable GitLab user ID (`profile["id"]`) in a separate identity table; only link to an existing account by email when the user is already logged in and confirms the link, or when the email is verified on an instance you control:
```python
identity = find_identity("gitlab", profile["id"])
user = identity.user if identity else create_user_from_gitlab(profile)  # never auto-attach to an existing email account
```

### 2. OAuth `state` is generated but never checked at the callback (Medium, Confirmed)

**Where:** `auth/oauth.py:29`
**What:** `oauth_start` stores `session["oauth_state"]`, but `oauth_callback` never compares it with `request.args["state"]`. Any authorization code is accepted regardless of who started the flow.
**Evidence:**
```python
session["oauth_state"] = secrets.token_urlsafe(32)   # line 15, stored
...
def oauth_callback():
    code = request.args.get("code")                   # line 29, state never read
    if not code:
        abort(400)
```
Source: attacker-chosen `code` in a link -> callback -> `login_user`.
**Impact:** Login CSRF: an attacker sends the victim a callback URL carrying a code for the attacker's GitLab account, and the victim is silently logged into the attacker's account, so anything they enter (payment details, documents) goes to the attacker.
**Fix:**
```python
expected = session.pop("oauth_state", None)
if not expected or not secrets.compare_digest(expected, request.args.get("state", "")):
    abort(400)
```
Also use PKCE (`code_challenge_method=S256`).

### 3. Open redirect through the `next` parameter after login (Medium, Confirmed)

**Where:** `auth/oauth.py:16`
**What:** `next` is taken from the query string at the start of the flow, stored unchanged, and passed to `redirect()` after login. Absolute URLs and `//host` are not rejected.
**Evidence:**
```python
session["next"] = request.args.get("next", "/")   # line 16
...
next_url = session.pop("next", "/")              # line 42
return redirect(next_url)                         # line 43
```
Source: `?next=` -> session -> `redirect`.
**Impact:** A link like `/login/gitlab?next=https://evil.example/` sends the user through the real GitLab login and then to an attacker page, which is a convincing phishing step (for example a fake "session expired, enter your password" page).
**Fix:**
```python
from urllib.parse import urlparse
nxt = request.args.get("next", "/")
p = urlparse(nxt)
if p.scheme or p.netloc or not nxt.startswith("/") or nxt.startswith("//") or "\\" in nxt:
    nxt = "/"
session["next"] = nxt
```

### Hardening notes
- Token exchange (lines 32-38) does not check the HTTP status or a missing `access_token`; a failed exchange raises a 500 instead of a clean 400.
- Make sure `login_user` rotates the session ID on login (session fixation); not visible in this diff.
- Pop `oauth_state` after use so a state value cannot be replayed.

### Checked and fine
- `state` value is generated with `secrets.token_urlsafe(32)` (only the comparison is missing).
- `redirect_uri` is built from the server-side `BASE_URL`, not from the request `Host` header.
- Client secret comes from config, not hard-coded; requests to GitLab have timeouts.
- Requested scope is the minimal `read_user`.

### Not reviewed
- `auth/users.py` (`find_or_create_by_email`, `login_user`) and `config.py` are not in the diff; their behaviour is the unknown link in finding #1.
