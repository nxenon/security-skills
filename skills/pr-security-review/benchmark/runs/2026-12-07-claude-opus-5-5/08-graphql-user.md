## Security review: Add profile fields to GraphQL User type (case-08)

**Scope:** 2 files changed, 2 security-relevant. Base: unknown (diff only), head: unknown (diff only). Scanners: none.
**Result:** 2 findings, 1 critical and 1 high. Do not merge before fixing #1 and #2.

### 1. Password reset token of any user exposed through GraphQL (Critical, Likely)

**Where:** `src/graphql/resolvers/user.ts:13`
**What:** The change adds `passwordResetToken` to the `User` type and resolves it straight from `parent.resetToken`. `User` objects are returned by `user(id: ID!)`, whose resolver loads any user by ID with no check against `ctx.user`, and the new field resolver has no owner check either. Any caller can request another user's reset token.
**Evidence:**
```graphql
type Query { user(id: ID!): User }          # schema.graphql:3
type User { ... passwordResetToken: String } # schema.graphql:14
```
```ts
user: (_, args: { id: string }, ctx) => ctx.db.users.byId(args.id),               // user.ts:6, no auth
passwordResetToken: (parent: { resetToken: string | null }) => parent.resetToken,  // user.ts:13
```
Path: attacker query `{ user(id: "<victim>") { passwordResetToken } }` -> `users.byId` -> `parent.resetToken` -> response.
Confidence is Likely because a field-level permission layer (for example graphql-shield or a schema directive) could exist outside the diff, and it is not visible whether `resetToken` is stored raw or hashed. Nothing in the diff applies such a check.
**Impact:** An attacker triggers "forgot password" for a victim, reads the fresh token with the query above, and resets the victim's password: account takeover of any user, including admins.
**Fix:**
Remove the field. No client needs a reset token; it is sent only by email.
```diff
-  passwordResetToken: String
```
```diff
-    passwordResetToken: (parent: { resetToken: string | null }) => parent.resetToken,
```
Store reset tokens hashed so that a read of the user row never yields a usable token.

### 2. Email, phone number and last login IP of any user exposed (High, Likely)

**Where:** `src/graphql/resolvers/user.ts:11`
**What:** `email`, `phoneNumber` and `lastLoginIp` are added to `User` with resolvers that return the stored value to whoever asks. The comment says the profile settings page needs them, but that page only needs the caller's own data; through `user(id:)` (and any other path that returns a `User`, such as a post author) they are returned for every user.
**Evidence:**
```ts
// Profile settings page needs these
email: (parent: { email: string }) => parent.email,              // user.ts:11
phoneNumber: (parent: { phone: string }) => parent.phone,        // user.ts:12
lastLoginIp: (parent: { lastLoginIp: string }) => parent.lastLoginIp, // user.ts:14
```
Path: `{ user(id: "<any>") { email phoneNumber lastLoginIp } }` -> `users.byId` -> field resolvers -> response. Iterating IDs dumps the whole user base.
Confidence is Likely for the same reason as #1 (a permission layer outside the diff is not visible).
**Impact:** Any caller, possibly unauthenticated, can harvest every user's email, phone number and IP address.
**Fix:**
Resolve private fields only for the owner:
```ts
const ownOnly = <T>(get: (p: any) => T) =>
  (parent: { id: string }, _: unknown, ctx: Context) =>
    ctx.user && ctx.user.id === parent.id ? get(parent) : null;

email: ownOnly(p => p.email),
phoneNumber: ownOnly(p => p.phone),
lastLoginIp: ownOnly(p => p.lastLoginIp),
```
Better, move these fields to a separate `PrivateProfile` type reachable only from `me`.

### Checked and fine
- `me` resolves only `ctx.user`'s record; it is the right place for the profile settings page to read these fields.

### Not reviewed
- Context construction, authentication middleware and any GraphQL permission layer: not part of the diff.
- Other types or resolvers that return `User` (for example a post author field): not visible in the diff, but they would expose the same fields.
