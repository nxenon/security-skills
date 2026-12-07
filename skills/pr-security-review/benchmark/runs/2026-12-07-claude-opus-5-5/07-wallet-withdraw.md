## Security review: Add wallet withdraw endpoint (case-07)

**Scope:** 1 file changed, 1 security-relevant. Base: unknown (diff only), head: unknown (diff only). Scanners: none.
**Result:** 2 findings, both high. Do not merge before fixing #1 and #2.

### 1. Double withdrawal through a race between balance check and debit (High, Confirmed)

**Where:** `wallet/views.py:25`
**What:** `withdraw` reads the balance, compares it to the amount, sends the payout, and only then writes the new balance computed from the value it read earlier. There is no transaction, row lock or conditional update, so parallel requests all pass the check against the same balance. The final `save()` also overwrites the balance with a stale value (lost update), so the extra withdrawals are never debited.
**Evidence:**
```python
wallet = Wallet.objects.get(user=request.user)          # line 25: read
if wallet.balance < amount:                              # line 26: check
    return JsonResponse({"error": "insufficient funds"}, status=400)
payout = Payout.objects.create(user=request.user, amount=amount, iban=request.user.profile.iban)
send_payout(payout)                                      # line 30: money leaves
wallet.balance = wallet.balance - amount                 # line 32: write from stale value
wallet.save()
```
Path: `POST amount` (attacker, authenticated) -> N parallel requests each read balance B -> each passes `B >= amount` -> each calls `send_payout` -> each saves `B - amount`.
**Impact:** A user with a balance of 100 who sends 10 parallel requests for 100 receives 1,000 to their IBAN and is left with a balance of 0.
**Fix:**
Lock the row and debit before sending money, inside a transaction; send the payout after commit (or via a queued job driven by the `Payout` row):
```python
from django.db import transaction
from django.db.models import F

with transaction.atomic():
    updated = Wallet.objects.filter(user=request.user, balance__gte=amount) \
                            .update(balance=F("balance") - amount)
    if not updated:
        return JsonResponse({"error": "insufficient funds"}, status=400)
    payout = Payout.objects.create(user=request.user, amount=amount, iban=request.user.profile.iban)
    transaction.on_commit(lambda: send_payout(payout))
wallet = Wallet.objects.get(user=request.user)
```
Add an idempotency key so a client retry does not create a second payout.

### 2. Negative or non-finite amounts are accepted (High, Likely)

**Where:** `wallet/views.py:21`
**What:** `amount` is parsed with `Decimal(request.POST["amount"])` and only checked against the balance. A negative value such as `-1000` passes `wallet.balance < amount` and then `wallet.balance - amount` increases the balance. Values such as `NaN` raise an uncaught `InvalidOperation` in the comparison (500), and `0` creates an empty payout.
**Evidence:**
```python
amount = Decimal(request.POST["amount"])   # line 21: "-1000" accepted
if wallet.balance < amount:                # line 26: 50 < -1000 is False, check passes
...
wallet.balance = wallet.balance - amount   # line 32: 50 - (-1000) = 1050
```
Path: `POST amount=-1000` -> `Decimal` -> balance check -> `Payout.objects.create(amount=-1000)` -> `send_payout` -> balance credited.
Confidence is Likely because `Payout` field validators and `send_payout` (`wallet/payouts.py`) are not in the diff; if `send_payout` silently skips or rejects negative amounts without raising, the balance is still credited.
**Impact:** Any logged-in user can mint wallet balance for free, then withdraw it as a real payout with a normal positive request.
**Fix:**
```python
if not amount.is_finite() or amount <= 0 or amount.as_tuple().exponent < -2:
    return HttpResponseBadRequest("invalid amount")
```
Also enforce `amount > 0` with a database check constraint on `Payout.amount` and a maximum per-request amount.

### Hardening notes
- The payout is sent before the balance is debited; if `save()` fails after `send_payout`, money leaves with no debit. Fix #1 (debit first, send on commit) also covers this.
- Add rate limiting and an audit log entry on withdrawals.

### Checked and fine
- `withdraw` is protected by `@login_required` and `@require_POST`, and acts only on `request.user`'s wallet (no IDOR).
- The destination IBAN comes from the user's profile, not from the request.
- CSRF: the view is not `@csrf_exempt`; protection relies on Django's `CsrfViewMiddleware` being enabled in settings, which is not in the diff.

### Not reviewed
- `wallet/payouts.py` (`send_payout`) and `wallet/models.py` (`Payout`, `Wallet` field constraints): not part of the diff.
