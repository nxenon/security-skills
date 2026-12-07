## Security review: case-12 (checkout reuses cart price)

**Scope:** 1 file changed, 1 security-relevant (api/checkout.js: payment route handler). Base: unknown, head: unknown (diff only). Scanners: none.
**Result:** 1 finding, 1 high. Do not merge before fixing #1.

### 1. Checkout charges the price sent by the client (High, Confirmed)

**Where:** `api/checkout.js:14`
**What:** The change removes the server-side catalog lookup and takes each item's `price` from the request body. The only check is `Number.isFinite`, so any finite number is accepted: `0.01`, `0`, or a negative price that cancels out other items. The client-chosen total is used both for the Stripe PaymentIntent amount and for the stored order. SKUs are also no longer checked to exist.
**Evidence:**
Removed control:
```js
-  const items = await Promise.all(
-    req.body.items.map(async ({ sku, quantity }) => {
-      const product = await catalog.bySku(sku);
-      return { sku, quantity, price: product.price };
-    })
-  );
```
Added:
```js
+  const items = req.body.items.map(({ sku, quantity, price }) => ({
+    sku,
+    quantity: Math.max(1, Number(quantity) || 1),
+    price: Number(price),
+  }));
+  if (items.some((i) => !Number.isFinite(i.price))) {
+    return res.status(400).json({ error: 'invalid cart' });
+  }
   const total = items.reduce((sum, item) => sum + item.price * item.quantity, 0);
   const intent = await stripe.paymentIntents.create({ amount: Math.round(total * 100), ... });
   const order = await orders.create(req.user.id, items, total, intent.id);
```
Path: `req.body.items[].price` (any authenticated user) -> `items[].price` -> `total` -> `stripe.paymentIntents.create({ amount })` and `orders.create(..., items, total, ...)`. `requireAuth` only establishes who the user is; nothing re-reads prices from the catalog.
**Impact:** Any logged-in customer can buy any product for any price they choose (for example 0.50 EUR, or offsetting a real item with a negative-priced line), and the order is recorded and paid at that amount.
**Fix:**
Restore the server-side price lookup and validate input; keep the performance gain with a batch lookup:
```js
router.post('/checkout', requireAuth, async (req, res) => {
  const lines = Array.isArray(req.body.items) ? req.body.items : [];
  if (lines.length === 0 || lines.length > 100) return res.status(400).json({ error: 'invalid cart' });
  const products = await catalog.bySkus(lines.map((l) => l.sku)); // one query
  const items = [];
  for (const { sku, quantity } of lines) {
    const product = products.get(sku);
    const qty = Number(quantity);
    if (!product || !Number.isInteger(qty) || qty < 1 || qty > 100) {
      return res.status(400).json({ error: 'invalid cart' });
    }
    items.push({ sku, quantity: qty, price: product.price }); // price from server only
  }
  // ...compute total in integer cents from items as before
});
```

### Hardening notes
- `api/checkout.js:13` accepts fractional or huge quantities (`1.5`, `1e9`, `Infinity`); require an integer within a sane range.
- Compute totals in integer cents rather than floating-point euros to avoid rounding drift.
- No idempotency key on `paymentIntents.create`; a retried request creates a second intent and order.

### Checked and fine
- `requireAuth` is still applied to `POST /checkout`, and the Stripe customer and order owner come from `req.user`, not the body.
- Currency is fixed server-side (`'eur'`).

### Not reviewed
- `api/orders.js` and any payment-success webhook or fulfilment code are not in the diff; I could not check whether a later step re-prices the order (nothing in this handler suggests it does).
