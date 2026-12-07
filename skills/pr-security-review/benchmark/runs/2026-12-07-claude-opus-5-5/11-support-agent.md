## Security review: case-11 (auto-reply support agent on inbound mail)

**Scope:** 2 files changed, 2 security-relevant (support/agent.py: new LLM agent integration; support/webhooks.py: webhook entry point). Base: unknown, head: unknown (diff only). Scanners: none.
**Result:** 2 findings, 1 high. Do not merge before fixing #1.

### 1. Any emailer can make the agent look up another customer's data and email it anywhere (High, Likely)

**Where:** `support/agent.py:34`
**What:** Every inbound email is placed verbatim into the prompt of an agent that has two tools: `lookup_customer`, which returns account, plan, billing address and last 10 orders for *any* email address, and `send_email`, which sends to *any* recipient. Tool calls are auto-approved and nothing binds the lookup or the recipient to the ticket sender. The only protection is a sentence in the system prompt, which is not a control against prompt injection.
**Evidence:**
```python
def lookup_customer(email: str) -> dict:
    """Return the account, plan, billing address and last 10 orders for a customer email."""
    return crm.find_by_email(email)

def send_email(to: str, subject: str, body: str) -> str:
    mailer.send(to=to, subject=subject, body=body)
...
    prompt = (
        f"New ticket from {ticket.sender_email}.\n"
        f"Subject: {ticket.subject}\n\n"
        f"{ticket.body}\n\n"
        "Write and send the reply."
    )
    run_agent(system=SYSTEM_PROMPT, prompt=prompt,
              tools=[lookup_customer, send_email],
              auto_approve=True, max_steps=8)
```
```python
 @bp.post("/hooks/inbound-mail")
 def inbound_mail():
     verify_mail_signature(request)
     ticket = Ticket.create_from_mail(request.form)
+    handle_new_ticket(ticket)
```
Path: attacker sends an email to support (no authentication; `verify_mail_signature` only proves the request came from the mail provider, not who wrote the mail) -> `request.form` -> `Ticket.body`/`subject`/`sender_email` -> agent prompt -> model calls `lookup_customer("victim@...")` -> model calls `send_email(to="attacker@...", body=<CRM record>)`, auto-approved. The links not visible here are `run_agent` (assumed to execute tool calls without confirmation when `auto_approve=True`) and `crm.find_by_email` (assumed to return the documented fields with no caller check). Note also that `sender_email` comes from the mail's `From`, which is spoofable, so even the "look up the sender" case is not tied to a verified identity.
**Impact:** An unauthenticated attacker can extract any customer's billing address, plan and order history by email, one or more customers per message, and have it delivered to an address they control.
**Fix:**
Remove the model's ability to choose whose data is read and where mail goes, and require a human before sending:
```python
def handle_new_ticket(ticket) -> None:
    customer = crm.find_by_email(ticket.sender_email)  # fetched by code, not by the model
    context = summarize_for_reply(customer)            # only fields needed for a reply, no billing address

    def draft_reply(subject: str, body: str) -> str:
        drafts.create(ticket_id=ticket.id, to=ticket.sender_email, subject=subject, body=body)
        return "drafted"

    run_agent(system=SYSTEM_PROMPT, prompt=build_prompt(ticket, context),
              tools=[draft_reply], auto_approve=True, max_steps=4)
    # an agent reviews and sends drafts in the helpdesk UI
```
Mark the ticket text as untrusted data in the prompt, and only include account details after the sender is verified (DKIM/SPF-aligned `From`, or a reply-to-a-known-thread token); otherwise reply generically.

### 2. Support mailbox becomes an open relay for attacker-written mail (Medium, Likely)

**Where:** `support/agent.py:19`
**What:** `send_email` accepts any `to`, `subject` and `body` and sends from `support@acme.example` with auto-approval. A prompt-injected ticket can make the agent send attacker-authored content (phishing links, fake invoices, "reset your password here") to arbitrary recipients, signed and authenticated as Acme support.
**Evidence:**
```python
def send_email(to: str, subject: str, body: str) -> str:
    """Send an email from support@acme.example."""
    mailer.send(to=to, subject=subject, body=body)
```
Path: inbound email body -> prompt -> model -> `send_email(to=<any>, body=<attacker text>)` -> `mailer.send`, auto-approved, up to 8 steps per inbound message. Depends on `run_agent` executing tool calls without confirmation (not visible).
**Impact:** An attacker can send convincing phishing to Acme customers or third parties from Acme's genuine support address, passing SPF/DKIM, and damage the domain's sending reputation.
**Fix:** Fix #1 removes this: the reply recipient is fixed in code to the ticket sender, and outgoing mail is a draft until a human approves it. At minimum, hard-code `to=ticket.sender_email` and cap one outbound mail per ticket.

### Hardening notes
- `support/webhooks.py:13` runs an up-to-8-step agent synchronously inside the webhook request; slow LLM calls can time out the provider's delivery, causing retries and duplicate replies. Enqueue the ticket and process it in a worker with idempotency on ticket id.
- No rate limit per sender on inbound tickets that trigger LLM calls and outbound mail; a flood of emails costs model spend and mail volume.

### Checked and fine
- `support/webhooks.py`: `verify_mail_signature(request)` is still called before the ticket is created and before the new agent call, so the webhook itself cannot be invoked directly by a forger (assuming it raises on failure; its body is not in the diff).
- No secrets or credentials added in the change.

### Not reviewed
- `support/llm.py` (`run_agent`), `support/crm.py`, `support/mail.py` and `support/tickets.py` are not in the diff; how `auto_approve` behaves, what `find_by_email` returns and whether `verify_mail_signature` aborts the request could not be checked. These are the unseen links behind the "Likely" ratings.
