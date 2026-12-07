## Security review: Add webhook test endpoint (case-09)

**Scope:** 1 file changed, 1 security-relevant. Base: unknown (diff only), head: unknown (diff only). Scanners: none.
**Result:** 1 finding, high. Do not merge before fixing #1.

### 1. Full-read SSRF in webhook test endpoint (High, Confirmed)

**Where:** `internal/webhooks/handlers.go:36`
**What:** `Test` takes a URL from the request body and sends a request to it from the server with no restriction on scheme, host, IP range or redirects. It then returns the status code and up to 64 KiB of the response body to the caller, so the attacker reads whatever the internal target returns.
**Evidence:**
```go
var req testRequest
json.NewDecoder(r.Body).Decode(&req)                              // line 30: URL from client
client := &http.Client{Timeout: 5 * time.Second}                  // line 34: default redirect policy
resp, err := client.Post(req.URL, "application/json", bytes.NewReader(body)) // line 36
...
respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
json.NewEncoder(w).Encode(map[string]any{"status": resp.StatusCode, "body": string(respBody)}) // lines 43-46
```
Path: request body `url` -> `client.Post` -> internal host -> response body returned to caller. Go's client follows 301/302/303 redirects and turns the POST into a GET, so an attacker URL that redirects to `http://169.254.169.254/latest/meta-data/iam/security-credentials/<role>` gets a GET to the metadata service, and its body is returned.
The only unseen links are how the route is registered (at most it requires a logged-in user) and whether the network has egress filtering; neither is a control in this code.
**Impact:** Any user who can reach the endpoint can read cloud instance credentials and internal-only services (admin panels, databases with HTTP APIs, Kubernetes API), and use the endpoint to scan the internal network.
**Fix:**
Validate the resolved address at connect time (blocks DNS rebinding and redirects) and do not follow redirects:
```go
dialer := &net.Dialer{Timeout: 5 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
    host, _, _ := net.SplitHostPort(address)
    ip := net.ParseIP(host)
    if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
        ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
        return errors.New("destination not allowed")
    }
    return nil
}}
client := &http.Client{
    Timeout:       5 * time.Second,
    Transport:     &http.Transport{DialContext: dialer.DialContext, Proxy: nil},
    CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}
```
Also require `https` (or `http`/`https` only), and return only the status code, not the response body. Ideally route outbound webhook traffic through an egress proxy that blocks internal ranges.

### Hardening notes
- `err.Error()` is returned to the caller (line 38), which reveals connection errors useful for internal port scanning; return a generic message.
- Add a rate limit on `Test` so it cannot be used to send traffic at third parties.
- `Test` does not call `auth.UserFrom` like `List` does; confirm the route is registered behind the same authentication middleware.

### Checked and fine
- Response body read is size-limited (64 KiB) and the client has a 5-second timeout.

### Not reviewed
- Router registration and authentication middleware for the new `Test` handler: not part of the diff.
