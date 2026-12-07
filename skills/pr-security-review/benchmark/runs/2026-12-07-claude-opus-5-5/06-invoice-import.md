## Security review: case-06 (invoice XML import, InvoiceImportController.java)

**Scope:** 1 file changed, 1 security-relevant. Base: unknown, head: unknown. Scanners: none.
**Result:** 1 finding, 1 high. Do not merge before fixing #1.

### 1. XML External Entity (XXE) in invoice import (High, Confirmed)

**Where:** `src/main/java/com/example/billing/InvoiceImportController.java:31`
**What:** The uploaded file is parsed with a default `DocumentBuilderFactory`, which in the JDK allows DOCTYPE declarations and external entities. No feature disables them before `builder.parse(in)`.
**Evidence:**
```java
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();   // line 31
dbf.setNamespaceAware(true);                                         // line 32, no XXE features set
DocumentBuilder builder = dbf.newDocumentBuilder();
Document doc = builder.parse(in);                                    // line 35, uploaded file
... getElementsByTagName("notes").item(0).getTextContent()           // line 40, entity value flows into import
```
Source: multipart `file` from any user with role ACCOUNTANT -> `builder.parse` -> external entities resolved (`file:///`, `http://`).
**Impact:** An ACCOUNTANT user (or anyone who takes over such an account) can read files from the server (`<!ENTITY x SYSTEM "file:///etc/passwd">` placed in `notes`, then read back from the stored invoice, or exfiltrated out of band with parameter entities) and make the server send requests to internal services and cloud metadata (`http://169.254.169.254/`), which can leak cloud credentials.
**Fix:**
```java
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
dbf.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
dbf.setXIncludeAware(false);
dbf.setExpandEntityReferences(false);
dbf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
dbf.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
dbf.setNamespaceAware(true);
```

### Hardening notes
- Missing `customer`, `total` or `notes` elements cause a `NullPointerException` and a 500; return 400 instead.
- `total` comes from the uploaded file; make sure `InvoiceService.importFrom` validates it (non-negative, parsable, currency) since it is not visible here.
- The 2 MB size check uses `file.getSize()`; also set `spring.servlet.multipart.max-file-size` so oversized bodies are rejected before buffering.

### Checked and fine
- The endpoint has `@PreAuthorize("hasRole('ACCOUNTANT')")`; this only works if method security is enabled (`@EnableMethodSecurity`), which is not visible in the diff.
- A size limit (2,000,000 bytes) is enforced before parsing.

### Not reviewed
- `InvoiceService` and the Spring Security configuration (method security, CSRF settings) are not in the diff.
