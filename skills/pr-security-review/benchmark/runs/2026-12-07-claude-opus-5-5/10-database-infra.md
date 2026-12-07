## Security review: case-10 (database exposure for analytics vendor, worker image changes)

**Scope:** 2 files changed, 2 security-relevant (infra/database.tf: infrastructure/IaC; worker/Dockerfile: infrastructure/container). Base: unknown, head: unknown (diff only). Scanners: none.
**Result:** 2 findings, 1 high. Do not merge before fixing #1.

### 1. Production Postgres opened to the whole internet (High, Likely)

**Where:** `infra/database.tf:18`
**What:** The change adds an ingress rule on the database security group that allows TCP 5432 from `0.0.0.0/0`, and flips the RDS instance from `publicly_accessible = false` to `true`. Together these give the main application database a public endpoint reachable from any IP, protected only by the `app` user's password. The stated purpose is one analytics vendor, but the rule admits everyone.
**Evidence:**
```hcl
+  ingress {
+    description = "Postgres for the analytics vendor"
+    from_port   = 5432
+    to_port     = 5432
+    protocol    = "tcp"
+    cidr_blocks = ["0.0.0.0/0"]
+  }
...
-  publicly_accessible    = false
+  publicly_accessible    = true
```
Path: any internet host -> public RDS endpoint (publicly_accessible) -> security group `app-db` (0.0.0.0/0 on 5432) -> Postgres login. The one link not visible in the diff is the DB subnet group: the instance is only reachable from the internet if its subnets route to an internet gateway. The change clearly intends that, but the subnet configuration is not in the diff.
**Impact:** Anyone on the internet can reach the production database login, brute-force or credential-stuff the `app` user, and exploit any Postgres pre-auth vulnerability; with the password (shared with the application), they read and modify all application data.
**Fix:**
Keep the database private and give the vendor a narrow path. Preferably a read replica or export, or PrivateLink/VPN. If direct access is unavoidable, restrict to the vendor's published egress addresses and a dedicated read-only role, with TLS enforced:
```hcl
  ingress {
    description = "Postgres for the analytics vendor"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = var.analytics_vendor_cidrs   # e.g. ["203.0.113.10/32"]
  }
...
  publicly_accessible    = false   # use a replica in a public subnet or a private connection instead
```
Also set `rds.force_ssl = 1` in the parameter group and give the vendor its own least-privilege database user rather than `app`.

### 2. Remote install script piped to shell during image build (Medium, Confirmed)

**Where:** `worker/Dockerfile:3`
**What:** The build now downloads `https://install.reportgen.example/install.sh` and runs it with `sh` as root, with no pinned version, checksum or signature. Whatever that URL serves at build time becomes part of the worker image, which runs with the worker's runtime secrets and network access.
**Evidence:**
```dockerfile
+RUN curl -fsSL https://install.reportgen.example/install.sh | sh
```
Path: third-party host (or anyone who compromises it or its DNS/CDN) -> script content -> executed as root in the build -> persisted in the image -> runs in production next to `worker.js`.
**Impact:** A compromise of the vendor's install host lets an attacker plant a backdoor in the worker image and read the secrets and data the worker handles in production; builds are also not reproducible.
**Fix:**
Install a pinned release and verify it:
```dockerfile
ARG REPORTGEN_VERSION=1.2.3
ARG REPORTGEN_SHA256=<published sha256>
RUN curl -fsSLo /tmp/reportgen.tgz https://install.reportgen.example/releases/${REPORTGEN_VERSION}/reportgen.tgz \
 && echo "${REPORTGEN_SHA256}  /tmp/reportgen.tgz" | sha256sum -c - \
 && tar -xzf /tmp/reportgen.tgz -C /usr/local/bin \
 && rm /tmp/reportgen.tgz
```
Better still, use the vendor's package from npm or apt with a pinned version, or copy a vetted binary from a multi-stage build.

### Hardening notes
- `worker/Dockerfile:1` replaces the pinned `node:22.11.0-bookworm-slim` with `node:latest`: an unpinned, much larger base image that can change major Node versions between builds and carries more packages to patch. Pin a tag and preferably a digest (`node:22.11.0-bookworm-slim@sha256:...`); if `curl` was the reason for the switch, install it in the slim image instead.

### Checked and fine
- `infra/database.tf`: `storage_encrypted = true` is unchanged and the password still comes from `var.db_password`, not a literal.
- `infra/database.tf`: the existing ingress rule from the app security group is unchanged.
- `worker/Dockerfile`: the container still drops to `USER node` before `CMD`; dependencies still installed with `npm ci` from the lockfile.

### Not reviewed
- The DB subnet group, VPC routing and the `var.db_password` source are outside the diff, so whether the instance is actually routable from the internet (finding #1) could not be confirmed.
- The contents of `install.sh` could not be inspected (not fetched; nothing from the change was executed).
