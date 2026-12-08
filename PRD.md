# PublicServe, product requirements

Self-hosted portal for HTML reports. One Rust binary in one container image, published to GHCR from GitHub Actions.

| | |
|---|---|
| Status | Draft, governs scope |
| Date | 2026-11-28 |
| Owner | Thomas Teoh |
| Supersedes | PublicServe v1 (Next.js/Azure), PublicServe 2 plan (Cloudflare), Governed Reports PRD rev 8. All archived in `~/archive/publicserve-2026-11/` |

Scope changes happen in this file first.

---

## 1. What it is

Analysts render HTML reports with Quarto, pandoc, R Markdown or notebooks. Those reports get emailed, dropped in SharePoint or pushed to a public bucket. None of that tells you who opened a report, or stops someone opening one they shouldn't.

PublicServe stores those reports, controls who reads them and records every read. An operator runs it as one container with one volume. Inside, a platform admin creates organisations and hands each one to an org admin, who runs their own members, spaces and publishing tokens.

## 2. What we kept from the earlier attempts

| Idea | From | Kept as |
|---|---|---|
| Org-scoped permissions, OR'd across memberships | v1, v2 plan | Org role plus space role, union of both (section 5) |
| Passwordless email sign-in, database sessions | v1, v2 plan | Magic links, server-side sessions (section 6) |
| Audit categories, fire-and-log on every access | v1 | Hash-chained audit log written in the same transaction as the action (section 9) |
| Hashed API keys with a visible prefix, timing-safe compare | v1 | Space-bound publish tokens with mandatory expiry (section 7.3) |
| Pluggable storage backends | v1 | Content store trait. Local disk now, S3/Azure later (section 8) |
| Crawl customer storage for HTML | v1, v2 plan | Pull sources that import into PublicServe's own store, phase 6 (section 7.4) |
| Opaque-origin sandbox for untrusted HTML | Governed Reports | Same model, plus capability URLs so multi-file reports work (section 8.3) |
| Immutable versions, commit by status flip | Governed Reports | Same, with SQLite transactions doing the hard part |
| 404 for both "missing" and "not allowed" | Governed Reports | Same |
| Zip validation limits that admins can't loosen | Governed Reports | Same, compiled in |
| First user is platform admin | v1 | Pinned to `PUBLICSERVE_BOOTSTRAP_ADMIN_EMAIL`, so there's no race to sign up first |

What we dropped and why:

- **Serving by redirect to customer storage** (v1, v2 plan). Signed URLs are per object, so a report's relative CSS and images fail. The URL also works for anyone who holds it for its lifetime, and reads never touch our audit log after the redirect. PublicServe now serves every byte itself.
- **Azure Tables and Cloudflare D1.** Tables forced hand-maintained indexes with no transactions, which Governed Reports called its riskiest code. D1 tied us to Workers limits. SQLite in the container gives real transactions and joins with nothing to operate.
- **Billing, tiers, Marketplace packaging.** Out of scope.
- **SFTP proxying on the app origin.** It was an XSS hole. Gone with the redirect model.

## 3. Goals and non-goals

### Goals

1. `docker run` with one volume and five environment variables gives a working instance behind any TLS reverse proxy.
2. Serve self-contained HTML reports with their JavaScript working. Multi-file reports (sibling `_files/` directories, Quarto websites) also work.
3. Report content can't read the reader's session or call the API as them.
4. The operator of the storage underneath (a disk, a bucket) can't read report content. Content is encrypted per organisation.
5. The platform admin runs the tenancy but can't read any organisation's reports.
6. Every sign-in, read, publish and permission change lands in a tamper-evident log that the org can export, and check against the fingerprints emailed to its admins each day.
7. CI publishes a report with one `curl`.

### Non-goals

- Payments, plans or usage limits per customer.
- Rendering. PublicServe hosts output. It doesn't run Quarto, R or Python.
- Reports that need a live back end (Shiny and similar).
- SAML and SCIM. Email is the identity; OpenID Connect providers (Entra, Google, any standard provider) sign people in to existing accounts but don't create them.
- Multi-instance or HA. One container, one SQLite file. Section 12 says how to back it up.
- Full-text search inside report content. It leaks content through snippets unless the index is permission-aware, and that's a project of its own.

## 4. Deployment

```
reverse proxy (TLS) ──▶ container :8080 ──▶ /data
                                             ├── publicserve.db   SQLite, WAL
                                             ├── content/         encrypted report files
                                             └── tmp/             upload staging
```

- **Image.** `ghcr.io/<owner>/publicserve`, multi-arch (amd64, arm64). A static musl binary on `distroless/static`, so there is no glibc or OpenSSL to patch. Runs as non-root UID 65532. The root filesystem can be read-only; only `/data` is written.
- **Tags.** `edge` from `main`, `X.Y.Z`, `X.Y` and `latest` from `vX.Y.Z` git tags, plus `sha-<short>`.
- **Supply chain.** CI runs `cargo fmt`, `clippy -D warnings`, tests and `cargo deny`. The release workflow builds with SBOM and provenance attestations and fails on HIGH or CRITICAL findings from a Trivy scan.
- **Health.** `GET /healthz` checks the database. The image's `HEALTHCHECK` runs `publicserve healthcheck`, because distroless has no curl.
- **TLS** belongs to the reverse proxy (Caddy, Traefik, nginx). The app refuses to start if `PUBLICSERVE_BASE_URL` isn't `https://`, unless `PUBLICSERVE_DEV=1`. `__Host-` cookies need HTTPS.

### Configuration

Every secret can come from `NAME` or from a file at `NAME_FILE`, for Docker and Kubernetes secrets.

| Variable | Required | Purpose |
|---|---|---|
| `PUBLICSERVE_BASE_URL` | yes | Public URL, used in emails, CSRF origin checks and CSP |
| `PUBLICSERVE_MASTER_KEY` | yes | 32 random bytes, base64. Root of every key in section 10. `publicserve gen-key` prints one |
| `PUBLICSERVE_BOOTSTRAP_ADMIN_EMAIL` | first start | The only address that can sign in before the first platform admin exists. Ignored after that |
| `PUBLICSERVE_SMTP_URL` | yes, unless dev | `smtps://user:pass@host:465` or `smtp://...:587` (STARTTLS) |
| `PUBLICSERVE_MAIL_FROM` | yes, unless dev | From address |
| `PUBLICSERVE_DATA_DIR` | no | Default `/data` |
| `PUBLICSERVE_LISTEN` | no | Default `0.0.0.0:8080` |
| `PUBLICSERVE_TRUSTED_PROXIES` | no | CIDRs whose `X-Forwarded-For` is believed. Set it behind any proxy: with none, every visitor shares the proxy's address for rate limits and audit, and the server warns |
| `PUBLICSERVE_AUDIT_IP` | no | `full` (default), `truncated` (/24 and /48) or `none` |
| `PUBLICSERVE_CONTENT_ALLOWED_HOSTS` | no | Extra origins report content may load from, such as `https://cdn.plot.ly`. Default none |
| `PUBLICSERVE_PLATFORM_AUDIT_RETENTION_DAYS` | no | Platform chain retention in days. Default 730, minimum 90, 0 keeps everything |
| `PUBLICSERVE_MASTER_KEY_PREVIOUS` | no | Old master key during rotation |
| `PUBLICSERVE_CONTENT_URL` | no | Separate origin for report content, on a different site from the base URL |
| `PUBLICSERVE_STORE` | no | `s3://bucket/prefix` or `az://container/prefix` for report files. Default is local disk under the data directory |
| `PUBLICSERVE_OIDC` | no | Comma-separated provider ids, each configured with `PUBLICSERVE_OIDC_<ID>_ISSUER`, `_CLIENT_ID`, `_CLIENT_SECRET`, and optional `_LABEL`, `_ALLOWED_DOMAINS`, `_TRUST_EMAIL` (needs `_ALLOWED_DOMAINS`), `_SATISFIES_MFA` |
| `PUBLICSERVE_SOURCE_ENDPOINTS` | no | Extra S3 or Azure endpoints sources may connect to (MinIO, sovereign clouds, emulators), matched exactly |
| `PUBLICSERVE_REQUIRE_MFA_PLATFORM_ADMINS` | no | Platform admins must use two-step sign-in |
| `PUBLICSERVE_DEV` | no | Allows `http://`, prints magic links to the log instead of mailing them |

## 5. Tenancy and roles

```
Platform
└── Organisation          ← tenant. Own members, encryption key, audit chain
    └── Space             ← isolation boundary inside an org. Closed by default
        └── Report
            └── Version   ← immutable set of files. One is "current"
```

### Platform admin

The bootstrap admin, plus anyone they promote. A platform admin can:

- create, rename and suspend organisations
- invite and remove org admins
- promote and demote other platform admins (never the last one)
- read the platform audit chain, which records all of the above

A platform admin **can't** see spaces, report titles, member lists below admin, or content in any organisation. The admin pages show counts only. They can look up one person by exact email, to disable, erase or reset their second factor, and see that person's status and how many organisations they belong to, not which. If the platform admin also needs to read an org's reports, an org admin has to add them as a member, and that addition goes in the org's own audit log. The platform side can add further org admins but never a platform admin, never by promoting an existing member, and the org's current admins are emailed when it happens. The point is that the people who run the box and the people who own the data are different people, and the org can see when that line gets crossed.

Suspending an org stops its members signing in to it and stops its tokens publishing. Nothing gets deleted.

### Organisation roles

| Capability | Admin | Member | Auditor |
|---|---|---|---|
| See spaces they belong to | all spaces | ✓ | |
| Create spaces | ✓ | | |
| Manage org members and roles | ✓ | | |
| Manage any space's members | ✓ | | |
| Issue and revoke publish tokens | ✓ | | |
| Read and export the org audit log | ✓ | | ✓ |
| Read report content | all spaces | per space role | |

Auditors can't read content. Keeping the audit function apart from the reading function is deliberate.

### Space roles

| Capability | Manager | Publisher | Reader |
|---|---|---|---|
| Read reports | ✓ | ✓ | ✓ |
| Publish versions, create reports | ✓ | ✓ | |
| Promote a version to current | ✓ | ✓ | |
| Archive a report | ✓ | | |
| Manage space members | ✓ | | |

Effective permission is the union of org role and space role. Anyone without a path to a space gets 404 for it and for everything inside it. Permission refusals aren't audited (a 404 is indistinguishable from a typo); sign-in refusals are.

The org must always keep at least one admin. Removing or demoting the last one is refused.

## 6. Identity and sessions

### Magic links

1. The user enters an email at `/login`. The response is always the same "check your email" page, whether or not the address has an account. Unknown addresses get no email. That's what stops address enumeration.
2. For a known, non-disabled user, PublicServe creates a 32-byte random token, stores its SHA-256 hash, and emails `/auth/verify?t=<token>`. The token expires in 15 minutes and works once.
3. Opening the link shows a page with a **Sign in** button that POSTs the token. Mail security scanners prefetch GET links, and a GET that consumed the token would sign the scanner in and burn the link. Requiring the POST fixes both.
4. A successful POST marks the token used, creates a session, flips an `invited` user to `active`, and records `auth.login`.

Requests are rate-limited per email (5 per 15 minutes) and per IP (20 per 15 minutes). Requesting a new link invalidates older unused ones for that address.

Browser binding: `/login` sets a short-lived `__Host-ps_login` cookie holding a random nonce, and the stored token carries its hash. If the verify POST arrives from a browser without the matching cookie, the sign-in still succeeds and the audit detail records `same_browser: false`, so "requested on the laptop, opened on the phone" keeps working. Orgs that want more turn on strict binding (D2): then a mismatched browser is refused, before the link is used up, so the right browser can still use it.

### Bootstrap

Until the instance has had a platform admin, only `PUBLICSERVE_BOOTSTRAP_ADMIN_EMAIL` can sign in, by link or provider. Its first successful sign-in creates that user as platform admin and closes the bootstrap path for good (`instance.bootstrapped_at`). If every platform admin is later lost, `publicserve add-platform-admin EMAIL` recovers from the command line. If the variable is unset and no admin exists, the login page says so and nobody can sign in. There's no window where a stranger can register first.

### Invitations

Inviting someone creates the user in `invited` state with their membership already in place, and sends a notification email with a link to `/login`. Signing in is accepting. There's no separate invitation token to steal or expire.

### Sessions

- Cookie `__Host-ps_session`: `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, no `Domain`.
- The cookie holds a random 32-byte token. The database holds its SHA-256, so a database leak doesn't hand out live sessions.
- Idle timeout 8 hours, absolute 30 days.
- Users can see and revoke their own sessions. Disabling a user or removing their last membership revokes nothing by itself, but every request re-checks permissions, so access ends on the next request.
- CSRF: every state-changing form carries a per-session token, and every POST must have an `Origin` (or `Referer`) matching `PUBLICSERVE_BASE_URL`.

## 7. Publishing

### 7.1 Reports and versions

A report has a slug unique within its space, a title, and a pointer to its current version. A version is an immutable set of files plus an entry point.

Upload flow, same for browser and API:

1. Stream the body to `/data/tmp`.
2. If it's a zip, validate: no absolute paths, no `..`, no symlinks, at most 2,000 files, path depth at most 20, total uncompressed at most 250 MB, compression ratio at most 100:1 tracked while extracting. Any failure rejects the whole upload and names the reason.
3. Resolve the entry point: explicit `entrypoint` field, else a single `.html` at the root, else `index.html` at the root, else fail and list the candidates.
4. Record the version id in `pending_uploads`, then encrypt and write each file to the content store under `v/<versionId>/<n>`.
5. In one transaction: insert the version and file rows, remove the `pending_uploads` row, optionally move the report's current pointer, write the audit event.

A crash or dropped connection before step 5 leaves blobs and a `pending_uploads` row. The start-up sweep, and housekeeping for rows over six hours old, delete both. Nothing else in the store is ever deleted by a sweep: files the database doesn't know about may belong to another instance sharing the bucket, or to versions committed after the backup the database was restored from.

The 250 MB and 2,000-file limits are constants in the code, not settings. A settings screen that can switch off zip-bomb protection is itself an attack surface.

Warnings, not failures: report JavaScript that mentions `localStorage`, `sessionStorage` or `document.cookie` gets flagged, because those throw in an opaque origin (section 8.3) and the author deserves to know why their page half-loads.

### 7.2 Browser upload

Publishers drop an HTML file or a zip on the space page (new report) or the report page (new version), with a checkbox for "make this current".

### 7.3 Publish API

```
POST /api/v1/reports/{slug}/versions
Authorization: Bearer ps_<prefix>_<secret>
Content-Type: text/html | application/zip
X-PublicServe-Title: Q3 board pack        (creates the report if the slug is new)
X-PublicServe-Entrypoint: index.html      (optional)
X-PublicServe-Promote: true               (optional)
```

Returns `201` with the version id, entry point, file count and warnings.

Tokens:

- Belong to one org and one space. The space comes from the token, so the URL only names the report.
- Format `ps_<8-char prefix>_<32-char secret>`. The secret is stored as HMAC-SHA256 under a key derived from the master key, so a database dump alone can't be brute-forced offline.
- Expiry is mandatory, at most 365 days.
- Publish only. A token can never read content. A stolen CI token can push a report; it can't read the estate.
- Shown once. Listed with prefix, creator, expiry and last use. Revocation takes effect on the next request.

### 7.4 Pull sources (phase 6)

The crawl idea from v1, done so it doesn't punch holes in the security model. An org admin registers an S3 or Azure Blob prefix with read-only credentials, encrypted at rest under a key derived from the org's key. A sync, manual or scheduled, lists the prefix, maps folders or files to reports by a manifest or a naming rule, and imports changed items through the same pipeline as 7.1. PublicServe still serves from its own store. The customer's bucket is an input, never the serving path.

## 8. Serving

### 8.1 Viewer

`/o/{org}/s/{space}/r/{report}` renders the app chrome (title, version picker, publisher, date) and an iframe:

```html
<iframe sandbox="allow-scripts allow-downloads"   (plus allow-popups if the org allows it)
        allow="fullscreen" src="/c/{cap}/{versionId}/{entrypoint}">
```

### 8.2 Capability URLs

Subresource requests from a sandboxed document come from an opaque origin. Browsers treat them as cross-site, so `SameSite` cookies don't go with them, and a multi-file report's stylesheet requests would arrive unauthenticated. Governed Reports gave up on multi-file reports in single-host mode for this reason.

PublicServe puts the authority in the path instead:

```
/c/{userId}.{expiry}.{mac}/{versionId}/{path}
mac = HMAC-SHA256(cap_key, "cap|v1|" userId "|" versionId "|" expiry), truncated to 128 bits
```

Relative links inside the report resolve under the same prefix, so every subresource carries the capability. On each request the server checks the MAC and expiry, then re-checks that the user is still active and can still read the version's space. Revocation still takes effect immediately. The capability lasts 2 hours and the viewer page issues a fresh one each time it loads.

What a leaked capability gives: read access to that one version, for at most 2 hours, until the named user loses access. Report script can read its own URL, which is why the content CSP below blocks outbound network by default. `Referrer-Policy: no-referrer` keeps the path out of `Referer` headers when a reader clicks an external link.

### 8.3 Content response headers

```
Content-Security-Policy: sandbox allow-scripts allow-downloads [allow-popups];
  default-src 'self' <base-origin> data: blob: 'unsafe-inline' 'unsafe-eval' <allowed-hosts>;
  connect-src 'self' <base-origin> <allowed-hosts>;
  form-action 'none'; base-uri 'self'; frame-ancestors <app-origin>; webrtc 'block'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Cross-Origin-Resource-Policy: cross-origin, Access-Control-Allow-Origin: *
  (the sandboxed document's own subresource loads are cross-origin; the capability is the credential)
Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()
Cache-Control: private, no-store (HTML) / private, max-age=3600, immutable (assets)
```

- `sandbox` without `allow-same-origin` puts the document in an opaque origin. Its script runs, so Plotly and htmlwidgets work, but it can't read cookies or storage and can't make credentialed calls to the app. The header applies even when someone opens a capability URL directly, outside the iframe.
- `allow-same-origin` isn't configurable and won't be. That one token is the security property.
- `allow-forms` is left out and `form-action 'none'` is set, so report content can't post data anywhere. Form controls driven by script still work.
- Popups are off unless an org admin allows them (`org_settings.allow_popups`, audited as high severity). A new window can carry anything the report sees to any site.
- WebRTC can't be closed by any CSP directive browsers support today. `webrtc 'block'` is sent for browsers that adopt it. Until then a hostile publisher can exfiltrate through a STUN or TURN server, and the docs say so.
- `e2e/sandbox-probe.js` publishes a probe report and checks all of this in Chromium. CI runs it.
- By default report content can't load from or send to any third-party host. That stops exfiltration, and it stops a CDN learning who reads what. Orgs whose reports load libraries from a CDN list those hosts in `PUBLICSERVE_CONTENT_ALLOWED_HOSTS`. Self-contained output (`embed-resources: true`) needs nothing.
- Content-Type comes from an extension allowlist (html, css, js, mjs, json, csv, svg, png, jpg, gif, webp, woff, woff2, ttf, wasm, map, txt, pdf, mp4, webm). Anything else is `application/octet-stream` with `Content-Disposition: attachment; filename="download.bin"`, so the publisher's file name never reaches the reader's downloads.
- Org-allowed hosts must be bare https origins with a DNS name; wildcards and anything that could add a CSP directive are refused, and stored values are re-checked when used.

Reads of documents (any HTML file, plus the version's entry file whatever its type) write `content.view` audit events. Subresources don't, so a self-contained report produces one row per open. Documents ignore `Range` and are always served whole, so a partial request can't read one unrecorded; `HEAD` returns headers only and records nothing.

Share links count views per opening: each render of `/l/{token}` mints a capability carrying a nonce, and the first document loaded under it inserts a `share_link_views` row and increments `views` in the audit event's transaction. Further pages of that opening aren't counted. A view-limited link's capability lasts 30 minutes rather than two hours.

### 8.4 Separate content origin (phase 5)

An optional `PUBLICSERVE_CONTENT_URL` on a different registrable domain serves `/c/...`. Capabilities already work across origins, so this needs no new auth. It's defence in depth: a browser bug in sandbox handling would then land on a domain with no app cookies at all.

## 9. Audit

### 9.1 Events

Each event records: sequence number, ULID, org (or platform), time, actor type (`user`, `token`, `system`), actor id and label, IP per `PUBLICSERVE_AUDIT_IP`, user agent, action, outcome (`ok`, `denied`, `error`), target type and id, and a JSON detail object.

Actions are a contract. The list lives in `docs/audit-events.md`. Phase 1 covers `auth.*`, `platform.*`, `org.*`, `member.*`. Phase 2 adds `space.*`, `report.*`, `version.*`, `token.*`, `content.view`.

The audit row goes in the same SQLite transaction as the change it describes. If the write fails, the change rolls back. v1's fire-and-forget logging could lose events silently; this can't.

### 9.2 Tamper evidence

Each organisation has its own chain, and the platform has one. Every event stores:

```
mac = HMAC-SHA256(audit_key, prev_mac || canonical_json(event))
```

`prev_mac` is the previous event's MAC in the same chain. SQLite serialises writers, so there's no chain-head contention to engineer around.

SQLite triggers abort any `UPDATE` or `DELETE` on the audit table. Retention removes old events only through a guarded path, scoped to one chain and sequence range, that first writes a signed `audit.checkpoint` recording the last removed MAC, so verification restarts cleanly from it. The guard fails closed if its row is missing, and the row can't be deleted. Retention is per org: at least 90 days, two years by default, or forever.

`audit_heads` holds each chain's newest seq and MAC, updated in the append's transaction. `publicserve audit-verify` walks every chain and reports the first break, and also checks that each chain ends at its head, that every org has a chain, that no head has lost its chain, and that key versions never go backwards along a chain. The org audit page exports JSON Lines with MACs included; `publicserve audit-verify --file export.jsonl` checks an export with the instance's master key from the environment.

What it proves: no event within the chain was edited, reordered or removed from the middle without the audit key, and no retired key signed after its successor. What it doesn't: someone who can write the database can cut the newest events off and move the head back, and someone holding the database and the master key can rewrite history entirely. The defence for both is a copy elsewhere: the daily digest emails each org's admins, and platform admins for the platform chain, the latest event's number and fingerprint (first 16 bytes of its MAC). The audit page's "Check a fingerprint" form and `publicserve audit-verify --expect CHAIN:SEQ:FINGERPRINT` confirm the log still holds that event. Verification proves history up to the newest fingerprint held outside the system.

The instance stores `key_check`, a MAC of a fixed string under the current audit key. The server refuses to start with a master key that doesn't match it, and `rotate-keys` refuses a previous key that doesn't. `rotate-keys --revoke-old` marks every retired version's token key as no longer accepted and revokes tokens and links made under them; their audit keys stay, so history still verifies.

### 9.3 Access to the log

Org admins and auditors read and export their org's chain. Platform admins read the platform chain. Reading and exporting the log are audit events themselves.

## 10. Keys and encryption

One master key, everything else derived with HKDF-SHA256:

| Derived key | `info` label | Use |
|---|---|---|
| Content KEK | `publicserve/kek/v1` | Wraps each org's data key |
| Token pepper | `publicserve/token/v1` | HMAC for API token secrets |
| Capability key | `publicserve/cap/v1` | Content capability MACs |
| Audit key | `publicserve/audit/v1` | Audit chain MACs |

Session and login tokens are 32 random bytes stored as SHA-256. They need no key, because a 256-bit random value can't be brute-forced from its hash.

Content encryption:

- Each org gets a random 256-bit data key at creation, stored wrapped under the KEK (AES-256-GCM, with the org id as associated data).
- Each file is encrypted in 64 KiB chunks with AES-256-GCM under its own key: HKDF-SHA256 of the org data key, a random 32-byte salt stored in the file header, and the storage key (format `PSE2`). The nonce is the chunk counter plus a last-chunk flag, unique within the file, and with a key per file no nonce repeats under any key however many files an org publishes. The associated data binds each file to its storage key, so swapping two files on disk fails decryption. Files written before 0.7.0 (`PSE1`: org data key, random 7-byte nonce prefix) stay readable.
- Reading a whole file is one request to the store: the object size comes back with the content and is checked against the recorded plaintext size. A byte range is two: the header, then just the chunks it covers.
- Deleting an org deletes its wrapped key from the live database, which runs with `secure_delete` on and checkpoints the WAL afterwards. Content backups become unreadable once every database backup taken before the deletion has expired, because those still hold the wrapped key. Operators who need a faster guarantee should keep database backups for a shorter time than content backups.

Rotation: set the new key in `PUBLICSERVE_MASTER_KEY` and the old one in `PUBLICSERVE_MASTER_KEY_PREVIOUS`, then run `publicserve rotate-keys`. In one transaction it rewraps every org data key and stores the old version's audit and token keys in the database, wrapped under the new key. Audit events, API tokens and share links record the key version they were made under, so all of them keep verifying through any number of rotations, and the previous key is only needed while the command runs.

## 11. Privacy

- **Personal data held:** email, optional display name, session and audit metadata (IP per setting, user agent). Nothing else.
- **No calls beyond what the operator configures**: the SMTP server, sign-in providers' discovery, token and key endpoints, an S3 or Azure content store, and source buckets. No telemetry, no update checks, no fonts or scripts from CDNs in the app UI.
- **Readers aren't exposed to third parties.** The content CSP blocks third-party loads by default (section 8.3).
- **Separation of duties.** The operator can't read content on disk (encryption), the platform admin can't read it through the app (section 5), and auditors can't read content at all.
- **Erasure.** Deleting a user removes their email, name and memberships. Audit events stay until retention removes them, because the log can't be edited without breaking its chain; see D4 in `docs/build-plan.md`. Deleting an org, after a 14-day grace period, removes its data key, so its content can't be read from content backups once older database backups have expired. Erasure also removes authenticator secrets, recovery codes and provider links, clears the person's name and note from queued emails, and is recorded in each org they belonged to. The platform chain has its own retention (`PUBLICSERVE_PLATFORM_AUDIT_RETENTION_DAYS`).
- **Data subject export.** A user can download everything held about them as JSON from their account page.

## 12. Operations

- **Backup.** `publicserve backup /data/backup.db` writes a consistent SQLite snapshot with `VACUUM INTO`. Copy that and `content/` together. Content is encrypted, so the backup is only as sensitive as wherever you keep the master key. Back the master key up separately. Litestream works against the database if you want continuous replication.
- **Logs.** JSON lines on stdout via `tracing`. Every request gets a request id, shown on error pages.
- **Limits.** Request body 260 MB on upload routes, 64 KiB elsewhere.

## 13. Stack

| Concern | Choice | Why |
|---|---|---|
| Language | Rust, edition 2024 | One static binary, memory safety at the parsing boundary (zip, HTTP) |
| HTTP | axum 0.8, tokio, tower-http | Standard, small |
| Database | SQLite through sqlx, embedded migrations | Transactions, no server, one file to back up |
| HTML | maud | Compile-time templates with escaping by default. No template injection |
| Email | lettre over rustls | No OpenSSL in the image |
| Crypto | RustCrypto: aes-gcm, hkdf, hmac, sha2 | Audited, pure Rust |
| Zip | zip | Streaming extraction with our own limits |
| UI | Server-rendered pages, one CSS file, no JavaScript framework | App CSP is `script-src 'self'`; the UI works without JS |

## 14. Delivery plan

| Phase | Scope | Done when |
|---|---|---|
| 0 | Repo, config, SQLite and migrations, `/healthz`, Dockerfile, CI, GHCR release | Image builds in Actions and answers `/healthz` |
| 1 | Magic links, sessions, CSRF, bootstrap platform admin, orgs, org admins, org members and roles, audit chain and verify | Platform admin creates an org, invites an admin, the admin invites a member. All of it in the audit log and verifiable |
| 2 | Spaces and members, reports and versions, browser upload, publish API and tokens, encrypted content store, viewer with capability URLs and sandbox CSP | A Quarto report published from CI renders in the viewer, with its JS working and no access to the session |
| 3 | Background jobs, management gaps (rename, withdraw, move), range requests, CORS for capability content, GitHub Action, docs, `v0.1.0` | Housekeeping and audit verification run on schedule; `v0.1.0` published |
| 4 | Sharing and notifications: org sharing policy, per-report grants including external readers, expiring share links with passcodes and view caps, subscriptions | An external reviewer reads one report; a capped link stops after its views; both audited and revocable at once |
| 5 | Separate content domain, S3 and Azure Blob content stores | Content served from its own domain and from S3; disk-to-S3 migration is lossless |
| 6 | Pull sources from S3 and Azure prefixes, scheduled syncs | An unchanged rerun creates no versions; credentials never shown |
| 7 | Retention with checkpoints, daily audit digest, key rotation, version retention, org deletion, user export and erasure, access explorer | Retention purges and the chain still verifies; rotation breaks nothing |

`docs/build-plan.md` has the design for phases 3 to 7.

## 15. Open decisions

- **D1. OIDC.** Resolved: built. Providers are configured by the operator, link to existing accounts by verified email on first use (within `_ALLOWED_DOMAINS`, and never for platform admins or people with an authenticator, who link from their account page), then by issuer and subject.
- **D2. Strict browser binding.** Resolved: an org setting. Applies to anyone in an org that turns it on.
- **D3. TOTP second factor.** Resolved: built, optional per person, required for org admins by org setting and for platform admins by `PUBLICSERVE_REQUIRE_MFA_PLATFORM_ADMINS`. A provider the operator trusts to enforce its own second factor can satisfy it, for people without an authenticator of their own.
