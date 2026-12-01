# Changelog

PublicServe follows semantic versioning. Database migrations run on start-up and only move forward, so upgrading is safe and downgrading isn't: restore a backup instead. Until 1.0, minor versions may change configuration; the notes say when.

## 0.4.0

Sources: pick up reports automatically from S3 or Azure. Nothing changes for existing deployments.

- Org admins add a source: a bucket or container, an optional folder, the space to import into, and keys that can list and read it. PublicServe tests the connection before saving, seals the keys with the organisation's key, and never shows them again. Sources can't fall back to the server's own cloud identity.
- Two layouts: one folder per report, or one HTML file per report. A `publicserve.yaml` in a folder can set the title, slug and entry page.
- Syncs run on request, hourly or daily, or from a pipeline with a new *sync* API token type (`POST /api/v1/sources/<id>/sync`). Unchanged items are skipped by comparing a manifest of sizes and ETags. One sync at a time per organisation; at most 200 items per run.
- Every item goes through the same validation as an upload, and imported versions are audited with the source as the actor. Updates can become current at once or arrive as drafts.
- Sources reach only the public AWS and Azure endpoints unless the operator lists others in `PUBLICSERVE_SOURCE_ENDPOINTS`. Bucket, container, account and region names are validated so they can't redirect requests elsewhere.
- API tokens now have a type: *publish* or *sync*. Existing tokens are publish tokens.

## 0.3.0

Storage and isolation. Both are optional: an existing deployment keeps working unchanged.

### Separate content domain
- `PUBLICSERVE_CONTENT_URL` serves report content from its own origin, which must be on a different site from `PUBLICSERVE_BASE_URL`. The app refuses to start otherwise. Each host answers 404 for the other's pages. Reports stay sandboxed; the second domain is an extra layer, so a browser sandbox bug would land somewhere that has never seen a PublicServe cookie.

### Object storage
- `PUBLICSERVE_STORE` puts report files in S3 (or anything S3-compatible) or Azure Blob: `s3://bucket/prefix` or `az://container/prefix`. Credentials come from the standard `AWS_*` and `AZURE_*` environment variables or the platform's instance identity.
- The store only ever holds ciphertext, encrypted per organisation as before.
- `publicserve store-migrate --to <url>` copies files between stores and verifies sizes.
- Range requests fetch only the chunks they need from the store.

### Image
- The image grows from 12 MB to 21 MB with the S3 and Azure clients. It's still static with no OpenSSL.

## 0.2.0

Sharing and notifications. Everything new is off until an org admin turns it on under Settings → Sharing; no configuration changes for operators.

### Sharing
- Share one report with a named person, inside or (if allowed) outside the organisation, with an optional expiry. They see it under *Shared with you*.
- Expiring share links with optional passcode (Argon2id, rate limited), view limit, and pinning to one version. Link views run in the same sandbox and are audited against the link.
- Org policy: outside sharing, allowed email domains, share links, longest link lifetime, required passcodes. Revoke every grant or link from settings.
- Managers and org admins share; publishers can't.

### Notifications
- Follow a report or a space and get an email when a version becomes current.
- "Email everyone who can read it" on publish, with an optional message. Also `X-PublicServe-Notify` and `X-PublicServe-Message` on the API, and `notify`/`message` inputs on the GitHub Action.
- Emails are queued with the publish, checked for access when sent, and carry a link, never content.

### Fixes
- A withdrawn version can no longer be made current.

## 0.1.0

First release.

### Identity and tenancy
- Magic-link sign-in with a POST confirmation step, browser binding, rate limits and no address enumeration.
- Server-side sessions with hashed tokens, CSRF tokens and Origin checks.
- Platform admin, pinned by `PUBLICSERVE_BOOTSTRAP_ADMIN_EMAIL`, creates organisations and invites their admins without seeing inside them.
- Org admins manage members (admin, member, auditor), spaces (manager, publisher, reader), publish tokens and settings.
- Platform admins can disable a person everywhere by exact-email lookup.

### Publishing and viewing
- Browser upload and a bearer-token publish API, plus a GitHub Action at `publish/`.
- Zip validation with fixed limits on size, file count, depth, expansion ratio and paths.
- Immutable versions with promote and withdraw. Report rename, slug change with redirects, move between spaces.
- Report files encrypted per organisation with AES-256-GCM.
- Sandboxed viewer with capability URLs re-checked on every request. Multi-file sites, `fetch()` of sibling files and range requests work inside the sandbox.
- Report content can't load from other hosts unless the operator or an org admin allows them.

### Audit and operations
- HMAC-chained audit log per organisation plus a platform chain, written in the same transaction as each change. Export and offline verification.
- Background jobs: hourly housekeeping, daily audit verification with a warning to platform admins on failure.
- Request ids on every response and error page.
- Static 12 MB multi-arch image on `distroless/static`, with provenance and SBOM attestations.
