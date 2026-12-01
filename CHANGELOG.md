# Changelog

PublicServe follows semantic versioning. Database migrations run on start-up and only move forward, so upgrading is safe and downgrading isn't: restore a backup instead. Until 1.0, minor versions may change configuration; the notes say when.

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
