# Changelog

PublicServe follows semantic versioning. Database migrations run on start-up and only move forward, so upgrading is safe and downgrading isn't: restore a backup instead. Until 1.0, minor versions may change configuration; the notes say when.

## 0.7.0 (not yet tagged)

Fixes from the December 2026 security review. Migrations 0007 to 0013 run on start-up.

Before upgrading:
- If a sign-in provider sets `_TRUST_EMAIL`, add `_ALLOWED_DOMAINS` with the domains its directory owns, or the server won't start.
- Set `PUBLICSERVE_TRUSTED_PROXIES` if you run behind a reverse proxy and haven't.
- Pin the publish action to this release; it sends titles in a form older servers don't read.

After upgrading:
- Report popups start off. Org admins whose reports open links in new tabs turn them on under Settings.
- New share-link passcodes need eight characters. Existing links keep theirs.
- Platform admins, and people with an authenticator app, link sign-in providers from their account page.
- Start the server once with the current master key before the next `rotate-keys`, so it can record which key that is.

### Roles
- Making a member an auditor now takes them out of their spaces and ends their shared reports. Before, they kept reading content. The migration cleans up existing auditors, and the access rule ignores space and share rows for auditors regardless.
- Removing someone from an org now ends the reports shared with them there, not only their space roles.
- Platform admins can no longer make themselves, or another platform admin, an org admin, and can't promote an existing member. Existing org admins are emailed when the platform side adds an admin.
- Disabled admins no longer count as an org's or the instance's remaining admin. Last-admin checks for removal, disabling and erasure run inside the change's transaction, so two admins can't remove each other at once.

### Sign-in
- The bootstrap address only works for the first sign-in. Previously it became platform admin again whenever no active platform admin existed. `publicserve add-platform-admin EMAIL` is the recovery path.
- Each view of the authenticator setup page shows a new key tied to that session, valid for 15 minutes. A key seen in another session can't be the one someone enrols.
- Only a confirmed authenticator passes the second step or issues recovery codes. Turning two-step sign-in off and getting new recovery codes are now rate limited.

### Report content
- Report code can no longer open new windows unless an org admin allows it under Settings. A popup could carry anything the report sees to any site. Reports that open links in a new tab need the setting. **Behaviour change for existing orgs**: it starts off.
- Documents (pages, and the entry file whatever its type) ignore `Range` and are always served whole, so a partial request can't read one without the read being recorded and counted. `HEAD` no longer uses up a share-link view.
- Share-link views count once per opening of the link rather than once per page, so a three-view link on a multi-page site gives three visits. Link previews that never load the report don't use a view. A view-limited opening lasts 30 minutes.
- Org content hosts must be real DNS names; `https://*` and values that could add a CSP directive are refused, and stored values are re-checked when used.
- Files of unknown type download as `download.bin` instead of under the publisher's name.
- Entry files with spaces in their names load (they were encoded as `+`).
- The content policy sends `webrtc 'block'`. Browsers don't enforce it yet; the security page now says WebRTC is open to report code.
- CI runs the browser sandbox probe, which now also checks popups and reports WebRTC.

### Operations
- The start-up sweep no longer deletes files the database doesn't know about. It used to, which could empty a shared or remote store if the server started on the wrong or a freshly restored database. Uploads are now recorded before their files are written, and only those are swept, at start-up and hourly for abandoned ones.
- Background jobs each run in their own task with a time limit, never twice at once, and a panic or timeout is recorded as a failure instead of silently stopping the scheduler. `/healthz` fails if the scheduler stops. **Run now** queues the job instead of running it inside the request, so it can't overlap a scheduled run and send email twice.
- A failing org deletion no longer stops that day's audit and version retention, and one undeliverable digest no longer stops the rest.
- Update notifications retry with backoff for about a day (they gave up after five minutes) and undelivered ones are flagged on the platform admin page. Sent notification records are removed after 30 days. Mail server connections time out after 15 seconds.
- People reading through a share, outside the organisation, get update emails without the report title, organisation name or publisher's note.
- The server holds a lock on the data directory; a second server, `rotate-keys` and `store-migrate` refuse to run alongside it. Command-line tools never create or migrate a database and refuse one from another version. `backup` writes its file readable only by its owner. `audit-verify` fails on empty input.
- `PUBLICSERVE_MASTER_KEY_PREVIOUS` is no longer read by the server, so a stale value can't stop it starting.

### Sources
- A run now imports up to 200 *changed* items. Unchanged ones no longer count, so items after the first 200 in a large prefix get imported over successive runs. (Before, they never were.) Listing stops at 2,000 items, and the run says so.
- An item that failed is skipped until it changes, instead of being downloaded again every run. The source page marks failing items with the reason.
- A source only publishes to reports it created. An item whose slug matches a report someone published by hand, or one another item uses, fails with an explanation. An item keeps updating its report after the report is renamed or moved.
- The manifest is fetched first, so a bad slug fails before the rest downloads. Downloads stop at the size limit even if the store serves more than it listed. Zipping a folder no longer blocks the server's async threads.

### Uploads
- Zips are refused from their end-of-directory record if they claim more than 4,000 entries or an oversized file list, before the directory is read into memory.
- At most four publishes run at once across uploads, the API and sources; others wait.
- Text fields in upload forms are read up to their 4 KB limit instead of buffered in full first.

### Audit log
- Verification now catches a chain cut short (each chain's newest event is recorded as its head in the same transaction), an organisation whose chain is missing, and events signed with a retired key after its successor.
- The daily digest also covers suspended organisations, and platform admins get one for the platform chain. Each gives the event number and fingerprint, and the audit page has a **Check a fingerprint** form; `audit-verify --expect CHAIN:SEQ:FINGERPRINT` does the same from the command line. The audit table shows event numbers.
- The deletion guard names one chain and range, fails closed if its row is missing, and its row can't be deleted.
- The instance records a fingerprint of its master key. The server won't start with a different key, and `rotate-keys` refuses a wrong previous key even before any organisation exists (it used to succeed and leave the platform chain unverifiable).
- `rotate-keys --revoke-old`, for a key that may have been exposed, stops every API token and share link made under earlier keys.
- Docs no longer say org admins can verify exports offline; that needs the master key.

### File encryption
- New files use format `PSE2`: each file has its own key, derived from the organisation's key with a random salt and the file's storage key. The old format used random 56-bit nonce prefixes under one long-lived key per organisation, which risked a nonce collision (and so forged content) once an organisation had several thousand files. Existing files stay in the old format and keep working.
- Serving a file takes one request to the store instead of three (no separate size lookup or header fetch), and a recorded size that doesn't match the stored file is an error.

### Performance and smaller fixes
- Unwrapped organisation keys are cached, so serving each file of a multi-file report no longer unwraps the key again. Provider sign-ins reuse one HTTP client.
- Audit retention deletes in batches of 5,000, each behind its own checkpoint, so a first purge doesn't hold the database for minutes. Verification streams each chain, and the audit export streams too, instead of holding whole chains in memory.
- New indexes for the digest, retention, exports and settings counts. "Notify everyone" only considers the organisation's members and the report's grantees.
- Version retention re-checks inside its transaction, so it can't withdraw a version promoted a moment earlier, and it keeps versions a live share link is pinned to. Files of withdrawn versions left behind by a crash are removed by housekeeping.
- The platform audit log no longer shows organisations' report titles or space names, and an org's log only names things in that org.
- Following a space or report ends when it's deleted.
- A report created while you were filling in the upload form isn't silently given your upload as a new version.
- A folder address without its trailing slash redirects to the folder. `Q3.HTML` from a source becomes slug `q3`.
- A backslash return address (`/\evil.example`) is refused, and two more redirects encode their values.
- A second sign-in tab, or "try again", keeps the browser's sign-in nonce, so strict binding no longer refuses the link already sent.
- A stored file shorter than its recorded size is an error, not a crash of the request.
- Tests that need S3 or Azure show as ignored locally rather than passing silently; CI runs them.

### Releases and CI
- Release images are only built after the full CI suite passes, including tag builds, which used to skip it. A tag must match the version in `Cargo.toml`. Release runs for a branch go one at a time, in order, so `:edge` can't end up on an older commit.
- Every architecture is scanned before tagging (only amd64 was). Registry credentials go to the scanner through the environment.
- Actions are pinned to commit SHAs, base images to digests, the Rust toolchain to a version (`rust-toolchain.toml`), and CI service images to versions. Dependabot proposes updates. The cargo-deny download is checksum-checked.
- A weekly job checks main for new RustSec advisories. `deny.toml` bans OpenSSL crates.
- `Cargo.toml` carries the real version, so `--version` and the startup log are right.
- Local builds pick up new migrations (`build.rs`).
- API titles, entry pages and messages accept UTF-8, or percent-encoding in `-Encoded` headers; undecodable values are refused instead of silently dropped. The publish action encodes them, keeps its response file outside the workspace, sets timeouts, retries only refused connections, and checks for `jq`. Pin it to a release tag.

### Rate limits
- Every `X-Forwarded-For` header is read, not just the first, and hops with ports parse. A proxy that adds its own header line can no longer let a client choose the address it's limited and audited by.
- IPv6 clients are limited per /64, so a subscriber can't get fresh limits by changing address.
- The limiter keeps each key's own window (a busy one-minute key could reset fifteen-minute passcode and second-step counters) and has a hard size bound.
- The server warns when requests arrive through an untrusted proxy; the README example sets `PUBLICSERVE_TRUSTED_PROXIES`.
- Share-link passcodes need eight characters. Ten wrong guesses from any mix of addresses pause the link for 15 minutes. Argon2 runs at most two at a time.
- Second-step codes are limited per session (6 per 15 minutes) as well as per person (30), so someone with a stolen link can't lock the real person out.

### Erasure and personal data
- Erasing someone also removes their authenticator, recovery codes and sign-in provider links, clears their name and note from queued update emails, records the removal in each org's audit log, and the account can't be re-enabled. The migration removes these for accounts already erased.
- The platform audit chain now has retention: `PUBLICSERVE_PLATFORM_AUDIT_RETENTION_DAYS`, default 730 days.
- The data export adds sign-in providers, authenticator status, share links and API tokens the person made, their update emails, and events about them as well as by them.
- The database overwrites deleted rows (`secure_delete`) and checkpoints the WAL after deleting an organisation. The docs now say plainly that a deleted org's files stay decryptable from backups until the database backups taken before the deletion expire.
- Recovery codes are twelve characters (about 60 bits) and stored as keyed hashes, so a copy of the database can't be searched for them. Existing codes keep working.

### Sign-in providers
- **Configuration change**: `PUBLICSERVE_OIDC_<ID>_TRUST_EMAIL` now requires `PUBLICSERVE_OIDC_<ID>_ALLOWED_DOMAINS`, the domains that directory owns. `_ALLOWED_DOMAINS` can also limit any provider.
- Platform admins and anyone with an authenticator app aren't linked to a provider by email any more. They link it from their account page after signing in, where any provider can now be linked or unlinked.
- `_SATISFIES_MFA` no longer skips the second step for people who have their own authenticator.
- The first sign-in to a new instance must use an email link.
- Email addresses must be ASCII, so look-alike characters can't fold into someone else's address.

## 0.6.0

Sign-in and search. All optional; nothing changes until an operator configures a provider or an org turns a setting on.

### Sign-in
- Sign in through OpenID Connect providers such as Microsoft Entra ID and Google, configured with `PUBLICSERVE_OIDC` and `PUBLICSERVE_OIDC_<ID>_*`. Providers sign people in to existing accounts. The first sign-in matches by verified email (or a directory the operator trusts); after that, by the provider's subject id. PKCE, browser-bound state, nonce, and ID token checks against the provider's keys.
- Two-step sign-in with an authenticator app (TOTP), with ten single-use recovery codes. Optional for anyone; org admins can require it for themselves and other admins; `PUBLICSERVE_REQUIRE_MFA_PLATFORM_ADMINS` requires it for platform admins. Providers marked `_SATISFIES_MFA` count as the second step. Platform admins can reset it for someone who lost their phone.
- Org setting to make sign-in links work only in the browser that requested them. Checked before the link is used up, so the right browser can still use it.
- Key rotation now also reseals authenticator secrets.

### Search
- Find reports by title or address across every space and share you can read. Uses the same access rule as every other read.

## 0.5.0

Records management. No configuration changes; the defaults keep two years of audit history and send a daily digest.

### Audit log
- Per-organisation retention: at least 90 days, two years by default, or forever. A daily job removes older events after appending a signed `audit.checkpoint`, and verification resumes from it, including for offline exports. Keeping less history is recorded as a high-severity change.
- A daily email to org admins summarises the last day's activity and carries the latest event's fingerprint. Org admins can turn it off.
- The audit table can still only be deleted from by the retention job; anything else is refused by the database.

### Keys
- `publicserve rotate-keys` moves to a new master key in one transaction. Organisation keys are rewrapped; earlier versions' audit and token keys are kept in the database under the new key, so tokens, share links and the whole audit history keep working through any number of rotations.

### Lifecycle
- Spaces can keep only the newest N versions of each report, or only those from the last N days. A daily job withdraws the rest and records each withdrawal. The current version is always kept.
- Platform admins can schedule an organisation's deletion with a 14-day grace period. Its admins are emailed and warned; afterwards its reports, encryption key and audit log are removed, and the platform log records it.
- People can download everything held about them and delete their account. Platform admins can erase an account. Audit events stay until retention removes them.
- Managers see who can read a report right now, and why.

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
