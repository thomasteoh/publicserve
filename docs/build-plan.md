# Build plan: phases 3 to 7

Status 2026-12-01. Phases 0 to 3 are released as `v0.1.0`. Phases 4 to 8 are built. Phase 8 is ready to tag as `v0.6.0`. This plan covers everything else the PRD and the website promise. `PRD.md` still governs scope; this file says how and in what order.

## Order, and why it changed

| Phase | Theme | Size | Depends on |
|---|---|---|---|
| 3 | Ready for real use: jobs, management gaps, docs, v0.1.0 | M | |
| 4 | Sharing and notifications | L | 3 |
| 5 | Separate content domain, object storage, range requests | M | 3 |
| 6 | Pull sources | M | 3, 5 for object store code |
| 7 | Governance and lifecycle | L | 3 |
| 8 | OIDC sign-in, TOTP second factor, strict browser binding, search | M | 7 |

Sizes are relative. S is a day or two of focused work, M a week, L two.

The PRD had storage and the content domain at phase 3 and sharing at 4. I've swapped them:

- **Phase 3 is new.** Three things nobody would notice in a demo block real use: there's no background job runner (expired sessions and login tokens pile up forever), there are no ways to rename or withdraw things, and there's no tagged release to pin. Every later phase needs the job runner.
- **Sharing goes before storage.** It's what users will ask for first and the website already lists it. Local disk storage is fine for the first deployments. The separate content domain is defence in depth, and the sandbox it backs up has already been verified in a real browser.

## Cross-cutting rules for every phase

- **Migrations are forward-only.** Never edit an applied migration. One new file per phase, `000N_<theme>.sql`.
- **New actions go in `docs/audit-events.md`** in the same commit. That list is a contract.
- **Every permission path gets a negative test.** It must show that someone without access gets 404, not 403.
- **Extend `e2e/sandbox-probe.js`** whenever a new way to view content appears, such as share links in phase 4.
- **Update the website roadmap** when a phase ships, and add a docs page for anything a user or operator has to do.
- **Release:** at the end of each phase, tag `v0.N.0`. `main` keeps publishing `:edge`.

---

## Phase 3: ready for real use

Goal: someone could run this for a team and not hit a wall in the first month.

### 3.1 Background jobs

An in-process scheduler started by `serve`. One instance means no distributed locking. A `jobs` table records runs so they survive restarts and show up in the admin UI.

```sql
CREATE TABLE jobs (
    name         TEXT PRIMARY KEY,
    next_run_at  INTEGER NOT NULL,
    last_run_at  INTEGER,
    last_ok      INTEGER,
    last_error   TEXT
);
```

First jobs:

| Job | Every | Does |
|---|---|---|
| `housekeeping` | hour | Deletes login tokens a day after use or expiry, sessions a week after expiry or revocation, and temp files older than a day |
| `audit-verify` | day | Runs the chain verification and records the result. Shows a red banner to platform admins on failure |

Phases 4 to 7 add their own jobs here.

### 3.2 Management gaps

| Feature | Who | Notes |
|---|---|---|
| Rename report title | Publisher+ | Audited with old and new |
| Change report slug | Manager+ | Old slug kept as an alias that redirects, because URLs get pasted into emails. New `report_aliases` table |
| Withdraw a version | Manager+ | Sets status `withdrawn`, deletes its blobs, keeps the row so audit references resolve. Can't withdraw the current version |
| Move report to another space | Org admin | One transaction. The confirmation page lists who gains and loses access |
| Rename or delete a space | Org admin | Delete only when empty |
| Disable a user everywhere | Platform admin | Incident response: revokes every session and blocks sign-in. Reversible |
| Display names | Self | Shown instead of email where set |
| Org settings page | Org admin | `content_hosts` per org, joining the global list. Phase 4 adds the sharing switches here |

### 3.3 Content and publishing

- **Range requests.** Map the byte range to 64 KiB chunks, decrypt only those, slice. It's needed for video seeking, and cheap because the chunk layout already allows it.
- **CORS on capability content.** Quarto website search fetches `search.json`. From an opaque origin that's a cross-origin request, so it fails today. Content responses get `Access-Control-Allow-Origin: *` without credentials. That grants nothing new: the capability in the URL is already the credential. It needs a test confirming cookies are never honoured on `/c/`.
- **GitHub Action.** A composite `publish/action.yml` in this repo, used pinned to a release tag or commit SHA, such as `thomasteoh/publicserve/publish@v0.7.0`. It wraps the curl call, fails the job on error, and outputs the version id and URL.

### 3.4 Release and docs

- **`docs/` pages on the website:** operator guide (reverse proxy, backups, upgrades, key custody), admin guide, publisher guide (Quarto settings, the Action, zip layout), reader FAQ.
- **`CHANGELOG.md`** and a short versioning policy: semver, with migrations safe to roll forward and no downgrades.
- **Request id on error pages,** as PRD section 12 promised. Today errors show a reference id, but it isn't the request id in the logs.
- **Tag `v0.1.0`.**

**Done when:** `v0.1.0` and `:0.1.0` are published, housekeeping and verification run on schedule and show their last result in the admin UI, and every feature in 3.2 has an audited, tested path.

---

## Phase 4: sharing and notifications

Goal: a manager can let a named outside reviewer read one report, or hand out an expiring link, and the audit log says exactly who read what under which grant.

### 4.1 Policy first

Sharing widens access, so it's off until an org admin turns it on. New columns on an `org_settings` table:

| Setting | Default | Range |
|---|---|---|
| `external_sharing` | off | Grants to people outside the org |
| `external_domains` | empty, meaning any | Allowed email domains for external grants |
| `share_links` | off | |
| `link_max_days` | 30 | 1 to 365 |
| `link_passcode_required` | off | |

Changing any of these is audited with old and new values. Turning a setting off doesn't delete existing grants or links; it stops new ones and shows a list of what's still live, with a revoke-all button.

### 4.2 Report grants

```sql
CREATE TABLE report_grants (
    report_id   TEXT NOT NULL REFERENCES reports (id) ON DELETE CASCADE,
    user_id     TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    granted_by  TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER,
    PRIMARY KEY (report_id, user_id)
);
```

- Managers and org admins grant. Publishers don't, because granting widens access and publishing doesn't.
- The grantee can be an org member who isn't in the space, or, if `external_sharing` is on and the domain is allowed, anyone. External people become `invited` users with no org membership. They sign in through the existing magic-link flow.
- `perm::readable_version` gains an OR branch: there's an unexpired grant on the version's report and the report isn't archived. That's the only permission change. Everything else, including capability re-checks, follows from it.
- A new viewer route, `/r/{report_id}`, works for any reader regardless of how they got access. The space-scoped viewer stays for members. The home page gains a "Shared with you" list.
- Grant emails name who shared and the organisation, not the report title. Titles can be sensitive, and the email is outside the org's control.

### 4.3 Share links

```sql
CREATE TABLE share_links (
    id             TEXT PRIMARY KEY,
    report_id      TEXT NOT NULL REFERENCES reports (id) ON DELETE CASCADE,
    org_id         TEXT NOT NULL,
    prefix         TEXT NOT NULL UNIQUE,
    secret_mac     BLOB NOT NULL,
    label          TEXT NOT NULL,
    version_id     TEXT,             -- pinned version, or NULL to follow current
    passcode_hash  TEXT,             -- argon2id
    max_views      INTEGER,
    views          INTEGER NOT NULL DEFAULT 0,
    expires_at     INTEGER NOT NULL, -- always set
    created_by     TEXT NOT NULL,
    created_at     INTEGER NOT NULL,
    revoked_at     INTEGER
);
```

- **URL** is `/l/{prefix}_{secret}`, with the secret stored as an HMAC like API tokens. Links always expire, so there's no public-forever mode. Making a report public is a different product decision and isn't in this plan.
- **Passcode** is optional unless policy requires it, hashed with argon2id because people choose short ones. Attempts are limited to 5 per link per address per 15 minutes, and 10 wrong guesses from anywhere pause the link. (The passcode form only appears for a live link, so a wrong passcode says so rather than pretending the link is dead.)
- **Viewing** reuses the capability mechanism with a second kind of principal: the cap names `L{link_id}` instead of a user id. `verify_cap` stays the same; `serve.rs` branches on the principal kind and checks the link is live, the version matches, and views remain. One code path for both is what keeps link viewing inside the same sandbox, CSP and audit as everything else.
- **View counting** happens once per opening of the link: the first document loaded under that opening's capability counts, in the same transaction as the `content.view` event. Past `max_views` the link returns 410. (Changed after the December 2026 review; it originally counted every HTML load.)
- **Responses** to link pages add `X-Robots-Tag: noindex, nofollow`.
- **Audit** events carry `actor_type = link`, the link label and the IP. A link view can't name a person, and the creation page says so.

### 4.4 Notifications

What replaces "attach the file to an email":

- **Subscribe** to a report or a space and get an email when a version becomes current. Permission is checked at send time, so people who lose access stop getting emails without anyone cleaning up.
- **"Notify readers" checkbox** on publish: one email to everyone currently entitled to read, with an optional message. Audited with the recipient count.
- Emails go through a small queue table drained by a job, so a publish doesn't wait on SMTP. They carry a link and never content.

**Done when:** with sharing on, a manager grants an external reviewer, who signs in and sees only that report. A passcode link with a three-view cap works, then stops. Revoking either takes effect on the next request. The probe shows link viewing is sandboxed. All of it is audited. With sharing off, none of the UI appears and the API refuses.

---

## Phase 5: content domain, object storage

### 5.1 Separate content origin

`PUBLICSERVE_CONTENT_URL`, which must be a different registrable domain from `PUBLICSERVE_BASE_URL`. The app refuses to start otherwise, using the `psl` crate to compare.

- Requests to `/c/...` are served only on the content host, and app routes only on the app host. Anything else gets 404.
- The viewer's iframe `src` becomes absolute. The app CSP's `frame-src` and the content CSP's `frame-ancestors` name each other.
- Capabilities already work across origins, so no auth changes.
- What it buys: a browser bug that breaks the iframe sandbox would land on a domain that has never seen a PublicServe cookie. The sandbox stays on. `allow-same-origin` stays off even here, keeping the PRD's rule, and the CORS change in 3.3 already covers the case Governed Reports needed a second domain for.

### 5.2 Object storage

`content::Store` becomes a trait with two implementations: local disk (today's code) and `object_store`, covering S3, R2, MinIO and Azure Blob.

- Configure with `PUBLICSERVE_STORE=s3://bucket/prefix` or `az://container/prefix`. Credentials come from the platform's usual sources (env, instance role, workload identity), never from the database.
- Encryption is unchanged. The store only ever sees ciphertext, and keys are relative, so `publicserve store-migrate --to s3://...` copies blobs as-is and flips the config.
- Large files use multipart upload. Reads stream chunk by chunk as now. Range requests from 3.3 map to ranged GETs.
- CI runs the store test suite against MinIO and Azurite containers.

**Done when:** a deployment runs with content on a different domain and in S3, all integration tests and the probe pass against it, and a migration from disk to S3 and back loses nothing.

---

## Phase 6: pull sources

The crawl idea from v1. The customer's bucket is an input, never the serving path.

```sql
CREATE TABLE sources (
    id             TEXT PRIMARY KEY,
    org_id         TEXT NOT NULL,
    space_id       TEXT NOT NULL,
    name           TEXT NOT NULL,
    kind           TEXT NOT NULL CHECK (kind IN ('s3', 'azure')),
    location       TEXT NOT NULL,  -- bucket/container + prefix
    endpoint       TEXT,           -- only from the operator's allowlist
    credential_ct  BLOB NOT NULL,  -- encrypted with the org data key, AAD = source id
    layout         TEXT NOT NULL CHECK (layout IN ('folder_per_report', 'file_per_report')),
    auto_promote   INTEGER NOT NULL DEFAULT 0,
    schedule       TEXT NOT NULL DEFAULT 'manual',  -- manual | hourly | daily
    next_sync_at   INTEGER,
    created_by     TEXT NOT NULL,
    created_at     INTEGER NOT NULL,
    disabled_at    INTEGER
);
CREATE TABLE source_items (
    source_id      TEXT NOT NULL REFERENCES sources (id) ON DELETE CASCADE,
    item_key       TEXT NOT NULL,  -- folder or file name
    report_id      TEXT,
    manifest_hash  TEXT NOT NULL,  -- over sorted path, size, etag
    last_version   TEXT,
    PRIMARY KEY (source_id, item_key)
);
CREATE TABLE sync_runs (
    id TEXT PRIMARY KEY, source_id TEXT NOT NULL, trigger TEXT NOT NULL,
    started_at INTEGER NOT NULL, finished_at INTEGER,
    seen INTEGER, published INTEGER, unchanged INTEGER, failed INTEGER, error TEXT
);
```

- **Layouts.** Folder per report: each top-level folder under the prefix is a report, with an optional `publicserve.yaml` for title and entry point. File per report: each `.html` file is a report.
- **Change detection.** If the item's manifest hash hasn't changed, nothing is downloaded and no version is created. Rerunning a sync is cheap and idempotent.
- **Same pipeline.** Downloads go to the temp dir and through `publish::publish`, so every validation limit applies.
- **Credentials** are write-only in the UI, with a "test connection" button. The docs recommend read-only credentials and show the minimal IAM policy and Azure role.
- **SSRF guard.** Endpoints are AWS regional S3, `*.blob.core.windows.net`, or hosts the operator lists in `PUBLICSERVE_SOURCE_ENDPOINTS`, matched exactly, with bucket, account and region names checked against their character sets. No redirects are followed. (Built as an allowlist only: addresses aren't resolved and checked against private ranges, so an operator-listed host is trusted as given.)
- **Triggers.** Schedule via the job runner, a manual button, or `POST /api/v1/sources/{id}/sync` with a token. Tokens gain a scope: `publish` (today) or `sync`.
- **Limits.** One sync at a time per org, a cap on items per run, and a run log on the source page.

**Done when:** an S3 prefix holding three report folders syncs into a space. A rerun changes nothing. Editing one folder produces exactly one new version. Credentials never appear in a page, log or audit event. Syncs are audited per run and per published version.

---

## Phase 7: governance and lifecycle

| Feature | Design |
|---|---|
| Audit retention | Per-org setting: 90-day floor, default 2 years, or indefinite. The purge job first appends an `audit.checkpoint` event recording the last MAC and count of the range it removes, then deletes through that event's sequence number via a guard row, scoped to one chain, that the triggers check. Verification restarts from a checkpoint. Reducing retention is audited at high severity |
| Daily digest | Emails org admins the day's event counts and the chain head's number and fingerprint, and platform admins the same for the platform chain. Rewriting history then means beating copies in mailboxes the attacker doesn't control. (A SIEM webhook was planned and not built.) |
| Key rotation | `publicserve rotate-keys` with old and new master keys set. Rewraps org data keys and keeps every earlier version's audit and token keys in the database, wrapped under the new key. Token, link and audit MACs carry a key version. (Built without `--reencrypt`. Rotation protects data from then on; anyone who already holds the old key and a database copy can read that copy's content either way, so re-encrypting the live files wouldn't change what's exposed.) |
| Version retention | Per-space "keep last N versions" or "keep for N days". Withdrawal goes through the phase 3 path, so every disposal is audited |
| Org deletion | Platform admin action with a 14-day grace period that org admins are emailed about and can see. On expiry: delete the wrapped key (content becomes unreadable once older database backups expire), delete blobs and rows, and keep the platform event. Offer the org's audit export during the grace period |
| User erasure and export | Self-service export of everything held about you as JSON. Erasure removes the account's email and name and its memberships. Audit events are kept until retention removes them, which the privacy docs explain (see D4) |
| Access explorer | For a report: every principal who can read it right now and why (org admin, space role, grant, live link). For a person: everything they can reach. Built on the same queries as `readable_version`, so it can't disagree with enforcement |

**Done when:** retention purges and verification still passes; a key rotation leaves every token, link, audit chain and file working; deleting an org makes its blobs undecryptable even from a backup.

---

## Later

Phase 8 built these: OIDC sign-in (Entra, Google, any standard provider) with PKCE, state, nonce and ID token validation; TOTP with recovery codes, required per org for admins; strict browser binding as an org setting; and title and slug search. Still open:

- **SCIM provisioning**, if a customer wants accounts to follow their directory automatically.
- **Searching inside report content**, which needs a permission-aware index to avoid leaking through snippets.

## Decisions for you

| | Question | My recommendation |
|---|---|---|
| D1 | Swap phases so sharing comes before storage? | Yes, for the reasons at the top |
| D2 | Who can share: managers only, or publishers too? | Managers and org admins only. Granting access is a different act from publishing |
| D3 | Public, unauthenticated reports? | Not in this plan. Links always expire. Revisit if someone asks with a real case |
| D4 | User erasure versus an immutable audit log | Keep audit events until retention removes them, and document it. Australian Privacy Principle 11.2 and GDPR Article 17(3) both allow keeping records you're obliged to hold. The alternative, encrypting personal fields per user so erasure can shred them, would need an audit format change, and that should happen before `v0.1.0` if at all |
| D5 | First object store | S3-compatible, which covers AWS, R2 and MinIO. Azure Blob comes with the same crate in the same phase |
