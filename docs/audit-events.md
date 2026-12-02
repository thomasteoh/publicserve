# Audit events

This list is a contract. Compliance procedures get written against it, so actions are added, never renamed.

Chain `platform` holds sign-in and platform admin events. Each organisation has its own chain for everything inside it.

| Action | Chain | Target | Detail |
|---|---|---|---|
| `auth.link_requested` | platform | | Only for addresses that can sign in |
| `auth.login` | platform | user | `method` (`email` or `oidc:<provider>`), `same_browser` or `provider`; denied events carry `reason` |
| `auth.mfa` | platform | user | `via` (`authenticator` or `recovery_code`); `denied` on a wrong code |
| `auth.identity_linked` | platform | user | `provider`. First sign-in through a provider |
| `user.mfa_enabled`, `user.mfa_disabled`, `user.recovery_codes_renewed` | platform | user | |
| `platform.mfa_reset` | platform | user | A platform admin removed someone's second factor |
| `auth.logout` | platform | user | |
| `auth.session_revoked` | platform | session | |
| `platform.bootstrap` | platform | user | |
| `platform.org_created` | platform | org | `slug`, `name` |
| `platform.org_renamed` | platform | org | `from`, `to` |
| `platform.org_suspended`, `platform.org_reactivated` | platform | org | |
| `platform.org_admin_added`, `platform.org_admin_removed` | platform | user | `org` |
| `platform.admin_added`, `platform.admin_removed` | platform | user | `email`; `via` is `command line` for `add-platform-admin` |
| `platform.user_disabled`, `platform.user_enabled` | platform | user | `email` |
| `platform.job_run` | platform | | `job`. Manual runs only |
| `user.display_name_changed` | platform | user | `to` |
| `org.created`, `org.renamed`, `org.suspended`, `org.reactivated` | org | org | |
| `org.settings_changed` | org | org | `setting`, `from`, `to`. Records changes that keep less history carry `severity: high` |
| `member.added` | org | user | `email`, `role`, `new_user` |
| `member.role_changed` | org | user | `from`, `to`, `spaces_removed`, `shares_removed` (non-zero when someone becomes an auditor) |
| `member.removed` | org | user | `role`, `spaces_removed`, `shares_removed`; `reason` is `erasure` when the account was erased |
| `space.created` | org | space | `slug`, `name` |
| `space.renamed` | org | space | `from`, `to` |
| `space.deleted` | org | space | `slug`, `name` |
| `space.member_set`, `space.member_removed` | org | user | `space`, `role` |
| `report.created` | org | report | `slug`, `title`, `space` |
| `report.archived`, `report.unarchived` | org | report | |
| `report.renamed` | org | report | `from`, `to` (title) |
| `report.slug_changed` | org | report | `from`, `to`. The old slug becomes an alias |
| `report.moved` | org | report | `from`, `to` (space ids), `gained`, `lost` |
| `version.published` | org | version | `report`, `entrypoint`, `files`, `bytes`, `current` |
| `version.promoted` | org | version | `report` |
| `version.withdrawn` | org | version | `report`, and `reason: retention` when the retention job did it. Files deleted, row kept |
| `token.created` | org | token | `name`, `space`, `days`, `prefix`, `scope` (`publish` or `sync`) |
| `token.revoked` | org | token | |
| `content.view` | org | version | `report`, `path`. HTML documents only. `actor_type` is `user` or `link` |
| `share.grant_added` | org | report | `user`, `email`, `expires_at`, `external`, `new_user` |
| `share.grant_revoked` | org | report | `user` |
| `share.link_created` | org | share_link | `report`, `label`, `expires_at`, `passcode`, `max_views`, `pinned_version` |
| `share.link_revoked` | org | share_link | `report` |
| `share.link_passcode` | org | share_link | Outcome `denied` on a wrong passcode. Actor is the link |
| `share.all_grants_revoked`, `share.all_links_revoked` | org | | `count` |
| `version.notified` | org | version | `recipients`. When the publisher asked to email every reader |
| `user.subscribed`, `user.unsubscribed` | org | report or space | |
| `source.created` | org | source | `name`, `location`, `space`, `layout`, `schedule`, `auto_promote`, `test` |
| `source.updated` | org | source | `schedule`, `auto_promote`, `paused` |
| `source.credentials_replaced` | org | source | Never the credentials themselves |
| `source.deleted` | org | source | `name`, `location` |
| `source.synced` | org | source | `run`, `seen`, `published`, `unchanged`, `failed`, `error`. Outcome `error` if the run failed. Versions it publishes have `actor_type` `source` |
| `audit.read`, `audit.exported` | either | | |
| `audit.checkpoint` | org | | `through_seq`, `last_mac`, `deleted`, `retention_days`. Written by the retention job before it removes older events; verification resumes from `last_mac` |
| `org.deletion_scheduled`, `org.deletion_cancelled` | org | org | `delete_after` |
| `platform.org_deletion_scheduled`, `platform.org_deletion_cancelled` | platform | org | `delete_after` |
| `platform.org_deleted` | platform | org | `slug`, `name`, `versions`, `audit_events`. The org's own chain is removed with it |
| `platform.keys_rotated` | platform | | `from`, `to`, `orgs`, `revoke_old`, `tokens_revoked`, `links_revoked`. Signed with the new key |
| `space.retention_changed` | org | space | `keep_versions`, `keep_days` |
| `user.data_exported` | platform | user | |
| `user.erased` | platform | user | The actor is the person themselves or a platform admin |
