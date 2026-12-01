# Audit events

This list is a contract. Compliance procedures get written against it, so actions are added, never renamed.

Chain `platform` holds sign-in and platform admin events. Each organisation has its own chain for everything inside it.

| Action | Chain | Target | Detail |
|---|---|---|---|
| `auth.link_requested` | platform | | Only for addresses that can sign in |
| `auth.login` | platform | user | `same_browser`; denied events carry `reason` |
| `auth.logout` | platform | user | |
| `auth.session_revoked` | platform | session | |
| `platform.bootstrap` | platform | user | |
| `platform.org_created` | platform | org | `slug`, `name` |
| `platform.org_renamed` | platform | org | `from`, `to` |
| `platform.org_suspended`, `platform.org_reactivated` | platform | org | |
| `platform.org_admin_added`, `platform.org_admin_removed` | platform | user | `org` |
| `platform.admin_added`, `platform.admin_removed` | platform | user | |
| `platform.user_disabled`, `platform.user_enabled` | platform | user | `email` |
| `platform.job_run` | platform | | `job`. Manual runs only |
| `user.display_name_changed` | platform | user | `to` |
| `org.created`, `org.renamed`, `org.suspended`, `org.reactivated` | org | org | |
| `org.settings_changed` | org | org | `setting`, `from`, `to` |
| `member.added` | org | user | `email`, `role`, `new_user` |
| `member.role_changed` | org | user | `from`, `to` |
| `member.removed` | org | user | |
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
| `version.withdrawn` | org | version | `report`. Files deleted, row kept |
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
