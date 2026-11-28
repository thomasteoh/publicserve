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
| `org.created`, `org.renamed`, `org.suspended`, `org.reactivated` | org | org | |
| `member.added` | org | user | `email`, `role`, `new_user` |
| `member.role_changed` | org | user | `from`, `to` |
| `member.removed` | org | user | |
| `space.created` | org | space | `slug`, `name` |
| `space.member_set`, `space.member_removed` | org | user | `space`, `role` |
| `report.created` | org | report | `slug`, `title`, `space` |
| `report.archived`, `report.unarchived` | org | report | |
| `version.published` | org | version | `report`, `entrypoint`, `files`, `bytes`, `current` |
| `version.promoted` | org | version | `report` |
| `token.created` | org | token | `name`, `space`, `days`, `prefix` |
| `token.revoked` | org | token | |
| `content.view` | org | version | `report`, `path`. HTML documents only |
| `audit.read`, `audit.exported` | either | | |
