//! Permission resolution. Effective access is the union of org role and space role.
//! Everything a caller can't reach resolves to NotFound. PRD section 5.

use sqlx::SqlitePool;

use crate::error::{AppError, AppResult};

#[derive(Clone, Debug)]
pub struct OrgCtx {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub role: String,
}

impl OrgCtx {
    pub fn is_admin(&self) -> bool {
        self.role == "admin"
    }
    pub fn can_audit(&self) -> bool {
        self.role == "admin" || self.role == "auditor"
    }
    pub fn require_admin(&self) -> AppResult<()> {
        if self.is_admin() { Ok(()) } else { Err(AppError::NotFound) }
    }
}

/// The caller's membership of an active org, by slug.
pub async fn org_ctx(pool: &SqlitePool, user_id: &str, slug: &str) -> AppResult<OrgCtx> {
    let row: Option<(String, String, String, String)> = sqlx::query_as(
        "SELECT o.id, o.slug, o.name, m.role FROM orgs o JOIN org_members m ON m.org_id = o.id \
         WHERE o.slug = ? AND m.user_id = ? AND o.status = 'active'",
    )
    .bind(slug)
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    let (id, slug, name, role) = row.ok_or(AppError::NotFound)?;
    Ok(OrgCtx { id, slug, name, role })
}

#[derive(Clone, Debug)]
pub struct SpaceCtx {
    pub org: OrgCtx,
    pub id: String,
    pub slug: String,
    pub name: String,
    /// The caller's own space role, if any. Org admins act as managers regardless.
    pub role: Option<String>,
}

impl SpaceCtx {
    pub fn can_read(&self) -> bool {
        self.org.is_admin() || self.role.is_some()
    }
    pub fn can_publish(&self) -> bool {
        self.org.is_admin() || matches!(self.role.as_deref(), Some("manager" | "publisher"))
    }
    pub fn can_manage(&self) -> bool {
        self.org.is_admin() || self.role.as_deref() == Some("manager")
    }
    pub fn effective_role(&self) -> &str {
        if self.org.is_admin() { "org admin" } else { self.role.as_deref().unwrap_or("none") }
    }
    pub fn base(&self) -> String {
        format!("/o/{}/s/{}", self.org.slug, self.slug)
    }
}

/// A space the caller can read, else NotFound.
pub async fn space_ctx(pool: &SqlitePool, user_id: &str, org_slug: &str, space_slug: &str) -> AppResult<SpaceCtx> {
    let org = org_ctx(pool, user_id, org_slug).await?;
    let row: Option<(String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT s.id, s.slug, s.name, sm.role FROM spaces s \
         LEFT JOIN space_members sm ON sm.space_id = s.id AND sm.user_id = ? \
         WHERE s.org_id = ? AND s.slug = ?",
    )
    .bind(user_id)
    .bind(&org.id)
    .bind(space_slug)
    .fetch_optional(pool)
    .await?;
    let (id, slug, name, role) = row.ok_or(AppError::NotFound)?;
    let ctx = SpaceCtx { org, id, slug, name, role };
    if ctx.can_read() { Ok(ctx) } else { Err(AppError::NotFound) }
}

/// Facts the content server needs about a version the user may read.
#[derive(Debug, sqlx::FromRow)]
pub struct ReadableVersion {
    pub org_id: String,
    pub space_id: String,
    pub report_id: String,
}

/// Whether an active user can read a committed version right now.
pub async fn readable_version(
    pool: &SqlitePool,
    user_id: &str,
    version_id: &str,
) -> sqlx::Result<Option<ReadableVersion>> {
    sqlx::query_as(
        "SELECT v.org_id, r.space_id, r.id AS report_id FROM versions v \
         JOIN reports r ON r.id = v.report_id \
         JOIN orgs o ON o.id = v.org_id AND o.status = 'active' \
         JOIN users u ON u.id = ? AND u.status = 'active' \
         JOIN org_members m ON m.org_id = v.org_id AND m.user_id = u.id \
         WHERE v.id = ? AND v.status = 'committed' AND v.withdrawn_at IS NULL \
           AND (m.role = 'admin' OR EXISTS (SELECT 1 FROM space_members sm WHERE sm.space_id = r.space_id AND sm.user_id = u.id))",
    )
    .bind(user_id)
    .bind(version_id)
    .fetch_optional(pool)
    .await
}
