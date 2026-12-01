//! Master key rotation. Build plan phase 7.

use anyhow::{Context, bail};

use crate::audit;
use crate::crypto::Keys;
use crate::db::Db;

/// Moves the instance to a new master key in one transaction: rewraps every org
/// data key, keeps the old version's audit and token keys (wrapped under the new
/// key) so old signatures still verify, and bumps the key version. Returns
/// (old version, new version, orgs rewrapped).
pub async fn rotate(db: &Db, old_master: &[u8; 32], new_master: &[u8; 32]) -> anyhow::Result<(i64, i64, usize)> {
    if new_master == old_master {
        bail!("the new and previous keys are the same");
    }
    let mut tx = db.w.begin().await?;
    let version: i64 = sqlx::query_scalar("SELECT key_version FROM instance WHERE id = 1").fetch_one(&mut *tx).await?;
    let old = Keys::new(old_master, version);
    let new = Keys::new(new_master, version + 1);

    // Every org key must unwrap with the previous key, or this isn't the current key.
    let orgs: Vec<(String, Vec<u8>)> = sqlx::query_as("SELECT id, dek_wrapped FROM orgs").fetch_all(&mut *tx).await?;
    let mut rewrapped = Vec::new();
    for (id, wrapped) in &orgs {
        let w = new.rewrap_dek(&old, id, wrapped).with_context(|| {
            format!("org {id} won't unwrap: PUBLICSERVE_MASTER_KEY_PREVIOUS isn't the current master key")
        })?;
        rewrapped.push((id.clone(), w));
    }
    let retired: Vec<(i64, Vec<u8>, Vec<u8>)> =
        sqlx::query_as("SELECT version, audit_key_wrapped, token_key_wrapped FROM retired_keys")
            .fetch_all(&mut *tx)
            .await?;
    for (v, a, t) in &retired {
        let r = old.unwrap_retired(*v, a, t).with_context(|| format!("retired key {v} won't unwrap"))?;
        let (a2, t2) = new.wrap_retired(*v, &r);
        sqlx::query("UPDATE retired_keys SET audit_key_wrapped = ?, token_key_wrapped = ? WHERE version = ?")
            .bind(a2)
            .bind(t2)
            .bind(v)
            .execute(&mut *tx)
            .await?;
    }
    let (a, t) = new.wrap_retired(version, &old.retire());
    sqlx::query("INSERT INTO retired_keys (version, audit_key_wrapped, token_key_wrapped) VALUES (?,?,?)")
        .bind(version)
        .bind(a)
        .bind(t)
        .execute(&mut *tx)
        .await?;
    // Authenticator secrets are sealed under the master key too: reseal them.
    let totp: Vec<(String, Vec<u8>)> =
        sqlx::query_as("SELECT user_id, secret_ct FROM user_totp").fetch_all(&mut *tx).await?;
    for (uid, ct) in &totp {
        let secret = old.open_mfa(uid, ct).with_context(|| format!("authenticator secret for {uid} won't open"))?;
        sqlx::query("UPDATE user_totp SET secret_ct = ?, key_version = ? WHERE user_id = ?")
            .bind(new.seal_mfa(uid, &secret))
            .bind(new.version)
            .bind(uid)
            .execute(&mut *tx)
            .await?;
    }
    for (id, w) in &rewrapped {
        sqlx::query("UPDATE orgs SET dek_wrapped = ?, key_version = ? WHERE id = ?")
            .bind(w)
            .bind(new.version)
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("UPDATE instance SET key_version = ? WHERE id = 1").bind(new.version).execute(&mut *tx).await?;
    audit::append(
        &mut tx,
        &new,
        &audit::Actor::system(),
        audit::Event::ok(audit::PLATFORM, "platform.keys_rotated").detail(serde_json::json!({
            "from": version, "to": new.version, "orgs": orgs.len(),
        })),
    )
    .await?;
    tx.commit().await?;
    Ok((version, new.version, orgs.len()))
}
