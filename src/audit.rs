//! Hash-chained audit log. PRD section 9.
//!
//! Each org has its own chain, plus one `platform` chain. An event's MAC covers the
//! previous MAC in the same chain and a canonical JSON encoding of the event.

use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, SqliteConnection};

use crate::crypto::{KeyRing, Keys, ct_eq};
use crate::db::{new_id, now_ms};

pub const PLATFORM: &str = "platform";

#[derive(Clone, Debug, Default)]
pub struct Actor {
    pub kind: &'static str,
    pub id: Option<String>,
    pub label: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
}

impl Actor {
    pub fn system() -> Self {
        Actor { kind: "system", ..Default::default() }
    }
}

pub struct Event<'a> {
    pub chain: &'a str,
    pub action: &'a str,
    pub outcome: &'a str,
    pub target_type: Option<&'a str>,
    pub target_id: Option<&'a str>,
    pub detail: Value,
}

impl<'a> Event<'a> {
    pub fn ok(chain: &'a str, action: &'a str) -> Self {
        Event {
            chain,
            action,
            outcome: "ok",
            target_type: None,
            target_id: None,
            detail: Value::Object(Default::default()),
        }
    }
    pub fn denied(chain: &'a str, action: &'a str) -> Self {
        Event { outcome: "denied", ..Self::ok(chain, action) }
    }
    pub fn target(mut self, kind: &'a str, id: &'a str) -> Self {
        self.target_type = Some(kind);
        self.target_id = Some(id);
        self
    }
    pub fn detail(mut self, detail: Value) -> Self {
        self.detail = detail;
        self
    }
}

/// The fields covered by the MAC, in a fixed order.
#[derive(Serialize)]
struct Canonical<'a> {
    id: &'a str,
    chain: &'a str,
    ts_ms: i64,
    actor_type: &'a str,
    actor_id: Option<&'a str>,
    actor_label: Option<&'a str>,
    ip: Option<&'a str>,
    user_agent: Option<&'a str>,
    action: &'a str,
    outcome: &'a str,
    target_type: Option<&'a str>,
    target_id: Option<&'a str>,
    detail: &'a str,
    key_version: i64,
}

/// Appends an event. Call inside the same transaction as the change it records.
pub async fn append(conn: &mut SqliteConnection, keys: &Keys, actor: &Actor, ev: Event<'_>) -> sqlx::Result<()> {
    let prev: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT mac FROM audit_events WHERE chain = ? ORDER BY seq DESC LIMIT 1")
            .bind(ev.chain)
            .fetch_optional(&mut *conn)
            .await?;
    let id = new_id();
    let ts_ms = now_ms();
    let detail = ev.detail.to_string();
    let canonical = Canonical {
        id: &id,
        chain: ev.chain,
        ts_ms,
        actor_type: actor.kind,
        actor_id: actor.id.as_deref(),
        actor_label: actor.label.as_deref(),
        ip: actor.ip.as_deref(),
        user_agent: actor.user_agent.as_deref(),
        action: ev.action,
        outcome: ev.outcome,
        target_type: ev.target_type,
        target_id: ev.target_id,
        detail: &detail,
        key_version: keys.version,
    };
    let body = serde_json::to_vec(&canonical).expect("serialisable");
    let mac = keys.audit_mac(prev.as_deref().unwrap_or(&[]), &body);

    sqlx::query(
        "INSERT INTO audit_events (id, chain, ts_ms, actor_type, actor_id, actor_label, ip, user_agent, action, outcome, \
         target_type, target_id, detail, key_version, prev_mac, mac) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
    )
    .bind(&id)
    .bind(ev.chain)
    .bind(ts_ms)
    .bind(actor.kind)
    .bind(&actor.id)
    .bind(&actor.label)
    .bind(&actor.ip)
    .bind(&actor.user_agent)
    .bind(ev.action)
    .bind(ev.outcome)
    .bind(ev.target_type)
    .bind(ev.target_id)
    .bind(&detail)
    .bind(keys.version)
    .bind(prev)
    .bind(mac)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

#[derive(Debug, Clone, FromRow, Serialize, serde::Deserialize)]
pub struct Row {
    pub seq: i64,
    pub id: String,
    pub chain: String,
    pub ts_ms: i64,
    pub actor_type: String,
    pub actor_id: Option<String>,
    pub actor_label: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub action: String,
    pub outcome: String,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub detail: String,
    pub key_version: i64,
    #[serde(with = "hex_opt")]
    pub prev_mac: Option<Vec<u8>>,
    #[serde(with = "hex_vec")]
    pub mac: Vec<u8>,
}

impl Row {
    fn canonical_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(&Canonical {
            id: &self.id,
            chain: &self.chain,
            ts_ms: self.ts_ms,
            actor_type: &self.actor_type,
            actor_id: self.actor_id.as_deref(),
            actor_label: self.actor_label.as_deref(),
            ip: self.ip.as_deref(),
            user_agent: self.user_agent.as_deref(),
            action: &self.action,
            outcome: &self.outcome,
            target_type: self.target_type.as_deref(),
            target_id: self.target_id.as_deref(),
            detail: &self.detail,
            key_version: self.key_version,
        })
        .expect("serialisable")
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct ChainReport {
    pub chain: String,
    pub events: u64,
    /// Sequence number of the first event that failed, if any.
    pub broken_at: Option<i64>,
}

/// Verifies one chain's events, given in sequence order.
/// Verifies one chain's events, given in sequence order. Each event is checked
/// with the key version it was signed under. If retention has removed the start
/// of the chain, the first remaining event must link to the MAC recorded by a
/// signed `audit.checkpoint` event later in the same chain.
pub fn verify_rows<'a>(ring: &KeyRing, chain: &str, rows: impl IntoIterator<Item = &'a Row>) -> ChainReport {
    let rows: Vec<&Row> = rows.into_iter().collect();
    let checkpoints: Vec<String> = rows
        .iter()
        .filter(|r| r.action == "audit.checkpoint")
        .filter_map(|r| serde_json::from_str::<Value>(&r.detail).ok()?.get("last_mac")?.as_str().map(str::to_string))
        .collect();
    let mut prev: Vec<u8> = Vec::new();
    let mut events = 0;
    for (i, row) in rows.iter().enumerate() {
        events += 1;
        let stored_prev = row.prev_mac.clone().unwrap_or_default();
        if i == 0 && !stored_prev.is_empty() && checkpoints.contains(&hex::encode(&stored_prev)) {
            prev = stored_prev.clone();
        }
        let Some(expected) = ring.audit_mac_for(row.key_version, &prev, &row.canonical_bytes()) else {
            return ChainReport { chain: chain.into(), events, broken_at: Some(row.seq) };
        };
        if !ct_eq(&stored_prev, &prev) || !ct_eq(&expected, &row.mac) || row.chain != chain {
            return ChainReport { chain: chain.into(), events, broken_at: Some(row.seq) };
        }
        prev = row.mac.clone();
    }
    ChainReport { chain: chain.into(), events, broken_at: None }
}

pub async fn verify_db(pool: &sqlx::SqlitePool, keys: &KeyRing) -> sqlx::Result<Vec<ChainReport>> {
    let chains: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT chain FROM audit_events ORDER BY chain").fetch_all(pool).await?;
    let mut out = Vec::new();
    for chain in chains {
        let rows: Vec<Row> = sqlx::query_as("SELECT * FROM audit_events WHERE chain = ? ORDER BY seq")
            .bind(&chain)
            .fetch_all(pool)
            .await?;
        out.push(verify_rows(keys, &chain, &rows));
    }
    Ok(out)
}

pub async fn page(pool: &sqlx::SqlitePool, chain: &str, before_seq: Option<i64>, limit: i64) -> sqlx::Result<Vec<Row>> {
    sqlx::query_as("SELECT * FROM audit_events WHERE chain = ? AND seq < ? ORDER BY seq DESC LIMIT ?")
        .bind(chain)
        .bind(before_seq.unwrap_or(i64::MAX))
        .bind(limit)
        .fetch_all(pool)
        .await
}

pub async fn all(pool: &sqlx::SqlitePool, chain: &str) -> sqlx::Result<Vec<Row>> {
    sqlx::query_as("SELECT * FROM audit_events WHERE chain = ? ORDER BY seq").bind(chain).fetch_all(pool).await
}

mod hex_vec {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        hex::decode(String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

mod hex_opt {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(v) => s.serialize_some(&hex::encode(v)),
            None => s.serialize_none(),
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        Option::<String>::deserialize(d)?.map(|h| hex::decode(h).map_err(serde::de::Error::custom)).transpose()
    }
}

/// Human names for the targets of a page of events: report titles, emails, space
/// names, link labels. Missing or deleted targets are simply left out.
pub async fn target_names(
    pool: &sqlx::SqlitePool,
    rows: &[Row],
) -> sqlx::Result<std::collections::HashMap<String, String>> {
    let mut names = std::collections::HashMap::new();
    for r in rows {
        let (Some(kind), Some(id)) = (r.target_type.as_deref(), r.target_id.as_deref()) else { continue };
        if names.contains_key(id) {
            continue;
        }
        let name: Option<String> = match kind {
            "report" => {
                sqlx::query_scalar("SELECT title FROM reports WHERE id = ?").bind(id).fetch_optional(pool).await?
            }
            "version" => {
                sqlx::query_scalar(
                    "SELECT r.title || ', version of ' || strftime('%Y-%m-%d %H:%M', v.created_at, 'unixepoch') \
                 FROM versions v JOIN reports r ON r.id = v.report_id WHERE v.id = ?",
                )
                .bind(id)
                .fetch_optional(pool)
                .await?
            }
            "user" => {
                sqlx::query_scalar(
                    "SELECT COALESCE(display_name || ' <' || email || '>', email) FROM users WHERE id = ?",
                )
                .bind(id)
                .fetch_optional(pool)
                .await?
            }
            "space" => sqlx::query_scalar("SELECT name FROM spaces WHERE id = ?").bind(id).fetch_optional(pool).await?,
            "org" => sqlx::query_scalar("SELECT name FROM orgs WHERE id = ?").bind(id).fetch_optional(pool).await?,
            "share_link" => {
                sqlx::query_scalar("SELECT label FROM share_links WHERE id = ?").bind(id).fetch_optional(pool).await?
            }
            "token" => {
                sqlx::query_scalar("SELECT name FROM api_tokens WHERE id = ?").bind(id).fetch_optional(pool).await?
            }
            _ => None,
        };
        if let Some(n) = name {
            names.insert(id.to_string(), n);
        }
    }
    Ok(names)
}
