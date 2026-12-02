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
    .bind(&mac)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "INSERT INTO audit_heads (chain, seq, mac) VALUES (?, last_insert_rowid(), ?) \
         ON CONFLICT (chain) DO UPDATE SET seq = excluded.seq, mac = excluded.mac",
    )
    .bind(ev.chain)
    .bind(&mac)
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
    /// Sequence number of the first event that failed, if any. For a chain
    /// that's missing or cut short, the sequence number it should reach.
    pub broken_at: Option<i64>,
    /// What's wrong, when it isn't a bad MAC.
    pub problem: Option<String>,
}

impl ChainReport {
    fn broken(chain: &str, events: u64, seq: i64, problem: Option<String>) -> Self {
        ChainReport { chain: chain.into(), events, broken_at: Some(seq), problem }
    }
}

/// Checks a chain one event at a time, so a long chain never has to be held in
/// memory. Each event is checked with the key version it was signed under, and
/// key versions may only rise along a chain, so a retired key can't sign events
/// after its successor has. If retention has removed the start of the chain,
/// the first remaining event must link to the MAC recorded by a signed
/// `audit.checkpoint` event in the same chain (`checkpoints`).
pub struct Verifier<'a> {
    ring: &'a KeyRing,
    chain: String,
    checkpoints: std::collections::HashSet<String>,
    prev: Vec<u8>,
    events: u64,
    newest_key: i64,
    broken: Option<ChainReport>,
}

impl<'a> Verifier<'a> {
    pub fn new(ring: &'a KeyRing, chain: &str, checkpoints: std::collections::HashSet<String>) -> Self {
        Verifier {
            ring,
            chain: chain.into(),
            checkpoints,
            prev: Vec::new(),
            events: 0,
            newest_key: i64::MIN,
            broken: None,
        }
    }

    /// Checks the next event. Returns false once the chain is broken.
    pub fn push(&mut self, row: &Row) -> bool {
        if self.broken.is_some() {
            return false;
        }
        self.events += 1;
        let chain = self.chain.as_str();
        if row.key_version < self.newest_key {
            self.broken = Some(ChainReport::broken(
                chain,
                self.events,
                row.seq,
                Some(format!("signed with key version {} after version {}", row.key_version, self.newest_key)),
            ));
            return false;
        }
        self.newest_key = row.key_version;
        let stored_prev = row.prev_mac.clone().unwrap_or_default();
        if self.events == 1 && !stored_prev.is_empty() && self.checkpoints.contains(&hex::encode(&stored_prev)) {
            self.prev = stored_prev.clone();
        }
        let Some(expected) = self.ring.audit_mac_for(row.key_version, &self.prev, &row.canonical_bytes()) else {
            self.broken = Some(ChainReport::broken(
                chain,
                self.events,
                row.seq,
                Some(format!("unknown key version {}", row.key_version)),
            ));
            return false;
        };
        if !ct_eq(&stored_prev, &self.prev) || !ct_eq(&expected, &row.mac) || row.chain != chain {
            self.broken = Some(ChainReport::broken(chain, self.events, row.seq, None));
            return false;
        }
        self.prev = row.mac.clone();
        true
    }

    pub fn finish(self) -> ChainReport {
        self.broken.unwrap_or(ChainReport { chain: self.chain, events: self.events, broken_at: None, problem: None })
    }
}

/// The `last_mac` values of a set of checkpoint events.
fn checkpoint_macs<'r>(rows: impl IntoIterator<Item = &'r Row>) -> std::collections::HashSet<String> {
    rows.into_iter()
        .filter(|r| r.action == "audit.checkpoint")
        .filter_map(|r| serde_json::from_str::<Value>(&r.detail).ok()?.get("last_mac")?.as_str().map(str::to_string))
        .collect()
}

/// Verifies one chain's events, given in sequence order (an export, say).
pub fn verify_rows<'a>(ring: &KeyRing, chain: &str, rows: impl IntoIterator<Item = &'a Row>) -> ChainReport {
    let rows: Vec<&Row> = rows.into_iter().collect();
    let mut v = Verifier::new(ring, chain, checkpoint_macs(rows.iter().copied()));
    for row in rows {
        if !v.push(row) {
            break;
        }
    }
    v.finish()
}

/// Verifies every chain in the database, plus what the rows alone can't show:
/// each chain must end at its recorded head, every organisation must have a
/// chain, and no recorded head may have lost its chain. A deleted
/// organisation's chain and head go together, recorded in the platform chain.
///
/// Someone who can write to the database can still rewrite the heads along
/// with the rows. The defence against that is a fingerprint held outside the
/// system, such as the daily digest email, checked with `check_fingerprint`.
pub async fn verify_db(pool: &sqlx::SqlitePool, keys: &KeyRing) -> sqlx::Result<Vec<ChainReport>> {
    let chains: Vec<String> = sqlx::query_scalar(
        "SELECT chain FROM audit_events UNION SELECT chain FROM audit_heads UNION SELECT id FROM orgs ORDER BY 1",
    )
    .fetch_all(pool)
    .await?;
    let mut out = Vec::new();
    for chain in chains {
        let checkpoints: std::collections::HashSet<String> = sqlx::query_scalar(
            "SELECT json_extract(detail, '$.last_mac') FROM audit_events \
             WHERE chain = ? AND action = 'audit.checkpoint' AND json_extract(detail, '$.last_mac') IS NOT NULL",
        )
        .bind(&chain)
        .fetch_all(pool)
        .await?
        .into_iter()
        .collect();
        let head: Option<(i64, Vec<u8>)> = sqlx::query_as("SELECT seq, mac FROM audit_heads WHERE chain = ?")
            .bind(&chain)
            .fetch_optional(pool)
            .await?;
        // Streamed, so a chain of millions of events isn't held in memory.
        let mut v = Verifier::new(keys, &chain, checkpoints);
        let mut last: Option<Row> = None;
        {
            use futures_util::TryStreamExt;
            let mut rows = sqlx::query_as::<_, Row>("SELECT * FROM audit_events WHERE chain = ? ORDER BY seq")
                .bind(&chain)
                .fetch(pool);
            while let Some(row) = rows.try_next().await? {
                let ok = v.push(&row);
                last = Some(row);
                if !ok {
                    break;
                }
            }
        }
        let mut report = v.finish();
        if report.broken_at.is_none() {
            let last = last.as_ref();
            report = match (head, last) {
                (None, _) => ChainReport::broken(&chain, report.events, 0, Some("no recorded head".into())),
                (Some((seq, _)), None) => {
                    ChainReport::broken(&chain, 0, seq, Some(format!("every event is missing, through seq {seq}")))
                }
                (Some((seq, mac)), Some(last)) if last.seq != seq || !ct_eq(&mac, &last.mac) => ChainReport::broken(
                    &chain,
                    report.events,
                    seq,
                    Some(format!("ends at seq {} but its head is seq {seq}", last.seq)),
                ),
                _ => report,
            };
        }
        out.push(report);
    }
    Ok(out)
}

/// Whether a chain still holds the event a fingerprint was taken from. The
/// fingerprint is the start of that event's MAC, in hex, as the digest email
/// and the audit page show it. False if the event is gone or doesn't match:
/// the log has been cut back or rewritten since.
pub async fn check_fingerprint(
    pool: &sqlx::SqlitePool,
    chain: &str,
    seq: i64,
    fingerprint: &str,
) -> sqlx::Result<bool> {
    let fingerprint = fingerprint.trim().to_ascii_lowercase();
    if fingerprint.len() < 16 {
        return Ok(false);
    }
    let mac: Option<Vec<u8>> = sqlx::query_scalar("SELECT mac FROM audit_events WHERE chain = ? AND seq = ?")
        .bind(chain)
        .bind(seq)
        .fetch_optional(pool)
        .await?;
    Ok(mac.is_some_and(|m| hex::encode(m).starts_with(&fingerprint)))
}

/// The fingerprint shown for an event: the first 16 bytes of its MAC, in hex.
pub fn fingerprint(mac: &[u8]) -> String {
    hex::encode(&mac[..mac.len().min(16)])
}

pub async fn page(pool: &sqlx::SqlitePool, chain: &str, before_seq: Option<i64>, limit: i64) -> sqlx::Result<Vec<Row>> {
    sqlx::query_as("SELECT * FROM audit_events WHERE chain = ? AND seq < ? ORDER BY seq DESC LIMIT ?")
        .bind(chain)
        .bind(before_seq.unwrap_or(i64::MAX))
        .bind(limit)
        .fetch_all(pool)
        .await
}

/// A chain as JSON Lines, read a thousand events at a time.
pub fn export_stream(
    pool: sqlx::SqlitePool,
    chain: String,
) -> impl futures_util::Stream<Item = Result<bytes::Bytes, std::io::Error>> + Send + 'static {
    futures_util::stream::try_unfold((pool, chain, 0i64, false), |(pool, chain, after, done)| async move {
        if done {
            return Ok(None);
        }
        let rows: Vec<Row> =
            sqlx::query_as("SELECT * FROM audit_events WHERE chain = ? AND seq > ? ORDER BY seq LIMIT 1000")
                .bind(&chain)
                .bind(after)
                .fetch_all(&pool)
                .await
                .map_err(std::io::Error::other)?;
        let Some(last) = rows.last().map(|r| r.seq) else { return Ok(None) };
        let mut out = String::new();
        for r in &rows {
            out.push_str(&serde_json::to_string(r).map_err(std::io::Error::other)?);
            out.push('\n');
        }
        let done = rows.len() < 1000;
        Ok(Some((bytes::Bytes::from(out), (pool, chain, last, done))))
    })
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
    org: Option<&str>,
) -> sqlx::Result<std::collections::HashMap<String, String>> {
    // Names come only from the org whose log this is. The platform log (org None)
    // names organisations and people, never an org's reports, spaces or links.
    let mut names = std::collections::HashMap::new();
    for r in rows {
        let (Some(kind), Some(id)) = (r.target_type.as_deref(), r.target_id.as_deref()) else { continue };
        if names.contains_key(id) {
            continue;
        }
        let name: Option<String> = match (kind, org) {
            ("report", Some(o)) => {
                sqlx::query_scalar("SELECT title FROM reports WHERE id = ? AND org_id = ?")
                    .bind(id)
                    .bind(o)
                    .fetch_optional(pool)
                    .await?
            }
            ("version", Some(o)) => {
                sqlx::query_scalar(
                    "SELECT r.title || ', version of ' || strftime('%Y-%m-%d %H:%M', v.created_at, 'unixepoch') \
                     FROM versions v JOIN reports r ON r.id = v.report_id WHERE v.id = ? AND v.org_id = ?",
                )
                .bind(id)
                .bind(o)
                .fetch_optional(pool)
                .await?
            }
            ("space", Some(o)) => {
                sqlx::query_scalar("SELECT name FROM spaces WHERE id = ? AND org_id = ?")
                    .bind(id)
                    .bind(o)
                    .fetch_optional(pool)
                    .await?
            }
            ("share_link", Some(o)) => {
                sqlx::query_scalar("SELECT label FROM share_links WHERE id = ? AND org_id = ?")
                    .bind(id)
                    .bind(o)
                    .fetch_optional(pool)
                    .await?
            }
            ("token", Some(o)) => {
                sqlx::query_scalar("SELECT name FROM api_tokens WHERE id = ? AND org_id = ?")
                    .bind(id)
                    .bind(o)
                    .fetch_optional(pool)
                    .await?
            }
            ("user", _) => {
                sqlx::query_scalar(
                    "SELECT COALESCE(display_name || ' <' || email || '>', email) FROM users WHERE id = ?",
                )
                .bind(id)
                .fetch_optional(pool)
                .await?
            }
            ("org", None) => {
                sqlx::query_scalar("SELECT name FROM orgs WHERE id = ?").bind(id).fetch_optional(pool).await?
            }
            _ => None,
        };
        if let Some(n) = name {
            names.insert(id.to_string(), n);
        }
    }
    Ok(names)
}
