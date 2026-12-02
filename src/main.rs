use std::collections::BTreeMap;
use std::io::{BufRead, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, bail};
use base64::Engine;
use clap::{Parser, Subcommand};

use publicserve::audit::{self, Row};
use publicserve::config::{self, Config};
use publicserve::crypto::{KeyRing, Keys, random_bytes};
use publicserve::mail::Mailer;
use publicserve::state::AppState;
use publicserve::{content, db, web};

#[derive(Parser)]
#[command(name = "publicserve", version, about = "Self-hosted portal for HTML reports")]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the server (default).
    Serve,
    /// Exit 0 if the local server answers /healthz. For the container HEALTHCHECK.
    Healthcheck,
    /// Print a new random master key.
    GenKey,
    /// Verify audit chains in the database, or in an exported JSON Lines file.
    AuditVerify {
        #[arg(long)]
        file: Option<PathBuf>,
        /// CHAIN:SEQ:FINGERPRINT from a digest email. The database must still hold
        /// that event with that fingerprint. Repeatable.
        #[arg(long)]
        expect: Vec<String>,
    },
    /// Write a consistent snapshot of the database to PATH.
    Backup { path: PathBuf },
    /// Copy report files to another store (file://, s3:// or az://). Stop the
    /// server first, then point PUBLICSERVE_STORE at the target and restart.
    StoreMigrate {
        #[arg(long)]
        to: String,
    },
    /// Move to a new master key. Set PUBLICSERVE_MASTER_KEY to the new key and
    /// PUBLICSERVE_MASTER_KEY_PREVIOUS to the current one, with the server stopped.
    RotateKeys {
        /// The old key may have been exposed: stop every API token and share link
        /// made under it or any earlier key. Audit history still verifies.
        #[arg(long)]
        revoke_old: bool,
    },
    /// Make EMAIL a platform admin, creating the account if needed. For when no
    /// platform admin can sign in; the bootstrap email only works once.
    AddPlatformAdmin { email: String },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    match Cli::parse().cmd.unwrap_or(Cmd::Serve) {
        Cmd::Serve => serve().await,
        Cmd::Healthcheck => healthcheck(),
        Cmd::GenKey => {
            println!("{}", base64::engine::general_purpose::STANDARD.encode(random_bytes::<32>()));
            Ok(())
        }
        Cmd::AuditVerify { file, expect } => audit_verify(file, expect).await,
        Cmd::Backup { path } => backup(path).await,
        Cmd::StoreMigrate { to } => store_migrate(&to).await,
        Cmd::RotateKeys { revoke_old } => rotate_keys(revoke_old).await,
        Cmd::AddPlatformAdmin { email } => {
            // Safe alongside a running server: one transaction, and SQLite serialises writers.
            let db = db::open_existing(&data_dir(), true).await?;
            let keys = ring_from_db(&db).await?;
            publicserve::governance::recover_platform_admin(&db, &keys, &email).await?;
            println!("{email} is a platform admin. They can sign in with an email link.");
            Ok(())
        }
    }
}

fn init_tracing(dev: bool) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "publicserve=info,tower_http=info".into());
    if dev {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    } else {
        tracing_subscriber::fmt().json().with_env_filter(filter).init();
    }
}

async fn serve() -> anyhow::Result<()> {
    let cfg = Config::from_env()?;
    init_tracing(cfg.dev);
    // Held until the process exits.
    let _lock = db::lock_data_dir(&cfg.data_dir)?;
    let db = db::open(&cfg.data_dir).await.context("opening database")?;
    let mailer = match (&cfg.smtp_url, &cfg.mail_from) {
        (Some(url), Some(from)) => Mailer::smtp(url, from).context("bad SMTP settings")?,
        _ => {
            tracing::warn!("no SMTP configured: sign-in links go to the log (dev mode only)");
            Mailer::Log
        }
    };
    let listen = cfg.listen;
    let state = AppState::new(cfg, db, mailer).await.context("preparing keys and content store")?;
    tracing::info!(store = %state.store.location, content_origin = ?state.cfg.content_origin, "content");
    content::startup(&state).await.context("preparing content store")?;

    tokio::spawn(publicserve::jobs::run_scheduler(state.clone()));
    let app = web::router(state);
    let listener = tokio::net::TcpListener::bind(listen).await.with_context(|| format!("binding {listen}"))?;
    tracing::info!(%listen, version = env!("CARGO_PKG_VERSION"), "publicserve listening");
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            s.recv().await;
        }
    };
    tokio::select! { _ = ctrl_c => {}, _ = term => {} }
    tracing::info!("shutting down");
}

fn healthcheck() -> anyhow::Result<()> {
    let listen = std::env::var("PUBLICSERVE_LISTEN").unwrap_or_else(|_| "0.0.0.0:8080".into());
    let port = listen.rsplit(':').next().unwrap_or("8080");
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse()?;
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
    s.set_read_timeout(Some(Duration::from_secs(3)))?;
    s.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut buf = String::new();
    s.read_to_string(&mut buf)?;
    if buf.starts_with("HTTP/1.1 200") { Ok(()) } else { bail!("unhealthy: {}", buf.lines().next().unwrap_or("")) }
}

fn master_from_env(name: &str) -> anyhow::Result<Option<[u8; 32]>> {
    let raw = std::env::var(name)
        .ok()
        .or_else(|| std::env::var(format!("{name}_FILE")).ok().and_then(|p| std::fs::read_to_string(p).ok()));
    raw.map(|r| config::parse_key(name, &r)).transpose()
}

fn data_dir() -> PathBuf {
    std::env::var("PUBLICSERVE_DATA_DIR").unwrap_or_else(|_| "/data".into()).into()
}

/// The full key ring, using the database for the key version and retired keys.
async fn ring_from_db(db: &db::Db) -> anyhow::Result<KeyRing> {
    let master = master_from_env("PUBLICSERVE_MASTER_KEY")?.context("PUBLICSERVE_MASTER_KEY (or _FILE) is required")?;
    publicserve::crypto::load_ring(&db.r, &master).await
}

async fn audit_verify(file: Option<PathBuf>, expect: Vec<String>) -> anyhow::Result<()> {
    let mut broken = false;
    if !expect.is_empty() {
        let db = db::open_existing(&data_dir(), false).await?;
        for e in &expect {
            let mut parts = e.splitn(3, ':');
            let (Some(chain), Some(seq), Some(fp)) = (parts.next(), parts.next(), parts.next()) else {
                bail!("--expect takes CHAIN:SEQ:FINGERPRINT, as printed in the digest email");
            };
            let seq: i64 = seq.parse().context("the event number isn't a number")?;
            if audit::check_fingerprint(&db.r, chain, seq, fp).await? {
                println!("ok      {chain} still holds event {seq} with that fingerprint");
            } else {
                broken = true;
                println!("BROKEN  {chain} event {seq} is missing or doesn't match: the log changed since that digest");
            }
        }
    }
    let reports = match file {
        Some(path) => {
            let f = std::fs::File::open(&path).with_context(|| format!("opening {}", path.display()))?;
            let mut chains: BTreeMap<String, Vec<Row>> = BTreeMap::new();
            for (i, line) in std::io::BufReader::new(f).lines().enumerate() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                let row: Row = serde_json::from_str(&line).with_context(|| format!("line {}", i + 1))?;
                chains.entry(row.chain.clone()).or_default().push(row);
            }
            // Retired keys live in the database. Without it, only events signed
            // under the current master key can be checked.
            let keys = match db::open_existing(&data_dir(), false).await {
                Ok(db) => ring_from_db(&db).await?,
                Err(_) => {
                    let master = master_from_env("PUBLICSERVE_MASTER_KEY")?
                        .context("PUBLICSERVE_MASTER_KEY (or _FILE) is required")?;
                    let newest = chains.values().flatten().map(|r| r.key_version).max().unwrap_or(1);
                    eprintln!("no database at {}: checking with the current master key only", data_dir().display());
                    KeyRing::only(Keys::new(&master, newest))
                }
            };
            chains
                .iter_mut()
                .map(|(chain, rows)| {
                    rows.sort_by_key(|r| r.seq);
                    audit::verify_rows(&keys, chain, rows.iter())
                })
                .collect::<Vec<_>>()
        }
        None => {
            let db = db::open_existing(&data_dir(), false).await?;
            audit::verify_db(&db.r, &ring_from_db(&db).await?).await?
        }
    };
    if reports.iter().all(|r| r.events == 0) {
        bail!("nothing to verify: no audit events found");
    }
    for r in &reports {
        match r.broken_at {
            None => println!("ok      {} ({} events)", r.chain, r.events),
            Some(seq) => {
                broken = true;
                match &r.problem {
                    Some(p) => println!("BROKEN  {} at seq {seq}: {p}", r.chain),
                    None => println!("BROKEN  {} at seq {seq}", r.chain),
                }
            }
        }
    }
    if broken {
        bail!("audit chain verification failed");
    }
    Ok(())
}

async fn backup(path: PathBuf) -> anyhow::Result<()> {
    let db = db::open_existing(&data_dir(), false).await?;
    if path.exists() {
        bail!("{} already exists", path.display());
    }
    sqlx::query("VACUUM INTO ?").bind(path.to_string_lossy().to_string()).execute(&db.w).await?;
    // The copy holds wrapped keys and personal data, so only its owner may read it.
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    println!("wrote {} (readable only by its owner; it holds personal data, so store it encrypted)", path.display());
    Ok(())
}

async fn store_migrate(to: &str) -> anyhow::Result<()> {
    let data_dir = data_dir();
    let _lock = db::lock_data_dir(&data_dir)?;
    let tmp = data_dir.join("tmp");
    let source = match std::env::var("PUBLICSERVE_STORE").ok().filter(|s| !s.is_empty()) {
        Some(url) => content::Store::from_url(&url, tmp.clone())?,
        None => content::Store::local(data_dir.join("content"), tmp.clone())?,
    };
    let target = content::Store::from_url(to, tmp)?;
    if source.location == target.location {
        bail!("source and target are the same store");
    }
    println!("copying {} -> {}", source.location, target.location);
    let (files, bytes) = source.copy_to(&target).await?;
    println!("copied {files} files ({bytes} bytes), sizes verified");
    println!("now set PUBLICSERVE_STORE={to} and restart. The source is untouched; delete it once you're satisfied.");
    Ok(())
}

async fn rotate_keys(revoke_old: bool) -> anyhow::Result<()> {
    let new_master = master_from_env("PUBLICSERVE_MASTER_KEY")?.context("set PUBLICSERVE_MASTER_KEY to the new key")?;
    let old_master = master_from_env("PUBLICSERVE_MASTER_KEY_PREVIOUS")?
        .context("set PUBLICSERVE_MASTER_KEY_PREVIOUS to the current key")?;
    let _lock = db::lock_data_dir(&data_dir())?;
    let db = db::open_existing(&data_dir(), true).await?;
    let (from, to, orgs) = publicserve::rotate::rotate(&db, &old_master, &new_master, revoke_old).await?;
    println!("rotated from key version {from} to {to} and rewrapped {orgs} organisation keys.");
    println!(
        "start the server with the new PUBLICSERVE_MASTER_KEY. PUBLICSERVE_MASTER_KEY_PREVIOUS is no longer needed."
    );
    if revoke_old {
        println!("API tokens and share links made under earlier keys no longer work. Audit history still verifies.");
    } else {
        println!(
            "tokens, share links and audit history made under earlier keys keep working. Open report tabs need a reload."
        );
    }
    Ok(())
}
