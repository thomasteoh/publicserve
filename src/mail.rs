//! Outbound email. Sent off the request path so response timing doesn't reveal
//! whether an address has an account.

use std::sync::{Arc, Mutex};

use lettre::message::Mailbox;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

#[derive(Clone, Debug)]
pub struct Outgoing {
    pub to: String,
    pub subject: String,
    pub body: String,
}

// Built once at start-up and cloned rarely, so variant size doesn't matter.
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
pub enum Mailer {
    Smtp {
        transport: AsyncSmtpTransport<Tokio1Executor>,
        from: Mailbox,
    },
    /// Dev mode. Writes the message to the log.
    Log,
    /// Tests. Keeps messages in memory.
    Memory(Arc<Mutex<Vec<Outgoing>>>),
}

impl Mailer {
    pub fn smtp(url: &str, from: &str) -> anyhow::Result<Self> {
        Ok(Mailer::Smtp {
            transport: AsyncSmtpTransport::<Tokio1Executor>::from_url(url)?.build(),
            from: from.parse()?,
        })
    }

    pub fn send_in_background(&self, msg: Outgoing) {
        match self {
            Mailer::Memory(store) => store.lock().expect("mail store").push(msg),
            Mailer::Log => {
                tracing::info!(to = %msg.to, subject = %msg.subject, body = %msg.body, "dev mail (not sent)")
            }
            Mailer::Smtp { transport, from } => {
                let transport = transport.clone();
                let from = from.clone();
                tokio::spawn(async move {
                    let result = async {
                        let email = Message::builder()
                            .from(from)
                            .to(msg.to.parse()?)
                            .subject(&msg.subject)
                            .body(msg.body.clone())?;
                        transport.send(email).await?;
                        anyhow::Ok(())
                    }
                    .await;
                    if let Err(e) = result {
                        tracing::error!(error = %e, subject = %msg.subject, "sending mail failed");
                    }
                });
            }
        }
    }
}
