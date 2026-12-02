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
            // A mail server that stops answering shouldn't hold a job for minutes per message.
            transport: AsyncSmtpTransport::<Tokio1Executor>::from_url(url)?
                .timeout(Some(std::time::Duration::from_secs(15)))
                .build(),
            from: from.parse()?,
        })
    }

    /// Sends and waits. Used by the mail queue, which records failures and retries.
    pub async fn send(&self, msg: Outgoing) -> anyhow::Result<()> {
        match self {
            Mailer::Memory(store) => store.lock().expect("mail store").push(msg),
            Mailer::Log => {
                tracing::info!(to = %msg.to, subject = %msg.subject, body = %msg.body, "dev mail (not sent)")
            }
            Mailer::Smtp { transport, from } => {
                let email =
                    Message::builder().from(from.clone()).to(msg.to.parse()?).subject(&msg.subject).body(msg.body)?;
                transport.send(email).await?;
            }
        }
        Ok(())
    }

    /// Sends off the request path. Used for sign-in links, so response timing
    /// doesn't depend on SMTP.
    pub fn send_in_background(&self, msg: Outgoing) {
        if let Mailer::Memory(_) | Mailer::Log = self {
            // Synchronous for these, so tests see the mail immediately.
            let me = self.clone();
            let fut = async move { me.send(msg).await };
            futures_util::FutureExt::now_or_never(fut);
            return;
        }
        let me = self.clone();
        tokio::spawn(async move {
            let subject = msg.subject.clone();
            if let Err(e) = me.send(msg).await {
                tracing::error!(error = %e, %subject, "sending mail failed");
            }
        });
    }
}
