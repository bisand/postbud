//! `postbud relay-maps`: Postfix's recipient tables, served from the
//! sending-domain registry over `socketmap`, on the relay's loopback.
//!
//! Registering a domain used to need three ConfigMap edits and a relay
//! restart; now Postfix asks this, and this asks postbud
//! (`GET /v1/relay/domains`) every `RELAY_MAPS_INTERVAL` seconds. The
//! answers themselves are pure, in `postbud_core::relaymaps`.
//!
//! Why a sidecar holding a copy, rather than Postfix reading Postgres or
//! postbud speaking socketmap itself: the relay keeps holding no database
//! credentials, postbud stays the one authority, and the socket is bound
//! to loopback -- the API's port is a NodePort on every interface, and a
//! socketmap has no authentication at all.
//!
//! FAILURE MODES. A failed refresh keeps the last good list: a domain
//! ended a minute ago still accepting a bounce is harmless, an API restart
//! rejecting every bounce is not. Before the FIRST successful fetch every
//! lookup is TEMP, which Postfix turns into a 4xx -- senders retry,
//! nothing is rejected for good. The cost is that Postfix consults these
//! tables for outbound mail too (alias expansion in cleanup), so while
//! this process is down the worker's handoffs defer as well; the worker
//! retries for two days, and a relay restart was the same gap.

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result};
use postbud_core::relaymaps::{self, Registry};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub struct Config {
    pub listen: SocketAddr,
    pub postbud_url: String,
    pub token: String,
    /// Where abuse@/postmaster@/no-reply@ on every registered domain go.
    pub operator: String,
    pub bounce_mailbox: Option<String>,
    pub interval: Duration,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        Ok(Self {
            listen: std::env::var("RELAY_MAPS_LISTEN")
                .unwrap_or_else(|_| "127.0.0.1:10027".into())
                .parse()
                .context("RELAY_MAPS_LISTEN must be host:port")?,
            postbud_url: std::env::var("POSTBUD_URL")
                .context("POSTBUD_URL is required for relay-maps")?,
            token: std::env::var("BOUNCE_INGEST_TOKEN")
                .context("BOUNCE_INGEST_TOKEN is required for relay-maps")?,
            operator: std::env::var("RELAY_OPERATOR_MAILBOX")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| v.contains('@'))
                .context("RELAY_OPERATOR_MAILBOX must be an email address")?,
            bounce_mailbox: crate::bounce_mailbox(),
            interval: Duration::from_secs(
                std::env::var("RELAY_MAPS_INTERVAL")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(30),
            ),
        })
    }
}

type Domains = Arc<RwLock<Option<Vec<String>>>>;

pub async fn run(config: Config) -> Result<()> {
    let domains: Domains = Arc::default();
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("binding {}", config.listen))?;
    let config = Arc::new(config);

    tokio::spawn(refresh(config.clone(), domains.clone()));

    loop {
        let (stream, _) = listener.accept().await.context("accepting")?;
        let (config, domains) = (config.clone(), domains.clone());
        // One per smtpd/cleanup process; Postfix keeps them open.
        tokio::spawn(async move {
            if let Err(e) = serve(stream, &config, &domains).await {
                eprintln!("postbud: relay-maps connection dropped: {e:#}");
            }
        });
    }
}

async fn refresh(config: Arc<Config>, domains: Domains) {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("building http client");
    let url = format!(
        "{}/v1/relay/domains",
        config.postbud_url.trim_end_matches('/')
    );
    let mut last: Option<Vec<String>> = None;
    loop {
        let fetched = async {
            let body: serde_json::Value = client
                .get(&url)
                .bearer_auth(&config.token)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            let list: Vec<String> = serde_json::from_value(body["domains"].clone())?;
            anyhow::Ok(list)
        }
        .await;
        match fetched {
            Ok(list) => {
                if last.as_ref() != Some(&list) {
                    println!("postbud: relay-maps serving {} domain(s)", list.len());
                    last = Some(list.clone());
                }
                *domains.write().unwrap() = Some(list);
            }
            Err(e) => eprintln!("postbud: relay-maps refresh failed, keeping last list: {e:#}"),
        }
        tokio::time::sleep(config.interval).await;
    }
}

async fn serve(mut stream: TcpStream, config: &Config, domains: &Domains) -> Result<()> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        while let Some(request) =
            relaymaps::take_netstring(&mut buf).map_err(|e| anyhow::anyhow!(e))?
        {
            let reply = {
                let guard = domains.read().unwrap();
                let registry = guard.as_deref().map(|domains| Registry {
                    domains,
                    bounce_mailbox: config.bounce_mailbox.as_deref(),
                    operator: &config.operator,
                });
                relaymaps::answer(&request, registry.as_ref())
            };
            stream.write_all(&reply.encode()).await?;
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wire end to end: two pipelined requests on one connection, as
    /// a long-lived Postfix client sends them.
    #[tokio::test]
    async fn answers_pipelined_lookups_over_tcp() {
        let config = Arc::new(Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            postbud_url: String::new(),
            token: String::new(),
            operator: "ops@operator.example".into(),
            bounce_mailbox: Some("bounces".into()),
            interval: Duration::from_secs(30),
        });
        let domains: Domains = Arc::new(RwLock::new(Some(vec!["example.com".into()])));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            serve(s, &config, &domains).await.unwrap();
        });

        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(b"29:mailboxes bounces@example.com,25:aliases abuse@example.com,")
            .await
            .unwrap();
        let want = b"5:OK OK,23:OK ops@operator.example,";
        let mut got = vec![0u8; want.len()];
        c.read_exact(&mut got).await.unwrap();
        assert_eq!(got, want);
    }
}
