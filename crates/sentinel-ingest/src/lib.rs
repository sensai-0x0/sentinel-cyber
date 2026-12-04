//! OpenSearch ingestion: connects to the SIEM and pulls candidate events.
//!
//! Only the client construction lives here for now. Paging (point-in-time +
//! `search_after`), back-pressure and checkpointing come next.
//!
//! Logging: this crate emits `tracing` events and spans only. The service binary installs the
//! subscriber with `sentinel_log::init`, which writes them as normalised JSON lines
//! (`schemas/log/v1`). Ingest logs name the cluster by scheme, host and port: never credentials,
//! never the URL's user info or query, never record content.

use opensearch::{
    OpenSearch,
    auth::Credentials,
    http::transport::{SingleNodeConnectionPool, TransportBuilder},
};
use url::Url;

/// Connection settings for the OpenSearch cluster.
#[derive(Clone)]
pub struct OpenSearchConfig {
    pub url: Url,
    pub username: String,
    pub password: String,
}

// Hand-written so the password never reaches logs via `{:?}`.
impl std::fmt::Debug for OpenSearchConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenSearchConfig")
            .field("url", &self.url.as_str())
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum IngestError {
    #[error("failed to build OpenSearch transport")]
    Transport(#[from] opensearch::http::transport::BuildError),
}

/// Build an OpenSearch client from configuration.
pub fn client(config: &OpenSearchConfig) -> Result<OpenSearch, IngestError> {
    let span = tracing::info_span!(
        "ingest.client",
        server.scheme = config.url.scheme(),
        server.address = config.url.host_str().unwrap_or("unknown"),
        server.port = config.url.port_or_known_default().unwrap_or(0),
    );
    let _entered = span.enter();
    if config.url.scheme() != "https" {
        tracing::warn!("OpenSearch URL is not https; credentials would cross the network in clear");
    }
    let pool = SingleNodeConnectionPool::new(config.url.clone());
    let transport = TransportBuilder::new(pool)
        .auth(Credentials::Basic(
            config.username.clone(),
            config.password.clone(),
        ))
        .build()
        .inspect_err(|_| {
            tracing::error!(reason = "transport_build", "OpenSearch client not built");
        })?;
    tracing::info!("OpenSearch client built");
    Ok(OpenSearch::new(transport))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_logs_name_the_server_but_never_credentials() {
        let sink = sentinel_log::MemorySink::new();
        let resource = sentinel_log::Resource::new("sentineld", "0.1.0").unwrap();
        let subscriber = tracing_subscriber::layer::SubscriberExt::with(
            tracing_subscriber::registry(),
            sentinel_log::SentinelLayer::new(resource, sink.clone()),
        );
        // User info set through the API: the URL must not reach a log even when it carries some.
        let mut url = Url::parse("https://siem.corp.example:9200/?token=s3cr3t").unwrap();
        url.set_username("admin").unwrap();
        url.set_password(Some("hunter2")).unwrap();
        let config = OpenSearchConfig {
            url,
            username: "admin".into(),
            password: "hunter2".into(),
        };
        tracing::subscriber::with_default(subscriber, || client(&config).unwrap());
        let lines = sink.lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        let line = &lines[0];
        assert!(
            line.contains(r#""server.address":"siem.corp.example""#),
            "{line}"
        );
        assert!(line.contains(r#""server.port":9200"#), "{line}");
        for secret in ["hunter2", "s3cr3t", "admin"] {
            assert!(!line.contains(secret), "{secret} leaked: {line}");
        }
    }

    #[test]
    fn debug_redacts_password() {
        let config = OpenSearchConfig {
            url: Url::parse("https://localhost:9200").unwrap(),
            username: "admin".into(),
            password: "hunter2".into(),
        };
        let rendered = format!("{config:?}");
        assert!(!rendered.contains("hunter2"));
        assert!(rendered.contains("<redacted>"));
    }
}
