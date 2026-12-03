//! OpenSearch ingestion: connects to the SIEM and pulls candidate events.
//!
//! Only the client construction lives here for now. Paging (point-in-time +
//! `search_after`), back-pressure and checkpointing come next.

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
    let pool = SingleNodeConnectionPool::new(config.url.clone());
    let transport = TransportBuilder::new(pool)
        .auth(Credentials::Basic(
            config.username.clone(),
            config.password.clone(),
        ))
        .build()?;
    Ok(OpenSearch::new(transport))
}

#[cfg(test)]
mod tests {
    use super::*;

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
