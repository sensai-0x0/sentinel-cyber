//! OpenSearch ingestion: connects to the SIEM and pulls candidate events.
//!
//! Only the client construction lives here for now. Paging (point-in-time +
//! `search_after`), back-pressure and checkpointing come next.
//!
//! Transport: the client sends Basic credentials, so it is built only for `https`, or for plain
//! `http` to a loopback host (a local container). `OpenSearchConfig::allow_insecure_http` (default
//! off, development only) admits plain `http` to any host. Over plain `http` the client ignores
//! any proxy from the environment (`HTTP_PROXY`), which would receive the credentials in clear.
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
use url::{Host, Url};

/// Connection settings for the OpenSearch cluster.
#[derive(Clone)]
pub struct OpenSearchConfig {
    pub url: Url,
    pub username: String,
    pub password: String,
    /// Development only, default `false`: allow plain `http` to a host that is not loopback. The
    /// Basic credentials would then cross the network in clear. Without it, only `https`, or
    /// `http` to `localhost`, `127.0.0.0/8` or `::1`, is accepted.
    pub allow_insecure_http: bool,
}

impl OpenSearchConfig {
    /// A configuration with [`OpenSearchConfig::allow_insecure_http`] off, its default.
    #[must_use]
    pub fn new(url: Url, username: String, password: String) -> Self {
        Self {
            url,
            username,
            password,
            allow_insecure_http: false,
        }
    }
}

// Hand-written so no credential reaches logs via `{:?}`: the password is withheld, and the URL is
// shown by scheme, host and port only (its user info, path and query can hold credentials).
impl std::fmt::Debug for OpenSearchConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let url = format!(
            "{}://{}:{}",
            self.url.scheme(),
            self.url.host().map_or_else(String::new, |h| h.to_string()),
            self.url.port_or_known_default().unwrap_or(0),
        );
        f.debug_struct("OpenSearchConfig")
            .field("url", &url)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("allow_insecure_http", &self.allow_insecure_http)
            .finish()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum IngestError {
    #[error("failed to build OpenSearch transport")]
    Transport(#[from] opensearch::http::transport::BuildError),
    /// The message never repeats the URL.
    #[error(
        "OpenSearch URL must be https (plain http only to a loopback host, or with allow_insecure_http)"
    )]
    InsecureScheme,
}

/// Whether credentials sent to `url` stay off the network or are encrypted.
fn transport_allowed(url: &Url, allow_insecure_http: bool) -> bool {
    match url.scheme() {
        "https" => true,
        "http" => {
            allow_insecure_http
                || match url.host() {
                    Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
                    Some(Host::Ipv4(ip)) => ip.is_loopback(),
                    Some(Host::Ipv6(ip)) => ip.is_loopback(),
                    None => false,
                }
        }
        _ => false,
    }
}

/// Build an OpenSearch client from configuration. Refuses plain `http` to a host that is not
/// loopback unless [`OpenSearchConfig::allow_insecure_http`] is set.
pub fn client(config: &OpenSearchConfig) -> Result<OpenSearch, IngestError> {
    let span = tracing::info_span!(
        "ingest.client",
        server.scheme = config.url.scheme(),
        server.address = config.url.host_str().unwrap_or("unknown"),
        server.port = config.url.port_or_known_default().unwrap_or(0),
    );
    let _entered = span.enter();
    if !transport_allowed(&config.url, config.allow_insecure_http) {
        tracing::error!(
            reason = "insecure_scheme",
            "OpenSearch client not built: credentials would cross the network in clear"
        );
        return Err(IngestError::InsecureScheme);
    }
    if config.url.scheme() != "https" {
        tracing::warn!("OpenSearch URL is not https; credentials would cross the network in clear");
    }
    let pool = SingleNodeConnectionPool::new(config.url.clone());
    let mut builder = TransportBuilder::new(pool).auth(Credentials::Basic(
        config.username.clone(),
        config.password.clone(),
    ));
    if config.url.scheme() != "https" {
        // A proxy from the environment (`HTTP_PROXY`) would receive the Basic credentials in
        // clear and could be anywhere. Over https a proxy only tunnels the encrypted connection.
        builder = builder.disable_proxy();
    }
    let transport = builder.build().inspect_err(|_| {
        tracing::error!(reason = "transport_build", "OpenSearch client not built");
    })?;
    tracing::info!("OpenSearch client built");
    Ok(OpenSearch::new(transport))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run `f` with the Sentinel layer capturing lines. Every test that builds a client does this:
    /// a test on another thread with no subscriber would race `tracing`'s global callsite-interest
    /// cache and could hide this test's lines.
    fn captured<T>(f: impl FnOnce() -> T) -> (T, Vec<String>) {
        let sink = sentinel_log::MemorySink::new();
        let resource = sentinel_log::Resource::new("sentineld", "0.1.0").unwrap();
        let subscriber = tracing_subscriber::layer::SubscriberExt::with(
            tracing_subscriber::registry(),
            sentinel_log::SentinelLayer::new(resource, sink.clone()),
        );
        let out = tracing::subscriber::with_default(subscriber, f);
        (out, sink.lines())
    }

    fn config(url: &str, allow_insecure_http: bool) -> OpenSearchConfig {
        OpenSearchConfig {
            url: Url::parse(url).unwrap(),
            username: "admin".into(),
            password: "hunter2".into(),
            allow_insecure_http,
        }
    }

    #[test]
    fn client_logs_name_the_server_but_never_credentials() {
        // User info set through the API: the URL must not reach a log even when it carries some.
        let mut config = config("https://siem.corp.example:9200/?token=s3cr3t", false);
        config.url.set_username("admin").unwrap();
        config.url.set_password(Some("hunter2")).unwrap();
        let (built, lines) = captured(|| client(&config));
        assert!(built.is_ok());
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
        let rendered = format!("{:?}", config("https://localhost:9200", false));
        assert!(!rendered.contains("hunter2"));
        assert!(rendered.contains("<redacted>"));
        assert!(
            rendered.contains("allow_insecure_http: false"),
            "{rendered}"
        );
    }

    /// Re-review L-6: `Debug` names the cluster by scheme, host and port only: never the URL's
    /// user info, path or query (`?token=`).
    #[test]
    fn debug_shows_only_scheme_host_and_port() {
        let mut with_userinfo = config(
            "https://siem.corp.example:9200/base?token=s3cr3t#frag",
            false,
        );
        with_userinfo.url.set_username("svc").unwrap();
        with_userinfo.url.set_password(Some("hunter3")).unwrap();
        let rendered = format!("{with_userinfo:?}");
        assert!(
            rendered.contains(r#"url: "https://siem.corp.example:9200""#),
            "{rendered}"
        );
        for leak in [
            "svc", "hunter3", "s3cr3t", "token", "base", "frag", "hunter2",
        ] {
            assert!(!rendered.contains(leak), "{leak} in {rendered}");
        }
        let default_port = format!("{:?}", config("https://[2001:db8::1]/", false));
        assert!(
            default_port.contains(r#"url: "https://[2001:db8::1]:443""#),
            "{default_port}"
        );
    }

    /// The constructor leaves the development-only flag off.
    #[test]
    fn new_config_refuses_insecure_http() {
        let config = OpenSearchConfig::new(
            Url::parse("http://siem.corp.example:9200").unwrap(),
            "admin".into(),
            "example".into(),
        );
        assert!(!config.allow_insecure_http);
        assert!(captured(|| client(&config)).0.is_err());
    }

    #[test]
    fn plain_http_to_a_remote_host_is_refused_by_default() {
        for url in [
            "http://siem.corp.example:9200",
            "http://192.0.2.10:9200",
            "http://[2001:db8::1]:9200",
            "http://localhost.corp.example:9200",
            "ftp://siem.corp.example",
        ] {
            let (built, lines) = captured(|| client(&config(url, false)));
            let err = built.err();
            assert!(
                matches!(err, Some(IngestError::InsecureScheme)),
                "{url}: {err:?}"
            );
            let message = err.map(|e| e.to_string()).unwrap_or_default();
            assert!(
                !message.contains("siem") && !message.contains("hunter2"),
                "{message}"
            );
            assert!(lines.iter().all(|l| !l.contains("hunter2")), "{lines:?}");
            assert!(
                lines.iter().any(|l| l.contains("insecure_scheme")),
                "{lines:?}"
            );
        }
    }

    #[test]
    fn plain_http_is_allowed_to_loopback_or_with_the_dev_flag() {
        for url in [
            "http://localhost:9200",
            "http://127.0.0.1:9200",
            "http://[::1]:9200",
            "https://siem.corp.example:9200",
        ] {
            assert!(captured(|| client(&config(url, false))).0.is_ok(), "{url}");
        }
        let flagged = config("http://siem.corp.example:9200", true);
        assert!(captured(|| client(&flagged)).0.is_ok());
        // The flag never admits a scheme that is not HTTP at all.
        let ftp = config("ftp://siem.corp.example", true);
        assert!(captured(|| client(&ftp)).0.is_err());
    }
}
