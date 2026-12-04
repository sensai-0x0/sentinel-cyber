//! Re-review L-3: Basic credentials over plain `http` must not go to a proxy taken from the
//! environment (`HTTP_PROXY`), which would carry them in clear off the host.
//!
//! The environment cannot be changed safely inside a running test process, so the request runs
//! in a child process (this test binary, running the ignored `proxy_child` test) that is given
//! `HTTP_PROXY`. Both ends are loopback listeners in this process: the test sees which one the
//! request reached.

use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use sentinel_ingest::{OpenSearchConfig, client};
use url::Url;

const TARGET_ENV: &str = "SENTINEL_INGEST_TEST_TARGET";

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn environment_proxy_is_not_used_for_plain_http() -> TestResult {
    let proxy = TcpListener::bind("127.0.0.1:0")?;
    let target = TcpListener::bind("127.0.0.1:0")?;
    proxy.set_nonblocking(true)?;
    target.set_nonblocking(true)?;
    let proxy_url = format!("http://{}", proxy.local_addr()?);
    let mut child = Command::new(std::env::current_exe()?)
        .args(["--exact", "proxy_child", "--ignored", "--test-threads=1"])
        .env("HTTP_PROXY", &proxy_url)
        .env("http_proxy", &proxy_url)
        .env("ALL_PROXY", &proxy_url)
        .env("all_proxy", &proxy_url)
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .env(TARGET_ENV, format!("http://{}", target.local_addr()?))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(20);
    let (mut via_proxy, mut direct) = (false, false);
    while Instant::now() < deadline && !(via_proxy || direct) {
        via_proxy |= proxy.accept().is_ok();
        direct |= target.accept().is_ok();
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        !via_proxy,
        "credentials were sent to the environment's proxy"
    );
    assert!(direct, "the request never reached the cluster");
    Ok(())
}

/// The child half of [`environment_proxy_is_not_used_for_plain_http`]; does nothing on its own.
#[test]
#[ignore = "run in a child process by environment_proxy_is_not_used_for_plain_http"]
fn proxy_child() -> TestResult {
    let Ok(target) = std::env::var(TARGET_ENV) else {
        return Ok(());
    };
    // Placeholder credentials; only where they are sent matters.
    let config = OpenSearchConfig::new(Url::parse(&target)?, "admin".into(), "example".into());
    let client = client(&config)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let _ = runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(10), client.ping().send()).await
    });
    Ok(())
}
