use std::{ffi::OsString, path::Path, process::Output, time::Duration};

use anyhow::{Context, Result, bail};

use crate::agent::container::Container;

mod crun;

pub use crun::Crun;

/// Internal interface for the library's OCI runtime backends.
#[async_trait::async_trait]
pub(crate) trait Runtime: Send + Sync {
    fn new(path: impl Into<String>) -> Self
    where
        Self: Sized;

    async fn spawn(&self, container: &Container, bundle: &Path) -> Result<()>;
    async fn exec(&self, container: &Container, args: Vec<OsString>) -> Result<Output>;
    async fn destroy(&self, container: &Container, id: &str) -> Result<()>;

    // Command prefix accepting a shell line as its final argument, with stdin forwarded.
    fn transport(&self, container: &Container) -> Result<Vec<OsString>>;
}

// Read and validate the readiness timeout in seconds, defaulting to five seconds.
fn get_timeout() -> Result<Duration> {
    let seconds = match std::env::var("YADO_SPAWN_TIMEOUT") {
        Ok(value) => value
            .parse::<u64>()
            .context("YADO_SPAWN_TIMEOUT must be a positive integer in seconds")?,
        Err(std::env::VarError::NotPresent) => 5,
        Err(error) => return Err(error).context("Failed to read YADO_SPAWN_TIMEOUT"),
    };
    if seconds == 0 {
        bail!("YADO_SPAWN_TIMEOUT must be greater than zero");
    }
    Ok(Duration::from_secs(seconds))
}
