use std::{ffi::OsStr, path::Path, process::Output, time::Duration};

use anyhow::{Context, Result, bail};

use crate::agent::container::Container;

mod crun;

/// External OCI runtime used to execute containers.
#[derive(Default)]
pub enum Runtime {
    #[default]
    Crun,
}

// Dispatch container creation and startup to the selected runtime.
pub(super) async fn spawn(container: &Container, bundle: &Path) -> Result<()> {
    match container.runtime {
        Runtime::Crun => crun::spawn(container, bundle).await,
    }
}

// Dispatch command execution to the selected runtime.
pub(super) async fn exec<I, S>(container: &Container, args: I) -> Result<Output>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    match container.runtime {
        Runtime::Crun => crun::exec(container, args).await,
    }
}

// Dispatch container termination and runtime-state removal to the selected runtime.
pub(super) async fn destroy(container: &Container, id: &str) -> Result<()> {
    match container.runtime {
        Runtime::Crun => crun::destroy(container, id).await,
    }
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
