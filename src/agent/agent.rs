use std::{ffi::OsStr, process::Output};

use anyhow::Result;

use super::container::Container;

/// Agent that owns its running container.
pub struct Agent {
    container: Container,
}

impl Agent {
    /// Create an agent from a started container.
    pub(super) fn new(container: Container) -> Self {
        Self { container }
    }

    /// Execute an argument vector in the container and capture its output and exit status.
    pub async fn cmd<I, S>(&self, args: I) -> Result<Output>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.container.exec(args).await
    }

    /// Stop the agent's container and remove its mounts, runtime state and storage.
    pub async fn destroy(&mut self) -> Result<()> {
        self.container.destroy().await
    }
}
