use std::path::PathBuf;

use anyhow::Result;

use crate::runtime::Runtime;

use super::{Agent, container::Container};

/// Builder for an agent and its container configuration.
#[derive(Default)]
pub struct AgentBuilder {
    container: Container,
}

impl AgentBuilder {
    /// Create an agent builder with storage, runtime state and base rootfs paths.
    pub fn new(
        storage_path: impl Into<PathBuf>,
        runtime_state: impl Into<PathBuf>,
        base_rootfs: impl Into<PathBuf>,
    ) -> Self {
        Self {
            container: Container::new(storage_path, runtime_state, base_rootfs),
            ..Self::default()
        }
    }

    /// Start the container and transfer its ownership to a new agent.
    pub async fn spawn(mut self) -> Result<Agent> {
        self.container.spawn().await?;
        Ok(Agent::new(self.container))
    }

    /// Set the container process UID and GID instead of the default root user.
    pub fn user(mut self, uid: u32, gid: u32) -> Self {
        self.container.user = Some((uid, gid));
        self
    }

    /// Set an absolute working directory inside the container.
    pub fn cwd(mut self, path: impl Into<PathBuf>) -> Self {
        self.container.cwd = Some(path.into());
        self
    }

    /// Add or override a container environment variable while preserving image defaults.
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.container.env.insert(key.into(), value.into());
        self
    }

    /// Set the container runtime.
    pub fn runtime(mut self, runtime: Runtime) -> Self {
        self.container.runtime = runtime;
        self
    }

    /// Set a custom path to the runtime executable.
    pub fn runtime_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.container.runtime_path = Some(path.into());
        self
    }

    /// Add a read-only mount from a host source to a container target.
    pub fn mount_ro(mut self, source: impl Into<PathBuf>, target: impl Into<PathBuf>) -> Self {
        self.container.mount_ro(source, target);
        self
    }

    /// Add a read-write mount from a host source to a container target.
    pub fn mount_rw(mut self, source: impl Into<PathBuf>, target: impl Into<PathBuf>) -> Self {
        self.container.mount_rw(source, target);
        self
    }

    /// Share the caller's network when enabled, or isolate networking when disabled.
    pub fn network(mut self, enabled: bool) -> Self {
        self.container.network = enabled;
        self
    }
}
