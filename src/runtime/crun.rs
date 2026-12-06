use std::{
    ffi::OsString,
    path::Path,
    process::{Output, Stdio},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use tokio::{process::Command, time::sleep};

use crate::agent::container::Container;

use super::{Runtime, get_timeout};

/// Crun OCI runtime, resolved through PATH unless a custom executable is configured.
#[derive(Default)]
pub struct Crun {
    path: Option<String>,
}

#[async_trait::async_trait]
impl Runtime for Crun {
    fn new(path: impl Into<String>) -> Self {
        Self {
            path: Some(path.into()),
        }
    }

    // Create and start a container with crun using its prepared OCI bundle.
    async fn spawn(&self, container: &Container, bundle: &Path) -> Result<()> {
        let id = container.id.as_deref().context("Container has no ID")?;
        for action in ["create", "start"] {
            let mut command = self.command(container);
            command.arg(action);
            if action == "create" {
                command.arg("--bundle").arg(bundle);
            }
            let status = command
                .arg(id)
                .stdin(Stdio::null())
                .status()
                .await
                .with_context(|| format!("Failed to start crun {action}"))?;
            if !status.success() {
                bail!("crun {action} failed ({status})");
            }
        }
        Ok(())
    }

    // Execute a command, retrying only the known namespace-open failure before execution.
    async fn exec(&self, container: &Container, args: Vec<OsString>) -> Result<Output> {
        if args.is_empty() {
            bail!("Container exec requires a command");
        }
        let duration = get_timeout()?;
        let start = Instant::now();
        loop {
            let output = self.exec_once(container, &args).await?;
            let error = String::from_utf8_lossy(&output.stderr);
            let transient = output.status.code() == Some(1)
                && output.stdout.is_empty()
                && error.lines().any(|line| {
                    line.starts_with("open `/proc/")
                        && line.ends_with("/ns/mnt`: Permission denied")
                });
            if !transient {
                return Ok(output);
            }
            let remaining = duration.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                bail!(
                    "Timed out waiting for container exec readiness after {} seconds: {}",
                    duration.as_secs(),
                    error.trim()
                );
            }
            log::debug!(
                "Container {:?} is not ready for exec; retrying: {}",
                container.id,
                error.trim()
            );
            sleep(Duration::from_millis(10).min(remaining)).await;
            if start.elapsed() >= duration {
                bail!(
                    "Timed out waiting for container exec readiness after {} seconds: {}",
                    duration.as_secs(),
                    error.trim()
                );
            }
        }
    }

    // Force-delete a crun container, stopping its process and removing runtime state.
    async fn destroy(&self, container: &Container, id: &str) -> Result<()> {
        let result = self
            .command(container)
            .args(["delete", "--force", "--", id])
            .stdin(Stdio::null())
            .output()
            .await
            .context("Failed to start crun delete")?;
        if !result.status.success() {
            bail!(
                "crun delete failed ({}): {}",
                result.status,
                String::from_utf8_lossy(&result.stderr)
            );
        }
        Ok(())
    }
}

impl Crun {
    /// Configure a custom crun executable instead of resolving crun through PATH.
    pub fn new(path: impl Into<String>) -> Self {
        <Self as Runtime>::new(path)
    }

    // Execute one crun command using the container's optional user, cwd and env.
    async fn exec_once(&self, container: &Container, args: &[OsString]) -> Result<Output> {
        let id = container
            .id
            .as_deref()
            .context("Container has not been spawned")?;
        let mut command = self.command(container);
        command.arg("exec");
        if let Some((uid, gid)) = container.user {
            command.arg("--user").arg(format!("{uid}:{gid}"));
        }
        if let Some(cwd) = &container.cwd {
            if !cwd.is_absolute() {
                bail!(
                    "Container working directory must be absolute: {}",
                    cwd.display()
                );
            }
            command.arg("--cwd").arg(cwd);
        }
        for (key, value) in &container.env {
            if key.is_empty() || key.contains(['=', '\0']) || value.contains('\0') {
                bail!("Invalid container environment variable: {key:?}");
            }
            command.arg("--env").arg(format!("{key}={value}"));
        }
        command
            .arg("--")
            .arg(id)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .await
            .context("Failed to execute command with crun")
    }

    // Create a crun command with the configured executable and runtime state path.
    fn command(&self, container: &Container) -> Command {
        let executable = self.path.as_deref().unwrap_or("crun");
        let mut command = Command::new(executable);
        command.arg("--root").arg(&container.runtime_state);
        command.kill_on_drop(true);
        command
    }
}
