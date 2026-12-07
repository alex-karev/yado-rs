use std::{
    ffi::OsString,
    path::Path,
    process::{Output, Stdio},
};

use anyhow::{Context, Result, bail};
use tokio::process::Command;

use crate::container::Container;

use super::{Runtime, common::query_running};

/// Runc OCI runtime, resolved through PATH unless a custom executable is configured.
///
/// Systemd-managed exec uses `systemd-run` to start runc in the manager's
/// delegated cgroup subtree. This requires access to the appropriate systemd bus.
#[derive(Default)]
pub struct Runc {
    path: Option<String>,
}

#[async_trait::async_trait]
impl Runtime for Runc {
    fn name(&self) -> &str {
        "runc"
    }

    fn new(path: impl Into<String>) -> Self {
        Self {
            path: Some(path.into()),
        }
    }

    // Create and start a container with runc using its prepared OCI bundle.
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
                .with_context(|| format!("Failed to start runc {action}"))?;
            if !status.success() {
                bail!("runc {action} failed ({status})");
            }
        }
        Ok(())
    }

    // Execute a command and return its exit status and captured output.
    async fn exec(&self, container: &Container, args: Vec<OsString>) -> Result<Output> {
        if args.is_empty() {
            bail!("Container exec requires a command");
        }
        self.exec_once(container, &args).await
    }

    async fn is_running(&self, container: &Container) -> Result<bool> {
        query_running(self.command(container), container, self.name()).await
    }

    fn is_dead(&self, output: &Output) -> bool {
        let stderr = String::from_utf8_lossy(&output.stderr);
        output.status.code() == Some(255)
            && stderr.starts_with("time=\"")
            && stderr
                .contains("level=error msg=\"exec failed: cannot exec in a stopped container\"")
    }

    // Return a shell transport prefix with the configured executable, identity, cwd and env.
    fn transport(&self, container: &Container) -> Result<Vec<OsString>> {
        let mut command = self.exec_command(container)?;
        command.args(["/bin/sh", "-c"]);
        let command = command.as_std();
        Ok(std::iter::once(command.get_program().to_owned())
            .chain(command.get_args().map(|arg| arg.to_owned()))
            .collect())
    }

    // Force-delete a runc container, stopping its process and removing runtime state.
    async fn destroy(&self, container: &Container, id: &str) -> Result<()> {
        let result = self
            .command(container)
            .args(["delete", "--force", "--", id])
            .stdin(Stdio::null())
            .output()
            .await
            .context("Failed to start runc delete")?;
        if !result.status.success() {
            bail!(
                "runc delete failed ({}): {}",
                result.status,
                String::from_utf8_lossy(&result.stderr)
            );
        }
        Ok(())
    }
}

impl Runc {
    /// Configure a custom runc executable instead of resolving runc through PATH.
    pub fn new(path: impl Into<String>) -> Self {
        <Self as Runtime>::new(path)
    }

    // Execute one command without forwarding this process's stdin.
    async fn exec_once(&self, container: &Container, args: &[OsString]) -> Result<Output> {
        self.exec_command(container)?
            .args(args)
            .stdin(Stdio::null())
            .output()
            .await
            .context("Failed to execute command with runc")
    }

    // Configure command execution with the container's identity, cwd and environment.
    fn exec_command(&self, container: &Container) -> Result<Command> {
        let id = container
            .id
            .as_deref()
            .context("Container has not been spawned")?;
        let mut command = if container.systemd() {
            // Rootless runc silently ignores cgroup migration errors. Starting it
            // within the user manager's delegated subtree lets it join the scope.
            let status = std::fs::read_to_string("/proc/self/status")
                .context("Failed to read process credentials")?;
            let uid = status
                .lines()
                .find_map(|line| line.strip_prefix("Uid:"))
                .and_then(|value| value.split_whitespace().nth(1))
                .context("Failed to determine effective UID")?
                .parse::<u32>()
                .context("Invalid effective UID")?;
            let mut command = Command::new("systemd-run");
            if uid != 0 {
                command.args(["--user", "--slice=user.slice"]);
            }
            command.args(["--scope", "--quiet", "--"]);
            command.arg(self.path.as_deref().unwrap_or("runc"));
            command
                .arg("--root")
                .arg(&container.runtime_state)
                .arg("--systemd-cgroup");
            command.kill_on_drop(true);
            command
        } else {
            self.command(container)
        };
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
        command.arg("--").arg(id);
        Ok(command)
    }

    // Create a runc command with the configured executable and runtime state path.
    fn command(&self, container: &Container) -> Command {
        let executable = self.path.as_deref().unwrap_or("runc");
        let mut command = Command::new(executable);
        command.arg("--root").arg(&container.runtime_state);
        if container.systemd() {
            command.arg("--systemd-cgroup");
        }
        command.kill_on_drop(true);
        command
    }
}
