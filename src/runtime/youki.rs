use std::{
    ffi::OsString,
    os::unix::fs::MetadataExt,
    path::Path,
    process::{Output, Stdio},
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use tokio::{
    fs,
    process::Command,
    time::{sleep, timeout},
};

use crate::container::Container;

use super::{Runtime, common::query_running};

/// Youki OCI runtime, resolved through PATH unless a custom executable is configured.
///
/// Exec requires `nsenter` on PATH when the container uses a different user namespace.
#[derive(Default)]
pub struct Youki {
    path: Option<String>,
    init_pid: AtomicU32,
}

#[async_trait::async_trait]
impl Runtime for Youki {
    fn name(&self) -> &str {
        "youki"
    }

    fn new(path: impl Into<String>) -> Self {
        Self {
            path: Some(path.into()),
            init_pid: AtomicU32::new(0),
        }
    }

    // Create and start a container with youki using its prepared OCI bundle.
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
                .with_context(|| format!("Failed to start youki {action}"))?;
            if !status.success() {
                bail!("youki {action} failed ({status})");
            }
        }
        let state = self
            .command(container)
            .args(["state", "--", id])
            .stdin(Stdio::null())
            .output()
            .await
            .context("Failed to start youki state")?;
        if !state.status.success() {
            bail!(
                "youki state failed ({}): {}",
                state.status,
                String::from_utf8_lossy(&state.stderr)
            );
        }
        let state: serde_json::Value =
            serde_json::from_slice(&state.stdout).context("Failed to parse youki state")?;
        if state.get("status").and_then(|value| value.as_str()) == Some("stopped") {
            self.init_pid.store(0, Ordering::Release);
            return Ok(());
        }
        let pid = state
            .get("pid")
            .and_then(|pid| pid.as_u64())
            .and_then(|pid| u32::try_from(pid).ok())
            .filter(|pid| *pid > 0)
            .context("Youki state has no valid init PID")?;
        self.init_pid.store(pid, Ordering::Release);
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
            && stderr.starts_with("ERROR libcontainer::container::tenant_builder: cannot exec: invalid container state status=Stopped\n")
            && stderr.contains("failed operation due to incompatible container status: `Stopped`")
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

    // Force-delete a youki container, stopping its process and removing runtime state.
    async fn destroy(&self, container: &Container, id: &str) -> Result<()> {
        // Stop PID 1 first. Rootless youki can fail force-delete while trying
        // to kill a cgroup that it did not create.
        let killed = self
            .command(container)
            .args(["kill", "--", id, "KILL"])
            .stdin(Stdio::null())
            .output()
            .await
            .context("Failed to start youki kill")?;

        // A successful kill only sends the signal. Wait until Youki observes
        // the stopped process before delete, avoiding its rootless cgroup kill.
        let state = timeout(Duration::from_secs(5), async {
            loop {
                let output = self
                    .command(container)
                    .args(["state", "--", id])
                    .stdin(Stdio::null())
                    .output()
                    .await
                    .context("Failed to start youki state")?;
                if !output.status.success() {
                    if !fs::try_exists(container.runtime_state.join(id))
                        .await
                        .context("Failed to inspect youki container state directory")?
                    {
                        return Ok::<_, anyhow::Error>(false);
                    }
                    bail!(
                        "youki state failed ({}): {}",
                        output.status,
                        String::from_utf8_lossy(&output.stderr)
                    );
                }
                let state: serde_json::Value = serde_json::from_slice(&output.stdout)
                    .context("Failed to parse youki state")?;
                let status = state
                    .get("status")
                    .and_then(|value| value.as_str())
                    .context("Youki state has no status")?;
                match status {
                    "stopped" | "created" => return Ok(true),
                    "running" | "creating" | "paused" => {
                        if !killed.status.success() {
                            bail!(
                                "youki kill failed ({}): {}",
                                killed.status,
                                String::from_utf8_lossy(&killed.stderr)
                            );
                        }
                        sleep(Duration::from_millis(10)).await;
                    }
                    _ => bail!("Unexpected youki container status: {status}"),
                }
            }
        })
        .await
        .context("Timed out waiting for youki container to stop")??;
        if !state {
            self.init_pid.store(0, Ordering::Release);
            return Ok(());
        }
        let result = self
            .command(container)
            .args(["delete", "--force", "--", id])
            .stdin(Stdio::null())
            .output()
            .await
            .context("Failed to start youki delete")?;
        if !result.status.success() {
            bail!(
                "youki delete failed ({}): {}",
                result.status,
                String::from_utf8_lossy(&result.stderr)
            );
        }
        self.init_pid.store(0, Ordering::Release);
        Ok(())
    }
}

impl Youki {
    /// Configure a custom youki executable instead of resolving youki through PATH.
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
            .context("Failed to execute command with youki")
    }

    // Configure command execution with the container's identity, cwd and environment.
    fn exec_command(&self, container: &Container) -> Result<Command> {
        let id = container
            .id
            .as_deref()
            .context("Container has not been spawned")?;
        let pid = self.init_pid.load(Ordering::Acquire);
        // If PID 1 has exited, invoke youki directly so its exec diagnostic
        // can identify the stopped container without a separate state command.
        let target = if pid == 0 {
            None
        } else {
            match std::fs::metadata(format!("/proc/{pid}/ns/user")) {
                Ok(metadata) => Some(metadata),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => {
                    return Err(error).context("Failed to inspect container user namespace");
                }
            }
        };
        let current = std::fs::metadata("/proc/self/ns/user")
            .context("Failed to inspect current user namespace")?;
        let mut command = if target
            .as_ref()
            .is_none_or(|target| (current.dev(), current.ino()) == (target.dev(), target.ino()))
        {
            self.command(container)
        } else {
            // Youki does not join the container user namespace before its PID namespace.
            let mut command = Command::new("nsenter");
            command.args([
                "--target",
                &pid.to_string(),
                "--user",
                "--preserve-credentials",
                "--",
            ]);
            command.arg(self.path.as_deref().unwrap_or("youki"));
            command.arg("--root").arg(&container.runtime_state);
            if container.systemd() {
                command.arg("--systemd-cgroup");
            }
            command.kill_on_drop(true);
            command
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

    // Create a youki command with the configured executable and runtime state path.
    fn command(&self, container: &Container) -> Command {
        let executable = self.path.as_deref().unwrap_or("youki");
        let mut command = Command::new(executable);
        command.arg("--root").arg(&container.runtime_state);
        if container.systemd() {
            command.arg("--systemd-cgroup");
        }
        command.kill_on_drop(true);
        command
    }
}
