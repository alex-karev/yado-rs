use std::{
    ffi::OsString,
    path::Path,
    process::{Output, Stdio},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use tokio::{process::Command, time::sleep};

use crate::container::Container;

use super::{
    Runtime,
    common::{get_timeout, query_running},
};

/// Crun OCI runtime, resolved through PATH unless a custom executable is configured.
///
/// With the `crun-compat` feature, crun before 1.22 mounts the root overlay in
/// a temporary user and mount namespace using `unshare`, `sh` and `mount` from
/// PATH. This compatibility path requires a single caller-to-root UID/GID mapping
/// and does not support systemd cgroups. It rewrites the bundle config for the
/// nested namespace, so [`Container::config`] remains the original pre-translation
/// configuration. Without the feature, root overlay mounts require crun 1.22 or
/// newer.
#[derive(Default)]
pub struct Crun {
    path: Option<String>,
}

#[async_trait::async_trait]
impl Runtime for Crun {
    fn name(&self) -> &str {
        "crun"
    }

    fn new(path: impl Into<String>) -> Self {
        Self {
            path: Some(path.into()),
        }
    }

    // Create and start a container with crun using its prepared OCI bundle.
    async fn spawn(&self, container: &Container, bundle: &Path) -> Result<()> {
        let id = container.id.as_deref().context("Container has no ID")?;
        #[cfg(feature = "crun-compat")]
        if self.needs_legacy_overlay().await? {
            self.spawn_legacy(container, bundle, id).await?;
            return Ok(());
        }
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

    async fn is_running(&self, container: &Container) -> Result<bool> {
        query_running(self.command(container), container, self.name()).await
    }

    fn is_dead(&self, output: &Output) -> bool {
        let stderr = String::from_utf8_lossy(&output.stderr);
        matches!(output.status.code(), Some(1 | 255))
            && stderr.starts_with("the container `")
            && stderr.trim_end().ends_with("` is not running")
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

    // Execute one command without forwarding this process's stdin.
    async fn exec_once(&self, container: &Container, args: &[OsString]) -> Result<Output> {
        self.exec_command(container)?
            .args(args)
            .stdin(Stdio::null())
            .output()
            .await
            .context("Failed to execute command with crun")
    }

    // Configure command execution with the container's identity, cwd and environment.
    fn exec_command(&self, container: &Container) -> Result<Command> {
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
        command.arg("--").arg(id);
        Ok(command)
    }

    // Create a crun command with the configured executable and runtime state path.
    fn command(&self, container: &Container) -> Command {
        let executable = self.path.as_deref().unwrap_or("crun");
        let mut command = Command::new(executable);
        command.arg("--root").arg(&container.runtime_state);
        if container.systemd() {
            command.arg("--systemd-cgroup");
        }
        command.kill_on_drop(true);
        command
    }

    // Crun before 1.22 cannot replace its root via an OCI mount.
    #[cfg(feature = "crun-compat")]
    async fn needs_legacy_overlay(&self) -> Result<bool> {
        let output = Command::new(self.path.as_deref().unwrap_or("crun"))
            .arg("--version")
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output()
            .await
            .context("Failed to query crun version")?;
        if !output.status.success() {
            bail!(
                "crun --version failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let version = String::from_utf8_lossy(&output.stdout);
        let version = version
            .lines()
            .next()
            .and_then(|line| line.strip_prefix("crun version "))
            .and_then(|s| {
                let mut parts = s.split('.');
                Some((
                    parts.next()?.parse::<u32>().ok()?,
                    parts.next()?.parse::<u32>().ok()?,
                ))
            })
            .context("Failed to parse crun version")?;
        Ok(version < (1, 22))
    }

    // Mount the overlay in a short-lived user/mount namespace before crun
    // creates its container. The container mount namespace retains the mount.
    #[cfg(feature = "crun-compat")]
    async fn spawn_legacy(&self, container: &Container, bundle: &Path, id: &str) -> Result<()> {
        if container.systemd() {
            bail!(
                "Crun before 1.22 does not support systemd cgroups with the legacy overlay setup"
            );
        }
        let path = bundle.join("config.json");
        let mut config: serde_json::Value = serde_json::from_slice(
            &tokio::fs::read(&path)
                .await
                .context("Failed to read crun bundle config")?,
        )
        .context("Failed to parse crun bundle config")?;
        let mounts = config["mounts"]
            .as_array_mut()
            .context("Missing OCI mounts")?;
        let index = mounts
            .iter()
            .position(|m| m["type"] == "overlay" && m["destination"] == "/")
            .context("Missing OCI root overlay mount")?;
        let mount = mounts.remove(index);
        let options = mount["options"]
            .as_array()
            .context("Missing overlay options")?
            .iter()
            .map(|s| s.as_str().context("Invalid overlay option"))
            .collect::<Result<Vec<_>>>()?
            .join(",");
        let root = config["root"]["path"]
            .as_str()
            .context("Missing root path")?
            .to_owned();

        // The wrapper maps only the caller's UID and GID to zero. Reject wider
        // maps rather than silently changing their meaning in the nested namespace.
        for (name, host_id) in [
            ("uidMappings", unsafe { libc::geteuid() }),
            ("gidMappings", unsafe { libc::getegid() }),
        ] {
            let mappings = config["linux"][name]
                .as_array_mut()
                .with_context(|| format!("Missing OCI {name}"))?;
            if mappings.len() != 1
                || mappings[0]["hostID"].as_u64() != Some(u64::from(host_id))
                || mappings[0]["containerID"].as_u64() != Some(0)
                || mappings[0]["size"].as_u64() != Some(1)
            {
                bail!("Legacy crun overlay requires a single caller-to-root {name} mapping");
            }
            mappings[0]["hostID"] = serde_json::json!(0);
        }
        tokio::fs::write(&path, serde_json::to_vec(&config)?)
            .await
            .context("Failed to write legacy crun bundle config")?;
        let crun = self.command(container);
        let crun = crun.as_std();
        let status = Command::new("unshare")
            .args([
                "--user",
                "--map-root-user",
                "--mount",
                "--propagation",
                "private",
                "sh",
                "-c",
                "mount -t overlay overlay -o \"$1\" \"$2\" && shift 2 && exec \"$@\"",
                "yado-overlay",
            ])
            .arg(options)
            .arg(root)
            .arg(crun.get_program())
            .args(crun.get_args())
            .args(["create", "--bundle"])
            .arg(bundle)
            .arg(id)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .status()
            .await
            .context("Failed to start legacy crun overlay wrapper")?;
        if !status.success() {
            bail!("Legacy crun create failed ({status})");
        }
        let status = self
            .command(container)
            .args(["start", id])
            .stdin(Stdio::null())
            .status()
            .await
            .context("Failed to start crun start")?;
        if !status.success() {
            bail!("crun start failed ({status})");
        }
        Ok(())
    }
}
