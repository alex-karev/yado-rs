use std::{
    collections::HashMap,
    ffi::OsStr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Output,
};

use anyhow::{Context, Result, bail};
use tokio::fs;

use crate::runtime::{Crun, Runtime};
use oci_spec::runtime::{LinuxCapabilities, LinuxResources, LinuxSeccomp, PosixRlimit};

/// Running container owned by the caller; destruction is scheduled when dropped.
pub struct Container {
    pub(crate) id: Option<String>,
    pub(crate) storage_path: PathBuf,
    pub(crate) source_hash: Option<String>,
    pub(crate) runtime: Box<dyn Runtime>,
    pub(crate) runtime_state: PathBuf,
    pub(crate) systemd: bool,
    pub(crate) privileged: bool,
    pub(crate) no_new_privileges: bool,
    pub(crate) seccomp: LinuxSeccomp,
    pub(crate) seccomp_enabled: bool,
    pub(crate) capabilities: Option<LinuxCapabilities>,
    pub(crate) resources: LinuxResources,
    pub(crate) rlimits: Option<Vec<PosixRlimit>>,
    pub(crate) user: Option<(u32, u32)>,
    pub(crate) env: HashMap<String, String>,
    pub(crate) cwd: Option<PathBuf>,
    cleanup_scheduled: bool,
}

impl Default for Container {
    fn default() -> Self {
        Self {
            id: None,
            storage_path: PathBuf::new(),
            source_hash: None,
            runtime: Box::new(Crun::default()),
            runtime_state: PathBuf::new(),
            systemd: false,
            privileged: false,
            no_new_privileges: true,
            seccomp: crate::spec::DEFAULT_SECCOMP.to_oci(),
            seccomp_enabled: true,
            capabilities: None,
            resources: crate::spec::DEFAULT_LIMITS.clone(),
            rlimits: None,
            user: None,
            env: HashMap::new(),
            cwd: None,
            cleanup_scheduled: false,
        }
    }
}

impl Container {
    /// Runtime container ID, or `None` before startup or after successful destruction.
    pub fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }

    /// Directory used for runtime-managed state.
    pub fn runtime_state(&self) -> &Path {
        &self.runtime_state
    }

    /// Parent directory for per-container writable storage.
    pub fn storage_path(&self) -> &Path {
        &self.storage_path
    }

    /// Whether the runtime should use systemd for cgroup management.
    pub fn systemd(&self) -> bool {
        self.systemd
    }

    /// Whether privileged OCI settings are requested.
    pub fn privileged(&self) -> bool {
        self.privileged
    }

    /// Whether exec is prevented from granting new privileges.
    pub fn no_new_privileges(&self) -> bool {
        self.no_new_privileges
    }

    /// Explicit OCI capability settings supplied at startup, if any.
    pub fn capabilities(&self) -> Option<&LinuxCapabilities> {
        self.capabilities.as_ref()
    }

    /// Whether the configured seccomp profile will be applied at startup.
    pub fn seccomp_enabled(&self) -> bool {
        self.seccomp_enabled
    }

    /// Configured OCI seccomp profile, applied only when `seccomp_enabled()` is true.
    pub fn seccomp(&self) -> &LinuxSeccomp {
        &self.seccomp
    }

    /// OCI resource settings applied at startup, including preserved device rules.
    pub fn resources(&self) -> &LinuxResources {
        &self.resources
    }

    /// Explicit POSIX process limits supplied at startup, if any.
    pub fn rlimits(&self) -> Option<&[PosixRlimit]> {
        self.rlimits.as_deref()
    }

    /// Optional UID and GID override for container commands.
    pub fn user(&self) -> Option<(u32, u32)> {
        self.user
    }

    /// Optional working directory override for container commands.
    pub fn cwd(&self) -> Option<&Path> {
        self.cwd.as_deref()
    }

    /// Environment overrides for container commands, excluding image defaults.
    pub fn env(&self) -> &HashMap<String, String> {
        &self.env
    }

    /// Execute an argument vector with configured user, cwd and env, capturing output and exit status.
    ///
    /// Runtime-specific stderr diagnostics identify stopped containers. Ordinary
    /// nonzero command exits are returned in the output. Runtime diagnostics can
    /// change between versions or be imitated by a container command.
    pub async fn exec<I, S>(&self, args: I) -> Result<Output>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let args = args
            .into_iter()
            .map(|arg| arg.as_ref().to_owned())
            .collect();
        let output = self.runtime.exec(self, args).await?;
        if !output.status.success() && self.runtime.is_dead(&output) {
            let id = self
                .id
                .as_deref()
                .context("Container has not been spawned")?;
            bail!("Container {id} is not running");
        }
        Ok(output)
    }
    /// Stop the container and remove its storage, without waiting for background cleanup.
    ///
    /// Successful destruction makes subsequent calls and Drop no-ops.
    pub async fn destroy(&mut self) -> Result<()> {
        let Some(id) = self.id.as_deref() else {
            return Ok(());
        };

        // Stop the container and tear down runtime mounts before deleting storage.
        self.runtime.destroy(self, id).await?;
        let directory = self.storage_path.join(id);

        // OverlayFS creates this internal directory with mode 000, preventing rootless removal.
        match fs::set_permissions(
            directory.join("work/work"),
            std::fs::Permissions::from_mode(0o700),
        )
        .await
        {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).context("Failed to restore overlay work directory permissions");
            }
        }
        fs::remove_dir_all(&directory)
            .await
            .context("Failed to delete container directory")?;
        self.id = None;
        Ok(())
    }
}

impl Drop for Container {
    // Transfer ownership to background cleanup without blocking the dropping thread.
    fn drop(&mut self) {
        if self.id.is_none() || self.cleanup_scheduled {
            return;
        }

        let mut container = std::mem::take(self);
        // Do not reschedule if background destruction fails or its task is cancelled.
        container.cleanup_scheduled = true;
        let id = container.id.clone().expect("Container ID was checked");
        crate::cleanup::schedule(id, async move { container.destroy().await });
    }
}
