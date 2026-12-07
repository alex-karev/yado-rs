use std::{
    collections::HashMap,
    ffi::{OsStr, OsString},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Output,
};

use anyhow::{Context, Result, bail};
use tokio::fs;

use crate::runtime::{Crun, Runtime};
use oci_spec::runtime::Spec;

/// Running container owned by the caller; destruction is scheduled when dropped.
pub struct Container {
    pub(crate) id: Option<String>,
    pub(crate) storage_path: PathBuf,
    pub(crate) runtime: Box<dyn Runtime>,
    pub(crate) runtime_state: PathBuf,
    pub(crate) systemd: bool,
    pub(crate) config: Spec,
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
            runtime: Box::new(Crun::default()),
            runtime_state: PathBuf::new(),
            systemd: false,
            config: Spec::default(),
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

    /// This container's writable storage directory. The path remains available
    /// after destruction, although the directory has been removed.
    pub fn storage_path(&self) -> &Path {
        &self.storage_path
    }

    /// Whether the runtime should use systemd for cgroup management.
    pub fn systemd(&self) -> bool {
        self.systemd
    }

    /// Final OCI configuration submitted to the runtime at startup.
    /// This is a snapshot, not a live query of runtime state.
    pub fn config(&self) -> &Spec {
        &self.config
    }

    /// Optional UID and GID override for container commands.
    pub fn user(&self) -> Option<(u32, u32)> {
        self.user
    }

    /// Set the UID and GID used for subsequent exec calls.
    pub fn set_user(&mut self, uid: u32, gid: u32) {
        self.user = Some((uid, gid));
    }

    /// Optional working directory override for container commands.
    pub fn cwd(&self) -> Option<&Path> {
        self.cwd.as_deref()
    }

    /// Set the absolute working directory for subsequent exec calls.
    pub fn set_cwd(&mut self, path: impl Into<PathBuf>) -> Result<()> {
        use std::os::unix::ffi::OsStrExt;

        let path = path.into();
        if !path.is_absolute() || path.as_os_str().as_bytes().contains(&0) {
            bail!("Invalid container working directory: {}", path.display());
        }
        self.cwd = Some(path);
        Ok(())
    }

    /// Environment overrides for container commands, excluding image defaults.
    pub fn env(&self) -> &HashMap<String, String> {
        &self.env
    }

    /// Add or replace an environment override for subsequent exec calls.
    pub fn set_env(&mut self, key: impl Into<String>, value: impl Into<String>) -> Result<()> {
        let key = key.into();
        let value = value.into();
        if key.is_empty() || key.contains(['=', '\0']) || value.contains('\0') {
            bail!("Invalid container environment variable: {key:?}");
        }
        self.env.insert(key, value);
        Ok(())
    }

    /// Query whether the container is running. Returns false after destruction.
    ///
    /// This is a snapshot: the container can stop before a subsequent operation.
    /// Runtime state query failures are returned as errors.
    pub async fn is_running(&self) -> Result<bool> {
        if self.id.is_none() {
            return Ok(false);
        }
        self.runtime.is_running(self).await
    }

    /// Return the runtime's shell transport prefix for the current exec settings.
    /// Append a shell command string as the final argument before starting it.
    /// The prefix is a snapshot and does not check whether the container is running.
    pub fn transport(&self) -> Result<Vec<OsString>> {
        self.id
            .as_deref()
            .context("Container has not been spawned or has been destroyed")?;
        self.runtime.transport(self)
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
        let id = self
            .id
            .as_deref()
            .context("Container has not been spawned or has been destroyed")?;
        let args = args
            .into_iter()
            .map(|arg| arg.as_ref().to_owned())
            .collect();
        let output = self.runtime.exec(self, args).await?;
        if !output.status.success() && self.runtime.is_dead(&output) {
            bail!("Container {id} is not running");
        }
        Ok(output)
    }

    /// Read a container file into memory using `/bin/sh` and `cat`.
    ///
    /// Relative paths use the configured exec working directory. The entire
    /// file is captured in memory, and normal container permissions apply.
    pub async fn read_file(&self, path: impl AsRef<Path>) -> Result<Vec<u8>> {
        let path = path.as_ref();
        let output = self
            .exec([
                OsStr::new("/bin/sh"),
                OsStr::new("-c"),
                OsStr::new("cat < \"$1\""),
                OsStr::new("yado-read"),
                path.as_os_str(),
            ])
            .await
            .with_context(|| format!("Failed to read container file: {}", path.display()))?;
        if !output.status.success() {
            bail!(
                "Failed to read container file {} ({}): {}",
                path.display(),
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(output.stdout)
    }

    /// Create or truncate a container file and write bytes using `/bin/sh` and `cat`.
    ///
    /// Data is streamed through the runtime transport's stdin. The write is not
    /// atomic and can leave a partial file on failure or cancellation. Relative
    /// paths use the configured exec working directory.
    pub async fn write_file(
        &self,
        path: impl AsRef<Path>,
        contents: impl AsRef<[u8]>,
    ) -> Result<()> {
        use std::process::Stdio;
        use tokio::{io::AsyncWriteExt, process::Command};

        let path = path.as_ref();
        let transport = self.transport()?;
        let (program, args) = transport
            .split_first()
            .context("Runtime returned an empty transport")?;
        let mut child = Command::new(program)
            .args(args)
            .arg("cat > \"$1\"")
            .arg("yado-write")
            .arg(path)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("Failed to start container file write: {}", path.display()))?;
        let mut stdin = child
            .stdin
            .take()
            .context("Container transport has no stdin")?;
        // Drain stderr while writing so a full stderr pipe cannot deadlock stdin.
        // Drop stdin even on error so the container command can exit.
        let write = async {
            let result = stdin.write_all(contents.as_ref()).await;
            drop(stdin);
            result
        };
        let (write_result, output_result) = tokio::join!(write, child.wait_with_output());
        let output = output_result.context("Failed to wait for container file write")?;
        if !output.status.success() {
            if self.runtime.is_dead(&output) {
                bail!(
                    "Container {} is not running",
                    self.id.as_deref().unwrap_or("<unknown>")
                );
            }
            bail!(
                "Failed to write container file {} ({}): {}",
                path.display(),
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        write_result
            .with_context(|| format!("Failed to write container file: {}", path.display()))?;
        Ok(())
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
        let directory = &self.storage_path;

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
