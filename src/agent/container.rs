use std::{collections::HashMap, ffi::OsStr, path::PathBuf, process::Output};

use anyhow::{Context, Result, bail};
use oci_spec::runtime::{
    Linux, LinuxNamespaceBuilder, LinuxNamespaceType, MountBuilder, Spec, User,
};
use tokio::fs;
use uuid::Uuid;

use crate::runtime::{self, Runtime};

use super::mount::{mount_rootfs, unmount_rootfs};

/// Container configuration for an external OCI runtime.
pub struct Container {
    pub id: Option<String>,
    pub storage_path: PathBuf,
    pub runtime: Runtime,
    pub runtime_path: Option<PathBuf>,
    pub runtime_state: PathBuf,
    pub base_rootfs: PathBuf,
    pub mounts: Vec<Mount>,
    pub network: bool,
    pub user: Option<(u32, u32)>,
    pub env: HashMap<String, String>,
    pub cwd: Option<PathBuf>,
}

impl Default for Container {
    fn default() -> Self {
        Self {
            id: None,
            storage_path: PathBuf::new(),
            runtime: Runtime::default(),
            runtime_path: None,
            runtime_state: PathBuf::new(),
            base_rootfs: PathBuf::new(),
            mounts: Vec::new(),
            network: true,
            user: None,
            env: HashMap::new(),
            cwd: None,
        }
    }
}

impl Container {
    /// Create a container config with storage, runtime state and base rootfs paths.
    pub fn new(
        storage_path: impl Into<PathBuf>,
        runtime_state: impl Into<PathBuf>,
        base_rootfs: impl Into<PathBuf>,
    ) -> Self {
        let mut container = Self::default();
        container.storage_path = storage_path.into();
        container.runtime_state = runtime_state.into();
        container.base_rootfs = base_rootfs.into();
        container
    }

    /// Prepare the rootfs and OCI config, then create and start the container.
    pub async fn spawn(&mut self) -> Result<()> {
        // Reject repeated spawning.
        if self.id.is_some() {
            bail!("Container already has an ID");
        }

        // Generate and store the container ID.
        let id = Uuid::new_v4().to_string();
        self.id = Some(id.clone());

        // Create the overlay and bundle directories.
        let directory = std::path::absolute(&self.storage_path)?.join(&id);
        for name in ["work", "merge", "upper", "bundle"] {
            fs::create_dir_all(directory.join(name))
                .await
                .with_context(|| format!("Failed to create container {name} directory"))?;
        }

        // Read and parse the base OCI config.
        let bytes = fs::read(self.base_rootfs.join("config.json"))
            .await
            .context("Failed to read base rootfs config")?;
        let mut config: Spec =
            serde_json::from_slice(&bytes).context("Failed to parse base rootfs config")?;

        // Set process identity, optional working directory and environment overrides.
        let process = config
            .process_mut()
            .as_mut()
            .context("Base rootfs config has no process")?;
        let (uid, gid) = self.user.unwrap_or((0, 0));
        let mut user = User::default();
        user.set_uid(uid);
        user.set_gid(gid);
        process.set_user(user);
        if let Some(cwd) = &self.cwd {
            if !cwd.is_absolute() {
                bail!(
                    "Container working directory must be absolute: {}",
                    cwd.display()
                );
            }
            process.set_cwd(cwd.clone());
        }
        let env = process.env_mut().get_or_insert_with(Vec::new);
        for (key, value) in &self.env {
            if key.is_empty() || key.contains(['=', '\0']) || value.contains('\0') {
                bail!("Invalid container environment variable: {key:?}");
            }
            env.retain(|entry| entry.split_once('=').map(|(name, _)| name) != Some(key.as_str()));
            env.push(format!("{key}={value}"));
        }

        // Point the container at its writable merged rootfs.
        let root = config
            .root_mut()
            .as_mut()
            .context("Base rootfs config has no root")?;
        root.set_path(directory.join("merge"));
        root.set_readonly(Some(false));

        // Append custom bind mounts while preserving the base OCI mounts.
        for mount in &self.mounts {
            if !mount.target.is_absolute() {
                bail!(
                    "Container mount target must be absolute: {}",
                    mount.target.display()
                );
            }
            let source = fs::canonicalize(&mount.source).await.with_context(|| {
                format!("Failed to resolve mount source {}", mount.source.display())
            })?;
            let mount = MountBuilder::default()
                .source(source)
                .destination(mount.target.clone())
                .typ("bind")
                .options(vec![
                    "rbind".to_owned(),
                    "rprivate".to_owned(),
                    if mount.readonly { "ro" } else { "rw" }.to_owned(),
                ])
                .build()
                .context("Failed to build OCI bind mount")?;
            config.mounts_mut().get_or_insert_with(Vec::new).push(mount);
        }

        // Share the caller's network when enabled; otherwise create an isolated namespace.
        let linux = config.linux_mut().get_or_insert_with(Linux::default);
        let namespaces = linux.namespaces_mut().get_or_insert_with(Vec::new);
        namespaces.retain(|namespace| namespace.typ() != LinuxNamespaceType::Network);
        if !self.network {
            namespaces.push(
                LinuxNamespaceBuilder::default()
                    .typ(LinuxNamespaceType::Network)
                    .build()
                    .context("Failed to build OCI network namespace")?,
            );
        }

        // Serialize and write the container's OCI config to its bundle.
        let bytes =
            serde_json::to_vec_pretty(&config).context("Failed to serialize container config")?;
        fs::write(directory.join("bundle/config.json"), bytes)
            .await
            .context("Failed to write container config")?;

        // Mount the writable rootfs after all config preparation has succeeded.
        mount_rootfs(self).await?;

        // Create runtime state and start the container with the selected runtime.
        fs::create_dir_all(&self.runtime_state)
            .await
            .context("Failed to create runtime state directory")?;
        runtime::spawn(self, &directory.join("bundle")).await
    }

    /// Execute an argument vector with configured user, cwd and env, capturing output and exit status.
    pub async fn exec<I, S>(&self, args: I) -> Result<Output>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        runtime::exec(self, args).await
    }

    /// Stop and delete the container, unmount its rootfs and remove its storage directory.
    pub async fn destroy(&mut self) -> Result<()> {
        let Some(id) = self.id.as_deref() else {
            return Ok(());
        };
        self.cleanup(id).await?;
        self.id = None;
        Ok(())
    }

    // Remove runtime state, the overlay mount and storage for a specific container ID.
    async fn cleanup(&self, id: &str) -> Result<()> {
        // Remove runtime state before unmounting the container's rootfs.
        runtime::destroy(self, id).await?;

        // Unmount before deleting directories to avoid deleting mounted rootfs contents.
        let directory = self.storage_path.join(id);
        unmount_rootfs(&directory.join("merge")).await?;
        fs::remove_dir_all(&directory)
            .await
            .context("Failed to delete container directory")?;
        Ok(())
    }

    /// Add a read-only mount from a host source to a container target.
    pub fn mount_ro(&mut self, source: impl Into<PathBuf>, target: impl Into<PathBuf>) {
        self.mounts.push(Mount {
            source: source.into(),
            target: target.into(),
            readonly: true,
        });
    }

    /// Add a read-write mount from a host source to a container target.
    pub fn mount_rw(&mut self, source: impl Into<PathBuf>, target: impl Into<PathBuf>) {
        self.mounts.push(Mount {
            source: source.into(),
            target: target.into(),
            readonly: false,
        });
    }
}

/// Bind mount from a host source to a container target.
pub(crate) struct Mount {
    source: PathBuf,
    target: PathBuf,
    readonly: bool,
}
