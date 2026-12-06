use std::{
    collections::HashMap, ffi::OsStr, os::unix::fs::PermissionsExt, path::PathBuf, process::Output,
};

use anyhow::{Context, Result, bail};
use oci_spec::runtime::{
    Linux, LinuxNamespaceBuilder, LinuxNamespaceType, MountBuilder, Spec, User,
};
use tokio::fs;
use uuid::Uuid;

use crate::runtime::{Crun, Runtime};

/// Container configuration for an external OCI runtime.
pub struct Container {
    pub id: Option<String>,
    pub storage_path: PathBuf,
    pub runtime: Box<dyn Runtime>,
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
            runtime: Box::new(Crun::default()),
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
        // Keep PID 1 alive for repeated exec calls without an interactive console.
        process.set_args(Some(vec!["/bin/sleep".into(), "infinity".into()]));
        process.set_terminal(Some(false));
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

        // Let the runtime mount the writable overlay before applying other OCI mounts.
        let lower = fs::canonicalize(self.base_rootfs.join("rootfs"))
            .await
            .context("Failed to resolve overlay source")?;
        let upper = directory.join("upper");
        let work = directory.join("work");
        for path in [&lower, &upper, &work] {
            let path = path.to_str().context("Overlay path is not UTF-8")?;
            if path.contains([',', ':', '\\', '\n']) {
                bail!("Overlay path contains unsupported mount-option characters: {path}");
            }
        }
        let overlay = MountBuilder::default()
            .destination(PathBuf::from("/"))
            .source(PathBuf::from("overlay"))
            .typ("overlay")
            .options(vec![
                format!("lowerdir={}", lower.display()),
                format!("upperdir={}", upper.display()),
                format!("workdir={}", work.display()),
                "userxattr".to_owned(),
            ])
            .build()
            .context("Failed to build OCI overlay mount")?;
        config
            .mounts_mut()
            .get_or_insert_with(Vec::new)
            .insert(0, overlay);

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

        // Create runtime state and start the container with the selected runtime.
        fs::create_dir_all(&self.runtime_state)
            .await
            .context("Failed to create runtime state directory")?;
        self.runtime.spawn(self, &directory.join("bundle")).await
    }

    /// Execute an argument vector with configured user, cwd and env, capturing output and exit status.
    pub async fn exec<I, S>(&self, args: I) -> Result<Output>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let args = args
            .into_iter()
            .map(|arg| arg.as_ref().to_owned())
            .collect();
        self.runtime.exec(self, args).await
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

impl Drop for Container {
    // Transfer ownership to background cleanup without blocking the dropping thread.
    fn drop(&mut self) {
        if self.id.is_none() {
            return;
        }

        let mut container = std::mem::take(self);
        // Clear the Drop trigger before scheduling, including on failure or cancellation.
        let id = container.id.take().expect("Container ID was checked");
        let task_id = id.clone();
        crate::cleanup::schedule(id, async move {
            // Stop the container and tear down runtime mounts before deleting storage.
            container.runtime.destroy(&container, &task_id).await?;
            let directory = container.storage_path.join(&task_id);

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
                    return Err(error)
                        .context("Failed to restore overlay work directory permissions");
                }
            }
            fs::remove_dir_all(&directory)
                .await
                .context("Failed to delete container directory")?;
            Ok(())
        });
    }
}

/// Bind mount from a host source to a container target.
pub(crate) struct Mount {
    source: PathBuf,
    target: PathBuf,
    readonly: bool,
}
